//! 模块职责: `vault_trust` 的真实混合签名/验签、逐字段篡改、`peer_cache` 信任状态机与 SQLite 落库测试。
//! 安全不变量: 全部使用真实 Ed25519 + ML-DSA-65 与真实 X25519 + ML-KEM-768 密钥，不使用任何伪造原语。

use rusqlite::params as sql_params;
use serde_json::Value;

use super::*;
use crate::crypto::HybridSigningKey;
use crate::storage::sqlite::LocalStore;
use crate::vault::{VaultKemKeyPair, VaultPublicKey};

const USER_A: &str = "018f4f3a-7b2c-7c3d-8a4b-000000000001";
const USER_B: &str = "018f4f3a-7b2c-7c3d-8a4b-000000000002";
const DEVICE_A1: &str = "018f4f3a-7b2c-7c3d-8a4b-000000000101";
const DEVICE_A2: &str = "018f4f3a-7b2c-7c3d-8a4b-000000000102";
const T0_MS: i64 = 1_790_000_000_000;
const SIGNING_PREFIX: &str = "YUSUO-VAULT-KEM-BUNDLE-V1|";

fn new_vault_public() -> CoreResult<VaultPublicKey> {
    let keypair = VaultKemKeyPair::generate()?;
    Ok(keypair.public_key().clone())
}

fn decode_base64_for_test(value: &str) -> CoreResult<Vec<u8>> {
    BASE64_STANDARD
        .decode(value)
        .map_err(|error| CoreError::Validation(format!("测试样本 Base64 解码失败：{error}")))
}

/// 文件型 SQLite 测试使用的临时目录：放在工作区 `target/` 下，避免部分受限执行环境对系统 TEMP
/// 目录的写限制，同时仍由 `tempfile::TempDir` 在测试结束时自动清理。
fn workspace_temp_dir() -> CoreResult<tempfile::TempDir> {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("vault-trust-test-tmp");
    std::fs::create_dir_all(&base)?;
    Ok(tempfile::Builder::new()
        .prefix("peer-cache-")
        .tempdir_in(&base)?)
}

/// 基于给定字段重新计算并写回混合签名，仅用于构造“签名有效但声明非法”的负向样本。
fn resign_raw(
    signing_key: &HybridSigningKey,
    signed: &mut VaultSignedPublicKeyBundle,
) -> CoreResult<()> {
    let message = build_signing_message(
        &signed.user_id,
        &signed.device_id,
        signed.issued_at_ms,
        &signed.bundle,
    );
    let signature = signing_key.sign(message.as_bytes())?;
    signed.signature_ed25519_b64 = BASE64_STANDARD.encode(&signature.ed25519_sig);
    signed.signature_mldsa65_b64 = BASE64_STANDARD.encode(&signature.mldsa65_sig);
    Ok(())
}

/// 翻转标准 Base64 首字符（保持合法规范编码与长度），用于只破坏签名字节而不破坏结构。
fn flip_base64_prefix(value: &str) -> String {
    let mut bytes = value.as_bytes().to_vec();
    if let Some(first) = bytes.first_mut() {
        *first = if *first == b'A' { b'B' } else { b'A' };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn flip_hex_prefix(value: &str) -> String {
    let replacement = if value.starts_with('0') { "1" } else { "0" };
    format!("{replacement}{}", &value[1..])
}

/// 断言结果是 `CoreError::Conflict` 并返回其消息；其他结果一律视为测试失败。
fn conflict_message<T: std::fmt::Debug>(result: CoreResult<T>) -> CoreResult<String> {
    match result {
        Err(CoreError::Conflict(message)) => Ok(message),
        Err(other) => Err(CoreError::Validation(format!(
            "预期 Conflict，实际错误：{other}"
        ))),
        Ok(value) => Err(CoreError::Validation(format!(
            "预期 Conflict，实际成功：{value:?}"
        ))),
    }
}

fn cached_record(
    store: &LocalStore,
    user_id: &str,
    device_id: &str,
) -> CoreResult<PeerVaultKeyRecord> {
    store
        .get_peer_key(user_id, device_id)?
        .ok_or_else(|| CoreError::NotFound("测试预置的 peer_cache 记录不存在".to_string()))
}

#[test]
fn sign_and_verify_roundtrip_binds_exact_signing_message_and_json() -> CoreResult<()> {
    let signer = HybridSigningKey::generate()?;
    let vault_public = new_vault_public()?;
    let signed = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_public)?;

    assert_eq!(signed.format, VAULT_SIGNED_BUNDLE_FORMAT);
    assert_eq!(signed.format, "yusuo-vault-kem-signed-bundle");
    assert_eq!(signed.version, VAULT_SIGNED_BUNDLE_VERSION);
    assert_eq!(signed.version, 1);
    assert_eq!(signed.user_id, USER_A);
    assert_eq!(signed.device_id, DEVICE_A1);
    assert_eq!(signed.issued_at_ms, T0_MS);
    assert_eq!(signed.bundle, vault_public.to_bundle());
    assert_eq!(signed.bundle.format, "yusuo-vault-kem-public");
    assert_eq!(signed.bundle.version, 1);
    assert_eq!(signed.bundle.algorithm, "X25519+ML-KEM-768");

    // 签名者公钥与指纹来自真实混合密钥。
    let signer_public = signer.public_key();
    assert_eq!(
        signed.signer_ed25519_pub_b64,
        BASE64_STANDARD.encode(signer_public.ed25519_bytes())
    );
    assert_eq!(
        signed.signer_mldsa65_pub_b64,
        BASE64_STANDARD.encode(signer_public.mldsa65_bytes())
    );
    assert_eq!(signed.signer_fingerprint_sha256.len(), 64);
    assert_eq!(
        signed.signer_fingerprint_sha256,
        signer_public.fingerprint_sha256_hex()
    );
    // 签名长度精确：Ed25519 64B、ML-DSA-65 3309B。
    assert_eq!(
        decode_base64_for_test(&signed.signature_ed25519_b64)?.len(),
        64
    );
    assert_eq!(
        decode_base64_for_test(&signed.signature_mldsa65_b64)?.len(),
        3309
    );

    let verified = signed.verify()?;
    assert_eq!(verified.signed, signed);
    assert_eq!(verified.user_id(), USER_A);
    assert_eq!(verified.device_id(), DEVICE_A1);
    assert_eq!(verified.issued_at_ms(), T0_MS);
    assert_eq!(
        verified.kem_fingerprint(),
        vault_public.fingerprint_sha256_hex()
    );
    assert_eq!(
        verified.signer_fingerprint(),
        signer_public.fingerprint_sha256_hex()
    );
    assert_eq!(verified.vault_key, vault_public);
    assert_eq!(verified.signer_public_key, signer_public);
    assert_eq!(verified.kem_fingerprint().len(), 64);
    assert!(verified
        .kem_fingerprint()
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));

    // 签名消息逐字节绑定：域前缀、UUID、毫秒时间与内层包的三个规范字符串；纯 ASCII、无换行。
    let expected_message = format!(
        "{SIGNING_PREFIX}{USER_A}|{DEVICE_A1}|{T0_MS}|{}|{}|{}",
        signed.bundle.x25519_public_key_b64,
        signed.bundle.mlkem768_public_key_b64,
        signed.bundle.fingerprint_sha256
    );
    let message = vault_bundle_signing_message(USER_A, DEVICE_A1, T0_MS, &signed.bundle)?;
    assert_eq!(message, expected_message);
    assert_eq!(
        message,
        build_signing_message(USER_A, DEVICE_A1, T0_MS, &signed.bundle)
    );
    assert!(message.is_ascii());
    assert!(!message.contains('\n') && !message.contains('\r'));
    assert_eq!(message.split('|').count(), 7);

    // 签名确实覆盖整条规范消息：换一条消息（换用户/设备/时间）即不再通过原始签名验证。
    let signature = HybridSignature {
        ed25519_sig: decode_base64_for_test(&signed.signature_ed25519_b64)?,
        mldsa65_sig: decode_base64_for_test(&signed.signature_mldsa65_b64)?,
    };
    assert!(signer_public.verify(message.as_bytes(), &signature));
    let other_message = vault_bundle_signing_message(USER_A, DEVICE_A1, T0_MS + 1, &signed.bundle)?;
    assert!(!signer_public.verify(other_message.as_bytes(), &signature));

    // JSON 严格往返：紧凑与缩进输出均可重新解析并完整验签。
    let json = signed.to_json()?;
    let parsed = VaultSignedPublicKeyBundle::from_json(&json)?;
    assert_eq!(parsed, signed);
    assert_eq!(
        VaultSignedPublicKeyBundle::from_json_verified(&json)?.signed,
        signed
    );
    let pretty = signed.to_json_pretty()?;
    assert!(pretty.contains('\n'));
    assert_eq!(VaultSignedPublicKeyBundle::from_json(&pretty)?, signed);
    Ok(())
}

#[test]
fn tampering_any_signed_field_public_key_or_signature_fails_verification() -> CoreResult<()> {
    let signer = HybridSigningKey::generate()?;
    let other_signer = HybridSigningKey::generate()?;
    let vault_public = new_vault_public()?;
    let other_vault_public = new_vault_public()?;
    let base = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_public)?;
    assert!(base.verify().is_ok());

    let other_bundle = other_vault_public.to_bundle();
    let other_signer_public = other_signer.public_key();
    let mut cases: Vec<(&str, VaultSignedPublicKeyBundle)> = Vec::new();

    let mut tampered = base.clone();
    tampered.user_id = USER_B.to_string();
    cases.push(("user_id 改绑其他用户", tampered));

    let mut tampered = base.clone();
    tampered.device_id = DEVICE_A2.to_string();
    cases.push(("device_id 改绑其他设备", tampered));

    let mut tampered = base.clone();
    tampered.issued_at_ms += 1;
    cases.push(("issued_at_ms + 1", tampered));

    let mut tampered = base.clone();
    tampered.issued_at_ms = T0_MS - 1;
    cases.push(("issued_at_ms - 1", tampered));

    let mut tampered = base.clone();
    tampered.bundle.x25519_public_key_b64 = other_bundle.x25519_public_key_b64.clone();
    cases.push(("内层 X25519 公钥被替换", tampered));

    let mut tampered = base.clone();
    tampered.bundle.mlkem768_public_key_b64 = other_bundle.mlkem768_public_key_b64.clone();
    cases.push(("内层 ML-KEM-768 公钥被替换", tampered));

    let mut tampered = base.clone();
    tampered.bundle.fingerprint_sha256 = other_bundle.fingerprint_sha256.clone();
    cases.push(("内层 KEM 指纹被替换", tampered));

    let mut tampered = base.clone();
    tampered.bundle.format = "yusuo-vault-kem-public-v2".to_string();
    cases.push(("内层公钥包 format 被改", tampered));

    let mut tampered = base.clone();
    tampered.bundle.version = 2;
    cases.push(("内层公钥包 version 被改", tampered));

    let mut tampered = base.clone();
    tampered.bundle.algorithm = "X25519".to_string();
    cases.push(("内层公钥包 algorithm 被改", tampered));

    let mut tampered = base.clone();
    tampered.signer_ed25519_pub_b64 = BASE64_STANDARD.encode(other_signer_public.ed25519_bytes());
    cases.push(("签名者 Ed25519 公钥被替换", tampered));

    let mut tampered = base.clone();
    tampered.signer_mldsa65_pub_b64 = BASE64_STANDARD.encode(other_signer_public.mldsa65_bytes());
    cases.push(("签名者 ML-DSA-65 公钥被替换", tampered));

    let mut tampered = base.clone();
    tampered.signer_ed25519_pub_b64 = BASE64_STANDARD.encode(other_signer_public.ed25519_bytes());
    tampered.signer_mldsa65_pub_b64 = BASE64_STANDARD.encode(other_signer_public.mldsa65_bytes());
    tampered.signer_fingerprint_sha256 = other_signer_public.fingerprint_sha256_hex();
    cases.push(("整套签名者公钥与指纹被替换（签名未换）", tampered));

    let mut tampered = base.clone();
    tampered.signer_fingerprint_sha256 = flip_hex_prefix(&tampered.signer_fingerprint_sha256);
    cases.push(("签名者指纹被翻转", tampered));

    let mut tampered = base.clone();
    tampered.signer_fingerprint_sha256 = tampered.signer_fingerprint_sha256.to_uppercase();
    cases.push(("签名者指纹为大写十六进制", tampered));

    let mut tampered = base.clone();
    tampered.signature_ed25519_b64 = flip_base64_prefix(&tampered.signature_ed25519_b64);
    cases.push(("仅篡改 Ed25519 签名字节", tampered));

    let mut tampered = base.clone();
    tampered.signature_mldsa65_b64 = flip_base64_prefix(&tampered.signature_mldsa65_b64);
    cases.push(("仅篡改 ML-DSA-65 签名字节", tampered));

    let mut tampered = base.clone();
    tampered.signature_ed25519_b64 = tampered
        .signature_ed25519_b64
        .chars()
        .skip(1)
        .collect::<String>();
    cases.push(("Ed25519 签名被截断", tampered));

    let mut tampered = base.clone();
    tampered.signature_ed25519_b64 = tampered
        .signature_ed25519_b64
        .trim_end_matches('=')
        .to_string();
    cases.push(("Ed25519 签名去填充（非规范 Base64）", tampered));

    let mut tampered = base.clone();
    tampered.signature_mldsa65_b64 = format!("{} ", tampered.signature_mldsa65_b64);
    cases.push(("ML-DSA-65 签名含尾随空白", tampered));

    let mut tampered = base.clone();
    tampered.signature_mldsa65_b64 = tampered
        .signature_mldsa65_b64
        .chars()
        .skip(1)
        .collect::<String>();
    cases.push(("ML-DSA-65 签名被截断", tampered));

    let mut tampered = base.clone();
    tampered.signature_mldsa65_b64 = format!("{}=", tampered.signature_mldsa65_b64);
    cases.push(("ML-DSA-65 签名附加非法填充", tampered));

    let mut tampered = base.clone();
    tampered.signature_ed25519_b64 = format!("{} ", tampered.signature_ed25519_b64);
    cases.push(("Ed25519 签名含尾随空白", tampered));

    let mut tampered = base.clone();
    tampered.signer_ed25519_pub_b64 = tampered
        .signer_ed25519_pub_b64
        .trim_end_matches('=')
        .to_string();
    cases.push(("签名者 Ed25519 公钥去填充", tampered));

    let mut tampered = base.clone();
    tampered.signer_mldsa65_pub_b64 = tampered
        .signer_mldsa65_pub_b64
        .trim_end_matches('=')
        .to_string();
    cases.push(("签名者 ML-DSA-65 公钥去填充", tampered));

    let mut tampered = base.clone();
    tampered.format = "yusuo-vault-kem-signed-bundle-v2".to_string();
    cases.push(("外层 format 被改", tampered));

    let mut tampered = base.clone();
    tampered.version = 2;
    cases.push(("外层 version 被改", tampered));

    for (label, tampered) in cases {
        match tampered.verify() {
            Err(CoreError::Validation(_)) => {}
            Err(other) => {
                return Err(CoreError::Validation(format!(
                    "{label}: 预期 Validation，实际错误：{other}"
                )))
            }
            Ok(_) => {
                return Err(CoreError::Validation(format!(
                    "{label}: 篡改后仍然验签成功"
                )))
            }
        }
    }
    Ok(())
}

#[test]
fn valid_hybrid_signatures_over_invalid_claims_are_rejected() -> CoreResult<()> {
    let signer = HybridSigningKey::generate()?;
    let other_signer = HybridSigningKey::generate()?;
    let vault_public = new_vault_public()?;
    let other_vault_public = new_vault_public()?;
    let base = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_public)?;

    // 1) 大写 UUID：签名本身有效，但声明不是规范小写 UUID（验签之后才审声明）。
    let mut upper_user = base.clone();
    upper_user.user_id = USER_A.to_uppercase();
    resign_raw(&signer, &mut upper_user)?;
    assert_ne!(upper_user.user_id, USER_A);
    assert!(matches!(upper_user.verify(), Err(CoreError::Validation(_))));

    let mut upper_device = base.clone();
    upper_device.device_id = DEVICE_A1.to_uppercase();
    resign_raw(&signer, &mut upper_device)?;
    assert!(matches!(
        upper_device.verify(),
        Err(CoreError::Validation(_))
    ));

    // 2) issued_at_ms 为 0 或负数：签名有效但声明时间非法。
    for issued_at_ms in [0_i64, -1_i64, i64::MIN] {
        let mut invalid_time = base.clone();
        invalid_time.issued_at_ms = issued_at_ms;
        resign_raw(&signer, &mut invalid_time)?;
        assert!(
            matches!(invalid_time.verify(), Err(CoreError::Validation(_))),
            "issued_at_ms={issued_at_ms} 应被声明校验拒绝"
        );
    }

    // 3) 内层 X25519 公钥使用去填充的非规范 Base64：签名有效但内层严格解析必须拒绝。
    let mut noncanonical_base64 = base.clone();
    noncanonical_base64.bundle.x25519_public_key_b64 = noncanonical_base64
        .bundle
        .x25519_public_key_b64
        .trim_end_matches('=')
        .to_string();
    assert_ne!(
        noncanonical_base64.bundle.x25519_public_key_b64,
        base.bundle.x25519_public_key_b64
    );
    resign_raw(&signer, &mut noncanonical_base64)?;
    assert!(matches!(
        noncanonical_base64.verify(),
        Err(CoreError::Validation(_))
    ));

    // 4) 内层指纹字段换成另一把公钥的指纹：签名有效但公钥包重算指纹不一致。
    let mut inconsistent_fingerprint = base.clone();
    inconsistent_fingerprint.bundle.fingerprint_sha256 =
        other_vault_public.fingerprint_sha256_hex();
    resign_raw(&signer, &mut inconsistent_fingerprint)?;
    assert!(matches!(
        inconsistent_fingerprint.verify(),
        Err(CoreError::Validation(_))
    ));

    // 5) 换成另一套自洽的签名者公钥/指纹但不重新签名：必须验签失败。
    let other_public = other_signer.public_key();
    let mut swapped_signer = base.clone();
    swapped_signer.signer_ed25519_pub_b64 = BASE64_STANDARD.encode(other_public.ed25519_bytes());
    swapped_signer.signer_mldsa65_pub_b64 = BASE64_STANDARD.encode(other_public.mldsa65_bytes());
    swapped_signer.signer_fingerprint_sha256 = other_public.fingerprint_sha256_hex();
    assert!(matches!(
        swapped_signer.verify(),
        Err(CoreError::Validation(_))
    ));

    // 6) 另一签名者用其密钥重新签同一消息：用签名包内原签名者公钥验证必然失败。
    let mut resigned_by_other = base.clone();
    resign_raw(&other_signer, &mut resigned_by_other)?;
    assert!(matches!(
        resigned_by_other.verify(),
        Err(CoreError::Validation(_))
    ));
    Ok(())
}

#[test]
fn json_shape_is_strict_and_record_allows_missing_allow_p2p_default_true() -> CoreResult<()> {
    let signer = HybridSigningKey::generate()?;
    let vault_public = new_vault_public()?;
    let signed = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_public)?;

    let value: Value = serde_json::from_str(&signed.to_json()?)?;
    let object = value
        .as_object()
        .ok_or_else(|| CoreError::Validation("签名包 JSON 顶层必须为对象".to_string()))?;
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected_keys = vec![
        "format",
        "version",
        "bundle",
        "user_id",
        "device_id",
        "issued_at_ms",
        "signer_ed25519_pub_b64",
        "signer_mldsa65_pub_b64",
        "signer_fingerprint_sha256",
        "signature_ed25519_b64",
        "signature_mldsa65_b64",
    ];
    expected_keys.sort_unstable();
    assert_eq!(keys, expected_keys);
    assert_eq!(object["format"], "yusuo-vault-kem-signed-bundle");
    assert_eq!(object["version"], 1);
    assert_eq!(object["user_id"], USER_A);
    assert_eq!(object["device_id"], DEVICE_A1);
    assert_eq!(object["issued_at_ms"], T0_MS);

    let bundle_object = object["bundle"]
        .as_object()
        .ok_or_else(|| CoreError::Validation("bundle 字段必须为对象".to_string()))?;
    let mut bundle_keys: Vec<&str> = bundle_object.keys().map(String::as_str).collect();
    bundle_keys.sort_unstable();
    assert_eq!(
        bundle_keys,
        vec![
            "algorithm",
            "fingerprint_sha256",
            "format",
            "mlkem768_public_key_b64",
            "version",
            "x25519_public_key_b64",
        ]
    );

    // 任何未知字段（顶层或内层）与缺失字段都拒绝。
    let mut unknown_top = value.clone();
    if let Some(map) = unknown_top.as_object_mut() {
        map.insert("extra".to_string(), Value::Bool(true));
    }
    assert!(VaultSignedPublicKeyBundle::from_json(&unknown_top.to_string()).is_err());

    let mut unknown_inner = value.clone();
    if let Some(map) = unknown_inner
        .get_mut("bundle")
        .and_then(Value::as_object_mut)
    {
        map.insert("extra".to_string(), Value::Bool(true));
    }
    assert!(VaultSignedPublicKeyBundle::from_json(&unknown_inner.to_string()).is_err());

    let mut missing_field = value.clone();
    if let Some(map) = missing_field.as_object_mut() {
        map.remove("issued_at_ms");
    }
    assert!(VaultSignedPublicKeyBundle::from_json(&missing_field.to_string()).is_err());

    // JSON 结构可解析但版本错误：verify 拒绝。
    let mut wrong_version = value.clone();
    if let Some(map) = wrong_version.as_object_mut() {
        map.insert("version".to_string(), Value::from(2));
    }
    let parsed = VaultSignedPublicKeyBundle::from_json(&wrong_version.to_string())?;
    assert!(matches!(parsed.verify(), Err(CoreError::Validation(_))));

    // 记录 JSON 往返；旧记录缺少 allow_p2p 时缺省 true。
    let record = PeerVaultKeyRecord {
        peer_user_id: signed.user_id.clone(),
        peer_device_id: signed.device_id.clone(),
        ed25519_pub_b64: signed.signer_ed25519_pub_b64.clone(),
        mldsa65_pub_b64: signed.signer_mldsa65_pub_b64.clone(),
        signer_fingerprint_sha256: signed.signer_fingerprint_sha256.clone(),
        kem_fingerprint_sha256: signed.bundle.fingerprint_sha256.clone(),
        signed_bundle: signed.clone(),
        physically_verified: true,
        trust_refreshed_at: 1_790_000_000,
        revoked: false,
        allow_p2p: true,
        last_lan_addrs_json: None,
    };
    let mut record_value = serde_json::to_value(&record)?;
    let record_object = record_value
        .as_object_mut()
        .ok_or_else(|| CoreError::Validation("记录 JSON 顶层必须为对象".to_string()))?;
    assert_eq!(record_object["allow_p2p"], Value::Bool(true));
    assert_eq!(record_object["physically_verified"], Value::Bool(true));
    assert_eq!(record_object["trust_refreshed_at"], 1_790_000_000);
    record_object.remove("allow_p2p");
    let legacy: PeerVaultKeyRecord = serde_json::from_value(record_value)?;
    assert!(legacy.allow_p2p, "缺少 allow_p2p 的旧记录必须缺省为 true");
    assert!(legacy.physically_verified);

    let mut disabled = record.clone();
    disabled.allow_p2p = false;
    disabled.last_lan_addrs_json = Some("[\"192.168.1.20:4433\"]".to_string());
    let roundtripped: PeerVaultKeyRecord =
        serde_json::from_str(&serde_json::to_string(&disabled)?)?;
    assert_eq!(roundtripped, disabled);
    assert!(!roundtripped.allow_p2p);
    assert_eq!(
        roundtripped.last_lan_addrs_json.as_deref(),
        Some("[\"192.168.1.20:4433\"]")
    );
    Ok(())
}

#[test]
fn cache_insert_is_unverified_and_physical_verification_requires_exact_fingerprints(
) -> CoreResult<()> {
    let store = LocalStore::open_in_memory()?;
    let signer = HybridSigningKey::generate()?;
    let vault_public = new_vault_public()?;
    let signed = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_public)?;
    let kem_fingerprint = vault_public.fingerprint_sha256_hex();
    let signer_fingerprint = signer.public_key().fingerprint_sha256_hex();
    let wrong_fingerprint = "0".repeat(64);

    assert!(list_cached_peer_keys(&store)?.is_empty());
    assert!(matches!(
        select_peer_key(&store, USER_A, None, false),
        Err(CoreError::NotFound(_))
    ));

    let now_ms = T0_MS + 1_234;
    let outcome = cache_signed_bundle(&store, &signed, now_ms, false)?;
    assert!(!outcome.key_changed);
    let record = outcome.record;
    assert_eq!(record.peer_user_id, USER_A);
    assert_eq!(record.peer_device_id, DEVICE_A1);
    assert_eq!(record.ed25519_pub_b64, signed.signer_ed25519_pub_b64);
    assert_eq!(record.mldsa65_pub_b64, signed.signer_mldsa65_pub_b64);
    assert_eq!(record.signer_fingerprint_sha256, signer_fingerprint);
    assert_eq!(record.kem_fingerprint_sha256, kem_fingerprint);
    assert_eq!(record.signed_bundle, signed);
    assert!(!record.physically_verified);
    assert!(!record.revoked);
    assert!(record.allow_p2p);
    assert_eq!(record.last_lan_addrs_json, None);
    assert_eq!(record.trust_refreshed_at, now_ms / 1_000);
    assert_eq!(record.trust_refreshed_at, 1_790_000_001);

    // 列表与读取一致；用户查询接受大写/非规范输入并规范化为小写 UUID 后命中。
    assert_eq!(list_cached_peer_keys(&store)?, vec![record.clone()]);
    let by_upper_user = list_peer_keys_for_user(&store, &USER_A.to_uppercase())?;
    assert_eq!(by_upper_user, vec![record.clone()]);
    assert_eq!(store.get_peer_key(USER_A, DEVICE_A1)?, Some(record.clone()));

    // 未要求物理验证时可选中；要求后必须 NotFound。
    assert_eq!(select_peer_key(&store, USER_A, None, false)?, record);
    assert!(matches!(
        select_peer_key(&store, USER_A, None, true),
        Err(CoreError::NotFound(_))
    ));
    assert!(matches!(
        select_peer_key(&store, USER_A, Some(DEVICE_A1), true),
        Err(CoreError::NotFound(_))
    ));

    // 指纹不匹配、格式非法、设备/用户不存在：全部失败且不改动已缓存状态。
    let wrong_kem = conflict_message(mark_peer_key_physically_verified(
        &store,
        USER_A,
        DEVICE_A1,
        &wrong_fingerprint,
        None,
    ))?;
    assert!(wrong_kem.contains("KEM 公钥指纹"));
    let wrong_signer = conflict_message(mark_peer_key_physically_verified(
        &store,
        USER_A,
        DEVICE_A1,
        &kem_fingerprint,
        Some(&wrong_fingerprint),
    ))?;
    assert!(wrong_signer.contains("签名公钥指纹"));
    assert!(matches!(
        mark_peer_key_physically_verified(&store, USER_A, DEVICE_A1, "not-a-fingerprint", None),
        Err(CoreError::Validation(_))
    ));
    assert!(matches!(
        mark_peer_key_physically_verified(
            &store,
            USER_A,
            DEVICE_A1,
            &kem_fingerprint.to_uppercase(),
            None
        ),
        Err(CoreError::Validation(_))
    ));
    assert!(matches!(
        mark_peer_key_physically_verified(&store, USER_A, DEVICE_A2, &kem_fingerprint, None),
        Err(CoreError::NotFound(_))
    ));
    assert!(matches!(
        mark_peer_key_physically_verified(&store, "not-a-uuid", DEVICE_A1, &kem_fingerprint, None),
        Err(CoreError::Validation(_))
    ));
    assert!(!cached_record(&store, USER_A, DEVICE_A1)?.physically_verified);

    // 正确指纹（同时约束签名者指纹）后置为物理已验证；其余字段保持不变。
    let marked = mark_peer_key_physically_verified(
        &store,
        &USER_A.to_uppercase(),
        &DEVICE_A1.to_uppercase(),
        &kem_fingerprint,
        Some(&signer_fingerprint),
    )?;
    assert!(marked.physically_verified);
    assert_eq!(marked.trust_refreshed_at, record.trust_refreshed_at);
    assert_eq!(marked.signed_bundle, signed);
    assert_eq!(marked.last_lan_addrs_json, record.last_lan_addrs_json);
    assert_eq!(marked.allow_p2p, record.allow_p2p);
    assert_eq!(marked.kem_fingerprint_sha256, kem_fingerprint);
    assert_eq!(marked.signer_fingerprint_sha256, signer_fingerprint);

    let selected = select_peer_key(&store, USER_A, None, true)?;
    assert!(selected.physically_verified);
    assert_eq!(selected.peer_device_id, DEVICE_A1);
    assert_eq!(
        select_peer_key(
            &store,
            &USER_A.to_uppercase(),
            Some(&DEVICE_A1.to_uppercase()),
            true
        )?,
        marked
    );
    assert!(list_peer_keys_for_user(&store, USER_A)?[0].physically_verified);
    Ok(())
}

#[test]
fn same_key_refresh_preserves_local_trust_state_and_keeps_newest_bundle() -> CoreResult<()> {
    let store = LocalStore::open_in_memory()?;
    let signer = HybridSigningKey::generate()?;
    let vault_public = new_vault_public()?;
    let bundle_v1 = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_public)?;
    let bundle_v2 = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS + 5_000, &vault_public)?;
    assert_eq!(
        bundle_v1.signer_fingerprint_sha256,
        bundle_v2.signer_fingerprint_sha256
    );
    assert_eq!(
        bundle_v1.bundle.fingerprint_sha256,
        bundle_v2.bundle.fingerprint_sha256
    );
    assert_ne!(bundle_v1.issued_at_ms, bundle_v2.issued_at_ms);

    let first = cache_signed_bundle(&store, &bundle_v1, T0_MS + 900, false)?;
    assert!(!first.key_changed);

    // 模拟已物理验证并带有本地 P2P 设置（关闭 allow_p2p、缓存 LAN 地址）。
    let mut local = first.record.clone();
    local.physically_verified = true;
    local.allow_p2p = false;
    local.last_lan_addrs_json = Some("[\"192.168.1.20:4433\"]".to_string());
    store.upsert_peer_key(&local, T0_MS + 950)?;
    assert_eq!(store.get_peer_key(USER_A, DEVICE_A1)?, Some(local.clone()));

    // 同一签名包重复缓存：只刷新信任时间，全部本地信任状态保留。
    let refreshed_at_ms = T0_MS + 60_000;
    let refreshed = cache_signed_bundle(&store, &bundle_v1, refreshed_at_ms, false)?;
    assert!(!refreshed.key_changed);
    assert!(refreshed.record.physically_verified);
    assert!(!refreshed.record.allow_p2p);
    assert_eq!(
        refreshed.record.last_lan_addrs_json,
        local.last_lan_addrs_json
    );
    assert_eq!(refreshed.record.trust_refreshed_at, refreshed_at_ms / 1_000);
    assert_eq!(refreshed.record.signed_bundle, bundle_v1);

    // 同指纹、更新 issued_at_ms 的包：替换 signed_bundle，同时保留本地信任状态。
    let newer_at_ms = T0_MS + 120_000;
    let newer = cache_signed_bundle(&store, &bundle_v2, newer_at_ms, false)?;
    assert!(!newer.key_changed);
    assert!(newer.record.physically_verified);
    assert!(!newer.record.allow_p2p);
    assert_eq!(newer.record.last_lan_addrs_json, local.last_lan_addrs_json);
    assert_eq!(newer.record.signed_bundle, bundle_v2);
    assert_eq!(newer.record.signed_bundle.issued_at_ms, T0_MS + 5_000);
    assert_eq!(newer.record.trust_refreshed_at, newer_at_ms / 1_000);
    assert_eq!(
        newer.record.kem_fingerprint_sha256,
        local.kem_fingerprint_sha256
    );
    assert_eq!(
        newer.record.signer_fingerprint_sha256,
        local.signer_fingerprint_sha256
    );
    assert_eq!(newer.record.peer_user_id, USER_A);
    assert_eq!(newer.record.peer_device_id, DEVICE_A1);

    // 较旧（或同 issued）的来包不回退已缓存的新包，但仍刷新信任时间并保留状态。
    let older_at_ms = T0_MS + 180_000;
    let older = cache_signed_bundle(&store, &bundle_v1, older_at_ms, false)?;
    assert!(!older.key_changed);
    assert!(older.record.physically_verified);
    assert!(!older.record.allow_p2p);
    assert_eq!(older.record.last_lan_addrs_json, local.last_lan_addrs_json);
    assert_eq!(
        older.record.signed_bundle, bundle_v2,
        "较旧来包不得回退签名包"
    );
    assert_eq!(older.record.signed_bundle.issued_at_ms, T0_MS + 5_000);
    assert_eq!(older.record.trust_refreshed_at, older_at_ms / 1_000);
    assert_eq!(store.get_peer_key(USER_A, DEVICE_A1)?, Some(older.record));
    assert_eq!(list_cached_peer_keys(&store)?.len(), 1);

    // 同一 issued_at_ms 的另一签名包不会替换既有包（等旧保留既有）。
    let same_issued_other_signature =
        sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS + 5_000, &vault_public)?;
    let kept = cache_signed_bundle(&store, &same_issued_other_signature, T0_MS + 200_000, false)?;
    assert!(!kept.key_changed);
    assert_eq!(kept.record.signed_bundle, bundle_v2);
    assert!(kept.record.physically_verified);
    assert_eq!(kept.record.last_lan_addrs_json, local.last_lan_addrs_json);
    Ok(())
}

#[test]
fn changed_key_requires_explicit_accept_and_resets_local_trust_state() -> CoreResult<()> {
    let store = LocalStore::open_in_memory()?;
    let signer_one = HybridSigningKey::generate()?;
    let vault_one = new_vault_public()?;
    let bundle_one = sign_bundle(&signer_one, USER_A, DEVICE_A1, T0_MS, &vault_one)?;
    let first = cache_signed_bundle(&store, &bundle_one, T0_MS + 1_000, false)?;
    let mut local = first.record.clone();
    local.physically_verified = true;
    local.allow_p2p = false;
    local.last_lan_addrs_json = Some("[\"10.0.0.8:4433\"]".to_string());
    store.upsert_peer_key(&local, T0_MS + 1_100)?;
    let before = cached_record(&store, USER_A, DEVICE_A1)?;

    // 1) 仅 KEM 密钥变化（同一签名者、同一对端设备），未经确认必须 Conflict 且整行不变。
    let vault_two = new_vault_public()?;
    let kem_changed = sign_bundle(&signer_one, USER_A, DEVICE_A1, T0_MS + 10_000, &vault_two)?;
    assert_ne!(
        kem_changed.bundle.fingerprint_sha256,
        bundle_one.bundle.fingerprint_sha256
    );
    assert_eq!(
        kem_changed.signer_fingerprint_sha256,
        bundle_one.signer_fingerprint_sha256
    );
    let message = conflict_message(cache_signed_bundle(
        &store,
        &kem_changed,
        T0_MS + 20_000,
        false,
    ))?;
    assert!(message.contains("对端密钥已变更"));
    assert!(message.contains("重新验证"));
    assert_eq!(
        store.get_peer_key(USER_A, DEVICE_A1)?,
        Some(before.clone()),
        "未接受密钥变更时缓存行任何字段都不得变化"
    );

    // 2) 仅签名者密钥变化（KEM 不变），同样必须先确认。
    let signer_two = HybridSigningKey::generate()?;
    let signer_changed = sign_bundle(&signer_two, USER_A, DEVICE_A1, T0_MS + 10_000, &vault_one)?;
    assert_ne!(
        signer_changed.signer_fingerprint_sha256,
        bundle_one.signer_fingerprint_sha256
    );
    assert_eq!(
        signer_changed.bundle.fingerprint_sha256,
        bundle_one.bundle.fingerprint_sha256
    );
    assert!(conflict_message(cache_signed_bundle(
        &store,
        &signer_changed,
        T0_MS + 20_000,
        false,
    ))?
    .contains("对端密钥已变更"));
    assert_eq!(store.get_peer_key(USER_A, DEVICE_A1)?, Some(before.clone()));

    // 3) 显式接受 KEM 密钥变更：替换签名包/指纹并重置全部本地信任状态。
    let accepted_at_ms = T0_MS + 30_000;
    let accepted = cache_signed_bundle(&store, &kem_changed, accepted_at_ms, true)?;
    assert!(accepted.key_changed);
    let record = accepted.record;
    assert_eq!(record.signed_bundle, kem_changed);
    assert_eq!(record.peer_user_id, USER_A);
    assert_eq!(record.peer_device_id, DEVICE_A1);
    assert_eq!(
        record.kem_fingerprint_sha256,
        vault_two.fingerprint_sha256_hex()
    );
    assert_eq!(
        record.signer_fingerprint_sha256,
        signer_one.public_key().fingerprint_sha256_hex()
    );
    assert_eq!(record.ed25519_pub_b64, kem_changed.signer_ed25519_pub_b64);
    assert_eq!(record.mldsa65_pub_b64, kem_changed.signer_mldsa65_pub_b64);
    assert!(!record.physically_verified, "接受新密钥后必须清除物理验证");
    assert!(!record.revoked);
    assert!(record.allow_p2p, "接受新密钥后 allow_p2p 重置为 true");
    assert_eq!(
        record.last_lan_addrs_json, None,
        "接受新密钥后清除旧 LAN 地址"
    );
    assert_eq!(record.trust_refreshed_at, accepted_at_ms / 1_000);
    assert_eq!(list_cached_peer_keys(&store)?.len(), 1);
    assert_eq!(store.get_peer_key(USER_A, DEVICE_A1)?, Some(record.clone()));

    // 旧指纹不能再完成物理验证；新指纹可重新验证。
    assert!(matches!(
        mark_peer_key_physically_verified(
            &store,
            USER_A,
            DEVICE_A1,
            &before.kem_fingerprint_sha256,
            None
        ),
        Err(CoreError::Conflict(_))
    ));
    let wrong_signer_fingerprint = "f".repeat(64);
    assert_ne!(wrong_signer_fingerprint, record.signer_fingerprint_sha256);
    assert!(matches!(
        mark_peer_key_physically_verified(
            &store,
            USER_A,
            DEVICE_A1,
            &record.kem_fingerprint_sha256,
            Some(&wrong_signer_fingerprint)
        ),
        Err(CoreError::Conflict(_))
    ));
    assert!(matches!(
        select_peer_key(&store, USER_A, None, true),
        Err(CoreError::NotFound(_))
    ));
    let marked = mark_peer_key_physically_verified(
        &store,
        USER_A,
        DEVICE_A1,
        &record.kem_fingerprint_sha256,
        Some(&record.signer_fingerprint_sha256),
    )?;
    assert!(marked.physically_verified);
    assert_eq!(select_peer_key(&store, USER_A, None, true)?, marked);

    // 4) 已物理验证后再接受“仅签名者密钥变化”：同样重置物理验证并采用新签名者公钥。
    let accepted_signer_at_ms = T0_MS + 40_000;
    let accepted_signer =
        cache_signed_bundle(&store, &signer_changed, accepted_signer_at_ms, true)?;
    assert!(accepted_signer.key_changed);
    let record = accepted_signer.record;
    assert_eq!(record.signed_bundle, signer_changed);
    assert_eq!(
        record.signer_fingerprint_sha256,
        signer_two.public_key().fingerprint_sha256_hex()
    );
    assert_eq!(
        record.ed25519_pub_b64,
        signer_changed.signer_ed25519_pub_b64
    );
    assert_eq!(
        record.mldsa65_pub_b64,
        signer_changed.signer_mldsa65_pub_b64
    );
    assert_eq!(
        record.kem_fingerprint_sha256,
        vault_one.fingerprint_sha256_hex(),
        "签名者变更不应改写 KEM 公钥"
    );
    assert!(!record.physically_verified);
    assert!(!record.revoked);
    assert!(record.allow_p2p);
    assert_eq!(record.last_lan_addrs_json, None);
    assert_eq!(record.trust_refreshed_at, accepted_signer_at_ms / 1_000);
    assert_eq!(list_cached_peer_keys(&store)?.len(), 1);
    assert!(matches!(
        select_peer_key(&store, USER_A, None, true),
        Err(CoreError::NotFound(_))
    ));
    Ok(())
}

#[test]
fn revoked_record_blocks_reimport_even_with_accept_and_keeps_row_unchanged() -> CoreResult<()> {
    let store = LocalStore::open_in_memory()?;
    let signer = HybridSigningKey::generate()?;
    let vault_one = new_vault_public()?;
    let bundle_one = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_one)?;
    cache_signed_bundle(&store, &bundle_one, T0_MS + 1_000, false)?;
    let verified = mark_peer_key_physically_verified(
        &store,
        USER_A,
        DEVICE_A1,
        &vault_one.fingerprint_sha256_hex(),
        Some(&signer.public_key().fingerprint_sha256_hex()),
    )?;
    assert!(verified.physically_verified);

    assert!(matches!(
        revoke_peer_key(&store, "not-a-uuid", DEVICE_A1),
        Err(CoreError::Validation(_))
    ));
    assert!(matches!(
        revoke_peer_key(&store, USER_A, DEVICE_A2),
        Err(CoreError::NotFound(_))
    ));

    let revoked = revoke_peer_key(&store, &USER_A.to_uppercase(), &DEVICE_A1.to_uppercase())?;
    assert!(revoked.revoked);
    assert!(
        revoked.physically_verified,
        "吊销仅置 revoked=true，保留其余本地状态"
    );
    assert_eq!(revoked.signed_bundle, bundle_one);
    assert_eq!(revoked.trust_refreshed_at, verified.trust_refreshed_at);
    // 重复吊销幂等。
    assert_eq!(revoke_peer_key(&store, USER_A, DEVICE_A1)?, revoked);

    // 列表仍返回已吊销记录与标记（供 UI 展示完整信任状态）；选择与物理验证均拒绝。
    let listed = list_peer_keys_for_user(&store, USER_A)?;
    assert_eq!(listed, vec![revoked.clone()]);
    assert!(matches!(
        select_peer_key(&store, USER_A, None, false),
        Err(CoreError::NotFound(_))
    ));
    assert!(matches!(
        select_peer_key(&store, USER_A, Some(DEVICE_A1), false),
        Err(CoreError::NotFound(_))
    ));
    assert!(matches!(
        mark_peer_key_physically_verified(
            &store,
            USER_A,
            DEVICE_A1,
            &vault_one.fingerprint_sha256_hex(),
            None
        ),
        Err(CoreError::Conflict(_))
    ));

    // 已吊销后：同包、新签发同密钥包、以及接受密钥变更的新包一律 Conflict 且不覆盖。
    let newer_same_key = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS + 9_000, &vault_one)?;
    let vault_two = new_vault_public()?;
    let changed_key = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS + 9_000, &vault_two)?;
    let attempts: [(&str, &VaultSignedPublicKeyBundle, bool); 3] = [
        ("同一签名包", &bundle_one, false),
        ("同密钥新签发包", &newer_same_key, false),
        ("接受密钥变更的新包", &changed_key, true),
    ];
    for (label, incoming, accept_key_change) in attempts {
        let message = conflict_message(cache_signed_bundle(
            &store,
            incoming,
            T0_MS + 50_000,
            accept_key_change,
        ))?;
        assert!(
            message.contains("已吊销"),
            "{label} 应报告吊销冲突，实际：{message}"
        );
        assert_eq!(
            store.get_peer_key(USER_A, DEVICE_A1)?,
            Some(revoked.clone()),
            "{label} 不得改动已吊销记录"
        );
    }

    // 吊销状态不阻止为其他 (user, device) 建立新的独立缓存记录。
    let other_device = sign_bundle(&signer, USER_A, DEVICE_A2, T0_MS + 60_000, &vault_two)?;
    let outcome = cache_signed_bundle(&store, &other_device, T0_MS + 61_000, false)?;
    assert!(!outcome.key_changed);
    assert!(!outcome.record.revoked);
    assert_eq!(
        select_peer_key(&store, USER_A, None, false)?.peer_device_id,
        DEVICE_A2
    );
    assert_eq!(list_peer_keys_for_user(&store, USER_A)?.len(), 2);
    Ok(())
}

#[test]
fn select_prefers_verified_then_latest_issued_then_latest_refresh_with_stable_ties(
) -> CoreResult<()> {
    let store = LocalStore::open_in_memory()?;
    let signer = HybridSigningKey::generate()?;
    let signer_fingerprint = signer.public_key().fingerprint_sha256_hex();

    // 场景 A（USER_A）：物理已验证优先于“签发更新/信任刷新更晚”的未验证设备；
    // 同为已验证时，较高 issued_at_ms 优先于较晚的 trust_refreshed_at。
    let vault_a1 = new_vault_public()?;
    let vault_a2 = new_vault_public()?;
    let a1_bundle = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS + 1_000, &vault_a1)?;
    let a2_bundle = sign_bundle(&signer, USER_A, DEVICE_A2, T0_MS + 9_000, &vault_a2)?;
    cache_signed_bundle(&store, &a1_bundle, T0_MS + 1_000, false)?;
    let a1 = mark_peer_key_physically_verified(
        &store,
        USER_A,
        DEVICE_A1,
        &vault_a1.fingerprint_sha256_hex(),
        Some(&signer_fingerprint),
    )?;
    let a2 = cache_signed_bundle(&store, &a2_bundle, T0_MS + 9_000, false)?.record;
    assert!(!a2.physically_verified);
    assert!(a2.signed_bundle.issued_at_ms > a1.signed_bundle.issued_at_ms);
    assert!(a2.trust_refreshed_at > a1.trust_refreshed_at);

    assert_eq!(
        select_peer_key(&store, USER_A, None, false)?,
        a1,
        "即使未验证设备签发更新，也优先选择已物理验证设备"
    );
    assert_eq!(select_peer_key(&store, USER_A, None, true)?, a1);
    // 指定设备时精确返回该设备（即使它不是默认首选，且可能未验证）。
    assert_eq!(select_peer_key(&store, USER_A, Some(DEVICE_A2), false)?, a2);
    assert!(matches!(
        select_peer_key(&store, USER_A, Some(DEVICE_A2), true),
        Err(CoreError::NotFound(_))
    ));

    // 让 A1 的 trust_refreshed_at 晚于 A2；再把 A2 标记为物理已验证：
    // 两者都已验证时，较高 issued_at_ms 的 A2 应胜出（签发时间优先于刷新时间）。
    let a1_refreshed = cache_signed_bundle(&store, &a1_bundle, T0_MS + 20_000, false)?.record;
    assert!(a1_refreshed.physically_verified);
    assert!(a1_refreshed.trust_refreshed_at > a2.trust_refreshed_at);
    assert_eq!(a1_refreshed.signed_bundle.issued_at_ms, T0_MS + 1_000);
    let a2_verified = mark_peer_key_physically_verified(
        &store,
        USER_A,
        DEVICE_A2,
        &vault_a2.fingerprint_sha256_hex(),
        Some(&signer_fingerprint),
    )?;
    assert!(a2_verified.physically_verified);
    assert_eq!(
        select_peer_key(&store, USER_A, None, false)?,
        a2_verified,
        "同为已物理验证时优先较高 issued_at_ms，而非较晚 trust_refreshed_at"
    );
    assert_eq!(select_peer_key(&store, USER_A, None, true)?, a2_verified);
    // 列表排序：物理已验证优先，其次 issued_at_ms 降序。
    assert_eq!(
        list_peer_keys_for_user(&store, USER_A)?,
        vec![a2_verified.clone(), a1_refreshed.clone()]
    );

    // 场景 B（USER_B）：两设备均为已物理验证、同一 issued_at_ms、同一 trust_refreshed_at 时，
    // 按 peer_device_id 字典序升序稳定取胜；较晚刷新者可凭 trust_refreshed_at 胜出。
    let vault_b = new_vault_public()?;
    let b1_bundle = sign_bundle(&signer, USER_B, DEVICE_A1, T0_MS + 42_000, &vault_b)?;
    let b2_bundle = sign_bundle(&signer, USER_B, DEVICE_A2, T0_MS + 42_000, &vault_b)?;
    let same_now_ms = T0_MS + 50_000;
    cache_signed_bundle(&store, &b1_bundle, same_now_ms, false)?;
    cache_signed_bundle(&store, &b2_bundle, same_now_ms, false)?;
    let b1 = mark_peer_key_physically_verified(
        &store,
        USER_B,
        DEVICE_A1,
        &vault_b.fingerprint_sha256_hex(),
        Some(&signer_fingerprint),
    )?;
    let b2 = mark_peer_key_physically_verified(
        &store,
        USER_B,
        DEVICE_A2,
        &vault_b.fingerprint_sha256_hex(),
        Some(&signer_fingerprint),
    )?;
    assert_eq!(b1.signed_bundle.issued_at_ms, b2.signed_bundle.issued_at_ms);
    assert_eq!(b1.trust_refreshed_at, b2.trust_refreshed_at);
    assert!(DEVICE_A1 < DEVICE_A2);
    assert_eq!(
        select_peer_key(&store, USER_B, None, true)?,
        b1,
        "全部并列时按 peer_device_id 升序确定性取胜"
    );
    assert_eq!(select_peer_key(&store, USER_B, None, false)?, b1);

    // 晚 1 秒刷新 A2 的同一签名包：保留物理验证；trust_refreshed_at 更高，于是 A2 胜出。
    let b2_refreshed = cache_signed_bundle(&store, &b2_bundle, same_now_ms + 1_000, false)?.record;
    assert!(b2_refreshed.physically_verified);
    assert!(b2_refreshed.trust_refreshed_at > b1.trust_refreshed_at);
    assert_eq!(
        b2_refreshed.signed_bundle.issued_at_ms,
        b1.signed_bundle.issued_at_ms
    );
    assert_eq!(select_peer_key(&store, USER_B, None, true)?, b2_refreshed);
    assert_eq!(select_peer_key(&store, USER_B, None, false)?, b2_refreshed);
    // 精确指定设备时仍返回该设备，不受默认首选影响。
    assert_eq!(select_peer_key(&store, USER_B, Some(DEVICE_A1), true)?, b1);

    // 跨用户互不串扰；全量列表按 (peer_user_id, peer_device_id) 升序。
    assert_eq!(
        select_peer_key(&store, &USER_A.to_uppercase(), None, true)?,
        a2_verified
    );
    let all = list_cached_peer_keys(&store)?;
    assert_eq!(
        all.iter()
            .map(|record| (record.peer_user_id.as_str(), record.peer_device_id.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (USER_A, DEVICE_A1),
            (USER_A, DEVICE_A2),
            (USER_B, DEVICE_A1),
            (USER_B, DEVICE_A2),
        ]
    );
    // USER_C 与 USER_B 设备 UUID 相同也不应命中 USER_B 的记录。
    let user_c = "018f4f3a-7b2c-7c3d-8a4b-000000000003";
    assert!(matches!(
        select_peer_key(&store, user_c, Some(DEVICE_A1), false),
        Err(CoreError::NotFound(_))
    ));
    assert!(list_peer_keys_for_user(&store, user_c)?.is_empty());
    Ok(())
}

#[test]
fn invalid_identifiers_fingerprints_and_timestamps_are_rejected() -> CoreResult<()> {
    let store = LocalStore::open_in_memory()?;
    let signer = HybridSigningKey::generate()?;
    let vault_public = new_vault_public()?;
    let bundle = vault_public.to_bundle();
    let signed = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_public)?;
    let kem_fingerprint = vault_public.fingerprint_sha256_hex();

    let upper_user = USER_A.to_uppercase();
    let upper_device = DEVICE_A1.to_uppercase();
    let braced_user = format!("{{{USER_A}}}");
    let urn_user = format!("urn:uuid:{USER_A}");
    let bad_uuids = [
        "",
        "not-a-uuid",
        "018f4f3a7b2c7c3d8a4b000000000001",
        "018f4f3a-7b2c-7c3d-8a4b-00000000000",
        upper_user.as_str(),
        upper_device.as_str(),
        braced_user.as_str(),
        urn_user.as_str(),
    ];
    for bad_uuid in bad_uuids {
        assert!(
            matches!(
                sign_bundle(&signer, bad_uuid, DEVICE_A1, T0_MS, &vault_public),
                Err(CoreError::Validation(_))
            ),
            "sign_bundle 应拒绝非法 user_id={bad_uuid:?}"
        );
        assert!(
            matches!(
                sign_bundle(&signer, USER_A, bad_uuid, T0_MS, &vault_public),
                Err(CoreError::Validation(_))
            ),
            "sign_bundle 应拒绝非法 device_id={bad_uuid:?}"
        );
        assert!(matches!(
            vault_bundle_signing_message(bad_uuid, DEVICE_A1, T0_MS, &bundle),
            Err(CoreError::Validation(_))
        ));
    }
    // 缓存查询/标记/吊销接口接受可解析但非规范的 UUID 并规范化为小写形式；
    // 只有真正无法解析的字符串才会被 Validation 拒绝。
    let unparseable_uuids = [
        "",
        "not-a-uuid",
        "018f4f3a-7b2c-7c3d-8a4b-00000000000",
        "018f4f3a-7b2c-7c3d-8a4b-00000000000z",
    ];
    for bad_uuid in unparseable_uuids {
        assert!(matches!(
            list_peer_keys_for_user(&store, bad_uuid),
            Err(CoreError::Validation(_))
        ));
        assert!(matches!(
            select_peer_key(&store, bad_uuid, None, false),
            Err(CoreError::Validation(_))
        ));
        assert!(matches!(
            mark_peer_key_physically_verified(&store, bad_uuid, DEVICE_A1, &kem_fingerprint, None),
            Err(CoreError::Validation(_))
        ));
        assert!(matches!(
            revoke_peer_key(&store, bad_uuid, DEVICE_A1),
            Err(CoreError::Validation(_))
        ));
        assert!(matches!(
            select_peer_key(&store, USER_A, Some(bad_uuid), false),
            Err(CoreError::Validation(_))
        ));
        assert!(matches!(
            revoke_peer_key(&store, USER_A, bad_uuid),
            Err(CoreError::Validation(_))
        ));
    }

    // 非法时间戳：签发与缓存刷新均要求 > 0。
    for bad_issued in [0_i64, -1_i64, i64::MIN] {
        assert!(matches!(
            sign_bundle(&signer, USER_A, DEVICE_A1, bad_issued, &vault_public),
            Err(CoreError::Validation(_))
        ));
        assert!(matches!(
            vault_bundle_signing_message(USER_A, DEVICE_A1, bad_issued, &bundle),
            Err(CoreError::Validation(_))
        ));
    }
    assert!(matches!(
        vault_bundle_signing_message(USER_A, DEVICE_A1, 1, &bundle).map(|message| message.len()),
        Ok(length) if length > 0
    ));
    assert!(matches!(
        cache_signed_bundle(&store, &signed, 0, false),
        Err(CoreError::Validation(_))
    ));
    assert!(matches!(
        cache_signed_bundle(&store, &signed, -1, false),
        Err(CoreError::Validation(_))
    ));
    assert!(matches!(
        cache_signed_bundle(&store, &signed, i64::MIN, false),
        Err(CoreError::Validation(_))
    ));
    assert!(
        list_cached_peer_keys(&store)?.is_empty(),
        "非法时间戳的缓存请求不得落库"
    );

    // 消息构造拒绝内层公钥包不自洽（指纹来自另一把公钥）的输入。
    let mut tampered_bundle = bundle.clone();
    tampered_bundle.fingerprint_sha256 = new_vault_public()?.fingerprint_sha256_hex();
    assert!(matches!(
        vault_bundle_signing_message(USER_A, DEVICE_A1, T0_MS, &tampered_bundle),
        Err(CoreError::Validation(_))
    ));

    // 空缓存与未知目标：NotFound；非法 device UUID、非法指纹格式：Validation。
    assert!(list_cached_peer_keys(&store)?.is_empty());
    assert!(matches!(
        select_peer_key(&store, USER_A, None, false),
        Err(CoreError::NotFound(_))
    ));
    assert!(matches!(
        select_peer_key(&store, USER_A, Some("not-a-uuid"), false),
        Err(CoreError::Validation(_))
    ));
    assert!(matches!(
        select_peer_key(&store, USER_A, Some(&DEVICE_A1.to_uppercase()), false),
        Err(CoreError::NotFound(_))
    ));
    assert!(matches!(
        select_peer_key(&store, USER_B, Some(DEVICE_A1), false),
        Err(CoreError::NotFound(_))
    ));
    assert!(matches!(
        revoke_peer_key(&store, USER_A, DEVICE_A1),
        Err(CoreError::NotFound(_))
    ));
    assert!(matches!(
        mark_peer_key_physically_verified(&store, USER_A, DEVICE_A1, &kem_fingerprint, None),
        Err(CoreError::NotFound(_))
    ));

    // 先建立一条缓存，再验证各类非法指纹格式与错误设备均被拒绝且不改变记录。
    let record = cache_signed_bundle(&store, &signed, T0_MS + 500, false)?.record;
    for bad_fingerprint in [
        String::new(),
        "0".repeat(63),
        "0".repeat(65),
        "g".repeat(64),
        kem_fingerprint.to_uppercase(),
        format!(" {kem_fingerprint}"),
    ] {
        assert!(
            matches!(
                mark_peer_key_physically_verified(
                    &store,
                    USER_A,
                    DEVICE_A1,
                    &bad_fingerprint,
                    None
                ),
                Err(CoreError::Validation(_))
            ),
            "非法 KEM 指纹 {bad_fingerprint:?} 应被 Validation 拒绝"
        );
        assert!(matches!(
            mark_peer_key_physically_verified(
                &store,
                USER_A,
                DEVICE_A1,
                &kem_fingerprint,
                Some(&bad_fingerprint)
            ),
            Err(CoreError::Validation(_))
        ));
    }
    assert!(matches!(
        mark_peer_key_physically_verified(&store, USER_A, DEVICE_A2, &kem_fingerprint, None),
        Err(CoreError::NotFound(_))
    ));
    assert_eq!(store.get_peer_key(USER_A, DEVICE_A1)?, Some(record.clone()));
    assert!(!cached_record(&store, USER_A, DEVICE_A1)?.physically_verified);

    // 非规范但可解析的 UUID 变体（大写、无连字符、花括号、urn）被规范化为同一用户的查询键。
    let simple_user = "018f4F3A7B2C7C3D8A4B000000000001";
    for variant in [
        upper_user.as_str(),
        simple_user,
        braced_user.as_str(),
        urn_user.as_str(),
    ] {
        assert_eq!(
            list_peer_keys_for_user(&store, variant)?,
            vec![record.clone()],
            "UUID 变体 {variant:?} 应规范化为同一用户"
        );
        assert_eq!(
            select_peer_key(&store, variant, Some(&upper_device), false)?,
            record,
            "UUID 变体 {variant:?} 应规范化为同一用户/设备"
        );
    }

    // 落库记录自洽：uppercase UUID 输入在缓存接口被规范化为小写后再签名/入库是不可能的
    // （签名包本身必须为规范小写），因此大写/带花括号的输入必须直接 Validation。
    let mut forged_upper = signed.clone();
    forged_upper.user_id = USER_A.to_uppercase();
    resign_raw(&signer, &mut forged_upper)?;
    assert!(matches!(
        cache_signed_bundle(&store, &forged_upper, T0_MS + 1_000, false),
        Err(CoreError::Validation(_))
    ));
    assert_eq!(store.get_peer_key(USER_A, DEVICE_A1)?, Some(record));
    Ok(())
}

#[test]
fn raw_peer_cache_columns_are_derived_from_verified_bundle_and_tampering_is_detected(
) -> CoreResult<()> {
    let dir = workspace_temp_dir()?;
    let db_path = dir.path().join("peer-cache.sqlite");
    let signer = HybridSigningKey::generate()?;
    let vault_public = new_vault_public()?;
    let signed = sign_bundle(&signer, USER_A, DEVICE_A1, T0_MS, &vault_public)?;
    let expected_ed = signer.public_key().ed25519_bytes().to_vec();
    let expected_ml = signer.public_key().mldsa65_bytes().to_vec();
    let mut expected_kem = decode_base64_for_test(&signed.bundle.x25519_public_key_b64)?;
    expected_kem.extend_from_slice(&decode_base64_for_test(
        &signed.bundle.mlkem768_public_key_b64,
    )?);
    assert_eq!(expected_ed.len(), 32);
    assert_eq!(expected_ml.len(), 1952);
    assert_eq!(expected_kem.len(), 32 + 1184);

    {
        let store = LocalStore::open(&db_path)?;
        let outcome = cache_signed_bundle(&store, &signed, T0_MS + 1_500, false)?;
        assert!(!outcome.record.physically_verified);
        let marked = mark_peer_key_physically_verified(
            &store,
            USER_A,
            DEVICE_A1,
            &vault_public.fingerprint_sha256_hex(),
            Some(&signer.public_key().fingerprint_sha256_hex()),
        )?;
        assert!(marked.physically_verified);
        let mut with_local_p2p_state = marked;
        with_local_p2p_state.allow_p2p = false;
        with_local_p2p_state.last_lan_addrs_json = Some("[\"192.168.1.30:4433\"]".to_string());
        store.upsert_peer_key(&with_local_p2p_state, T0_MS + 2_000)?;
    }

    // 用独立 SQLite 连接直接核对落库列：原始公钥 BLOB 来自已认证签名包，没有任何私钥材料。
    let conn = rusqlite::Connection::open(&db_path)?;
    let row = conn.query_row(
        "SELECT peer_user_id, peer_device_id, ed25519_pub, mldsa65_pub, kem_pub, endorsement_sig,
                physically_verified, last_lan_addrs_json, allow_p2p, trust_refreshed_at, revoked,
                signed_bundle_json, kem_fingerprint_sha256, signer_fingerprint_sha256,
                bundle_issued_at_ms, updated_at_ms
         FROM peer_cache WHERE peer_user_id = ?1 AND peer_device_id = ?2",
        sql_params![USER_A, DEVICE_A1],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
                row.get::<_, String>(11)?,
                row.get::<_, String>(12)?,
                row.get::<_, String>(13)?,
                row.get::<_, i64>(14)?,
                row.get::<_, i64>(15)?,
            ))
        },
    )?;
    assert_eq!(row.0, USER_A);
    assert_eq!(row.1, DEVICE_A1);
    assert_eq!(row.2, expected_ed, "ed25519_pub 必须是签名者 32B 原始公钥");
    assert_eq!(
        row.3, expected_ml,
        "mldsa65_pub 必须是签名者 1952B 原始公钥"
    );
    assert_eq!(
        row.4, expected_kem,
        "kem_pub 必须是 X25519_pub || ML-KEM-768_pub 原始拼接"
    );
    assert!(row.5.is_none(), "endorsement_sig 无来源时必须保持 NULL");
    assert_eq!(row.6, 1);
    assert_eq!(row.7.as_deref(), Some("[\"192.168.1.30:4433\"]"));
    assert_eq!(row.8, 0);
    assert_eq!(
        row.9,
        (T0_MS + 1_500) / 1_000,
        "物理验证与 upsert 不刷新 trust_refreshed_at"
    );
    assert_eq!(row.10, 0);
    assert_eq!(row.11, signed.to_json()?);
    assert_eq!(row.12, signed.bundle.fingerprint_sha256);
    assert_eq!(row.13, signed.signer_fingerprint_sha256);
    assert_eq!(row.14, T0_MS);
    assert_eq!(row.15, T0_MS + 2_000);
    drop(conn);

    // 篡改原始 KEM 公钥列（签名包本身未改）：读取与列表都必须失败关闭。
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute(
            "UPDATE peer_cache SET kem_pub = ?1 WHERE peer_user_id = ?2 AND peer_device_id = ?3",
            sql_params![vec![0_u8; expected_kem.len()], USER_A, DEVICE_A1],
        )?;
    }
    let reopened = LocalStore::open(&db_path)?;
    assert!(matches!(
        reopened.get_peer_key(USER_A, DEVICE_A1),
        Err(CoreError::Validation(_))
    ));
    assert!(matches!(
        list_cached_peer_keys(&reopened),
        Err(CoreError::Validation(_))
    ));
    assert!(matches!(
        select_peer_key(&reopened, USER_A, None, false),
        Err(CoreError::Validation(_))
    ));
    drop(reopened);

    // 恢复 KEM 公钥列，改为篡改 signed_bundle_json（签发时间 +1，签名不再匹配）：同样失败关闭。
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        let mut tampered_signed = signed.clone();
        tampered_signed.issued_at_ms += 1;
        conn.execute(
            "UPDATE peer_cache SET kem_pub = ?1, signed_bundle_json = ?2
             WHERE peer_user_id = ?3 AND peer_device_id = ?4",
            sql_params![expected_kem, tampered_signed.to_json()?, USER_A, DEVICE_A1],
        )?;
    }
    let reopened = LocalStore::open(&db_path)?;
    assert!(matches!(
        reopened.get_peer_key(USER_A, DEVICE_A1),
        Err(CoreError::Validation(_))
    ));
    assert!(list_cached_peer_keys(&reopened).is_err());
    drop(reopened);

    // 未篡改时重新读取正常（证明上面两次失败确实来自篡改，而非重开数据库本身）。
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute(
            "UPDATE peer_cache SET signed_bundle_json = ?1 WHERE peer_user_id = ?2 AND peer_device_id = ?3",
            sql_params![signed.to_json()?, USER_A, DEVICE_A1],
        )?;
    }
    let reopened = LocalStore::open(&db_path)?;
    let record = cached_record(&reopened, USER_A, DEVICE_A1)?;
    assert_eq!(record.signed_bundle, signed);
    assert!(record.physically_verified);
    assert!(!record.allow_p2p);
    assert_eq!(
        record.last_lan_addrs_json.as_deref(),
        Some("[\"192.168.1.30:4433\"]")
    );
    Ok(())
}
