//! 模块职责: 实现语梭用户层 P2P 信任根 —— 由设备混合签名密钥（Ed25519 + ML-DSA-65）签名的
//! 保险箱 KEM 公钥包（`yusuo-vault-kem-signed-bundle` v1），以及本地 SQLite `peer_cache` 的
//! 信任状态管理（物理验证、密钥变更确认、吊销与选择）。
//! 关键依赖: crate::crypto（真实混合签名）、crate::vault（X25519 + ML-KEM-768 公钥包）、
//! crate::storage::sqlite::LocalStore。
//! 安全不变量:
//!   1. 验签先校验签名者混合公钥及其指纹，再同时通过 Ed25519 与 ML-DSA-65 两种算法，最后才
//!      审阅声明；签名消息严格绑定 user_id、device_id、issued_at_ms 与内层 KEM 公钥包的规范字符串。
//!   2. 所有 UUID 必须为小写带连字符的规范形式，所有 Base64 必须为标准带填充的规范编码；公钥/签名
//!      长度、内层公钥包指纹与签名者指纹均精确校验，任何偏差失败关闭。
//!   3. 缓存记录的签名者指纹或 KEM 指纹发生任何变化，都必须显式 `accept_key_change=true` 才接受；
//!      接受后清空物理验证、P2P 许可与局域网地址等旧信任状态。已吊销记录拒绝任何重新导入。
//!   4. 本模块与 `peer_cache` 只保存公开材料，绝不保存私钥或明文秘密。
//!
//! 运维关联: `docs/03-messaging-and-sync/02-p2p-peer-cache.md` 的 `peer_cache` 表与离线 P2P 信任根。

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{
    HybridPublicKey, HybridSignature, HybridSigningKey, ED25519_PUBLIC_KEY_BYTES,
    ED25519_SIGNATURE_BYTES, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};
use crate::storage::sqlite::LocalStore;
use crate::vault::{VaultPublicKey, VaultPublicKeyBundle};

/// 已签名保险箱 KEM 公钥包 JSON 格式名。
pub const VAULT_SIGNED_BUNDLE_FORMAT: &str = "yusuo-vault-kem-signed-bundle";
/// 已签名保险箱 KEM 公钥包格式版本。
pub const VAULT_SIGNED_BUNDLE_VERSION: u8 = 1;

/// 签名消息的域分离前缀（UTF-8 ASCII，无换行）。
const SIGNING_DOMAIN: &str = "YUSUO-VAULT-KEM-BUNDLE-V1|";
const MILLIS_PER_SECOND: i64 = 1000;

fn bundle_validation_error(context: &str) -> CoreError {
    CoreError::Validation(format!("保险箱已签名公钥包校验失败：{context}"))
}

/// 要求输入本身即为小写带连字符的规范 UUID（`Uuid::parse_str(s).to_string() == s`）。
fn require_canonical_uuid(value: &str, field: &str) -> CoreResult<()> {
    let parsed = Uuid::parse_str(value)
        .map_err(|_| bundle_validation_error(&format!("{field} 必须是合法 UUID")))?;
    if parsed.to_string() != value {
        return Err(bundle_validation_error(&format!(
            "{field} 必须是小写带连字符的规范 UUID"
        )));
    }
    Ok(())
}

/// 将调用方传入的 UUID 解析并规范化为小写带连字符形式（缓存查询/标记接口使用）。
fn normalize_uuid(value: &str, field: &str) -> CoreResult<String> {
    let parsed = Uuid::parse_str(value)
        .map_err(|_| CoreError::Validation(format!("{field} 必须是合法 UUID")))?;
    Ok(parsed.to_string())
}

/// 严格解码标准带填充 Base64：重编码结果必须与输入逐字节相等，拒绝缺填充、空白或 URL-safe 变体。
fn decode_canonical_base64(value: &str, field: &str) -> CoreResult<Vec<u8>> {
    let decoded = BASE64_STANDARD
        .decode(value)
        .map_err(|_| bundle_validation_error(&format!("{field} 不是合法标准 Base64")))?;
    if BASE64_STANDARD.encode(&decoded) != value {
        return Err(bundle_validation_error(&format!(
            "{field} 必须使用规范带填充的标准 Base64"
        )));
    }
    Ok(decoded)
}

/// 严格解码并校验定长字节串（公钥或签名长度必须精确匹配）。
fn decode_exact_base64<const N: usize>(value: &str, field: &str) -> CoreResult<[u8; N]> {
    let decoded = decode_canonical_base64(value, field)?;
    decoded
        .try_into()
        .map_err(|_| bundle_validation_error(&format!("{field} 长度必须恰为 {N} 字节")))
}

fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// 仅做格式拼接、不做任何声明校验的签名消息构造函数；`verify` 必须先用它验签再校验声明。
fn build_signing_message(
    user_id: &str,
    device_id: &str,
    issued_at_ms: i64,
    bundle: &VaultPublicKeyBundle,
) -> String {
    // SECURITY: 恰好使用内层公钥包中的规范字符串，不重新编码、不补换行；任何字段变化都会改变消息。
    format!(
        "{SIGNING_DOMAIN}{user_id}|{device_id}|{issued_at_ms}|{}|{}|{}",
        bundle.x25519_public_key_b64, bundle.mlkem768_public_key_b64, bundle.fingerprint_sha256
    )
}

/// 构造待签名的规范 ASCII 消息：
/// `YUSUO-VAULT-KEM-BUNDLE-V1|{user_id}|{device_id}|{issued_at_ms}|{x25519_b64}|{mlkem_b64}|{kem_fp}`。
///
/// 要求 `user_id`、`device_id` 已是小写带连字符的规范 UUID，`issued_at_ms > 0`，且内层公钥包
/// 必须能被严格解析（规范化 Base64 与指纹自洽）。任何不满足都返回 `CoreError::Validation`。
pub fn vault_bundle_signing_message(
    user_id: &str,
    device_id: &str,
    issued_at_ms: i64,
    bundle: &VaultPublicKeyBundle,
) -> CoreResult<String> {
    require_canonical_uuid(user_id, "user_id")?;
    require_canonical_uuid(device_id, "device_id")?;
    if issued_at_ms <= 0 {
        return Err(bundle_validation_error(
            "issued_at_ms 必须为正整数毫秒时间戳",
        ));
    }
    // WHY: 内层公钥包必须自洽；对通过严格解析的包而言，其字段与 to_bundle() 的规范编码完全一致。
    VaultPublicKey::from_bundle(bundle)?;
    Ok(build_signing_message(
        user_id,
        device_id,
        issued_at_ms,
        bundle,
    ))
}

/// 已签名的保险箱 KEM 公钥包：把用户主 KEM 公钥绑定到 `user_id`、`device_id`、`issued_at_ms`，
/// 并由设备的 `Ed25519 + ML-DSA-65` 混合签名密钥双签。
///
/// JSON 字段严格 snake_case；`deny_unknown_fields` 拒绝任何多余字段，缺失字段同样拒绝。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSignedPublicKeyBundle {
    /// 固定为 `yusuo-vault-kem-signed-bundle`。
    pub format: String,
    /// 固定为 1。
    pub version: u8,
    /// 内层保险箱 KEM 公钥包（`yusuo-vault-kem-public` v1）。
    pub bundle: VaultPublicKeyBundle,
    /// 公钥所属用户的小写规范 UUID。
    pub user_id: String,
    /// 公钥所属设备的小写规范 UUID。
    pub device_id: String,
    /// 签发时间（Unix 毫秒，必须 > 0）。
    pub issued_at_ms: i64,
    /// 签名者 Ed25519 公钥（32B 规范标准 Base64）。
    pub signer_ed25519_pub_b64: String,
    /// 签名者 ML-DSA-65 公钥（1952B 规范标准 Base64）。
    pub signer_mldsa65_pub_b64: String,
    /// 签名者混合公钥指纹：`SHA-256("YUSUO-HYBRID-PUB-V1|" || ed25519_pub || mldsa65_pub)` 小写十六进制。
    pub signer_fingerprint_sha256: String,
    /// Ed25519 签名（64B 规范标准 Base64）。
    pub signature_ed25519_b64: String,
    /// ML-DSA-65 签名（3309B 规范标准 Base64）。
    pub signature_mldsa65_b64: String,
}

/// 已通过完整验签与声明校验的保险箱公钥包视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVaultBundle {
    /// 原始已签名公钥包（字段已全部校验）。
    pub signed: VaultSignedPublicKeyBundle,
    /// 已严格解析并重算指纹的保险箱 KEM 公钥。
    pub vault_key: VaultPublicKey,
    /// 已校验指纹的签名者混合公钥。
    pub signer_public_key: HybridPublicKey,
}

impl VerifiedVaultBundle {
    /// 已认证的所属用户规范 UUID。
    pub fn user_id(&self) -> &str {
        &self.signed.user_id
    }

    /// 已认证的所属设备规范 UUID。
    pub fn device_id(&self) -> &str {
        &self.signed.device_id
    }

    /// 已认证的签发时间（Unix 毫秒）。
    pub fn issued_at_ms(&self) -> i64 {
        self.signed.issued_at_ms
    }

    /// 已认证的内层保险箱 KEM 公钥指纹（64 位小写十六进制）。
    pub fn kem_fingerprint(&self) -> &str {
        &self.signed.bundle.fingerprint_sha256
    }

    /// 已认证的签名者混合公钥指纹（64 位小写十六进制）。
    pub fn signer_fingerprint(&self) -> &str {
        &self.signed.signer_fingerprint_sha256
    }
}

impl VaultSignedPublicKeyBundle {
    /// 严格校验签名、公钥与全部声明；全部通过才返回已认证视图。
    ///
    /// 校验顺序：结构格式/版本 → 签名者公钥规范 Base64、长度、指纹重算 → 签名规范 Base64 与精确长度
    /// → 同时通过 Ed25519 与 ML-DSA-65 的混合验签 → 规范 UUID、`issued_at_ms > 0`、内层公钥包严格解析。
    /// 任何失败均返回 `CoreError::Validation`，不产生任何可信结论。
    pub fn verify(&self) -> CoreResult<VerifiedVaultBundle> {
        if self.format != VAULT_SIGNED_BUNDLE_FORMAT {
            return Err(bundle_validation_error("format 不受支持"));
        }
        if self.version != VAULT_SIGNED_BUNDLE_VERSION {
            return Err(bundle_validation_error("version 不受支持"));
        }

        // 1) 严格解码签名者混合公钥并绑定其指纹：这是验签的信任锚。
        let ed25519_pub: [u8; ED25519_PUBLIC_KEY_BYTES] =
            decode_exact_base64(&self.signer_ed25519_pub_b64, "signer_ed25519_pub_b64")?;
        let mldsa65_pub: [u8; MLDSA65_PUBLIC_KEY_BYTES] =
            decode_exact_base64(&self.signer_mldsa65_pub_b64, "signer_mldsa65_pub_b64")?;
        let signer_public_key = HybridPublicKey::from_raw(&ed25519_pub, &mldsa65_pub)?;
        if !is_lowercase_sha256_hex(&self.signer_fingerprint_sha256)
            || signer_public_key.fingerprint_sha256_hex() != self.signer_fingerprint_sha256
        {
            return Err(bundle_validation_error(
                "signer_fingerprint_sha256 与签名者公钥不一致",
            ));
        }

        // 2) 严格解码签名：长度必须精确，编码必须为规范标准 Base64。
        let ed25519_sig: [u8; ED25519_SIGNATURE_BYTES] =
            decode_exact_base64(&self.signature_ed25519_b64, "signature_ed25519_b64")?;
        let mldsa65_sig: [u8; MLDSA65_SIGNATURE_BYTES] =
            decode_exact_base64(&self.signature_mldsa65_b64, "signature_mldsa65_b64")?;
        let signature = HybridSignature {
            ed25519_sig: ed25519_sig.to_vec(),
            mldsa65_sig: mldsa65_sig.to_vec(),
        };

        // 3) 先验签：HybridPublicKey::verify 仅当 Ed25519 与 ML-DSA-65 两种算法都通过才返回 true。
        let message = build_signing_message(
            &self.user_id,
            &self.device_id,
            self.issued_at_ms,
            &self.bundle,
        );
        if !signer_public_key.verify(message.as_bytes(), &signature) {
            return Err(bundle_validation_error(
                "混合签名校验失败：签名或已签名字段被篡改",
            ));
        }

        // 4) 签名通过后再校验全部声明：规范 UUID、正时间戳、内层 KEM 公钥包严格解析与指纹重算。
        require_canonical_uuid(&self.user_id, "user_id")?;
        require_canonical_uuid(&self.device_id, "device_id")?;
        if self.issued_at_ms <= 0 {
            return Err(bundle_validation_error(
                "issued_at_ms 必须为正整数毫秒时间戳",
            ));
        }
        let vault_key = VaultPublicKey::from_bundle(&self.bundle)?;

        Ok(VerifiedVaultBundle {
            signed: self.clone(),
            vault_key,
            signer_public_key,
        })
    }

    /// 序列化为紧凑 JSON（供网络/文件/`peer_cache` 使用）。
    pub fn to_json(&self) -> CoreResult<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// 序列化为带缩进 JSON（仅供人工核验/展示）。
    pub fn to_json_pretty(&self) -> CoreResult<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// 严格解析 JSON 结构（拒绝未知/缺失字段），但不执行验签；需要可信结果请调用 [`Self::verify`]
    /// 或 [`Self::from_json_verified`]。
    pub fn from_json(text: &str) -> CoreResult<Self> {
        serde_json::from_str(text)
            .map_err(|_| CoreError::Validation("保险箱已签名公钥包 JSON 结构无效".to_string()))
    }

    /// 严格解析 JSON 并立即完成完整验签与声明校验。
    pub fn from_json_verified(text: &str) -> CoreResult<VerifiedVaultBundle> {
        Self::from_json(text)?.verify()
    }
}

/// 使用设备混合签名密钥为一组保险箱 KEM 公钥签发绑定包。
///
/// 要求 `user_id`、`device_id` 已是小写带连字符的规范 UUID、`issued_at_ms > 0`；不满足返回
/// `CoreError::Validation`。签名前会用同一组参数自检验签，确保不会产出无法验证的包。
pub fn sign_bundle(
    signing_key: &HybridSigningKey,
    user_id: &str,
    device_id: &str,
    issued_at_ms: i64,
    public: &VaultPublicKey,
) -> CoreResult<VaultSignedPublicKeyBundle> {
    require_canonical_uuid(user_id, "user_id")?;
    require_canonical_uuid(device_id, "device_id")?;
    let bundle = public.to_bundle();
    let message = vault_bundle_signing_message(user_id, device_id, issued_at_ms, &bundle)?;
    let signature = signing_key.sign(message.as_bytes())?;
    let signer_public_key = signing_key.public_key();
    let signed = VaultSignedPublicKeyBundle {
        format: VAULT_SIGNED_BUNDLE_FORMAT.to_string(),
        version: VAULT_SIGNED_BUNDLE_VERSION,
        bundle,
        user_id: user_id.to_string(),
        device_id: device_id.to_string(),
        issued_at_ms,
        signer_ed25519_pub_b64: BASE64_STANDARD.encode(signer_public_key.ed25519_bytes()),
        signer_mldsa65_pub_b64: BASE64_STANDARD.encode(signer_public_key.mldsa65_bytes()),
        signer_fingerprint_sha256: signer_public_key.fingerprint_sha256_hex(),
        signature_ed25519_b64: BASE64_STANDARD.encode(&signature.ed25519_sig),
        signature_mldsa65_b64: BASE64_STANDARD.encode(&signature.mldsa65_sig),
    };
    // WHY: 自检一次，任何字段拼装或规范化偏差都在签发端立即暴露，绝不产出无法验签的签名包。
    signed.verify()?;
    Ok(signed)
}

fn default_allow_p2p() -> bool {
    true
}

/// 本地 `peer_cache` 中的一条对端公钥信任记录（可直接序列化为本地 API 响应）。
///
/// `signed_bundle` 是已验签的完整签名公钥包；`physically_verified`、`trust_refreshed_at`、`revoked`、
/// `allow_p2p` 与 `last_lan_addrs_json` 是纯本地信任状态，不参与远端签名。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerVaultKeyRecord {
    /// 对端用户规范 UUID。
    pub peer_user_id: String,
    /// 对端设备规范 UUID。
    pub peer_device_id: String,
    /// 签名者 Ed25519 公钥规范 Base64（来自已验签的 `signed_bundle`）。
    pub ed25519_pub_b64: String,
    /// 签名者 ML-DSA-65 公钥规范 Base64（来自已验签的 `signed_bundle`）。
    pub mldsa65_pub_b64: String,
    /// 签名者混合公钥指纹。
    pub signer_fingerprint_sha256: String,
    /// 对端保险箱 KEM 公钥指纹。
    pub kem_fingerprint_sha256: String,
    /// 已签名的保险箱 KEM 公钥包（读取与写入时均完成验签）。
    pub signed_bundle: VaultSignedPublicKeyBundle,
    /// 是否已由用户通过可信渠道（如扫码核对量子安全纹）完成物理验证。
    pub physically_verified: bool,
    /// 最近一次从签名包刷新信任的时间（Unix 秒）。
    pub trust_refreshed_at: i64,
    /// 是否已吊销；吊销后不得重新导入，也不参与选择。
    pub revoked: bool,
    /// 是否允许 P2P 直连；缺省为 `true`（反序列化旧记录时同样缺省为 `true`）。
    #[serde(default = "default_allow_p2p")]
    pub allow_p2p: bool,
    /// 最近局域网地址列表 JSON（仅本地状态，密钥变更时清空）。
    pub last_lan_addrs_json: Option<String>,
}

/// `cache_signed_bundle` 的结果：缓存后的完整记录与是否发生了对端密钥变更。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKeyCacheOutcome {
    /// 写入/保留后的记录。
    pub record: PeerVaultKeyRecord,
    /// 仅当签名者指纹或 KEM 指纹发生变化且调用方允许变更时为 `true`。
    pub key_changed: bool,
}

/// 将已签名保险箱 KEM 公钥包写入或刷新本地 `peer_cache`。
///
/// - 先完整验签并校验声明；只接受规范 UUID，缓存行以已认证的规范 `user_id`/`device_id` 为键。
/// - 无既有行：插入新行，`physically_verified=false`、`revoked=false`、`allow_p2p=true`、
///   `trust_refreshed_at = now_ms / 1000`，`key_changed=false`。
/// - 既有行已吊销：返回 `CoreError::Conflict`，不覆盖任何状态（即使 `accept_key_change=true`）。
/// - 指纹均未变：仅当来包 `issued_at_ms` 严格更新时替换 `signed_bundle`（等旧保留既有包）；保留
///   `physically_verified`/`revoked`/`allow_p2p`/`last_lan_addrs_json`，刷新 `trust_refreshed_at`，
///   `key_changed=false`。
/// - 任一指纹变化：`accept_key_change=false` 时返回 `CoreError::Conflict` 且不改变任何字段；
///   为 `true` 时替换签名包与全部指纹，重置 `physically_verified=false`、`revoked=false`、
///   `allow_p2p=true`，清空 `last_lan_addrs_json`，刷新 `trust_refreshed_at`，`key_changed=true`。
///
/// 整个“读取 → 判定 → 写入”在单一 SQLite 事务与连接锁内原子完成。
pub fn cache_signed_bundle(
    store: &LocalStore,
    signed: &VaultSignedPublicKeyBundle,
    now_ms: i64,
    accept_key_change: bool,
) -> CoreResult<PeerKeyCacheOutcome> {
    if now_ms <= 0 {
        return Err(CoreError::Validation(
            "peer_cache 刷新时间 now_ms 必须为正整数毫秒时间戳".to_string(),
        ));
    }
    let verified = signed.verify()?;
    let user_id = verified.user_id().to_string();
    let device_id = verified.device_id().to_string();
    let trust_refreshed_at = now_ms / MILLIS_PER_SECOND;
    let incoming_signer_fingerprint = verified.signer_fingerprint().to_string();
    let incoming_kem_fingerprint = verified.kem_fingerprint().to_string();
    let incoming_issued_at_ms = verified.issued_at_ms();

    store.transact_peer_key(&user_id, &device_id, now_ms, |existing| {
        let fresh_record = |trust_refreshed_at: i64| PeerVaultKeyRecord {
            peer_user_id: user_id.clone(),
            peer_device_id: device_id.clone(),
            ed25519_pub_b64: signed.signer_ed25519_pub_b64.clone(),
            mldsa65_pub_b64: signed.signer_mldsa65_pub_b64.clone(),
            signer_fingerprint_sha256: incoming_signer_fingerprint.clone(),
            kem_fingerprint_sha256: incoming_kem_fingerprint.clone(),
            signed_bundle: signed.clone(),
            physically_verified: false,
            trust_refreshed_at,
            revoked: false,
            allow_p2p: true,
            last_lan_addrs_json: None,
        };

        match existing {
            None => {
                let record = fresh_record(trust_refreshed_at);
                Ok((
                    Some(record.clone()),
                    PeerKeyCacheOutcome {
                        record,
                        key_changed: false,
                    },
                ))
            }
            Some(existing) if existing.revoked => Err(CoreError::Conflict(
                "对端公钥已吊销，拒绝重新导入；需要重新建立信任关系".to_string(),
            )),
            Some(existing) => {
                let signer_unchanged =
                    existing.signer_fingerprint_sha256 == incoming_signer_fingerprint;
                let kem_unchanged = existing.kem_fingerprint_sha256 == incoming_kem_fingerprint;
                if signer_unchanged && kem_unchanged {
                    let mut updated = existing;
                    // 仅当来包严格更新时替换签名包；等旧或更旧保留既有（可能已更新的）包。
                    if incoming_issued_at_ms > updated.signed_bundle.issued_at_ms {
                        updated.signed_bundle = signed.clone();
                    }
                    updated.trust_refreshed_at = trust_refreshed_at;
                    Ok((
                        Some(updated.clone()),
                        PeerKeyCacheOutcome {
                            record: updated,
                            key_changed: false,
                        },
                    ))
                } else if accept_key_change {
                    let record = fresh_record(trust_refreshed_at);
                    Ok((
                        Some(record.clone()),
                        PeerKeyCacheOutcome {
                            record,
                            key_changed: true,
                        },
                    ))
                } else {
                    Err(CoreError::Conflict(
                        "对端密钥已变更，必须重新验证（重新扫码核对量子安全纹）后才能接受新密钥；\
                         本次缓存保持不变"
                            .to_string(),
                    ))
                }
            }
        }
    })
}

/// 列出全部已缓存的对端公钥记录（含已吊销、未物理验证记录），按 `(peer_user_id, peer_device_id)` 升序。
///
/// 记录中的 `signed_bundle` 在读取时已重新完成完整验签与索引列一致性校验。
pub fn list_cached_peer_keys(store: &LocalStore) -> CoreResult<Vec<PeerVaultKeyRecord>> {
    store.list_peer_keys()
}

/// 列出指定用户的全部对端公钥记录（**包含**已吊销与未物理验证记录，便于 UI 展示完整信任状态）。
///
/// `user_id` 会先规范化；非法 UUID 返回 `CoreError::Validation`。排序：未吊销优先、物理已验证优先、
/// 签名包 `issued_at_ms` 降序、`trust_refreshed_at` 降序、`peer_device_id` 升序（完全确定）。
/// 需要“可用对端”请使用 [`select_peer_key`]（其自动过滤已吊销记录）。
pub fn list_peer_keys_for_user(
    store: &LocalStore,
    user_id: &str,
) -> CoreResult<Vec<PeerVaultKeyRecord>> {
    let user_id = normalize_uuid(user_id, "user_id")?;
    store.list_peer_keys_for_user(&user_id)
}

/// 标记指定对端公钥已通过物理渠道验证（例如用户扫码核对量子安全纹）。
///
/// 必须先存在未吊销的缓存记录；`expected_kem_fingerprint` 必须为 64 位小写十六进制且与缓存一致；
/// 提供 `expected_signer_fingerprint` 时同样要求格式规范且一致。任一不一致返回 `CoreError::Conflict`
/// 且不改变任何字段；格式非法返回 `CoreError::Validation`；记录不存在返回 `CoreError::NotFound`。
/// 成功后仅把 `physically_verified` 置为 `true`，其余字段（含 `trust_refreshed_at`）保持不变。
pub fn mark_peer_key_physically_verified(
    store: &LocalStore,
    user_id: &str,
    device_id: &str,
    expected_kem_fingerprint: &str,
    expected_signer_fingerprint: Option<&str>,
) -> CoreResult<PeerVaultKeyRecord> {
    let user_id = normalize_uuid(user_id, "user_id")?;
    let device_id = normalize_uuid(device_id, "device_id")?;
    if !is_lowercase_sha256_hex(expected_kem_fingerprint) {
        return Err(CoreError::Validation(
            "expected_kem_fingerprint 必须是 64 位小写十六进制 SHA-256 指纹".to_string(),
        ));
    }
    if let Some(signer_fingerprint) = expected_signer_fingerprint {
        if !is_lowercase_sha256_hex(signer_fingerprint) {
            return Err(CoreError::Validation(
                "expected_signer_fingerprint 必须是 64 位小写十六进制 SHA-256 指纹".to_string(),
            ));
        }
    }
    let now_ms = Utc::now().timestamp_millis();
    store.transact_peer_key(&user_id, &device_id, now_ms, |existing| {
        let existing = existing.ok_or_else(|| {
            CoreError::NotFound("对端公钥缓存记录不存在，无法标记物理验证".to_string())
        })?;
        if existing.revoked {
            return Err(CoreError::Conflict(
                "对端公钥已吊销，不能标记为物理验证".to_string(),
            ));
        }
        if existing.kem_fingerprint_sha256 != expected_kem_fingerprint {
            return Err(CoreError::Conflict(
                "对端 KEM 公钥指纹与缓存记录不一致，拒绝标记物理验证".to_string(),
            ));
        }
        if let Some(signer_fingerprint) = expected_signer_fingerprint {
            if existing.signer_fingerprint_sha256 != signer_fingerprint {
                return Err(CoreError::Conflict(
                    "对端签名公钥指纹与缓存记录不一致，拒绝标记物理验证".to_string(),
                ));
            }
        }
        let mut updated = existing;
        updated.physically_verified = true;
        Ok((Some(updated.clone()), updated))
    })
}

/// 为 P2P 握手选择一个对端公钥记录。
///
/// - `user_id` 与（可选的）`device_id` 会先规范化为小写 UUID；非法 UUID 返回 `CoreError::Validation`。
/// - 只考虑未吊销记录；指定 `device_id` 时精确匹配该设备，否则考虑该用户全部设备。
/// - `require_physically_verified=true` 时仅保留 `physically_verified=true` 的记录。
/// - 选择优先级：物理已验证优先（`require=false` 时）→ 签名包 `issued_at_ms` 最大 →
///   `trust_refreshed_at` 最大 → `peer_device_id` 字典序最小（确定性稳定兜底）。
/// - 无满足条件的记录返回 `CoreError::NotFound`。
pub fn select_peer_key(
    store: &LocalStore,
    user_id: &str,
    device_id: Option<&str>,
    require_physically_verified: bool,
) -> CoreResult<PeerVaultKeyRecord> {
    let user_id = normalize_uuid(user_id, "user_id")?;
    let device_id = match device_id {
        Some(device_id) => Some(normalize_uuid(device_id, "device_id")?),
        None => None,
    };
    let candidates: Vec<PeerVaultKeyRecord> = match &device_id {
        Some(device_id) => store
            .get_peer_key(&user_id, device_id)?
            .into_iter()
            .collect(),
        None => store.list_peer_keys_for_user(&user_id)?,
    };
    let mut eligible: Vec<PeerVaultKeyRecord> = candidates
        .into_iter()
        .filter(|record| !record.revoked)
        .filter(|record| !require_physically_verified || record.physically_verified)
        .collect();
    eligible.sort_by(|left, right| {
        right
            .physically_verified
            .cmp(&left.physically_verified)
            .then_with(|| {
                right
                    .signed_bundle
                    .issued_at_ms
                    .cmp(&left.signed_bundle.issued_at_ms)
            })
            .then_with(|| right.trust_refreshed_at.cmp(&left.trust_refreshed_at))
            .then_with(|| left.peer_device_id.cmp(&right.peer_device_id))
    });
    eligible
        .into_iter()
        .next()
        .ok_or_else(|| CoreError::NotFound("未找到满足条件的对端公钥缓存记录".to_string()))
}

/// 吊销指定对端的缓存公钥：置 `revoked=true`，保留其余字段（含 `physically_verified` 与
/// `trust_refreshed_at`）。吊销后该记录不再被 [`select_peer_key`] 选中，且
/// [`cache_signed_bundle`] 会拒绝任何重新导入（即使 `accept_key_change=true`）。
///
/// 重复吊销幂等；记录不存在返回 `CoreError::NotFound`；非法 UUID 返回 `CoreError::Validation`。
pub fn revoke_peer_key(
    store: &LocalStore,
    user_id: &str,
    device_id: &str,
) -> CoreResult<PeerVaultKeyRecord> {
    let user_id = normalize_uuid(user_id, "user_id")?;
    let device_id = normalize_uuid(device_id, "device_id")?;
    let now_ms = Utc::now().timestamp_millis();
    store.transact_peer_key(&user_id, &device_id, now_ms, |existing| {
        let existing = existing
            .ok_or_else(|| CoreError::NotFound("对端公钥缓存记录不存在，无法吊销".to_string()))?;
        let mut updated = existing;
        updated.revoked = true;
        Ok((Some(updated.clone()), updated))
    })
}

#[cfg(test)]
mod tests;
