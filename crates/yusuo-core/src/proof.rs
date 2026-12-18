//! 模块职责: 实现 Stage 9 `.yusuo-proof` 抗量子联署存证的格式校验、摘要重算与完全离线验真。
//! 关键依赖: crypto (真实 Ed25519 + ML-DSA-65), base64, chrono, serde, sha2。
//! 安全不变量:
//!   1. 摘要由规范化 UTC 时间戳、UUIDv7 标识与固定长度 SHA-256 组成，字段边界无歧义。
//!   2. 离线验真必须重算摘要并逐一验证 ed25519 + ML-DSA-65 双签名，不信任文件内 `valid` 字段；
//!      每个签名还绑定角色、user_id 与 device_id，防止把同一签名改标为其他联署角色。
//!   3. v1 严格拒绝未知 JSON 字段；缺少发起方、签署方或服务端时间戳任一角色均判定无效。
//!
//! 运维关联: `yusuo proof verify` 在断网环境调用本模块；不访问网络、数据库或云端凭据。

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::{
    HybridPublicKey, HybridSignature, HybridSigningKey, ED25519_SIGNATURE_BYTES,
    MLDSA65_SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};

/// `.yusuo-proof` 格式标识。
pub const PROOF_FORMAT: &str = "yusuo-proof";
/// 当前支持的存证格式版本。
pub const PROOF_VERSION: u32 = 1;
/// 摘要算法名称。
pub const PROOF_DIGEST_ALGORITHM: &str = "SHA-256";
/// 无附件时使用的保留摘要值（64 个 ASCII `0`）；真实 SHA-256 不可能把空值当作该保留值。
pub const PROOF_ABSENT_ATTACHMENT_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
/// 单份存证 JSON 的大小上限（1 MiB），防止离线验真被超大输入耗尽内存。
pub const MAX_PROOF_BYTES: usize = 1024 * 1024;

fn proof_error(message: impl Into<String>) -> CoreError {
    CoreError::Validation(format!("存证验真失败：{}", message.into()))
}

/// 存证的待签署事实声明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofClaim {
    /// 会话 UUIDv7（规范小写带连字符形式）。
    pub conversation_id: String,
    /// 消息 UUIDv7（规范小写带连字符形式）。
    pub message_id: String,
    /// 原文 UTF-8 字节的 SHA-256（64 位小写十六进制）。
    pub content_sha256: String,
    /// 附件字节的 SHA-256；无附件时必须使用 `PROOF_ABSENT_ATTACHMENT_SHA256` 保留值。
    pub attachment_sha256: String,
    /// 服务端时间戳；必须是 UTC、毫秒精度、带 `Z` 的规范 RFC 3339。
    pub server_timestamp: String,
}

/// 联署角色。v1 要求三个角色各出现一次。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofRole {
    /// 发起方。
    Initiator,
    /// 相对方。
    Counterparty,
    /// 服务端时间戳签名方。
    ServerTimestamp,
}

impl ProofRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Initiator => "initiator",
            Self::Counterparty => "counterparty",
            Self::ServerTimestamp => "server_timestamp",
        }
    }
}

/// 单个联署方的自包含公钥与混合签名。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofSigner {
    /// 联署角色。
    pub role: ProofRole,
    /// 用户 UUIDv7；服务端时间戳角色可为稳定的服务标识（1–128 个可见 ASCII 字符）。
    pub user_id: String,
    /// 设备 UUIDv7。
    pub device_id: String,
    /// Ed25519 32B 公钥的标准 Base64。
    pub ed25519_pub: String,
    /// ML-DSA-65 1952B 公钥的标准 Base64。
    pub mldsa65_pub: String,
    /// Ed25519 64B 签名的标准 Base64。
    pub ed25519_sig: String,
    /// ML-DSA-65 3309B 签名的标准 Base64。
    pub mldsa65_sig: String,
}

/// 可独立分发的 `.yusuo-proof` v1 文档。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofDocument {
    /// 固定为 `yusuo-proof`。
    pub format: String,
    /// 固定为 `1`。
    pub version: u32,
    /// 固定为 `SHA-256`。
    pub digest_algorithm: String,
    /// 被联署的声明。
    pub claim: ProofClaim,
    /// 对声明规范化拼接字节重算得到的 32B 摘要（64 位小写十六进制）。
    pub digest: String,
    /// 发起方、相对方、服务端时间戳的混合签名，三者缺一不可。
    pub signers: Vec<ProofSigner>,
}

/// 联署签名时的进程内权威方（私钥只借用，不进入输出文档）。
pub struct ProofAuthority<'a> {
    /// 联署角色。
    pub role: ProofRole,
    /// 用户 UUIDv7（服务端角色可用服务标识）。
    pub user_id: &'a str,
    /// 设备 UUIDv7。
    pub device_id: &'a str,
    /// 本机/服务端真实混合签名密钥。
    pub signing_key: &'a HybridSigningKey,
}

/// 离线验真后的脱敏摘要（可安全输出到终端或审计日志）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofVerification {
    /// 只有全部密码学与结构校验通过才会产生本报告，因此恒为 true。
    pub valid: bool,
    /// 已验证的格式版本。
    pub format: String,
    /// 已验证的格式版本号。
    pub version: u32,
    /// 摘要算法。
    pub digest_algorithm: String,
    /// 重算后与服务端文件一致的摘要。
    pub digest: String,
    /// 被签名的规范化 UTC 时间戳。
    pub server_timestamp: String,
    /// 已逐一验签的联署方（仅含公钥指纹，不含长公钥/签名）。
    pub signers: Vec<VerifiedProofSigner>,
    /// 提供原文文件时表示是否匹配；未提供为 None。
    pub content_verified: Option<bool>,
    /// 提供附件文件时表示是否匹配；未提供为 None。
    pub attachment_verified: Option<bool>,
}

/// 离线验真报告中的单个联署方。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedProofSigner {
    /// 已验签角色。
    pub role: ProofRole,
    /// 被签名绑定的用户标识。
    pub user_id: String,
    /// 被签名绑定的设备 ID。
    pub device_id: String,
    /// 混合公钥 SHA-256 指纹。
    pub key_fingerprint_sha256: String,
}

fn validate_uuid_v7(value: &str, field: &str) -> CoreResult<()> {
    let parsed = Uuid::parse_str(value)
        .map_err(|_| proof_error(format!("{field} 必须是合法 UUIDv7 字符串")))?;
    if parsed.get_version_num() != 7 {
        return Err(proof_error(format!("{field} 必须是 UUIDv7")));
    }
    if parsed.hyphenated().to_string() != value {
        return Err(proof_error(format!(
            "{field} 必须使用规范小写带连字符 UUID"
        )));
    }
    Ok(())
}

fn validate_sha256_hex(value: &str, field: &str) -> CoreResult<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(proof_error(format!(
            "{field} 必须是 64 位小写十六进制 SHA-256"
        )));
    }
    Ok(())
}

fn validate_timestamp(value: &str) -> CoreResult<()> {
    let parsed = DateTime::parse_from_rfc3339(value)
        .map_err(|_| proof_error("server_timestamp 必须是 RFC 3339 时间戳"))?;
    if parsed.offset().local_minus_utc() != 0 {
        return Err(proof_error("server_timestamp 必须使用 UTC `Z` 时区"));
    }
    if parsed.to_rfc3339_opts(SecondsFormat::Millis, true) != value {
        return Err(proof_error(
            "server_timestamp 必须为毫秒精度 UTC 规范形式（YYYY-MM-DDTHH:MM:SS.sssZ）",
        ));
    }
    Ok(())
}

/// 校验声明字段格式与固定长度边界。
pub fn validate_proof_claim(claim: &ProofClaim) -> CoreResult<()> {
    validate_uuid_v7(&claim.conversation_id, "conversation_id")?;
    validate_uuid_v7(&claim.message_id, "message_id")?;
    validate_sha256_hex(&claim.content_sha256, "content_sha256")?;
    validate_sha256_hex(&claim.attachment_sha256, "attachment_sha256")?;
    validate_timestamp(&claim.server_timestamp)?;
    Ok(())
}

/// 按 `YUSUO-PROOF-V1` 域分离规则重算联署摘要。
///
/// WHY: 两个 UUID（36B）、两个 SHA-256（64B）与规范时间戳（24B）长度固定，
/// 因此无需额外分隔符即可唯一解析边界，兼容规范中的直接拼接定义且避免引入未绑定字段。
pub fn compute_proof_digest(claim: &ProofClaim) -> CoreResult<String> {
    validate_proof_claim(claim)?;
    let mut hasher = Sha256::new();
    hasher.update(b"YUSUO-PROOF-V1|");
    hasher.update(claim.conversation_id.as_bytes());
    hasher.update(claim.message_id.as_bytes());
    hasher.update(claim.content_sha256.as_bytes());
    hasher.update(claim.attachment_sha256.as_bytes());
    hasher.update(claim.server_timestamp.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

/// 计算任意字节串的 SHA-256 小写十六进制。
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// 流式计算文件 SHA-256，避免把大附件整份载入内存。
pub fn sha256_file_hex(path: &Path) -> CoreResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// 构造经过格式校验的存证声明；无附件时写入保留摘要值。
pub fn build_proof_claim(
    conversation_id: &str,
    message_id: &str,
    content: &[u8],
    attachment: Option<&[u8]>,
    server_timestamp: &str,
) -> CoreResult<ProofClaim> {
    let claim = ProofClaim {
        conversation_id: conversation_id.to_string(),
        message_id: message_id.to_string(),
        content_sha256: sha256_hex(content),
        attachment_sha256: attachment
            .map(sha256_hex)
            .unwrap_or_else(|| PROOF_ABSENT_ATTACHMENT_SHA256.to_string()),
        server_timestamp: server_timestamp.to_string(),
    };
    validate_proof_claim(&claim)?;
    Ok(claim)
}

fn validate_signer_identity(role: ProofRole, user_id: &str, device_id: &str) -> CoreResult<()> {
    validate_uuid_v7(device_id, "signer.device_id")?;
    if user_id.is_empty() || user_id.len() > 128 {
        return Err(proof_error(
            "signer.user_id 长度必须在 1–128 个 ASCII 字符之间",
        ));
    }
    if role == ProofRole::ServerTimestamp {
        if !user_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(proof_error(
                "服务端签名方 user_id 仅允许字母、数字与 -_. 字符",
            ));
        }
    } else {
        validate_uuid_v7(user_id, "signer.user_id")?;
    }
    Ok(())
}

fn encode_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn decode_canonical_b64(field: &str, value: &str) -> CoreResult<Vec<u8>> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| proof_error(format!("{field} 不是合法标准 Base64")))?;
    if STANDARD.encode(&decoded) != value {
        return Err(proof_error(format!("{field} 必须使用规范带填充 Base64")));
    }
    Ok(decoded)
}

fn signer_from_authority(
    authority: &ProofAuthority<'_>,
    digest_hex: &str,
) -> CoreResult<ProofSigner> {
    validate_signer_identity(authority.role, authority.user_id, authority.device_id)?;
    let public_key = authority.signing_key.public_key();
    let message = proof_signer_message(
        digest_hex,
        authority.role,
        authority.user_id,
        authority.device_id,
    );
    let signature = authority.signing_key.sign(&message)?;
    Ok(ProofSigner {
        role: authority.role,
        user_id: authority.user_id.to_string(),
        device_id: authority.device_id.to_string(),
        ed25519_pub: encode_b64(public_key.ed25519_bytes()),
        mldsa65_pub: encode_b64(public_key.mldsa65_bytes()),
        ed25519_sig: encode_b64(&signature.ed25519_sig),
        mldsa65_sig: encode_b64(&signature.mldsa65_sig),
    })
}

/// 联署签名消息：同时绑定摘要与角色/用户/设备，防止调包角色或设备归属。
fn proof_signer_message(
    digest_hex: &str,
    role: ProofRole,
    user_id: &str,
    device_id: &str,
) -> Vec<u8> {
    format!(
        "YUSUO-PROOF-SIGNER-V1|{}|{}|{}|{}",
        role.as_str(),
        user_id,
        device_id,
        digest_hex
    )
    .into_bytes()
}

/// 由声明和三个权威方私钥生成完整 `.yusuo-proof` 文档（不落盘、不联网）。
pub fn sign_proof_document(
    claim: ProofClaim,
    authorities: &[ProofAuthority<'_>],
) -> CoreResult<ProofDocument> {
    let digest = compute_proof_digest(&claim)?;
    let mut signers = Vec::with_capacity(authorities.len());
    for authority in authorities {
        signers.push(signer_from_authority(authority, &digest)?);
    }
    signers.sort_by_key(|signer| signer.role);
    let document = ProofDocument {
        format: PROOF_FORMAT.to_string(),
        version: PROOF_VERSION,
        digest_algorithm: PROOF_DIGEST_ALGORITHM.to_string(),
        claim,
        digest,
        signers,
    };
    // SAFETY-IN-DEPTH: 返回前立即用独立验真路径检查刚生成的文档。
    let _ = verify_proof_document(&document)?;
    Ok(document)
}

fn decode_and_verify_signer(
    signer: &ProofSigner,
    digest_hex: &str,
) -> CoreResult<VerifiedProofSigner> {
    validate_signer_identity(signer.role, &signer.user_id, &signer.device_id)?;
    let ed25519_pub = decode_canonical_b64("ed25519_pub", &signer.ed25519_pub)?;
    let mldsa65_pub = decode_canonical_b64("mldsa65_pub", &signer.mldsa65_pub)?;
    let ed25519_sig = decode_canonical_b64("ed25519_sig", &signer.ed25519_sig)?;
    let mldsa65_sig = decode_canonical_b64("mldsa65_sig", &signer.mldsa65_sig)?;
    let public_key = HybridPublicKey::from_raw(&ed25519_pub, &mldsa65_pub)
        .map_err(|_| proof_error("signer 公钥长度不符合 Ed25519 + ML-DSA-65"))?;
    if ed25519_sig.len() != ED25519_SIGNATURE_BYTES || mldsa65_sig.len() != MLDSA65_SIGNATURE_BYTES
    {
        return Err(proof_error("signer 混合签名长度不符合 Ed25519 + ML-DSA-65"));
    }
    let signature = HybridSignature {
        ed25519_sig,
        mldsa65_sig,
    };
    let message = proof_signer_message(digest_hex, signer.role, &signer.user_id, &signer.device_id);
    if !public_key.verify(&message, &signature) {
        return Err(proof_error(format!(
            "{} 的 Ed25519 + ML-DSA-65 混合验签未通过",
            signer.role.as_str()
        )));
    }
    Ok(VerifiedProofSigner {
        role: signer.role,
        user_id: signer.user_id.clone(),
        device_id: signer.device_id.clone(),
        key_fingerprint_sha256: public_key.fingerprint_sha256_hex(),
    })
}

/// 仅凭存证 JSON 的密码学材料离线验证摘要与三个角色的混合签名。
pub fn verify_proof_document(document: &ProofDocument) -> CoreResult<ProofVerification> {
    if document.format != PROOF_FORMAT {
        return Err(proof_error("format 必须为 yusuo-proof"));
    }
    if document.version != PROOF_VERSION {
        return Err(proof_error("version 不受支持，仅支持 v1"));
    }
    if document.digest_algorithm != PROOF_DIGEST_ALGORITHM {
        return Err(proof_error("digest_algorithm 必须为 SHA-256"));
    }
    validate_sha256_hex(&document.digest, "digest")?;
    let expected_digest = compute_proof_digest(&document.claim)?;
    if document.digest != expected_digest {
        return Err(proof_error("摘要与声明不匹配（内容或字段被篡改）"));
    }

    let mut roles = HashSet::new();
    let mut fingerprints = HashSet::new();
    let mut identities: HashMap<ProofRole, (String, String)> = HashMap::new();
    let mut verified = Vec::with_capacity(document.signers.len());
    for signer in &document.signers {
        if !roles.insert(signer.role) {
            return Err(proof_error(format!(
                "联署角色 {} 重复出现",
                signer.role.as_str()
            )));
        }
        let item = decode_and_verify_signer(signer, &document.digest)?;
        if !fingerprints.insert(item.key_fingerprint_sha256.clone()) {
            return Err(proof_error("不同联署角色不得复用同一组签名密钥"));
        }
        identities.insert(
            signer.role,
            (signer.user_id.clone(), signer.device_id.clone()),
        );
        verified.push(item);
    }
    for required in [
        ProofRole::Initiator,
        ProofRole::Counterparty,
        ProofRole::ServerTimestamp,
    ] {
        if !roles.contains(&required) {
            return Err(proof_error(format!(
                "缺少必需的联署角色 {}",
                required.as_str()
            )));
        }
    }

    let initiator = identities
        .get(&ProofRole::Initiator)
        .ok_or_else(|| proof_error("缺少发起方"))?;
    let counterparty = identities
        .get(&ProofRole::Counterparty)
        .ok_or_else(|| proof_error("缺少相对方"))?;
    if initiator.0 == counterparty.0 {
        return Err(proof_error("发起方与相对方必须是不同的用户"));
    }
    let distinct_devices = identities
        .values()
        .map(|(_, device_id)| device_id.as_str())
        .collect::<HashSet<_>>();
    if distinct_devices.len() != identities.len() {
        return Err(proof_error("三个联署角色必须来自不同设备"));
    }
    verified.sort_by_key(|signer| signer.role);

    Ok(ProofVerification {
        valid: true,
        format: document.format.clone(),
        version: document.version,
        digest_algorithm: document.digest_algorithm.clone(),
        digest: document.digest.clone(),
        server_timestamp: document.claim.server_timestamp.clone(),
        signers: verified,
        content_verified: None,
        attachment_verified: None,
    })
}

/// 解析 JSON（严格上限 1 MiB），随后执行完整离线验真。
pub fn parse_and_verify_proof(bytes: &[u8]) -> CoreResult<(ProofDocument, ProofVerification)> {
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(proof_error(format!(
            "文件超过 {MAX_PROOF_BYTES} 字节离线验真上限"
        )));
    }
    let document: ProofDocument = serde_json::from_slice(bytes)
        .map_err(|error| proof_error(format!("不是合法 v1 存证 JSON：{error}")))?;
    let report = verify_proof_document(&document)?;
    Ok((document, report))
}

/// 在摘要验真之后，可选地用原始正文/附件文件复核 SHA-256。
pub fn verify_proof_with_files(
    document: &ProofDocument,
    content_path: Option<&Path>,
    attachment_path: Option<&Path>,
) -> CoreResult<ProofVerification> {
    let mut report = verify_proof_document(document)?;
    if let Some(path) = content_path {
        let actual = sha256_file_hex(path)?;
        if actual != document.claim.content_sha256 {
            return Err(proof_error("原始正文 SHA-256 与已签署声明不一致"));
        }
        report.content_verified = Some(true);
    }
    if let Some(path) = attachment_path {
        if document.claim.attachment_sha256 == PROOF_ABSENT_ATTACHMENT_SHA256 {
            return Err(proof_error("存证声明未包含附件，但调用方提供了附件文件"));
        }
        let actual = sha256_file_hex(path)?;
        if actual != document.claim.attachment_sha256 {
            return Err(proof_error("原始附件 SHA-256 与已签署声明不一致"));
        }
        report.attachment_verified = Some(true);
    }
    Ok(report)
}

/// 从磁盘读取存证并离线验真（不访问网络，不依赖任何云端服务）。
pub fn verify_proof_file(
    proof_path: &Path,
    content_path: Option<&Path>,
    attachment_path: Option<&Path>,
) -> CoreResult<ProofVerification> {
    let metadata = std::fs::metadata(proof_path)?;
    if metadata.len() > MAX_PROOF_BYTES as u64 {
        return Err(proof_error(format!(
            "文件超过 {MAX_PROOF_BYTES} 字节离线验真上限"
        )));
    }
    let bytes = std::fs::read(proof_path)?;
    let (document, _) = parse_and_verify_proof(&bytes)?;
    verify_proof_with_files(&document, content_path, attachment_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::HybridSigningKey;
    use tempfile::tempdir;

    struct TestAuthorities {
        claim: ProofClaim,
        initiator: HybridSigningKey,
        counterparty: HybridSigningKey,
        server: HybridSigningKey,
        initiator_user: String,
        counterparty_user: String,
        initiator_device: String,
        counterparty_device: String,
        server_device: String,
    }

    impl TestAuthorities {
        fn new() -> CoreResult<Self> {
            let claim = build_proof_claim(
                &Uuid::now_v7().to_string(),
                &Uuid::now_v7().to_string(),
                "联署的合同正文：验收通过".as_bytes(),
                Some(b"attachment-payload"),
                "2026-12-18T16:40:00.000Z",
            )?;
            Ok(Self {
                claim,
                initiator: HybridSigningKey::from_seeds(&[7u8; 32], &[8u8; 32])?,
                counterparty: HybridSigningKey::from_seeds(&[9u8; 32], &[10u8; 32])?,
                server: HybridSigningKey::from_seeds(&[11u8; 32], &[12u8; 32])?,
                initiator_user: Uuid::now_v7().to_string(),
                counterparty_user: Uuid::now_v7().to_string(),
                initiator_device: Uuid::now_v7().to_string(),
                counterparty_device: Uuid::now_v7().to_string(),
                server_device: Uuid::now_v7().to_string(),
            })
        }

        fn document(&self) -> CoreResult<ProofDocument> {
            let authorities = [
                ProofAuthority {
                    role: ProofRole::Initiator,
                    user_id: &self.initiator_user,
                    device_id: &self.initiator_device,
                    signing_key: &self.initiator,
                },
                ProofAuthority {
                    role: ProofRole::Counterparty,
                    user_id: &self.counterparty_user,
                    device_id: &self.counterparty_device,
                    signing_key: &self.counterparty,
                },
                ProofAuthority {
                    role: ProofRole::ServerTimestamp,
                    user_id: "yusuo-server",
                    device_id: &self.server_device,
                    signing_key: &self.server,
                },
            ];
            sign_proof_document(self.claim.clone(), &authorities)
        }
    }

    #[test]
    fn sign_serialize_and_offline_verify_real_hybrid_proof() -> CoreResult<()> {
        let authorities = TestAuthorities::new()?;
        let document = authorities.document()?;
        let json = serde_json::to_vec(&document)?;
        let (_, report) = parse_and_verify_proof(&json)?;
        assert!(report.valid);
        assert_eq!(report.signers.len(), 3);
        assert_eq!(report.signers[0].role, ProofRole::Initiator);
        assert_eq!(report.signers[1].role, ProofRole::Counterparty);
        assert_eq!(report.signers[2].role, ProofRole::ServerTimestamp);
        assert_eq!(report.digest, document.digest);
        assert_eq!(report.content_verified, None);
        Ok(())
    }

    #[test]
    fn tampering_claim_digest_or_either_signature_is_rejected() -> CoreResult<()> {
        let authorities = TestAuthorities::new()?;
        let document = authorities.document()?;

        let mut changed_claim = document.clone();
        changed_claim.claim.server_timestamp = "2026-12-18T16:40:01.000Z".to_string();
        assert!(verify_proof_document(&changed_claim).is_err());

        let mut changed_digest = document.clone();
        changed_digest.digest.replace_range(0..1, "0");
        if changed_digest.digest == document.digest {
            changed_digest.digest.replace_range(0..1, "1");
        }
        assert!(verify_proof_document(&changed_digest).is_err());

        let mut changed_mldsa = document.clone();
        let raw = STANDARD
            .decode(&changed_mldsa.signers[1].mldsa65_sig)
            .map_err(|_| proof_error("测试 Base64 解码失败"))?;
        let mut raw = raw;
        raw[0] ^= 1;
        changed_mldsa.signers[1].mldsa65_sig = STANDARD.encode(raw);
        assert!(verify_proof_document(&changed_mldsa).is_err());

        let mut changed_ed = document.clone();
        let raw = STANDARD
            .decode(&changed_ed.signers[0].ed25519_sig)
            .map_err(|_| proof_error("测试 Base64 解码失败"))?;
        let mut raw = raw;
        raw[0] ^= 1;
        changed_ed.signers[0].ed25519_sig = STANDARD.encode(raw);
        assert!(verify_proof_document(&changed_ed).is_err());
        Ok(())
    }

    #[test]
    fn missing_role_role_swap_and_key_reuse_are_rejected() -> CoreResult<()> {
        let authorities = TestAuthorities::new()?;
        let document = authorities.document()?;
        let mut missing = document.clone();
        missing.signers.pop();
        assert!(verify_proof_document(&missing).is_err());
        let mut swapped = document.clone();
        let initiator_role = swapped.signers[0].role;
        swapped.signers[0].role = swapped.signers[1].role;
        swapped.signers[1].role = initiator_role;
        assert!(verify_proof_document(&swapped).is_err());
        let mut reused = document;
        reused.signers[2].ed25519_pub = reused.signers[0].ed25519_pub.clone();
        reused.signers[2].mldsa65_pub = reused.signers[0].mldsa65_pub.clone();
        assert!(verify_proof_document(&reused).is_err());
        Ok(())
    }

    #[test]
    fn original_content_and_attachment_hashes_are_checked_when_provided() -> CoreResult<()> {
        let authorities = TestAuthorities::new()?;
        let document = authorities.document()?;
        let dir = tempdir()?;
        let content_path = dir.path().join("contract.txt");
        let attachment_path = dir.path().join("brief.pdf");
        std::fs::write(&content_path, "联署的合同正文：验收通过")?;
        std::fs::write(&attachment_path, b"attachment-payload")?;

        let report =
            verify_proof_with_files(&document, Some(&content_path), Some(&attachment_path))?;
        assert_eq!(report.content_verified, Some(true));
        assert_eq!(report.attachment_verified, Some(true));

        std::fs::write(&content_path, "被篡改后的正文")?;
        assert!(verify_proof_with_files(&document, Some(&content_path), None).is_err());
        std::fs::write(&attachment_path, b"different-attachment")?;
        assert!(verify_proof_with_files(&document, None, Some(&attachment_path)).is_err());
        Ok(())
    }

    #[test]
    fn malformed_or_unknown_fields_fail_closed() -> CoreResult<()> {
        let authorities = TestAuthorities::new()?;
        let document = authorities.document()?;
        let mut value = serde_json::to_value(&document)?;
        if let Some(object) = value.as_object_mut() {
            object.insert("valid".to_string(), serde_json::Value::Bool(true));
        }
        let bytes = serde_json::to_vec(&value)?;
        assert!(parse_and_verify_proof(&bytes).is_err());
        assert!(parse_and_verify_proof(&vec![b' '; MAX_PROOF_BYTES + 1]).is_err());
        Ok(())
    }

    #[test]
    fn proof_digest_matches_fixed_fips204_interop_fixture() -> CoreResult<()> {
        let fixture = include_str!("../tests/data/proof-v1-cross-language.json");
        let (document, report) = parse_and_verify_proof(fixture.as_bytes())?;
        assert_eq!(document.version, 1);
        assert_eq!(report.signers.len(), 3);
        assert_eq!(
            report.digest,
            "9c6c57e68cc26000c7a9a2a53e6570ccb12464373cc32833c1bbff4c9191757d"
        );
        Ok(())
    }
}
