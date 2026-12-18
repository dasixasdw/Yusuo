//! 模块职责: 实现本地 API 的 ML-DSA-65 + Ed25519 能力令牌签发、离线自验签、细粒度 Scope 与主体模型。
//! 关键依赖: crypto (aws-lc-rs), base64, serde_json, uuid, chrono。
//! 安全不变量:
//!   1. 令牌只在本地 127.0.0.1 使用；签名者是持久化于操作系统安全区的 Ed25519 + ML-DSA-65 混合密钥
//!      （Windows DPAPI；非 Windows 经权限校验的 0600 回退），种子丢失才导致权威轮换。
//!   2. 验签使用外部受信公钥与固定 `kid`，绝不从令牌内自选算法或公钥；签名后才解析 claims。
//!   3. Scope 必须匹配封闭白名单，资源级 Scope 精确绑定单个会话/消息/分组，不支持通配符或继承。
//!   4. 令牌原文不落 SQLite、不写日志；撤销状态由本地 SQLite 实时检查，离线验签不证明当前未被撤销。
//!
//! 运维关联: `X-Yusuo-Token` 旧启动令牌保持全权限所有者凭据；能力令牌是可归属、可过期、可撤销的受限委派。

use std::collections::HashSet;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{
    HybridPublicKey, HybridSignature, HybridSigningKey, ED25519_SIGNATURE_BYTES,
    MLDSA65_SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};

/// 版本化紧凑能力令牌前缀。
pub const CAPABILITY_TOKEN_PREFIX: &str = "yscap1";
/// 独立签名域，绝不复用于登录/存证签名。
pub const CAPABILITY_SIGNING_DOMAIN: &[u8] = b"YUSUO-CAPABILITY-V1|";
/// 固定签发算法标识，不在验证时协商其他算法。
pub const CAPABILITY_ALGORITHM: &str = "Ed25519+ML-DSA-65";
/// 固定受众：只对桌面本地回环 API 有效。
pub const CAPABILITY_AUDIENCE: &str = "yusuo-local-api";
/// 能力令牌最短有效期（秒）。
pub const CAPABILITY_MIN_TTL_SECONDS: u64 = 60;
/// 能力令牌最长有效期（秒）。
pub const CAPABILITY_MAX_TTL_SECONDS: u64 = 86_400;
/// 上限：16 KiB，避免在认证中间件解析超大输入。
pub const MAX_CAPABILITY_TOKEN_BYTES: usize = 16 * 1024;
/// 单令牌最多声明的 Scope 数。
pub const MAX_CAPABILITY_SCOPES: usize = 32;
const MAX_SCOPE_BYTES: usize = 160;
const MAX_RESOURCE_BYTES: usize = 128;
const MAX_CLIENT_ID_BYTES: usize = 64;
const HEADER_VERSION: u8 = 1;
const CLAIMS_VERSION: u8 = 1;
const TOKEN_TYPE: &str = "yusuo-capability";
const RESOURCE_SCOPE_PREFIXES: [&str; 6] = [
    "chat:send:",
    "chat:recall:",
    "sandbox:status:",
    "sandbox:files:",
    "sandbox:exec:",
    "sandbox:pty:",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilityHeader {
    v: u8,
    typ: String,
    alg: String,
    kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilityClaims {
    v: u8,
    jti: String,
    sub: String,
    iss: String,
    aud: String,
    scopes: Vec<String>,
    iat: i64,
    nbf: i64,
    exp: i64,
}

/// 可离线验签的可信签发者公钥材料（不是秘密）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityIssuerPublic {
    /// 签发者公钥指纹（也是令牌 Header/Claims 的 `kid`/`iss`）。
    pub kid: String,
    /// 固定算法标识。
    pub alg: String,
    /// Ed25519 32B 原始公钥标准 Base64。
    pub ed25519_pub: String,
    /// ML-DSA-65 1952B 原始公钥标准 Base64。
    pub mldsa65_pub: String,
}

/// 签发成功响应：`token` 仅此一次返回，不存入 SQLite 或日志。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedCapability {
    /// 紧凑签名令牌 `yscap1.<header>.<claims>.<signature>`。
    pub token: String,
    /// 唯一令牌 ID（撤销/审计定位；不是秘密）。
    pub jti: String,
    /// 可归属的客户端名称标签，仅用于审计，不用于授权决策。
    pub client_id: String,
    /// 已规范化排序的精确 Scope 列表。
    pub scopes: Vec<String>,
    /// 签发时间 UTC 毫秒。
    pub issued_at_ms: i64,
    /// 生效时间 UTC 毫秒。
    pub not_before_ms: i64,
    /// 过期时间 UTC 毫秒。
    pub expires_at_ms: i64,
    /// 外部受信签发公钥，供离线自验签使用。
    pub issuer: CapabilityIssuerPublic,
}

/// 通过真实混合验签与 claims 校验的能力令牌内容。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedCapability {
    /// 唯一令牌 ID。
    pub jti: String,
    /// 客户端名称标签。
    pub client_id: String,
    /// 已签名的精确 Scope 列表。
    pub scopes: Vec<String>,
    /// 签发时间 UTC 毫秒。
    pub issued_at_ms: i64,
    /// 生效时间 UTC 毫秒。
    pub not_before_ms: i64,
    /// 过期时间 UTC 毫秒。
    pub expires_at_ms: i64,
}

/// 经安全中间件认证后注入请求扩展的本地 API 主体。
#[derive(Debug, Clone)]
pub enum LocalApiPrincipal {
    /// `server.json` 的启动随机令牌持有者，保持全权限兼容。
    Owner,
    /// 经真实混合验签、签名时效与 SQLite 撤销状态校验的受限能力。
    Capability(VerifiedCapability),
}

impl LocalApiPrincipal {
    /// 能力主体是否具备精确的 Canonical Scope；所有者也受全权限兼容保护。
    pub fn allows_scope(&self, required_scope: &str) -> bool {
        match self {
            Self::Owner => true,
            Self::Capability(capability) => capability
                .scopes
                .iter()
                .any(|scope| scope == required_scope),
        }
    }

    /// 是否具备所有者身份（可签发/撤销能力、读取审计与 SSE）。
    pub fn is_owner(&self) -> bool {
        matches!(self, Self::Owner)
    }

    /// 返回审计日志可归属调用方标签；旧所有者调用标签保持不变。
    pub fn audit_caller(&self, owner_label: &str) -> String {
        match self {
            Self::Owner => owner_label.to_string(),
            Self::Capability(capability) => {
                format!("cap:{}:{}", capability.client_id, capability.jti)
            }
        }
    }
}

/// 能力签发权威；私钥由调用方从安全区种子注入，绝不进入序列化结果或令牌。
pub struct CapabilityAuthority {
    signing_key: HybridSigningKey,
    public_key: HybridPublicKey,
    kid: String,
}

impl CapabilityAuthority {
    /// 使用操作系统 CSPRNG 生成新的临时混合签发密钥（仅测试/无持久化调用方）。
    pub fn generate() -> CoreResult<Self> {
        Ok(Self::from_signing_key(HybridSigningKey::generate()?))
    }

    /// 从安全区持久化的 64B 种子重建稳定签发权威；同一 seed 跨进程重启得到同一 `kid`。
    pub fn from_seed_bytes(seed: &[u8]) -> CoreResult<Self> {
        Ok(Self::from_signing_key(HybridSigningKey::from_seed_bytes(
            seed,
        )?))
    }

    /// 使用显式签名密钥构造（确定性测试或未来 OS Keystore 注入入口）。
    pub fn from_signing_key(signing_key: HybridSigningKey) -> Self {
        let public_key = signing_key.public_key();
        let kid = public_key.fingerprint_sha256_hex();
        Self {
            signing_key,
            public_key,
            kid,
        }
    }

    /// 返回可信公钥指纹。
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// 导出不含私钥材料的签发者公钥信息。
    pub fn issuer_public(&self) -> CapabilityIssuerPublic {
        CapabilityIssuerPublic {
            kid: self.kid.clone(),
            alg: CAPABILITY_ALGORITHM.to_string(),
            ed25519_pub: STANDARD.encode(self.public_key.ed25519_bytes()),
            mldsa65_pub: STANDARD.encode(self.public_key.mldsa65_bytes()),
        }
    }

    /// 在指定 UTC 毫秒时间签发一个短时、受限、可撤销的本地能力令牌。
    pub fn issue(
        &self,
        client_id: &str,
        scopes: Vec<String>,
        ttl_seconds: u64,
        now_ms: i64,
    ) -> CoreResult<IssuedCapability> {
        validate_client_id(client_id)?;
        validate_scope_list(&scopes)?;
        let mut normalized_scopes = scopes;
        normalized_scopes.sort();
        if !(CAPABILITY_MIN_TTL_SECONDS..=CAPABILITY_MAX_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(CoreError::Validation(format!(
                "能力令牌有效期必须在 {CAPABILITY_MIN_TTL_SECONDS}–{CAPABILITY_MAX_TTL_SECONDS} 秒之间"
            )));
        }
        let ttl_ms = i64::try_from(ttl_seconds)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1000))
            .ok_or_else(|| CoreError::Validation("能力令牌有效期溢出".to_string()))?;
        let expires_at_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or_else(|| CoreError::Validation("能力令牌过期时间溢出".to_string()))?;
        let header = CapabilityHeader {
            v: HEADER_VERSION,
            typ: TOKEN_TYPE.to_string(),
            alg: CAPABILITY_ALGORITHM.to_string(),
            kid: self.kid.clone(),
        };
        let jti = Uuid::now_v7().simple().to_string();
        let claims = CapabilityClaims {
            v: CLAIMS_VERSION,
            jti: jti.clone(),
            sub: client_id.to_string(),
            iss: self.kid.clone(),
            aud: CAPABILITY_AUDIENCE.to_string(),
            scopes: normalized_scopes.clone(),
            iat: now_ms,
            nbf: now_ms,
            exp: expires_at_ms,
        };
        let encoded_header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let encoded_claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let signing_input = build_signing_input(&encoded_header, &encoded_claims);
        let signature = self.signing_key.sign(signing_input.as_bytes())?;
        let mut signature_bytes =
            Vec::with_capacity(ED25519_SIGNATURE_BYTES + MLDSA65_SIGNATURE_BYTES);
        signature_bytes.extend_from_slice(&signature.ed25519_sig);
        signature_bytes.extend_from_slice(&signature.mldsa65_sig);
        let token = format!(
            "{CAPABILITY_TOKEN_PREFIX}.{encoded_header}.{encoded_claims}.{}",
            URL_SAFE_NO_PAD.encode(signature_bytes)
        );
        // SAFETY-IN-DEPTH: 签发后立刻走与外部验签完全相同的路径。
        let _ = self.verify_token(&token, now_ms)?;
        Ok(IssuedCapability {
            token,
            jti,
            client_id: client_id.to_string(),
            scopes: normalized_scopes,
            issued_at_ms: now_ms,
            not_before_ms: now_ms,
            expires_at_ms,
            issuer: self.issuer_public(),
        })
    }

    /// 使用本进程受信公钥验证令牌签名、算法、版本、时间窗与 Scope 语法。
    pub fn verify_token(&self, token: &str, now_ms: i64) -> CoreResult<VerifiedCapability> {
        verify_capability_token(token, &self.public_key, &self.kid, now_ms)
    }
}

fn build_signing_input(encoded_header: &str, encoded_claims: &str) -> String {
    let mut input = String::from_utf8_lossy(CAPABILITY_SIGNING_DOMAIN).into_owned();
    input.push_str(encoded_header);
    input.push('.');
    input.push_str(encoded_claims);
    input
}

fn unauthorized() -> CoreError {
    CoreError::Unauthorized("本地能力令牌无效、已过期或不可信".to_string())
}

fn validate_client_id(client_id: &str) -> CoreResult<()> {
    if client_id.is_empty()
        || client_id.len() > MAX_CLIENT_ID_BYTES
        || !client_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(CoreError::Validation(
            "client_id 必须为 1–64 位字母、数字或 -_. 字符".to_string(),
        ));
    }
    Ok(())
}

fn is_valid_resource(resource: &str) -> bool {
    !resource.is_empty()
        && resource.len() <= MAX_RESOURCE_BYTES
        && resource
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// 校验单个精确 Scope；不接受通配符、未知动作或空资源。
pub fn is_valid_capability_scope(scope: &str) -> bool {
    if scope.len() > MAX_SCOPE_BYTES {
        return false;
    }
    if matches!(
        scope,
        "system:status"
            | "chat:read"
            | "files:read"
            | "vault:key:publish"
            | "vault:peer:read"
            | "vault:peer:sync"
            | "vault:share:create"
            | "vault:share:read"
            | "vault:share:revoke"
    ) {
        return true;
    }
    RESOURCE_SCOPE_PREFIXES
        .iter()
        .any(|prefix| scope.strip_prefix(prefix).is_some_and(is_valid_resource))
}

fn validate_scope_list(scopes: &[String]) -> CoreResult<()> {
    if scopes.is_empty() || scopes.len() > MAX_CAPABILITY_SCOPES {
        return Err(CoreError::Validation(format!(
            "能力令牌必须包含 1–{MAX_CAPABILITY_SCOPES} 个精确 scope"
        )));
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for scope in scopes {
        if !is_valid_capability_scope(scope) {
            return Err(CoreError::Validation(format!(
                "不支持的本地能力 scope: {scope}"
            )));
        }
        if !seen.insert(scope.as_str()) {
            return Err(CoreError::Validation(format!(
                "本地能力 scope 重复: {scope}"
            )));
        }
    }
    Ok(())
}

fn decode_canonical_url_part(part: &str) -> CoreResult<Vec<u8>> {
    let raw = URL_SAFE_NO_PAD.decode(part).map_err(|_| unauthorized())?;
    if URL_SAFE_NO_PAD.encode(&raw) != part {
        return Err(unauthorized());
    }
    Ok(raw)
}

fn validate_claims(claims: &CapabilityClaims, expected_kid: &str, now_ms: i64) -> CoreResult<()> {
    if claims.v != CLAIMS_VERSION || claims.iss != expected_kid || claims.aud != CAPABILITY_AUDIENCE
    {
        return Err(unauthorized());
    }
    validate_client_id(&claims.sub).map_err(|_| unauthorized())?;
    if claims.jti.is_empty()
        || claims.jti.len() > 64
        || !claims
            .jti
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(unauthorized());
    }
    validate_scope_list(&claims.scopes).map_err(|_| unauthorized())?;
    let max_ttl_ms = i64::try_from(CAPABILITY_MAX_TTL_SECONDS)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1000))
        .ok_or_else(unauthorized)?;
    if claims.nbf < claims.iat
        || claims.exp <= claims.iat
        || claims.exp.saturating_sub(claims.nbf) > max_ttl_ms
    {
        return Err(unauthorized());
    }
    if now_ms < claims.nbf || now_ms >= claims.exp {
        return Err(unauthorized());
    }
    Ok(())
}

/// 仅用令牌与外部受信签发公钥/`kid` 做完整离线验签；不访问数据库或网络。
///
/// 注意：离线验签只能证明签名与时间窗有效，不能证明该令牌当前未被本地撤销；
/// 本机 HTTP 中间件会额外实时查询 SQLite 的撤销与签发记录。
pub fn verify_capability_token(
    token: &str,
    issuer: &HybridPublicKey,
    expected_kid: &str,
    now_ms: i64,
) -> CoreResult<VerifiedCapability> {
    if token.is_empty()
        || token.len() > MAX_CAPABILITY_TOKEN_BYTES
        || issuer.fingerprint_sha256_hex() != expected_kid
    {
        return Err(unauthorized());
    }
    let mut parts = token.split('.');
    let prefix = parts.next().ok_or_else(unauthorized)?;
    let encoded_header = parts.next().ok_or_else(unauthorized)?;
    let encoded_claims = parts.next().ok_or_else(unauthorized)?;
    let encoded_signature = parts.next().ok_or_else(unauthorized)?;
    if prefix != CAPABILITY_TOKEN_PREFIX || parts.next().is_some() {
        return Err(unauthorized());
    }
    if encoded_header.len() > 2048 || encoded_claims.len() > 12288 || encoded_signature.len() > 8192
    {
        return Err(unauthorized());
    }
    let header_bytes = decode_canonical_url_part(encoded_header)?;
    let claims_bytes = decode_canonical_url_part(encoded_claims)?;
    let signature_bytes = decode_canonical_url_part(encoded_signature)?;
    if signature_bytes.len() != ED25519_SIGNATURE_BYTES + MLDSA65_SIGNATURE_BYTES {
        return Err(unauthorized());
    }
    let signature = HybridSignature {
        ed25519_sig: signature_bytes[..ED25519_SIGNATURE_BYTES].to_vec(),
        mldsa65_sig: signature_bytes[ED25519_SIGNATURE_BYTES..].to_vec(),
    };
    let signing_input = build_signing_input(encoded_header, encoded_claims);
    if !issuer.verify(signing_input.as_bytes(), &signature) {
        return Err(unauthorized());
    }
    // SECURITY: 只有真实双签名通过后才解析并信任 claims 内容。
    let header: CapabilityHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| unauthorized())?;
    if header.v != HEADER_VERSION
        || header.typ != TOKEN_TYPE
        || header.alg != CAPABILITY_ALGORITHM
        || header.kid != expected_kid
    {
        return Err(unauthorized());
    }
    let claims: CapabilityClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| unauthorized())?;
    validate_claims(&claims, expected_kid, now_ms)?;
    Ok(VerifiedCapability {
        jti: claims.jti,
        client_id: claims.sub,
        scopes: claims.scopes,
        issued_at_ms: claims.iat,
        not_before_ms: claims.nbf,
        expires_at_ms: claims.exp,
    })
}

/// 从可分发签发公钥 JSON 解析并校验 Ed25519 + ML-DSA-65 公钥，再离线验证能力令牌。
///
/// 说明：调用方必须信任该 `issuer` 文件来源；此函数不访问网络或本地撤销数据库。
pub fn verify_capability_with_issuer_info(
    token: &str,
    issuer: &CapabilityIssuerPublic,
    now_ms: i64,
) -> CoreResult<VerifiedCapability> {
    if issuer.alg != CAPABILITY_ALGORITHM {
        return Err(unauthorized());
    }
    let ed25519_pub = STANDARD
        .decode(&issuer.ed25519_pub)
        .map_err(|_| unauthorized())?;
    let mldsa65_pub = STANDARD
        .decode(&issuer.mldsa65_pub)
        .map_err(|_| unauthorized())?;
    let public_key = HybridPublicKey::from_raw(&ed25519_pub, &mldsa65_pub)?;
    verify_capability_token(token, &public_key, &issuer.kid, now_ms)
}

/// 当前 UTC 毫秒时间戳，供 HTTP 中间件与生命周期测试统一使用。
pub fn now_unix_ms() -> i64 {
    Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_authority(seed: u8) -> CoreResult<CapabilityAuthority> {
        let ed = [seed; 32];
        let ml = [seed.wrapping_add(1); 32];
        Ok(CapabilityAuthority::from_signing_key(
            HybridSigningKey::from_seeds(&ed, &ml)?,
        ))
    }

    #[test]
    fn capability_roundtrip_offline_verify_and_tamper_rejection() -> CoreResult<()> {
        let authority = test_authority(7)?;
        let now = 1_790_000_000_000i64;
        let issued = authority.issue(
            "cursor-agent",
            vec![
                "chat:read".to_string(),
                "chat:send:conv_A".to_string(),
                "files:read".to_string(),
            ],
            3600,
            now,
        )?;
        let issuer = authority.issuer_public();
        assert_eq!(issuer.kid, authority.kid());
        assert_eq!(issued.issuer, issuer);
        let public_key = HybridPublicKey::from_raw(
            &STANDARD
                .decode(&issuer.ed25519_pub)
                .map_err(|_| unauthorized())?,
            &STANDARD
                .decode(&issuer.mldsa65_pub)
                .map_err(|_| unauthorized())?,
        )?;
        let verified = verify_capability_token(&issued.token, &public_key, &issuer.kid, now)?;
        assert_eq!(verified.client_id, "cursor-agent");
        assert_eq!(verified.jti, issued.jti);
        assert_eq!(verified.scopes, issued.scopes);
        assert!(
            verify_capability_token(&issued.token, &public_key, &issuer.kid, now + 3_600_000)
                .is_err()
        );

        let mut parts = issued
            .token
            .split('.')
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        if parts.len() != 4 {
            return Err(CoreError::Validation("测试令牌段数异常".to_string()));
        }
        let sig_raw = URL_SAFE_NO_PAD
            .decode(&parts[3])
            .map_err(|_| unauthorized())?;
        let mut tampered_sig = sig_raw.clone();
        tampered_sig[0] ^= 1;
        parts[3] = URL_SAFE_NO_PAD.encode(tampered_sig);
        assert!(verify_capability_token(&parts.join("."), &public_key, &issuer.kid, now).is_err());

        let mut halves = sig_raw;
        let ml_start = ED25519_SIGNATURE_BYTES;
        halves[ml_start] ^= 1;
        parts[3] = URL_SAFE_NO_PAD.encode(halves);
        assert!(verify_capability_token(&parts.join("."), &public_key, &issuer.kid, now).is_err());

        let mut tampered_claims = issued
            .token
            .split('.')
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let decoded = URL_SAFE_NO_PAD
            .decode(&tampered_claims[2])
            .map_err(|_| unauthorized())?;
        let mut value: serde_json::Value = serde_json::from_slice(&decoded)?;
        value["scopes"] = serde_json::json!(["chat:read", "chat:send:conv_B"]);
        tampered_claims[2] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value)?);
        assert!(
            verify_capability_token(&tampered_claims.join("."), &public_key, &issuer.kid, now)
                .is_err()
        );

        let other = test_authority(9)?.issuer_public();
        let other_key = HybridPublicKey::from_raw(
            &STANDARD
                .decode(&other.ed25519_pub)
                .map_err(|_| unauthorized())?,
            &STANDARD
                .decode(&other.mldsa65_pub)
                .map_err(|_| unauthorized())?,
        )?;
        assert!(verify_capability_token(&issued.token, &other_key, &other.kid, now).is_err());
        assert!(verify_capability_token(&issued.token, &public_key, &other.kid, now).is_err());
        Ok(())
    }

    #[test]
    fn scope_and_ttl_validation_fail_closed() -> CoreResult<()> {
        let authority = test_authority(11)?;
        let now = 1_790_000_000_000i64;
        for invalid in [
            "*",
            "chat:*",
            "chat:send:*",
            "vault:*",
            "vault:file:*",
            "vault:share:create:extra",
            "vault:peer:verify",
            "vault:file:upload",
            "vault:file:download",
            "chat:send:",
            "chat:send:conv|bad",
            "unknown:read",
            "chat:read:extra",
        ] {
            assert!(!is_valid_capability_scope(invalid));
            assert!(authority
                .issue("agent", vec![invalid.to_string()], 3600, now)
                .is_err());
        }
        assert!(authority
            .issue(
                "agent",
                vec!["chat:read".to_string(), "chat:read".to_string()],
                3600,
                now
            )
            .is_err());
        assert!(authority.issue("agent", Vec::new(), 3600, now).is_err());
        assert!(authority
            .issue("agent", vec!["chat:read".to_string()], 59, now)
            .is_err());
        assert!(authority
            .issue("agent", vec!["chat:read".to_string()], 86_401, now)
            .is_err());
        assert!(authority
            .issue("bad:client", vec!["chat:read".to_string()], 3600, now)
            .is_err());
        for valid_vault_scope in [
            "vault:key:publish",
            "vault:peer:read",
            "vault:peer:sync",
            "vault:share:create",
            "vault:share:read",
            "vault:share:revoke",
        ] {
            assert!(is_valid_capability_scope(valid_vault_scope));
            assert!(authority
                .issue(
                    "vault-agent",
                    vec![valid_vault_scope.to_string()],
                    3600,
                    now
                )
                .is_ok());
        }
        let issued = authority.issue("valid-agent_1", vec!["chat:read".to_string()], 60, now)?;
        assert!(authority.verify_token(&issued.token, now - 1).is_err());
        assert!(authority.verify_token(&issued.token, now).is_ok());
        assert!(authority.verify_token(&issued.token, now + 59_999).is_ok());
        assert!(authority.verify_token(&issued.token, now + 60_000).is_err());
        Ok(())
    }

    #[test]
    fn default_scope_is_exact_and_wildcard_is_impossible() -> CoreResult<()> {
        let authority = test_authority(13)?;
        let issued = authority.issue(
            "agent",
            vec!["chat:send:conv_A".to_string()],
            3600,
            1_790_000_000_000,
        )?;
        let verified = authority.verify_token(&issued.token, 1_790_000_000_000)?;
        let principal = LocalApiPrincipal::Capability(verified);
        assert!(principal.allows_scope("chat:send:conv_A"));
        assert!(!principal.allows_scope("chat:send:conv_B"));
        assert!(!principal.allows_scope("chat:read"));
        assert!(!principal.is_owner());
        assert!(LocalApiPrincipal::Owner.allows_scope("chat:read"));
        assert!(LocalApiPrincipal::Owner.is_owner());
        Ok(())
    }
}
