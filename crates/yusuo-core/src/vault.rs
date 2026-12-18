//! 模块职责: 实现语梭量子保险箱 v1 的客户端密码格式：X25519 + ML-KEM-768 混合 KEM 信封、
//! 4 MiB 分块 AES-256-GCM 流式加解密、本地 KEM 密钥库与重封装。
//! 关键依赖: aws-lc-rs (X25519 / ML-KEM-768 / HKDF-SHA256 / AES-256-GCM)、zeroize、
//! yusuo-platform（Windows DPAPI / Android Keystore）。
//! 安全不变量:
//!   1. 服务端只看见密文与不透明信封；DEK、base nonce 与 KEM 私钥永不离开本机（分享时只发送接收方专属信封）。
//!   2. 信封必须先通过双 KEM 共享秘密派生 AES-256-GCM 包装密钥并认证完整信封前缀，才释放 DEK。
//!   3. 每个 4 MiB 分块 AAD 强绑定客户端生成的 vault_id、块序号、末块标志、块长度、总长度与明文摘要；
//!      nonce 由 base nonce 与块序号按唯一映射派生，绝不重复使用。
//!   4. 密文头必须与已认证信封元数据完全一致；认证失败、截断、扩展、重排或换头都失败关闭，且不留下明文输出。
//!   5. KEM 私钥只保存在平台保护文件中：Windows 使用当前用户作用域 DPAPI；Android 使用 Android Keystore
//!      中不可导出的 AES-256-GCM 密钥（每个指纹独立别名，优先 StrongBox/TEE）；其他平台使用 0600 文件作为
//!      明确受限的过渡回退。Android 只接受 Android Keystore 魔数，拒绝明文回退与 DPAPI 文件；TPM 仍未实现。
//!   6. 本模块不实现自研密码算法，错误与日志不回显 DEK、KEM 私钥或共享秘密。
//!
//! 运维关联: 客户端量子保险箱 #1；Stage 9 客户端加密与免口令信封重封装的共享 Rust Core 实现。

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hkdf::{self, HKDF_SHA256};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::{self, SystemRandom};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CoreError, CoreResult};

/// 服务端 `vault_envelope_version` 与之绑定的客户端信封版本名。
pub const VAULT_ENVELOPE_VERSION: &str = "x25519-mlkem768-v1";
/// 每个明文分块的最大字节数（4 MiB）。
pub const VAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// 单个分块追加的 AES-256-GCM 认证标签长度。
pub const VAULT_CHUNK_TAG_BYTES: usize = 16;
/// 密文文件固定的二进制头长度。
pub const VAULT_CIPHERTEXT_HEADER_BYTES: usize = 70;
/// 二进制信封固定长度（约 1.26 KiB）。
pub const VAULT_ENVELOPE_BYTES: usize = 1292;
/// X25519 原始公钥长度。
pub const VAULT_X25519_PUBLIC_KEY_BYTES: usize = 32;
/// FIPS 203 ML-KEM-768 封装公钥长度。
pub const VAULT_MLKEM768_PUBLIC_KEY_BYTES: usize = 1184;
/// ML-KEM-768 解封装私钥长度。
pub const VAULT_MLKEM768_SECRET_KEY_BYTES: usize = 2400;
/// 保险箱本地公钥包格式名。
pub const VAULT_PUBLIC_KEY_FORMAT: &str = "yusuo-vault-kem-public";
/// 保险箱信封 JSON 容器格式名。
pub const VAULT_ENVELOPE_DOCUMENT_FORMAT: &str = "yusuo-vault-envelope";

const VAULT_ENVELOPE_MAGIC: &[u8; 8] = b"YUSUVEN1";
const VAULT_CIPHERTEXT_MAGIC: &[u8; 8] = b"YUSUVLT1";
const VAULT_SECRET_MAGIC: &[u8; 8] = b"YUSUVSK1";
const VAULT_FORMAT_VERSION: u16 = 1;
const VAULT_SUITE_X25519_MLKEM768: u16 = 1;

const KEM_PUBLIC_FINGERPRINT_DOMAIN: &[u8] = b"YUSUO-VAULT-KEM-PUB-V1|";
const KEM_SALT_DOMAIN: &[u8] = b"YUSUO-VAULT-KEM-SALT-V1|";
const WRAP_KEY_INFO_DOMAIN: &[u8] = b"YUSUO-VAULT-WRAP-KEY-V1|";
const CHUNK_AAD_DOMAIN: &[u8] = b"YUSUO-VAULT-CHUNK-AAD-V1|";

const ENV_FP_RANGE: std::ops::Range<usize> = 12..44;
const ENV_VAULT_ID_RANGE: std::ops::Range<usize> = 44..60;
const ENV_EPHEMERAL_RANGE: std::ops::Range<usize> = 60..92;
const ENV_MLKEM_CT_RANGE: std::ops::Range<usize> = 92..1180;
const ENV_WRAP_NONCE_RANGE: std::ops::Range<usize> = 1180..1192;
const ENV_WRAPPED_RANGE: std::ops::Range<usize> = 1192..1292;
const ENV_PREFIX_LEN: usize = 1192;
const WRAP_PLAINTEXT_BYTES: usize = 84;

const HEADER_VERSION_RANGE: std::ops::Range<usize> = 8..10;
const HEADER_CHUNK_SIZE_RANGE: std::ops::Range<usize> = 10..14;
const HEADER_VAULT_ID_RANGE: std::ops::Range<usize> = 14..30;
const HEADER_PLAINTEXT_SIZE_RANGE: std::ops::Range<usize> = 30..38;
const HEADER_PLAINTEXT_SHA_RANGE: std::ops::Range<usize> = 38..70;

const SECRET_X25519_RANGE: std::ops::Range<usize> = 10..42;
const SECRET_MLKEM_RANGE: std::ops::Range<usize> = 42..2442;
const SECRET_BYTES_LEN: usize = 2442;
/// FIPS 203 ML-KEM-768 展开私钥中的内嵌封装公钥（`dk_pke(1152) || ek(1184) || H(ek) || z`）。
const MLKEM768_EMBEDDED_EK_RANGE: std::ops::Range<usize> = 1152..2336;

const KEYSTORE_DPAPI_MAGIC: &[u8] = b"YUSUO-VAULT-KEYSTORE-V1-DPAPI\n";
const KEYSTORE_FILE_MAGIC: &[u8] = b"YUSUO-VAULT-KEYSTORE-V1-FILE\n";
// 仅 Android 运行路径与单元测试需要；主机非测试构建不编译，避免 dead_code 告警。
#[cfg(any(target_os = "android", test))]
const KEYSTORE_ANDROID_MAGIC: &[u8] = b"YUSUO-VAULT-KEYSTORE-V1-ANDROID-KEYSTORE\n";
const KEYRING_FORMAT: &str = "yusuo-vault-keyring";
const KEYRING_VERSION: u8 = 1;
const KEYGEN_LOCK_FILE: &str = ".keygen.lock";
const KEYGEN_LOCK_WAIT: Duration = Duration::from_secs(10);
const KEYGEN_LOCK_STALE: Duration = Duration::from_secs(120);

fn vault_crypto_error(context: &str) -> CoreError {
    // SECURITY: 不暴露底层密码库或密钥材料细节。
    CoreError::Validation(format!("保险箱密码学操作失败：{context}"))
}

fn vault_format_error(context: &str) -> CoreError {
    CoreError::Validation(format!("保险箱格式校验失败：{context}"))
}

fn random_bytes<const N: usize>() -> CoreResult<[u8; N]> {
    let mut bytes = [0_u8; N];
    rand::fill(&mut bytes).map_err(|_| vault_crypto_error("操作系统 CSPRNG 读取失败"))?;
    Ok(bytes)
}

fn fixed_array<const N: usize>(slice: &[u8], context: &str) -> CoreResult<[u8; N]> {
    slice.try_into().map_err(|_| vault_format_error(context))
}

fn decode_canonical_base64(value: &str, context: &str) -> CoreResult<Vec<u8>> {
    let decoded = BASE64_STANDARD
        .decode(value)
        .map_err(|_| vault_format_error(&format!("{context}不是合法标准 Base64")))?;
    if BASE64_STANDARD.encode(&decoded) != value {
        return Err(vault_format_error(&format!(
            "{context}必须使用规范带填充的标准 Base64"
        )));
    }
    Ok(decoded)
}

fn is_all_zero(bytes: &[u8]) -> bool {
    !bytes.iter().any(|byte| *byte != 0)
}

#[cfg(test)]
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// 公钥指纹计算：`SHA-256("YUSUO-VAULT-KEM-PUB-V1|" || X25519_pub || ML-KEM-768_pub)`。
fn compute_kem_public_fingerprint(
    x25519_public: &[u8; VAULT_X25519_PUBLIC_KEY_BYTES],
    mlkem768_public: &[u8; VAULT_MLKEM768_PUBLIC_KEY_BYTES],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(KEM_PUBLIC_FINGERPRINT_DOMAIN);
    hasher.update(x25519_public);
    hasher.update(mlkem768_public);
    let digest = hasher.finalize();
    let mut fingerprint = [0_u8; 32];
    fingerprint.copy_from_slice(&digest);
    fingerprint
}

/// 用户主保险箱 KEM 公钥（X25519 32B + ML-KEM-768 1184B）。
#[derive(Clone, PartialEq, Eq)]
pub struct VaultPublicKey {
    x25519_public: [u8; VAULT_X25519_PUBLIC_KEY_BYTES],
    mlkem768_public: [u8; VAULT_MLKEM768_PUBLIC_KEY_BYTES],
    fingerprint: [u8; 32],
}

impl fmt::Debug for VaultPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultPublicKey")
            .field("fingerprint_sha256", &self.fingerprint_sha256_hex())
            .finish_non_exhaustive()
    }
}

/// 可公开交换的保险箱 KEM 公钥 JSON 包；不包含任何私钥材料。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultPublicKeyBundle {
    /// 固定为 `yusuo-vault-kem-public`。
    pub format: String,
    /// 固定为 1。
    pub version: u8,
    /// 固定为 `X25519+ML-KEM-768`。
    pub algorithm: String,
    /// 32B X25519 公钥的标准 Base64。
    pub x25519_public_key_b64: String,
    /// 1184B ML-KEM-768 封装公钥的标准 Base64。
    pub mlkem768_public_key_b64: String,
    /// 64 位小写十六进制混合公钥指纹。
    pub fingerprint_sha256: String,
}

impl VaultPublicKey {
    /// 从两把原始公钥构造并校验长度、非零性与 ML-KEM 公钥编码。
    pub fn from_raw(x25519_public: &[u8], mlkem768_public: &[u8]) -> CoreResult<Self> {
        let x25519_public: [u8; 32] = fixed_array(x25519_public, "X25519 公钥必须为 32 字节")?;
        let mlkem768_public: [u8; 1184] =
            fixed_array(mlkem768_public, "ML-KEM-768 公钥必须为 1184 字节")?;
        if is_all_zero(&x25519_public) {
            return Err(vault_format_error("X25519 公钥不得为全零"));
        }
        if is_all_zero(&mlkem768_public) {
            return Err(vault_format_error("ML-KEM-768 公钥不得为全零"));
        }
        // 使用 AWS-LC 对 ML-KEM 封装公钥做真实解析/模数校验，而不是只看长度。
        EncapsulationKey::new(&ML_KEM_768, &mlkem768_public)
            .map_err(|_| vault_format_error("ML-KEM-768 公钥编码无效"))?;
        let fingerprint = compute_kem_public_fingerprint(&x25519_public, &mlkem768_public);
        Ok(Self {
            x25519_public,
            mlkem768_public,
            fingerprint,
        })
    }

    /// 返回 64 位小写十六进制混合公钥指纹。
    pub fn fingerprint_sha256_hex(&self) -> String {
        hex::encode(self.fingerprint)
    }

    /// 导出可写入文件或通过 QR/受信渠道交换的公钥 JSON 包。
    pub fn to_bundle(&self) -> VaultPublicKeyBundle {
        VaultPublicKeyBundle {
            format: VAULT_PUBLIC_KEY_FORMAT.to_string(),
            version: 1,
            algorithm: "X25519+ML-KEM-768".to_string(),
            x25519_public_key_b64: BASE64_STANDARD.encode(self.x25519_public),
            mlkem768_public_key_b64: BASE64_STANDARD.encode(self.mlkem768_public),
            fingerprint_sha256: self.fingerprint_sha256_hex(),
        }
    }

    /// 严格解析公钥 JSON 包，并重算指纹防止字段内部不一致。
    pub fn from_bundle(bundle: &VaultPublicKeyBundle) -> CoreResult<Self> {
        if bundle.format != VAULT_PUBLIC_KEY_FORMAT
            || bundle.version != 1
            || bundle.algorithm != "X25519+ML-KEM-768"
        {
            return Err(vault_format_error(
                "不支持的保险箱 KEM 公钥包格式、版本或算法",
            ));
        }
        let x25519 =
            decode_canonical_base64(&bundle.x25519_public_key_b64, "x25519_public_key_b64 ")?;
        let mlkem =
            decode_canonical_base64(&bundle.mlkem768_public_key_b64, "mlkem768_public_key_b64 ")?;
        let public = Self::from_raw(&x25519, &mlkem)?;
        if bundle.fingerprint_sha256 != public.fingerprint_sha256_hex() {
            return Err(vault_format_error(
                "公钥包中的 fingerprint_sha256 与公钥内容不一致",
            ));
        }
        Ok(public)
    }

    /// 从公钥 JSON 文本解析。
    pub fn from_bundle_json(text: &str) -> CoreResult<Self> {
        let bundle: VaultPublicKeyBundle = serde_json::from_str(text)
            .map_err(|_| vault_format_error("保险箱 KEM 公钥 JSON 结构无效"))?;
        Self::from_bundle(&bundle)
    }
}

/// 保险箱主 KEM 密钥对；私钥不实现 `Debug`/`Serialize`，并在释放时擦除。
pub struct VaultKemKeyPair {
    x25519_secret: Zeroizing<[u8; 32]>,
    mlkem768_secret: Zeroizing<Vec<u8>>,
    public: VaultPublicKey,
}

impl VaultKemKeyPair {
    /// 使用操作系统 CSPRNG 生成全新的 X25519 + ML-KEM-768 主密钥对。
    pub fn generate() -> CoreResult<Self> {
        let x25519_secret = Zeroizing::new(random_bytes::<32>()?);
        let decapsulation = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| vault_crypto_error("ML-KEM-768 密钥生成"))?;
        let generated_public = decapsulation
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| vault_crypto_error("ML-KEM-768 公钥派生失败"))?
            .as_ref()
            .to_vec();
        let mlkem768_secret = Zeroizing::new(
            decapsulation
                .key_bytes()
                .map_err(|_| vault_crypto_error("ML-KEM-768 私钥导出失败"))?
                .as_ref()
                .to_vec(),
        );
        let keypair = Self::from_secret_parts(&x25519_secret[..], &mlkem768_secret)?;
        // SECURITY: 确认从 FIPS 203 展开私钥中解析出的内嵌 ek 与 AWS-LC 真实生成的公钥完全一致，
        // 防止原始私钥布局假设错误导致指纹/封装目标错位。
        if keypair.public.mlkem768_public.as_slice() != generated_public.as_slice() {
            return Err(vault_crypto_error(
                "ML-KEM-768 展开私钥内嵌公钥与生成公钥不一致",
            ));
        }
        Ok(keypair)
    }

    /// 从原始 X25519 私钥与 ML-KEM-768 解封装私钥重建并校验公钥；仅供密钥库与互操作测试使用。
    pub(crate) fn from_secret_parts(
        x25519_secret: &[u8],
        mlkem768_secret: &[u8],
    ) -> CoreResult<Self> {
        if x25519_secret.len() != 32 || mlkem768_secret.len() != VAULT_MLKEM768_SECRET_KEY_BYTES {
            return Err(vault_format_error("保险箱 KEM 私钥长度无效"));
        }
        let x25519_private = PrivateKey::from_private_key(&X25519, x25519_secret)
            .map_err(|_| vault_format_error("X25519 私钥编码无效"))?;
        let x25519_public = x25519_private
            .compute_public_key()
            .map_err(|_| vault_crypto_error("X25519 公钥派生失败"))?;
        let x25519_public_bytes: [u8; 32] =
            fixed_array(x25519_public.as_ref(), "X25519 派生公钥长度无效")?;
        DecapsulationKey::new(&ML_KEM_768, mlkem768_secret)
            .map_err(|_| vault_format_error("ML-KEM-768 私钥编码无效"))?;
        // WHY: `DecapsulationKey::new` 接收 FIPS 203 展开私钥（2400B）时，aws-lc-rs 不提供
        // `encapsulation_key()` 派生；展开私钥按标准布局内嵌 ek（[1152..2336]），直接取出后仍由
        // `VaultPublicKey::from_raw` 调用 AWS-LC 做真实公钥解析校验。生成路径另行断言其等于真实公钥。
        let mlkem_public = mlkem768_secret[MLKEM768_EMBEDDED_EK_RANGE].to_vec();
        let public = VaultPublicKey::from_raw(&x25519_public_bytes, &mlkem_public)?;
        Ok(Self {
            x25519_secret: Zeroizing::new(fixed_array(x25519_secret, "X25519 私钥长度无效")?),
            mlkem768_secret: Zeroizing::new(mlkem768_secret.to_vec()),
            public,
        })
    }

    /// 返回可公开分发的混合公钥。
    pub fn public_key(&self) -> &VaultPublicKey {
        &self.public
    }

    /// 序列化内部私钥载荷（仅密钥库使用；调用方必须立即以受保护形式落盘并擦除内存）。
    pub(crate) fn serialize_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(SECRET_BYTES_LEN));
        bytes.extend_from_slice(VAULT_SECRET_MAGIC);
        bytes.extend_from_slice(&VAULT_FORMAT_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.x25519_secret[..]);
        bytes.extend_from_slice(&self.mlkem768_secret);
        bytes
    }

    /// 从内部私钥载荷重建；格式或长度不符即拒绝。
    pub(crate) fn from_secret_bytes(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() != SECRET_BYTES_LEN
            || &bytes[..8] != VAULT_SECRET_MAGIC
            || bytes[8..10] != VAULT_FORMAT_VERSION.to_be_bytes()
        {
            return Err(vault_format_error("保险箱私钥载荷魔数、版本或长度无效"));
        }
        Self::from_secret_parts(&bytes[SECRET_X25519_RANGE], &bytes[SECRET_MLKEM_RANGE])
    }

    /// 解封只面向本公钥的保险箱信封，返回 DEK 与已认证文件元数据。
    ///
    /// 注意：返回的 `VaultFileKey` 不实现 `Debug` 与 `Serialize`，调用方不得记录或持久化明文 DEK。
    pub fn unwrap_file_key(
        &self,
        envelope: &VaultEnvelope,
    ) -> CoreResult<(VaultFileKey, VaultFileMetadata)> {
        unwrap_envelope_with_key(self, envelope)
    }

    /// 解封用于 E2EE 单聊消息密钥或群组 SenderKey 的 256-bit 混合 KEM 信封，并严格核验上下文绑定。
    pub(crate) fn unwrap_raw_secret_key(
        &self,
        envelope: &VaultEnvelope,
        expected_context_id: Uuid,
        expected_context_hash: &[u8; 32],
    ) -> CoreResult<Zeroizing<[u8; 32]>> {
        let (file_key, metadata) = unwrap_envelope_with_key(self, envelope)?;
        if metadata.vault_id() != expected_context_id
            || metadata.plaintext_sha256() != expected_context_hash
        {
            return Err(vault_crypto_error(
                "E2EE 密钥信封上下文绑定校验失败（疑似跨会话或跨纪元重放）",
            ));
        }
        Ok(Zeroizing::new(*file_key.dek))
    }
}

/// 使用接收方混合 KEM 公钥（`X25519 + ML-KEM-768`）封装 256-bit E2EE 密钥并绑定上下文哈希。
pub(crate) fn wrap_raw_secret_key(
    recipient: &VaultPublicKey,
    context_id: Uuid,
    context_hash: [u8; 32],
    secret_key: &[u8; 32],
) -> CoreResult<VaultEnvelope> {
    let file_key = VaultFileKey {
        dek: Zeroizing::new(*secret_key),
        base_nonce: random_bytes::<12>()?,
    };
    let metadata = VaultFileMetadata {
        vault_id: *context_id.as_bytes(),
        plaintext_size: 32,
        plaintext_sha256: context_hash,
    };
    wrap_file_key(recipient, &metadata, &file_key)
}

/// 可解密文件的 256-bit DEK 与 96-bit base nonce；释放时擦除 DEK。
pub struct VaultFileKey {
    dek: Zeroizing<[u8; 32]>,
    base_nonce: [u8; 12],
}

impl fmt::Debug for VaultFileKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultFileKey")
            .field("dek", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl VaultFileKey {
    fn generate() -> CoreResult<Self> {
        Ok(Self {
            dek: Zeroizing::new(random_bytes::<32>()?),
            base_nonce: random_bytes::<12>()?,
        })
    }
}

/// 已由信封 AEAD 认证的保险箱文件元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultFileMetadata {
    vault_id: [u8; 16],
    plaintext_size: u64,
    plaintext_sha256: [u8; 32],
}

impl VaultFileMetadata {
    /// 返回客户端生成的 UUIDv7 vault_id（与服务器 file_id 无关，供分块 AAD 绑定）。
    pub fn vault_id(&self) -> Uuid {
        Uuid::from_bytes(self.vault_id)
    }

    /// 返回原始明文字节数。
    pub fn plaintext_size(&self) -> u64 {
        self.plaintext_size
    }

    /// 返回原始明文 SHA-256。
    pub fn plaintext_sha256(&self) -> &[u8; 32] {
        &self.plaintext_sha256
    }

    /// 返回 64 位小写十六进制明文 SHA-256。
    pub fn plaintext_sha256_hex(&self) -> String {
        hex::encode(self.plaintext_sha256)
    }
}

/// 二进制 X25519 + ML-KEM-768 信封。
///
/// 布局（全部整数大端，长度固定 1292B）：
/// `magic(8) | version u16 | suite u16 | recipient_fp(32) | vault_id(16) | ephemeral_x25519_pub(32) |
///  mlkem768_ct(1088) | wrap_nonce(12) | AES-256-GCM(DEK||base_nonce||plaintext_size||plaintext_sha256)(100)`。
#[derive(Clone, PartialEq, Eq)]
pub struct VaultEnvelope {
    raw: [u8; VAULT_ENVELOPE_BYTES],
}

impl fmt::Debug for VaultEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultEnvelope")
            .field("version", &VAULT_ENVELOPE_VERSION)
            .field("vault_id", &self.vault_id().to_string())
            .field(
                "recipient_fingerprint_sha256",
                &self.recipient_fingerprint_sha256(),
            )
            .finish_non_exhaustive()
    }
}

impl VaultEnvelope {
    /// 严格解析固定长度信封；任何长度、魔数、版本、套件或关键字段非法都拒绝。
    pub fn from_bytes(bytes: &[u8]) -> CoreResult<Self> {
        let raw: [u8; VAULT_ENVELOPE_BYTES] = bytes.try_into().map_err(|_| {
            vault_format_error(&format!("信封必须恰为 {VAULT_ENVELOPE_BYTES} 字节"))
        })?;
        if &raw[..8] != VAULT_ENVELOPE_MAGIC {
            return Err(vault_format_error("信封魔数不匹配"));
        }
        if raw[8..10] != VAULT_FORMAT_VERSION.to_be_bytes()
            || raw[10..12] != VAULT_SUITE_X25519_MLKEM768.to_be_bytes()
        {
            return Err(vault_format_error("信封版本或密码套件不受支持"));
        }
        for (range, label) in [
            (ENV_FP_RANGE.clone(), "接收方公钥指纹"),
            (ENV_VAULT_ID_RANGE.clone(), "vault_id"),
            (ENV_EPHEMERAL_RANGE.clone(), "临时 X25519 公钥"),
            (ENV_MLKEM_CT_RANGE.clone(), "ML-KEM-768 密文"),
        ] {
            if is_all_zero(&raw[range]) {
                return Err(vault_format_error(&format!("{label}不得为全零")));
            }
        }
        Ok(Self { raw })
    }

    /// 返回信封原始字节，供服务端 API 的规范 Base64 编码使用。
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// 返回接收方混合 KEM 公钥的 64 位小写十六进制指纹。
    pub fn recipient_fingerprint_sha256(&self) -> String {
        hex::encode(&self.raw[ENV_FP_RANGE])
    }

    /// 返回信封绑定的客户端 vault UUID。
    pub fn vault_id(&self) -> Uuid {
        Uuid::from_bytes(self.vault_id_bytes())
    }

    /// 以标准带填充 Base64 编码，可直接提交到 `vault_envelope_b64` 字段。
    pub fn to_base64(&self) -> String {
        BASE64_STANDARD.encode(self.raw)
    }
}

/// 可写入本地文件的信封 JSON 容器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelopeDocument {
    /// 固定为 `yusuo-vault-envelope`。
    pub format: String,
    /// 固定为 1。
    pub version: u8,
    /// 固定为 `x25519-mlkem768-v1`。
    pub envelope_version: String,
    /// 1292B 信封的标准 Base64。
    pub envelope_b64: String,
}

impl VaultEnvelopeDocument {
    /// 从已解析信封构造可保存或传递的 JSON 文档。
    pub fn from_envelope(envelope: &VaultEnvelope) -> Self {
        Self {
            format: VAULT_ENVELOPE_DOCUMENT_FORMAT.to_string(),
            version: 1,
            envelope_version: VAULT_ENVELOPE_VERSION.to_string(),
            envelope_b64: envelope.to_base64(),
        }
    }

    /// 校验严格容器字段并解析对应信封。
    pub fn parse(&self) -> CoreResult<VaultEnvelope> {
        if self.format != VAULT_ENVELOPE_DOCUMENT_FORMAT
            || self.version != 1
            || self.envelope_version != VAULT_ENVELOPE_VERSION
        {
            return Err(vault_format_error(
                "信封文档 format、version 或 envelope_version 不受支持",
            ));
        }
        let raw = decode_canonical_base64(&self.envelope_b64, "envelope_b64 ")?;
        VaultEnvelope::from_bytes(&raw)
    }
}

/// 解析 CLI 接收的信封输入：支持本地 JSON 文档、服务端 `{envelope_b64,...}` 响应、原始二进制与裸 Base64。
pub fn parse_envelope_container(data: &[u8]) -> CoreResult<VaultEnvelope> {
    let trimmed = data
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map_or(&[][..], |start| &data[start..]);
    if trimmed.first() == Some(&b'{') {
        let value: Value = serde_json::from_slice(trimmed)
            .map_err(|_| vault_format_error("信封 JSON 容器解析失败"))?;
        if let Some(format) = value.get("format").and_then(Value::as_str) {
            if format != VAULT_ENVELOPE_DOCUMENT_FORMAT {
                return Err(vault_format_error("信封容器 format 不受支持"));
            }
        }
        if let Some(version) = value.get("version").and_then(Value::as_u64) {
            if version != 1 {
                return Err(vault_format_error("信封容器 version 不受支持"));
            }
        }
        if let Some(version) = value.get("envelope_version").and_then(Value::as_str) {
            if version != VAULT_ENVELOPE_VERSION {
                return Err(vault_format_error("信封版本不受支持"));
            }
        }
        let encoded = value
            .get("envelope_b64")
            .and_then(Value::as_str)
            .ok_or_else(|| vault_format_error("信封 JSON 缺少 envelope_b64"))?;
        let raw = decode_canonical_base64(encoded, "envelope_b64 ")?;
        return VaultEnvelope::from_bytes(&raw);
    }
    if trimmed.starts_with(VAULT_ENVELOPE_MAGIC) {
        return VaultEnvelope::from_bytes(trimmed);
    }
    let text = std::str::from_utf8(trimmed)
        .map_err(|_| vault_format_error("信封输入既非有效 JSON/二进制信封，也非 UTF-8 Base64"))?;
    let raw = decode_canonical_base64(text.trim(), "信封 Base64 ")?;
    VaultEnvelope::from_bytes(&raw)
}

fn wrap_key_derivation(
    recipient_fingerprint: &[u8],
    vault_id: &[u8],
    prefix: &[u8],
    x25519_shared: &[u8],
    mlkem_shared: &[u8],
) -> CoreResult<LessSafeKey> {
    let mut combined = Zeroizing::new(Vec::with_capacity(x25519_shared.len() + mlkem_shared.len()));
    combined.extend_from_slice(x25519_shared);
    combined.extend_from_slice(mlkem_shared);
    let mut salt =
        Vec::with_capacity(KEM_SALT_DOMAIN.len() + recipient_fingerprint.len() + vault_id.len());
    salt.extend_from_slice(KEM_SALT_DOMAIN);
    salt.extend_from_slice(recipient_fingerprint);
    salt.extend_from_slice(vault_id);
    let mut info = Vec::with_capacity(WRAP_KEY_INFO_DOMAIN.len() + prefix.len());
    info.extend_from_slice(WRAP_KEY_INFO_DOMAIN);
    info.extend_from_slice(prefix);
    let prk = hkdf::Salt::new(HKDF_SHA256, &salt).extract(&combined[..]);
    let info_parts = [&info[..]];
    let okm = prk
        .expand(&info_parts, &AES_256_GCM)
        .map_err(|_| vault_crypto_error("HKDF-SHA256 信封包装密钥派生失败"))?;
    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

fn chunk_cipher(dek: &[u8; 32]) -> CoreResult<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, dek)
        .map_err(|_| vault_crypto_error("AES-256-GCM 分块密钥初始化失败"))?;
    Ok(LessSafeKey::new(unbound))
}

/// 使用接收方混合公钥将 DEK 等机密元数据封装为 v1 信封。
pub fn wrap_file_key(
    recipient: &VaultPublicKey,
    metadata: &VaultFileMetadata,
    file_key: &VaultFileKey,
) -> CoreResult<VaultEnvelope> {
    let ephemeral = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
        .map_err(|_| vault_crypto_error("临时 X25519 私钥生成失败"))?;
    let ephemeral_public = ephemeral
        .compute_public_key()
        .map_err(|_| vault_crypto_error("临时 X25519 公钥计算失败"))?;
    let ephemeral_public_bytes: [u8; 32] =
        fixed_array(ephemeral_public.as_ref(), "临时 X25519 公钥长度无效")?;
    if is_all_zero(&ephemeral_public_bytes) {
        return Err(vault_crypto_error("临时 X25519 公钥异常"));
    }
    let peer = UnparsedPublicKey::new(&X25519, recipient.x25519_public.as_slice());
    let x25519_shared = agreement::agree_ephemeral(
        ephemeral,
        peer,
        vault_crypto_error("X25519 临时密钥协商失败"),
        |material| {
            let shared: [u8; 32] = fixed_array(material, "X25519 共享秘密长度异常")?;
            Ok(Zeroizing::new(shared))
        },
    )?;
    let encapsulation_key = EncapsulationKey::new(&ML_KEM_768, &recipient.mlkem768_public)
        .map_err(|_| vault_format_error("ML-KEM-768 公钥编码无效"))?;
    let (mlkem_ciphertext, mlkem_shared) = encapsulation_key
        .encapsulate()
        .map_err(|_| vault_crypto_error("ML-KEM-768 封装失败"))?;
    let mlkem_ciphertext_bytes: [u8; 1088] =
        fixed_array(mlkem_ciphertext.as_ref(), "ML-KEM-768 密文长度无效")?;
    let mlkem_shared = Zeroizing::new(fixed_array::<32>(
        mlkem_shared.as_ref(),
        "ML-KEM-768 共享秘密长度无效",
    )?);
    let wrap_nonce = random_bytes::<12>()?;

    let mut prefix = Vec::with_capacity(ENV_PREFIX_LEN);
    prefix.extend_from_slice(VAULT_ENVELOPE_MAGIC);
    prefix.extend_from_slice(&VAULT_FORMAT_VERSION.to_be_bytes());
    prefix.extend_from_slice(&VAULT_SUITE_X25519_MLKEM768.to_be_bytes());
    prefix.extend_from_slice(&recipient.fingerprint);
    prefix.extend_from_slice(&metadata.vault_id);
    prefix.extend_from_slice(&ephemeral_public_bytes);
    prefix.extend_from_slice(&mlkem_ciphertext_bytes);
    prefix.extend_from_slice(&wrap_nonce);
    debug_assert_eq!(prefix.len(), ENV_PREFIX_LEN);

    let wrapping_key = wrap_key_derivation(
        &recipient.fingerprint,
        &metadata.vault_id,
        &prefix,
        &x25519_shared[..],
        &mlkem_shared[..],
    )?;
    let mut wrapped_payload = Zeroizing::new(Vec::with_capacity(
        WRAP_PLAINTEXT_BYTES + VAULT_CHUNK_TAG_BYTES,
    ));
    wrapped_payload.extend_from_slice(&file_key.dek[..]);
    wrapped_payload.extend_from_slice(&file_key.base_nonce);
    wrapped_payload.extend_from_slice(&metadata.plaintext_size.to_be_bytes());
    wrapped_payload.extend_from_slice(&metadata.plaintext_sha256);
    wrapping_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(wrap_nonce),
            Aad::from(prefix.as_slice()),
            &mut *wrapped_payload,
        )
        .map_err(|_| vault_crypto_error("信封 AES-256-GCM 封装失败"))?;
    if wrapped_payload.len() != WRAP_PLAINTEXT_BYTES + VAULT_CHUNK_TAG_BYTES {
        return Err(vault_crypto_error("信封包装密文长度异常"));
    }
    prefix.extend_from_slice(&wrapped_payload);
    let raw: [u8; VAULT_ENVELOPE_BYTES] = fixed_array(&prefix, "信封构造长度异常")?;
    VaultEnvelope::from_bytes(&raw)
}

fn unwrap_envelope_with_key(
    keypair: &VaultKemKeyPair,
    envelope: &VaultEnvelope,
) -> CoreResult<(VaultFileKey, VaultFileMetadata)> {
    let raw = &envelope.raw;
    if raw[ENV_FP_RANGE] != keypair.public.fingerprint {
        return Err(vault_format_error(
            "信封接收方指纹与本机保险箱 KEM 公钥不匹配，拒绝解封",
        ));
    }
    let prefix = &raw[..ENV_PREFIX_LEN];
    let x25519_private = PrivateKey::from_private_key(&X25519, &keypair.x25519_secret[..])
        .map_err(|_| vault_crypto_error("本机 X25519 私钥加载失败"))?;
    let ephemeral_public = &raw[ENV_EPHEMERAL_RANGE];
    let x25519_shared = agreement::agree(
        &x25519_private,
        UnparsedPublicKey::new(&X25519, ephemeral_public),
        vault_crypto_error("X25519 信封密钥协商失败"),
        |material| {
            let shared: [u8; 32] = fixed_array(material, "X25519 共享秘密长度异常")?;
            Ok(Zeroizing::new(shared))
        },
    )?;
    let decapsulation = DecapsulationKey::new(&ML_KEM_768, &keypair.mlkem768_secret[..])
        .map_err(|_| vault_crypto_error("本机 ML-KEM-768 私钥加载失败"))?;
    let mlkem_ciphertext = Ciphertext::from(&raw[ENV_MLKEM_CT_RANGE]);
    let mlkem_shared = decapsulation
        .decapsulate(mlkem_ciphertext)
        .map_err(|_| vault_crypto_error("ML-KEM-768 解封装失败"))?;
    let mlkem_shared = Zeroizing::new(fixed_array::<32>(
        mlkem_shared.as_ref(),
        "ML-KEM-768 共享秘密长度无效",
    )?);
    let wrapping_key = wrap_key_derivation(
        &raw[ENV_FP_RANGE],
        &raw[ENV_VAULT_ID_RANGE],
        prefix,
        &x25519_shared[..],
        &mlkem_shared[..],
    )?;
    let wrap_nonce: [u8; 12] = fixed_array(&raw[ENV_WRAP_NONCE_RANGE], "信封 nonce 长度无效")?;
    let mut payload = Zeroizing::new(raw[ENV_WRAPPED_RANGE].to_vec());
    let plaintext = wrapping_key
        .open_in_place(
            Nonce::assume_unique_for_key(wrap_nonce),
            Aad::from(prefix),
            &mut payload[..],
        )
        .map_err(|_| vault_format_error("信封认证失败：接收方、内容或信封字段被篡改/不匹配"))?;
    if plaintext.len() != WRAP_PLAINTEXT_BYTES {
        return Err(vault_format_error("信封认证后的机密载荷长度异常"));
    }
    let mut dek = Zeroizing::new([0_u8; 32]);
    dek.copy_from_slice(&plaintext[..32]);
    let mut base_nonce = [0_u8; 12];
    base_nonce.copy_from_slice(&plaintext[32..44]);
    let plaintext_size = u64::from_be_bytes(fixed_array(&plaintext[44..52], "明文长度字段无效")?);
    let plaintext_sha256: [u8; 32] = fixed_array(&plaintext[52..84], "明文摘要字段无效")?;
    payload.zeroize();
    let metadata = VaultFileMetadata {
        vault_id: fixed_array(&raw[ENV_VAULT_ID_RANGE], "vault_id 长度无效")?,
        plaintext_size,
        plaintext_sha256,
    };
    Ok((VaultFileKey { dek, base_nonce }, metadata))
}

impl VaultEnvelope {
    /// 返回信封绑定的 vault UUID；解析时已校验长度。
    fn vault_id_bytes(&self) -> [u8; 16] {
        let mut vault_id = [0_u8; 16];
        vault_id.copy_from_slice(&self.raw[ENV_VAULT_ID_RANGE]);
        vault_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CiphertextHeader {
    vault_id: [u8; 16],
    plaintext_size: u64,
    plaintext_sha256: [u8; 32],
}

impl CiphertextHeader {
    fn from_metadata(metadata: &VaultFileMetadata) -> Self {
        Self {
            vault_id: metadata.vault_id,
            plaintext_size: metadata.plaintext_size,
            plaintext_sha256: metadata.plaintext_sha256,
        }
    }

    fn encode(&self) -> [u8; VAULT_CIPHERTEXT_HEADER_BYTES] {
        let mut header = [0_u8; VAULT_CIPHERTEXT_HEADER_BYTES];
        header[..8].copy_from_slice(VAULT_CIPHERTEXT_MAGIC);
        header[HEADER_VERSION_RANGE].copy_from_slice(&VAULT_FORMAT_VERSION.to_be_bytes());
        let chunk_size = u32::try_from(VAULT_CHUNK_SIZE).unwrap_or(u32::MAX);
        header[HEADER_CHUNK_SIZE_RANGE].copy_from_slice(&chunk_size.to_be_bytes());
        header[HEADER_VAULT_ID_RANGE].copy_from_slice(&self.vault_id);
        header[HEADER_PLAINTEXT_SIZE_RANGE].copy_from_slice(&self.plaintext_size.to_be_bytes());
        header[HEADER_PLAINTEXT_SHA_RANGE].copy_from_slice(&self.plaintext_sha256);
        header
    }

    fn decode(bytes: &[u8]) -> CoreResult<Self> {
        let header: [u8; VAULT_CIPHERTEXT_HEADER_BYTES] = bytes
            .try_into()
            .map_err(|_| vault_format_error("密文头长度无效"))?;
        if &header[..8] != VAULT_CIPHERTEXT_MAGIC {
            return Err(vault_format_error("密文文件魔数不匹配"));
        }
        if header[HEADER_VERSION_RANGE] != VAULT_FORMAT_VERSION.to_be_bytes() {
            return Err(vault_format_error("密文文件版本不受支持"));
        }
        if header[HEADER_CHUNK_SIZE_RANGE]
            != u32::try_from(VAULT_CHUNK_SIZE)
                .unwrap_or(u32::MAX)
                .to_be_bytes()
        {
            return Err(vault_format_error("密文分块大小不受支持"));
        }
        let vault_id = fixed_array(&header[HEADER_VAULT_ID_RANGE], "密文头 vault_id 长度无效")?;
        if is_all_zero(&vault_id) {
            return Err(vault_format_error("密文头 vault_id 不得为全零"));
        }
        Ok(Self {
            vault_id,
            plaintext_size: u64::from_be_bytes(fixed_array(
                &header[HEADER_PLAINTEXT_SIZE_RANGE],
                "密文头明文长度字段无效",
            )?),
            plaintext_sha256: fixed_array(
                &header[HEADER_PLAINTEXT_SHA_RANGE],
                "密文头明文摘要字段无效",
            )?,
        })
    }

    fn ensure_matches(&self, metadata: &VaultFileMetadata) -> CoreResult<()> {
        if self.vault_id != metadata.vault_id
            || self.plaintext_size != metadata.plaintext_size
            || self.plaintext_sha256 != metadata.plaintext_sha256
        {
            return Err(vault_format_error(
                "密文头与已认证信封元数据不一致，拒绝解密",
            ));
        }
        Ok(())
    }
}

fn chunk_count(plaintext_size: u64) -> CoreResult<u64> {
    let chunk_size =
        u64::try_from(VAULT_CHUNK_SIZE).map_err(|_| vault_crypto_error("分块大小超出平台范围"))?;
    Ok(plaintext_size.div_ceil(chunk_size))
}

fn expected_ciphertext_size(plaintext_size: u64) -> CoreResult<u64> {
    let chunks = chunk_count(plaintext_size)?;
    let tag_total = chunks
        .checked_mul(u64::try_from(VAULT_CHUNK_TAG_BYTES).unwrap_or(16))
        .ok_or_else(|| vault_format_error("密文长度溢出"))?;
    u64::try_from(VAULT_CIPHERTEXT_HEADER_BYTES)
        .ok()
        .and_then(|header| header.checked_add(plaintext_size))
        .and_then(|partial| partial.checked_add(tag_total))
        .ok_or_else(|| vault_format_error("密文长度溢出"))
}

fn chunk_nonce(base_nonce: &[u8; 12], chunk_index: u64) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let counter = chunk_index.to_be_bytes();
    for (position, byte) in counter.iter().enumerate() {
        nonce[4 + position] ^= *byte;
    }
    nonce
}

fn chunk_aad(
    metadata: &VaultFileMetadata,
    chunk_index: u64,
    is_final: bool,
    plaintext_len: usize,
) -> CoreResult<Vec<u8>> {
    let plaintext_len =
        u32::try_from(plaintext_len).map_err(|_| vault_format_error("分块长度超出 v1 格式上限"))?;
    let mut aad = Vec::with_capacity(CHUNK_AAD_DOMAIN.len() + 16 + 8 + 1 + 4 + 8 + 32);
    aad.extend_from_slice(CHUNK_AAD_DOMAIN);
    aad.extend_from_slice(&metadata.vault_id);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(u8::from(is_final));
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    aad.extend_from_slice(&metadata.plaintext_size.to_be_bytes());
    aad.extend_from_slice(&metadata.plaintext_sha256);
    Ok(aad)
}

fn digest_to_array(digest: sha2::digest::Output<Sha256>) -> [u8; 32] {
    let mut array = [0_u8; 32];
    array.copy_from_slice(&digest);
    array
}

fn compute_file_plaintext_metadata(path: &Path) -> CoreResult<(u64, [u8; 32])> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(u64::try_from(read).unwrap_or(u64::MAX))
            .ok_or_else(|| vault_format_error("明文文件长度溢出"))?;
        hasher.update(&buffer[..read]);
    }
    Ok((total, digest_to_array(hasher.finalize())))
}

/// 加密结果报告（仅含公开元数据，绝不含 DEK / 私钥）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultEncryptionReport {
    /// 信封版本名。
    pub envelope_version: String,
    /// 客户端 vault UUID。
    pub vault_id: String,
    /// 加密目标（当前用户）混合 KEM 公钥指纹。
    pub recipient_fingerprint_sha256: String,
    /// 原始明文字节数。
    pub plaintext_size: u64,
    /// 输出密文字节数（含固定头与每块 16B 标签）。
    pub ciphertext_size: u64,
    /// 原始明文 SHA-256。
    pub plaintext_sha256: String,
    /// 输出密文 SHA-256（用于服务端上传预占声明）。
    pub ciphertext_sha256: String,
    /// 分块大小（4 MiB）。
    pub chunk_size_bytes: u32,
    /// 分块数量（空文件为 0）。
    pub chunk_count: u64,
}

/// 解密结果报告；仅在完整认证、长度与摘要校验全部通过后才返回。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDecryptionReport {
    /// 信封版本名。
    pub envelope_version: String,
    /// 客户端 vault UUID。
    pub vault_id: String,
    /// 信封目标混合 KEM 公钥指纹。
    pub recipient_fingerprint_sha256: String,
    /// 还原的明文字节数。
    pub plaintext_size: u64,
    /// 输入密文字节数。
    pub ciphertext_size: u64,
    /// 还原的明文 SHA-256。
    pub plaintext_sha256: String,
    /// 分块大小（4 MiB）。
    pub chunk_size_bytes: u32,
    /// 分块数量（空文件为 0）。
    pub chunk_count: u64,
    /// 表示全部块 AEAD、精确长度与摘要均已验证通过。
    pub integrity_verified: bool,
}

/// 加密文件后返回的信封与公开报告。
#[derive(Debug, Clone)]
pub struct VaultEncryptionOutcome {
    /// 封装给当前用户 KEM 公钥的 v1 信封。
    pub envelope: VaultEnvelope,
    /// 公开统计信息。
    pub report: VaultEncryptionReport,
}

/// 重封装结果：只更换信封接收方，不重新加密/复制密文。
#[derive(Debug, Clone)]
pub struct VaultRewrapOutcome {
    /// 封装给接收方 KEM 公钥的新信封。
    pub envelope: VaultEnvelope,
    /// 从原信封解封并重新认证的文件元数据。
    pub metadata: VaultFileMetadata,
}

struct PartialOutput {
    temp_path: PathBuf,
    final_path: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl PartialOutput {
    fn create(final_path: &Path) -> CoreResult<Self> {
        if final_path.exists() {
            return Err(CoreError::Validation(format!(
                "输出路径已存在，拒绝覆盖：{}",
                final_path.display()
            )));
        }
        let parent = final_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let temp_path = parent.join(format!(".yusuo-vault-{}.partial", Uuid::now_v7()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&temp_path)?;
        Ok(Self {
            temp_path,
            final_path: final_path.to_path_buf(),
            file: Some(file),
            committed: false,
        })
    }

    fn take_file(&mut self) -> CoreResult<File> {
        self.file
            .take()
            .ok_or_else(|| vault_crypto_error("临时输出文件句柄不可用"))
    }

    fn commit(mut self) -> CoreResult<()> {
        if self.file.is_some() {
            return Err(vault_crypto_error("临时输出文件尚未关闭"));
        }
        #[cfg(target_os = "android")]
        {
            // WHY: Android SELinux 禁止 linkat/hard_link（EACCES os error 13）；同目录先检后原子 rename。
            if self.final_path.exists() {
                return Err(CoreError::Validation(format!(
                    "输出路径在写入期间被其他进程创建，拒绝覆盖：{}",
                    self.final_path.display()
                )));
            }
            fs::rename(&self.temp_path, &self.final_path)?;
            self.committed = true;
            return Ok(());
        }
        #[cfg(not(target_os = "android"))]
        {
            // SECURITY: `rename` 在 Windows/Unix 上都会覆盖竞争出现的目标文件，不满足“拒绝覆盖”。
            // 同目录硬链接是原子且绝不替换已存在目标；成功后再移除临时名，保留 no-clobber 语义。
            match fs::hard_link(&self.temp_path, &self.final_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(CoreError::Validation(format!(
                        "输出路径在写入期间被其他进程创建，拒绝覆盖：{}",
                        self.final_path.display()
                    )));
                }
                Err(error) => return Err(error.into()),
            }
        }
        self.committed = true;
        // 目标已原子出现；临时名清理失败不应误报为“未生成输出”，但 guard 不再删除目标。
        let _ = fs::remove_file(&self.temp_path);
        Ok(())
    }
}

impl Drop for PartialOutput {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// 加密文件：先生成由本机主 KEM 公钥解封的 v1 信封，再以 4 MiB 分块 AES-256-GCM 流式写出密文。
///
/// 输入文件以两遍只读方式处理（第一遍算长度/摘要，第二遍加密并复核算术与摘要），
/// 因此内存占用与文件大小无关；输出通过同目录临时文件原子提交，失败或任一认证问题不会留下产物。
pub fn encrypt_file(
    input: &Path,
    output: &Path,
    recipient: &VaultPublicKey,
) -> CoreResult<VaultEncryptionOutcome> {
    if input == output {
        return Err(CoreError::Validation(
            "输入文件与输出文件不能是同一路径".to_string(),
        ));
    }
    if output.exists() {
        return Err(CoreError::Validation(format!(
            "输出路径已存在，拒绝覆盖：{}",
            output.display()
        )));
    }
    let (plaintext_size, plaintext_sha256) = compute_file_plaintext_metadata(input)?;
    let metadata = VaultFileMetadata {
        vault_id: *Uuid::now_v7().as_bytes(),
        plaintext_size,
        plaintext_sha256,
    };
    let file_key = VaultFileKey::generate()?;
    let envelope = wrap_file_key(recipient, &metadata, &file_key)?;
    let header = CiphertextHeader::from_metadata(&metadata).encode();
    let expected_size = expected_ciphertext_size(plaintext_size)?;
    let chunks = chunk_count(plaintext_size)?;

    let mut partial = PartialOutput::create(output)?;
    // WHY: 直接写文件而不经 BufWriter，避免解密/校验失败时缓冲区内残留未擦除的明文块。
    let mut writer = partial.take_file()?;
    writer.write_all(&header)?;
    let mut ciphertext_hasher = Sha256::new();
    ciphertext_hasher.update(header);
    let mut plaintext_hasher = Sha256::new();
    let mut input_file = File::open(input)?;
    let mut remaining = plaintext_size;
    let mut index = 0_u64;
    let chunk_size_u64 =
        u64::try_from(VAULT_CHUNK_SIZE).map_err(|_| vault_crypto_error("分块大小超出平台范围"))?;
    let chunk_cipher = chunk_cipher(&file_key.dek)?;
    while remaining > 0 {
        let plaintext_len = usize::try_from(remaining.min(chunk_size_u64))
            .map_err(|_| vault_crypto_error("分块长度超出平台范围"))?;
        let mut chunk = Zeroizing::new(vec![0_u8; plaintext_len]);
        input_file.read_exact(&mut chunk[..])?;
        plaintext_hasher.update(&chunk[..]);
        let is_final = remaining <= chunk_size_u64;
        let aad = chunk_aad(&metadata, index, is_final, plaintext_len)?;
        chunk_cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(chunk_nonce(&file_key.base_nonce, index)),
                Aad::from(aad.as_slice()),
                &mut *chunk,
            )
            .map_err(|_| vault_crypto_error("AES-256-GCM 分块加密失败"))?;
        writer.write_all(&chunk)?;
        ciphertext_hasher.update(&chunk);
        remaining -=
            u64::try_from(plaintext_len).map_err(|_| vault_crypto_error("分块长度转换失败"))?;
        index = index
            .checked_add(1)
            .ok_or_else(|| vault_format_error("分块数量溢出"))?;
    }
    let mut trailing = [0_u8; 1];
    if input_file.read(&mut trailing)? != 0 {
        return Err(vault_format_error(
            "输入文件在加密期间发生变化（长度增长），已中止且未生成输出",
        ));
    }
    if digest_to_array(plaintext_hasher.finalize()) != metadata.plaintext_sha256 {
        return Err(vault_format_error(
            "输入文件在加密期间发生变化（摘要不一致），已中止且未生成输出",
        ));
    }
    if index != chunks {
        return Err(vault_crypto_error("加密分块计数与明文长度不一致"));
    }
    writer.flush()?;
    drop(writer);
    let ciphertext_size = u64::try_from(VAULT_CIPHERTEXT_HEADER_BYTES)
        .ok()
        .and_then(|header| header.checked_add(plaintext_size))
        .and_then(|partial| {
            partial.checked_add(
                chunks.checked_mul(u64::try_from(VAULT_CHUNK_TAG_BYTES).unwrap_or(16))?,
            )
        })
        .ok_or_else(|| vault_format_error("密文长度溢出"))?;
    if ciphertext_size != expected_size {
        return Err(vault_crypto_error("密文输出长度与信封元数据不一致"));
    }
    partial.commit()?;
    Ok(VaultEncryptionOutcome {
        envelope: envelope.clone(),
        report: VaultEncryptionReport {
            envelope_version: VAULT_ENVELOPE_VERSION.to_string(),
            vault_id: metadata.vault_id().to_string(),
            recipient_fingerprint_sha256: recipient.fingerprint_sha256_hex(),
            plaintext_size,
            ciphertext_size,
            plaintext_sha256: metadata.plaintext_sha256_hex(),
            ciphertext_sha256: hex::encode(ciphertext_hasher.finalize()),
            chunk_size_bytes: u32::try_from(VAULT_CHUNK_SIZE)
                .map_err(|_| vault_crypto_error("分块大小超出报告范围"))?,
            chunk_count: chunks,
        },
    })
}

/// 解封信封并流式解密 v1 密文，只有全部块 AEAD、精确长度与明文摘要校验通过才原子提交输出。
pub fn decrypt_file(
    input: &Path,
    output: &Path,
    envelope: &VaultEnvelope,
    keypair: &VaultKemKeyPair,
) -> CoreResult<VaultDecryptionReport> {
    if input == output {
        return Err(CoreError::Validation(
            "输入文件与输出文件不能是同一路径".to_string(),
        ));
    }
    if output.exists() {
        return Err(CoreError::Validation(format!(
            "输出路径已存在，拒绝覆盖：{}",
            output.display()
        )));
    }
    let (file_key, metadata) = keypair.unwrap_file_key(envelope)?;
    let expected_size = expected_ciphertext_size(metadata.plaintext_size)?;
    let actual_size = fs::metadata(input)?.len();
    if actual_size != expected_size {
        return Err(vault_format_error(&format!(
            "密文文件长度 {actual_size} 与已认证信封预期 {expected_size} 不一致"
        )));
    }
    let chunks = chunk_count(metadata.plaintext_size)?;
    let mut reader = BufReader::new(File::open(input)?);
    let mut header_bytes = [0_u8; VAULT_CIPHERTEXT_HEADER_BYTES];
    reader.read_exact(&mut header_bytes)?;
    let header = CiphertextHeader::decode(&header_bytes)?;
    header.ensure_matches(&metadata)?;

    let mut partial = PartialOutput::create(output)?;
    let mut writer = partial.take_file()?;
    let mut plaintext_hasher = Sha256::new();
    let mut remaining = metadata.plaintext_size;
    let mut index = 0_u64;
    let chunk_size_u64 =
        u64::try_from(VAULT_CHUNK_SIZE).map_err(|_| vault_crypto_error("分块大小超出平台范围"))?;
    let chunk_cipher = chunk_cipher(&file_key.dek)?;
    while remaining > 0 {
        let plaintext_len = usize::try_from(remaining.min(chunk_size_u64))
            .map_err(|_| vault_crypto_error("分块长度超出平台范围"))?;
        let ciphertext_len = plaintext_len
            .checked_add(VAULT_CHUNK_TAG_BYTES)
            .ok_or_else(|| vault_format_error("分块密文长度溢出"))?;
        // SECURITY: AEAD 原位解密后缓冲区含明文；Zeroizing 确保即便写盘失败提前返回也擦除。
        let mut chunk = Zeroizing::new(vec![0_u8; ciphertext_len]);
        reader.read_exact(&mut chunk[..])?;
        let is_final = remaining <= chunk_size_u64;
        let aad = chunk_aad(&metadata, index, is_final, plaintext_len)?;
        {
            let opened = chunk_cipher
                .open_in_place(
                    Nonce::assume_unique_for_key(chunk_nonce(&file_key.base_nonce, index)),
                    Aad::from(aad.as_slice()),
                    &mut chunk[..],
                )
                .map_err(|_| {
                    vault_format_error(&format!(
                        "第 {index} 个密文分块认证失败：内容被篡改、重排或截断"
                    ))
                })?;
            if opened.len() != plaintext_len {
                return Err(vault_format_error("密文分块解密长度与认证元数据不一致"));
            }
            plaintext_hasher.update(&opened[..]);
            writer.write_all(&opened[..])?;
        }
        // 写盘成功后立即擦除明文块，缩短敏感数据驻留时间。
        chunk.zeroize();
        remaining -=
            u64::try_from(plaintext_len).map_err(|_| vault_crypto_error("分块长度转换失败"))?;
        index = index
            .checked_add(1)
            .ok_or_else(|| vault_format_error("分块数量溢出"))?;
    }
    let mut trailing = [0_u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(vault_format_error("密文末尾存在未认证的多余字节"));
    }
    if index != chunks {
        return Err(vault_format_error("密文分块数量与信封元数据不一致"));
    }
    let computed_digest = digest_to_array(plaintext_hasher.finalize());
    if computed_digest != metadata.plaintext_sha256 {
        return Err(vault_format_error(
            "解密后明文摘要与信封认证元数据不一致，已拒绝输出",
        ));
    }
    writer.flush()?;
    drop(writer);
    partial.commit()?;
    Ok(VaultDecryptionReport {
        envelope_version: VAULT_ENVELOPE_VERSION.to_string(),
        vault_id: metadata.vault_id().to_string(),
        recipient_fingerprint_sha256: envelope.recipient_fingerprint_sha256(),
        plaintext_size: metadata.plaintext_size,
        ciphertext_size: actual_size,
        plaintext_sha256: metadata.plaintext_sha256_hex(),
        chunk_size_bytes: u32::try_from(VAULT_CHUNK_SIZE)
            .map_err(|_| vault_crypto_error("分块大小超出报告范围"))?,
        chunk_count: chunks,
        integrity_verified: true,
    })
}

/// 解封自己的信封并把同一 DEK / base nonce / 元数据重新封装给接收方公钥；不接触密文。
pub fn rewrap_envelope(
    owner_envelope: &VaultEnvelope,
    owner_keypair: &VaultKemKeyPair,
    recipient: &VaultPublicKey,
) -> CoreResult<VaultRewrapOutcome> {
    let (file_key, metadata) = owner_keypair.unwrap_file_key(owner_envelope)?;
    let envelope = wrap_file_key(recipient, &metadata, &file_key)?;
    Ok(VaultRewrapOutcome { envelope, metadata })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentKeyRecord {
    format: String,
    version: u8,
    algorithm: String,
    current_fingerprint_sha256: String,
}

/// 首次密钥生成的跨进程互斥锁；RAII 释放，陈旧超时锁可回收。
struct KeygenLock {
    path: PathBuf,
}

impl KeygenLock {
    fn acquire(root: &Path) -> CoreResult<Self> {
        let path = root.join(KEYGEN_LOCK_FILE);
        let deadline = Instant::now() + KEYGEN_LOCK_WAIT;
        loop {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(mut file) => {
                    let _ = file.write_all(format!("{}\n", std::process::id()).as_bytes());
                    let _ = file.sync_all();
                    return Ok(Self { path });
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    // Windows 上释放中的锁文件可能短暂返回 PermissionDenied；按竞争重试到截止时间。
                    let stale = fs::metadata(&path)
                        .ok()
                        .and_then(|metadata| metadata.modified().ok())
                        .and_then(|modified| modified.elapsed().ok())
                        .is_some_and(|elapsed| elapsed > KEYGEN_LOCK_STALE);
                    if stale {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(CoreError::Conflict(
                            "另一个进程正在生成保险箱密钥，请稍后重试".to_string(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for KeygenLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// 本机 Vault KEM 密钥库；目录下只保存受保护私钥、公钥包与当前指针。
#[derive(Debug, Clone)]
pub struct VaultKeyStore {
    root: PathBuf,
}

impl VaultKeyStore {
    /// 构造指向指定密钥目录（通常是 `<data_dir>/vault/keys`）的密钥库。
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// 按桌面/移动数据目录约定定位密钥库。
    pub fn for_data_dir(data_dir: &Path) -> Self {
        Self::new(data_dir.join("vault").join("keys"))
    }

    /// 返回密钥库根目录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回新建密钥文件使用的保护方式标签；Windows 优先硬件 TPM 2.0（不可用时回退当前用户 DPAPI），
    /// Android 为 Android Keystore，其他平台为 0600 回退。
    pub fn protection_mode(&self) -> &'static str {
        if cfg!(windows) || cfg!(target_os = "android") {
            yusuo_platform::user_secret_protection_label()
        } else {
            "unix-file-mode-0600"
        }
    }

    fn current_record_path(&self) -> PathBuf {
        self.root.join("current.json")
    }

    fn public_path(&self, fingerprint: &str) -> PathBuf {
        self.root.join(format!("{fingerprint}.public.json"))
    }

    fn secret_path(&self, fingerprint: &str) -> PathBuf {
        self.root.join(format!("{fingerprint}.key"))
    }

    fn ensure_private_root(&self) -> CoreResult<()> {
        fs::create_dir_all(&self.root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))?;
        }
        verify_private_root_policy(&self.root)?;
        Ok(())
    }

    /// 读取当前公钥；不存在时返回 `None`，当前指针或文件损坏时返回错误（不静默重建）。
    pub fn current_public_key(&self) -> CoreResult<Option<VaultPublicKey>> {
        let record_path = self.current_record_path();
        if !record_path.exists() {
            return Ok(None);
        }
        let record_bytes = fs::read(&record_path)?;
        let record: CurrentKeyRecord = serde_json::from_slice(&record_bytes)
            .map_err(|_| vault_format_error("保险箱密钥库 current.json 损坏"))?;
        if record.format != KEYRING_FORMAT
            || record.version != KEYRING_VERSION
            || record.algorithm != "X25519+ML-KEM-768"
        {
            return Err(vault_format_error("保险箱密钥库版本或算法不受支持"));
        }
        let fingerprint = normalize_fingerprint(&record.current_fingerprint_sha256)?;
        let public_bytes = fs::read(self.public_path(&fingerprint))
            .map_err(|_| vault_format_error("保险箱密钥库当前公钥文件缺失或不可读"))?;
        let bundle: VaultPublicKeyBundle = serde_json::from_slice(&public_bytes)
            .map_err(|_| vault_format_error("保险箱密钥库公钥包损坏"))?;
        let public = VaultPublicKey::from_bundle(&bundle)?;
        if public.fingerprint_sha256_hex() != fingerprint {
            return Err(vault_format_error(
                "保险箱密钥库当前指针与公钥文件指纹不一致",
            ));
        }
        // SECURITY: 当前公钥必须同时拥有可解封的匹配私钥；避免指针/公钥被替换或私钥缺失时
        // 仍把新文件封装给一把永久无法解密的公钥。
        let keypair = self.unlock(&fingerprint).map_err(|error| {
            vault_format_error(&format!(
                "保险箱密钥库当前公钥对应的私钥不可用，拒绝使用：{error}"
            ))
        })?;
        if keypair.public_key() != &public {
            return Err(vault_format_error(
                "保险箱密钥库当前公钥与可解封私钥不一致，拒绝使用",
            ));
        }
        Ok(Some(public))
    }

    /// 幂等确保当前存在本机主 KEM 密钥对；首次生成后把私钥写入平台保护文件并返回公钥。
    pub fn ensure_current_key(&self) -> CoreResult<VaultPublicKey> {
        self.ensure_private_root()?;
        // SECURITY: 并发首次生成必须串行化；锁内重查当前指针，避免两个进程各生成一把密钥
        // 并互相清理 current.json；在取得锁之前不读取可能正处于切换窗口的 current.json。
        // 锁文件含 pid，超时后视为陈旧锁可回收。
        let _keygen_lock = KeygenLock::acquire(&self.root)?;
        if let Some(public) = self.current_public_key()? {
            return Ok(public);
        }
        let keypair = VaultKemKeyPair::generate()?;
        let public = keypair.public_key().clone();
        let fingerprint = public.fingerprint_sha256_hex();
        let secret_path = self.secret_path(&fingerprint);
        let public_path = self.public_path(&fingerprint);
        let current_path = self.current_record_path();
        if secret_path.exists() || public_path.exists() || current_path.exists() {
            return Err(CoreError::Conflict(
                "保险箱密钥库出现未登记的并发/残留密钥文件，拒绝覆盖".to_string(),
            ));
        }
        let secret_payload = keypair.serialize_secret_bytes();
        let protected = Zeroizing::new(protect_key_material(&fingerprint, &secret_payload)?);
        let bundle_bytes = serde_json::to_vec_pretty(&public.to_bundle())?;
        let record = CurrentKeyRecord {
            format: KEYRING_FORMAT.to_string(),
            version: KEYRING_VERSION,
            algorithm: "X25519+ML-KEM-768".to_string(),
            current_fingerprint_sha256: fingerprint,
        };
        let record_bytes = serde_json::to_vec_pretty(&record)?;
        let mut created_paths: Vec<PathBuf> = Vec::new();
        let result = (|| -> CoreResult<()> {
            write_new_private_file(&secret_path, &protected)?;
            created_paths.push(secret_path.clone());
            write_new_private_file(&public_path, &bundle_bytes)?;
            created_paths.push(public_path.clone());
            write_new_private_file(&current_path, &record_bytes)?;
            created_paths.push(current_path.clone());
            Ok(())
        })();
        if let Err(error) = result {
            // SECURITY: 只清理本次调用成功创建的文件；绝不删除其他进程已经发布的 current.json。
            for path in created_paths.iter().rev() {
                let _ = fs::remove_file(path);
            }
            return Err(error);
        }
        Ok(public)
    }

    /// 按信封中的接收方指纹解锁对应私钥；绝不回退到其他密钥。
    pub fn unlock(&self, fingerprint_hex: &str) -> CoreResult<VaultKemKeyPair> {
        let fingerprint = normalize_fingerprint(fingerprint_hex)?;
        let secret_path = self.secret_path(&fingerprint);
        verify_private_root_policy(&self.root)?;
        verify_private_key_file_policy(&self.root, &secret_path)?;
        let secret_bytes = match fs::read(&secret_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(vault_format_error(&format!(
                    "本机密钥库未找到指纹 {fingerprint} 对应的保险箱私钥，无法解封该信封"
                )));
            }
            Err(error) => return Err(error.into()),
        };
        let payload = Zeroizing::new(secret_bytes);
        let plaintext = unprotect_key_material(&fingerprint, &payload)?;
        if plaintext.len() != SECRET_BYTES_LEN {
            return Err(vault_format_error("保险箱私钥文件解密后长度无效"));
        }
        let keypair = VaultKemKeyPair::from_secret_bytes(&plaintext)?;
        if keypair.public_key().fingerprint_sha256_hex() != fingerprint {
            return Err(vault_format_error("保险箱私钥文件内容与其指纹文件名不一致"));
        }
        Ok(keypair)
    }
}

fn normalize_fingerprint(value: &str) -> CoreResult<String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(vault_format_error("KEM 公钥指纹必须为 64 位十六进制"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    if path.exists() {
        return Err(CoreError::Conflict(format!(
            "密钥库文件已存在，拒绝覆盖：{}",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|parent_path| !parent_path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staged_path = parent.join(format!(".yusuo-vault-{}.staging", Uuid::now_v7()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&staged_path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&staged_path);
        return Err(error.into());
    }
    drop(file);
    #[cfg(target_os = "android")]
    {
        // WHY: Android SELinux 禁止 linkat/hard_link（EACCES os error 13）；同目录原子 rename。
        if path.exists() {
            let _ = fs::remove_file(&staged_path);
            return Err(CoreError::Conflict(format!(
                "密钥库文件在写入期间被其他进程创建，拒绝覆盖：{}",
                path.display()
            )));
        }
        if let Err(error) = fs::rename(&staged_path, path) {
            let _ = fs::remove_file(&staged_path);
            return Err(error.into());
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        // SECURITY: 先完整写盘再原子 hard-link 发布，避免其他进程读到半截 current.json/公钥/私钥。
        match fs::hard_link(&staged_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(&staged_path);
            }
            Err(error) => {
                let _ = fs::remove_file(&staged_path);
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    return Err(CoreError::Conflict(format!(
                        "密钥库文件在写入期间被其他进程创建，拒绝覆盖：{}",
                        path.display()
                    )));
                }
                return Err(error.into());
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn current_unix_uid() -> CoreResult<u32> {
    yusuo_platform::current_effective_user_id().map_err(|error| {
        CoreError::Validation(format!(
            "无法确认当前 Unix 用户身份，拒绝使用 0600 密钥库回退：{error}"
        ))
    })
}

#[cfg(unix)]
fn verify_private_root_policy(root: &Path) -> CoreResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let expected_uid = current_unix_uid()?;
    let metadata = fs::symlink_metadata(root)
        .map_err(|_| vault_format_error("保险箱密钥库目录不存在或不可访问，拒绝使用 0600 回退"))?;
    if !metadata.file_type().is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != expected_uid
    {
        return Err(vault_format_error(
            "保险箱密钥库目录不安全：必须为当前用户所有的真实目录且 group/other 无任何权限（期望 0700）",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_private_root_policy(_root: &Path) -> CoreResult<()> {
    Ok(())
}

#[cfg(unix)]
fn verify_private_key_file_policy(_root: &Path, secret_path: &Path) -> CoreResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let expected_uid = current_unix_uid()?;
    // WHY: symlink_metadata 不跟随符号链接；避免私钥路径被替换为指向低权限/攻击者文件的链接。
    let metadata = fs::symlink_metadata(secret_path)
        .map_err(|_| vault_format_error("保险箱私钥文件不存在或不可访问，拒绝使用 0600 回退"))?;
    if !metadata.file_type().is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != expected_uid
    {
        return Err(vault_format_error(
            "保险箱私钥文件不安全：必须为当前用户所有的常规文件且 group/other 无任何权限（期望 0600）",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_private_key_file_policy(_root: &Path, _secret_path: &Path) -> CoreResult<()> {
    Ok(())
}

#[cfg(windows)]
fn protect_key_material(fingerprint: &str, secret_payload: &[u8]) -> CoreResult<Vec<u8>> {
    let _ = fingerprint;
    let protected = yusuo_platform::protect_user_secret(secret_payload).map_err(|error| {
        CoreError::Validation(format!("Windows DPAPI 保护保险箱私钥失败：{error}"))
    })?;
    let mut file_bytes = Vec::with_capacity(KEYSTORE_DPAPI_MAGIC.len() + protected.len());
    file_bytes.extend_from_slice(KEYSTORE_DPAPI_MAGIC);
    file_bytes.extend_from_slice(&protected);
    Ok(file_bytes)
}

#[cfg(target_os = "android")]
fn protect_key_material(fingerprint: &str, secret_payload: &[u8]) -> CoreResult<Vec<u8>> {
    // SECURITY: 每个 KEM 密钥指纹对应独立 Android Keystore 别名（yusuo_v1_vault_kem_<fingerprint>）；
    // Keystore 不可用时必须失败关闭，绝不回退为 0600 明文私钥文件。
    let secret_name = vault_key_material_secret_name(fingerprint);
    let protected = yusuo_platform::protect_named_user_secret(&secret_name, secret_payload)
        .map_err(|error| {
            CoreError::Validation(format!("Android Keystore 保护保险箱私钥失败：{error}"))
        })?;
    Ok(android_key_material_file_bytes(&protected))
}

#[cfg(not(any(windows, target_os = "android")))]
fn protect_key_material(fingerprint: &str, secret_payload: &[u8]) -> CoreResult<Vec<u8>> {
    let _ = fingerprint;
    let mut file_bytes = Vec::with_capacity(KEYSTORE_FILE_MAGIC.len() + secret_payload.len());
    file_bytes.extend_from_slice(KEYSTORE_FILE_MAGIC);
    file_bytes.extend_from_slice(secret_payload);
    Ok(file_bytes)
}

#[cfg(windows)]
fn unprotect_key_material(fingerprint: &str, file_bytes: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    let _ = fingerprint;
    if file_bytes.starts_with(KEYSTORE_FILE_MAGIC) {
        return Err(vault_format_error(
            "保险箱私钥文件未受 Windows DPAPI 保护，拒绝使用",
        ));
    }
    let protected = file_bytes
        .strip_prefix(KEYSTORE_DPAPI_MAGIC)
        .ok_or_else(|| vault_format_error("保险箱私钥文件头无效（期望 Windows DPAPI 保护格式）"))?;
    let plaintext = yusuo_platform::unprotect_user_secret(protected).map_err(|error| {
        CoreError::Validation(format!(
            "Windows DPAPI 解封保险箱私钥失败（文件损坏、换用户或被篡改）：{error}"
        ))
    })?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(target_os = "android")]
fn unprotect_key_material(fingerprint: &str, file_bytes: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    let protected = android_key_material_payload(file_bytes)?;
    let secret_name = vault_key_material_secret_name(fingerprint);
    let plaintext =
        yusuo_platform::unprotect_named_user_secret(&secret_name, protected).map_err(|error| {
            CoreError::Validation(format!(
                "Android Keystore 解封保险箱私钥失败（密钥不可用、文件损坏或被篡改）：{error}"
            ))
        })?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(not(any(windows, target_os = "android")))]
fn unprotect_key_material(fingerprint: &str, file_bytes: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    let _ = fingerprint;
    if file_bytes.starts_with(KEYSTORE_DPAPI_MAGIC) {
        return Err(vault_format_error(
            "当前平台不支持 Windows DPAPI 保险箱私钥文件",
        ));
    }
    let plaintext = file_bytes
        .strip_prefix(KEYSTORE_FILE_MAGIC)
        .ok_or_else(|| vault_format_error("保险箱私钥文件头无效"))?;
    Ok(Zeroizing::new(plaintext.to_vec()))
}

/// Android Keystore 中保险箱 KEM 私钥的逻辑名称；指纹已由调用方规范化，且为公开值。
#[cfg(any(target_os = "android", test))]
fn vault_key_material_secret_name(fingerprint: &str) -> String {
    format!("vault_kem_{fingerprint}")
}

/// 把 Android Keystore 返回的版本化密文块封装为带 Android 魔数的保险箱私钥文件字节。
#[cfg(any(target_os = "android", test))]
fn android_key_material_file_bytes(protected: &[u8]) -> Vec<u8> {
    let mut file_bytes = Vec::with_capacity(KEYSTORE_ANDROID_MAGIC.len() + protected.len());
    file_bytes.extend_from_slice(KEYSTORE_ANDROID_MAGIC);
    file_bytes.extend_from_slice(protected);
    file_bytes
}

/// Android 加载策略：只接受 Android Keystore 魔数，明确拒绝 0600 明文回退与 Windows DPAPI 文件。
///
/// 该纯格式策略在主机测试中同样编译并受测，确保 Android 不会把其他平台的保护格式误当作 KEM 私钥。
#[cfg(any(target_os = "android", test))]
fn android_key_material_payload(file_bytes: &[u8]) -> CoreResult<&[u8]> {
    if file_bytes.starts_with(KEYSTORE_FILE_MAGIC) {
        return Err(vault_format_error(
            "Android 上拒绝使用未受 Android Keystore 保护的 0600 明文保险箱私钥文件",
        ));
    }
    if file_bytes.starts_with(KEYSTORE_DPAPI_MAGIC) {
        return Err(vault_format_error(
            "Android 不支持 Windows DPAPI 保险箱私钥文件",
        ));
    }
    let payload = file_bytes
        .strip_prefix(KEYSTORE_ANDROID_MAGIC)
        .ok_or_else(|| {
            vault_format_error("保险箱私钥文件头无效（期望 Android Keystore 保护格式）")
        })?;
    if payload.is_empty() {
        return Err(vault_format_error("Android Keystore 密文负载为空"));
    }
    Ok(payload)
}

#[cfg(all(test, unix))]
fn assert_private_file_mode(path: &Path) -> CoreResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(vault_format_error("保险箱私钥文件权限过宽"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
