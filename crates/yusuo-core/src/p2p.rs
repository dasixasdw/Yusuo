//! 模块职责: 实现语梭 V1.0 最小可用 P2P 直接文件传输（QUIC + 双向混合签名身份认证）。
//!
//! 范围（刻意裁剪的 V1.0）：两台已通过**物理验证**建立信任的设备，凭手动邀请（地址 + 端口 +
//! device_id）直接建立 QUIC 连接，一次连接传输一个文件；不依赖云端/信令服务器，不包含 mDNS、
//! STUN、WAN 打洞、聊天消息、HLC、撤回或 UI。
//!
//! 关键依赖: `quinn`（QUIC，ring 加密套件，Tokio 运行时）、`rustls`（ring provider）、
//! `crate::crypto`（真实 Ed25519 + ML-DSA-65 混合签名）、`crate::vault_trust`（`peer_cache`
//! 信任根，只读）。
//!
//! 安全不变量:
//!   1. **身份认证在应用层**：双方在各自 `peer_cache` 中查找对端设备记录，要求
//!      `physically_verified == true`、`revoked == false`、`allow_p2p == true`，且本机身份
//!      `allow_p2p == true`。握手 transcript 绑定协议版本、双方 device_id、双方各 32 字节
//!      新鲜 nonce，以及双方从各自 QUIC/TLS 通道用 RFC 5705/8446 exporter 导出的 32 字节
//!      **通道绑定材料**（标签 `YUSUO-P2P-CHANNEL-BINDING-V1`、空 context），由域分离的混合
//!      签名双向认证（服务端先签、客户端验；客户端再签、服务端验）。文件清单（文件名/大小/
//!      SHA-256）与完成确认还分别由发送方/接收方的混合签名绑定到同一 transcript，未知设备、
//!      未验证/已吊销/禁止 P2P 对端、坏签名、跨 TLS 通道的中间人中继与重放 nonce 均在写入任何
//!      文件数据之前被拒绝。
//!   2. **TLS 只是传输加密层，不是身份锚点**：客户端使用自定义 `ServerCertVerifier` 跳过
//!      CA/证书链/主机名校验，服务端使用仓库内共享的静态自签传输证书（`transport_cert.der` /
//!      `transport_key.der`）。该证书/私钥是公开的共享传输材料，**不绑定任何设备身份**；
//!      真正的身份锚点是 `peer_cache` 中经物理验证的混合公钥。被动窃听者无法解密 QUIC/TLS
//!      流量。共享静态证书意味着**仅靠 TLS 不能认证对端**；但签名 transcript 绑定了每段 TLS
//!      通道独有的 exporter，因此**主动中间人**（即使持有公开传输私钥）在终止并重新发起两条
//!      TLS 连接时会得到两个不同的 exporter，真实接收方签出的 ServerHello 无法通过发送方
//!      期望通道 transcript 的验签，握手在发送任何文件数据之前失败；中间人无法中继身份认证、
//!      无法读取或篡改文件。剩余局限：中间人仍可丢弃/阻断流量（DoS）、进行流量分析；共享传输
//!      证书本身仍不是身份证明，身份始终来自 `peer_cache` 固定的混合公钥。后续可升级为每设备
//!      证书或应用层端到端加密以进一步降低传输层信任假设。
//!   3. **文件落盘**：文件名必须是单一安全基础名（拒绝空、`.`、`..`、路径分隔符、控制字符、
//!      Windows 非法字符/保留设备名、尾随点/空格、超过 255 字节）；接收端先写入接收目录内带
//!      随机 token 的独占临时文件（`create_new`，不跟随符号链接），流式校验大小与 SHA-256；
//!      成功后用**硬链接**原子且不覆盖地发布（同名冲突时确定性地追加 ` (1)`、` (2)` …），
//!      失败时清理临时文件，绝不留下半成品最终文件。
//!   4. **超时**：QUIC 建连、整个认证/清单协商、单次控制帧与分块 IO、整文件传输均有界超时，
//!      避免恶意/失联对端无限挂起。
//!
//! 运维关联: `docs/03-messaging-and-sync/02-p2p-peer-cache.md` 的离线 P2P 信任根；V1.0 手动
//! 邀请文件直传。`crates/yusuo-core/src/p2p/README.md` 记录传输证书生成方式与安全边界。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::time::timeout;
use uuid::Uuid;

use crate::core::YusuoCore;
use crate::crypto::{
    HybridPublicKey, HybridSignature, HybridSigningKey, ED25519_PUBLIC_KEY_BYTES,
    ED25519_SIGNATURE_BYTES, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};
use crate::vault_trust::{list_cached_peer_keys, PeerVaultKeyRecord};

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

/// P2P 协议标识（同时用于邀请 JSON 的 `protocol` 字段与 QUIC ALPN）。
pub const P2P_PROTOCOL: &str = "yusuo-p2p-v1";
/// 控制帧协议版本；不匹配的邀请/握手一律拒绝。
pub const P2P_PROTOCOL_VERSION: u8 = 1;
/// 邀请 JSON 格式版本。
pub const P2P_INVITE_VERSION: u8 = 1;
/// QUIC ALPN 字节串（与 [`P2P_PROTOCOL`] 相同）。
pub const P2P_ALPN: &[u8] = P2P_PROTOCOL.as_bytes();
/// 接收端默认单文件大小上限：2 GiB。
pub const P2P_DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// 默认 QUIC 建连 / 认证 / 清单协商超时。
pub const P2P_DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// 默认单次控制帧 / 数据分块 IO 超时。
pub const P2P_DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// 默认单个文件数据流传输总超时，防止慢速滴流无限占用连接。
pub const P2P_DEFAULT_TRANSFER_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// 文件数据流式读写使用的有界缓冲区大小（256 KiB）。
pub const P2P_CHUNK_BYTES: usize = 256 * 1024;
/// 单个文件名允许的最大 UTF-8 字节数（与常见文件系统 255 字节组件上限一致）。
pub const P2P_MAX_FILE_NAME_BYTES: usize = 255;
/// 单个控制帧 JSON 负载的最大字节数。
pub const P2P_MAX_CONTROL_FRAME_BYTES: usize = 16 * 1024;

/// 从 QUIC/TLS 通道导出 32 字节通道绑定材料时使用的 exporter 标签（空 context）。
const CHANNEL_BINDING_LABEL: &[u8] = b"YUSUO-P2P-CHANNEL-BINDING-V1";
/// 通道绑定材料长度（32 字节，以 64 位小写十六进制写入 transcript）。
const CHANNEL_BINDING_BYTES: usize = 32;
/// TLS SNI 使用的占位服务器名；客户端跳过证书校验，仅用于满足 rustls 的 ServerName 入参。
const P2P_TLS_SERVER_NAME: &str = "yusuo-p2p.invalid";
/// 接收临时文件前缀（位于接收目录内）。
const P2P_TEMP_FILE_PREFIX: &str = ".yusuo-p2p-";
/// 接收临时文件后缀。
const P2P_TEMP_FILE_SUFFIX: &str = ".part";
/// 关闭连接前等待对端确认关闭的宽限时间。
const P2P_CLOSE_GRACE: Duration = Duration::from_secs(2);
/// 同名不覆盖改名的最大尝试次数（` (1)` … ` (10000)`）。
const P2P_MAX_COLLISION_ATTEMPTS: usize = 10_000;
/// nonce 字节数。
const NONCE_BYTES: usize = 32;
/// 握手认证签名域分离前缀（后接 `server` / `client` 角色与 transcript）。
const TRANSPORT_AUTH_DOMAIN: &str = "YUSUO-P2P-TRANSPORT-AUTH-V1";
/// 文件清单签名域分离前缀。
const FILE_OFFER_DOMAIN: &str = "YUSUO-P2P-FILE-OFFER-V1";
/// 完成确认签名域分离前缀。
const FILE_DONE_DOMAIN: &str = "YUSUO-P2P-FILE-DONE-V1";
const ROLE_SERVER: &str = "server";
const ROLE_CLIENT: &str = "client";

// 共享静态自签传输证书/私钥：仅用于 TLS 传输加密，不是设备身份锚点（详见模块文档与 README）。
const TRANSPORT_CERT_DER: &[u8] = include_bytes!("p2p/transport_cert.der");
const TRANSPORT_KEY_DER: &[u8] = include_bytes!("p2p/transport_key.der");

// ---------------------------------------------------------------------------
// 公开类型
// ---------------------------------------------------------------------------

/// 手动 P2P 接收邀请：接收端绑定 UDP 端口后立即生成，经可信渠道（如扫码/复制 JSON）交给发送方。
///
/// 邀请本身**不携带任何信任结论**：发送方仍必须用 `device_id` 从本机 `peer_cache` 选出经物理
/// 验证的接收方公钥，并在握手时验证服务端混合签名；邀请中的地址只是连接提示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pInvite {
    /// 邀请格式版本，当前固定为 [`P2P_INVITE_VERSION`]（1）。
    pub version: u8,
    /// 协议标识，当前固定为 [`P2P_PROTOCOL`]（`yusuo-p2p-v1`，同时是 ALPN）。
    pub protocol: String,
    /// 接收端（监听方）设备 UUID；发送方据此在本机 `peer_cache` 选择已物理验证的接收方公钥。
    pub device_id: String,
    /// 可供发送方尝试的 `host:port` 地址列表（按优先级排序，含实际监听端口）。
    /// 顺序：显式 `invite_host`（若有）→ 绑定 `0.0.0.0` 时探测到的局域网 IPv4 → 回环
    /// `127.0.0.1:<port>`（同机兜底）。远端发送方/CLI 默认取首个地址，因此非回环地址优先。
    pub addresses: Vec<String>,
    /// 实际绑定的 UDP 端口。
    pub port: u16,
}

impl P2pInvite {
    /// 校验版本、协议、设备 UUID、端口与地址列表的自洽性；不执行任何网络访问。
    pub fn validate(&self) -> CoreResult<()> {
        if self.version != P2P_INVITE_VERSION {
            return Err(CoreError::Validation(format!(
                "不支持的 P2P 邀请版本：{}（当前仅支持 {P2P_INVITE_VERSION}）",
                self.version
            )));
        }
        if self.protocol != P2P_PROTOCOL {
            return Err(CoreError::Validation(format!(
                "不支持的 P2P 协议标识：{}（当前仅支持 {P2P_PROTOCOL}）",
                self.protocol
            )));
        }
        let parsed = Uuid::parse_str(&self.device_id).map_err(|_| {
            CoreError::Validation("P2P 邀请的 device_id 必须是合法 UUID".to_string())
        })?;
        if parsed.to_string() != self.device_id {
            return Err(CoreError::Validation(
                "P2P 邀请的 device_id 必须是小写带连字符的规范 UUID".to_string(),
            ));
        }
        if self.port == 0 {
            return Err(CoreError::Validation(
                "P2P 邀请的 port 必须为实际监听的非零端口".to_string(),
            ));
        }
        if self.addresses.is_empty() || self.addresses.len() > 32 {
            return Err(CoreError::Validation(
                "P2P 邀请的 addresses 必须包含 1–32 个地址".to_string(),
            ));
        }
        for address in &self.addresses {
            if address.is_empty() || address.len() > 300 {
                return Err(CoreError::Validation(
                    "P2P 邀请包含长度非法的地址".to_string(),
                ));
            }
            if address
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(CoreError::Validation(
                    "P2P 邀请地址不得包含空白或控制字符".to_string(),
                ));
            }
            let Some((host, port)) = address.rsplit_once(':') else {
                return Err(CoreError::Validation(format!(
                    "P2P 邀请地址必须为 host:port 形式：{address}"
                )));
            };
            if host.is_empty() || host == "[]" {
                return Err(CoreError::Validation(format!(
                    "P2P 邀请地址缺少主机部分：{address}"
                )));
            }
            let parsed_port = port
                .parse::<u16>()
                .map_err(|_| CoreError::Validation(format!("P2P 邀请地址端口无效：{address}")))?;
            if parsed_port != self.port {
                return Err(CoreError::Validation(format!(
                    "P2P 邀请地址端口 {parsed_port} 与 port 字段 {} 不一致",
                    self.port
                )));
            }
        }
        Ok(())
    }

    /// 序列化为紧凑 JSON。
    pub fn to_json(&self) -> CoreResult<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// 序列化为带缩进 JSON（便于人工复制/核验）。
    pub fn to_json_pretty(&self) -> CoreResult<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// 严格解析并校验邀请 JSON（不执行任何网络访问，也不建立信任）。
    pub fn from_json(text: &str) -> CoreResult<Self> {
        let invite: Self = serde_json::from_str(text)
            .map_err(|_| CoreError::Validation("P2P 邀请 JSON 结构无效".to_string()))?;
        invite.validate()?;
        Ok(invite)
    }
}

/// 接收端单个已落盘文件的处理结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pReceiveOutcome {
    /// 已认证发送方的设备 UUID。
    pub peer_device_id: String,
    /// 发送方记录在 `peer_cache` 中的用户 UUID。
    pub peer_user_id: String,
    /// 发送方在文件清单中请求的文件名（已通过安全文件名校验的单一基础名）。
    pub file_name: String,
    /// 实际落盘文件名：无冲突时等于 `file_name`；同名冲突时为 `stem (1).ext` 等确定性不覆盖新名。
    pub saved_name: String,
    /// 实际落盘绝对路径（位于规范化后的接收目录内）。
    pub saved_path: PathBuf,
    /// 实际接收并校验通过的字节数。
    pub size_bytes: u64,
    /// 实际接收字节的 SHA-256（小写十六进制）。
    pub sha256_hex: String,
}

/// 发送端单个文件的处理结果（接收方只通过签名 `Done` 确认回传落盘文件名，不回传本机路径）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSendOutcome {
    /// 已认证接收方的设备 UUID。
    pub recipient_device_id: String,
    /// 接收方记录在 `peer_cache` 中的用户 UUID。
    pub recipient_user_id: String,
    /// 发送方在文件清单中声明的文件名。
    pub file_name: String,
    /// 接收方在签名 `Done` 确认中报告的实际落盘文件名（重名时可能带 ` (n)` 后缀）。
    pub saved_name: String,
    /// 发送字节数（与文件清单、接收方确认一致）。
    pub size_bytes: u64,
    /// 发送字节的 SHA-256（小写十六进制，与文件清单、接收方确认一致）。
    pub sha256_hex: String,
}

/// [`YusuoCore::p2p_receive_files_with_config`] 使用的完整接收配置。
#[derive(Debug, Clone)]
pub struct P2pReceiveConfig {
    /// 监听的 UDP 地址；`127.0.0.1:0` 仅本机测试，`0.0.0.0:0` 监听全部 IPv4 接口并自动选择端口。
    pub bind_addr: SocketAddr,
    /// 接收目录（自动创建并规范化）；最终文件只可能出现在该目录内。
    pub root_dir: PathBuf,
    /// 成功接收并落盘的文件数量达到该值后监听结束；必须 `>= 1`。被拒绝/失败的连接不计入。
    pub max_files: usize,
    /// 可选的对外通告主机名或 IP（不含端口）；用于 NAT/多网卡场景下补充邀请地址。
    pub invite_host: Option<String>,
    /// 单文件大小上限；默认 [`P2P_DEFAULT_MAX_FILE_SIZE_BYTES`]（2 GiB）。
    pub max_file_size_bytes: u64,
    /// QUIC 建连、双向认证与文件清单协商的总超时。
    pub handshake_timeout: Duration,
    /// 单次控制帧与单块文件数据读写超时。
    pub io_timeout: Duration,
    /// 单个文件数据接收阶段（认证后、落盘发布前）总超时，防止慢速滴流无限占用连接。
    pub transfer_timeout: Duration,
}

impl P2pReceiveConfig {
    /// 使用默认上限（2 GiB 单文件、20s 握手、30s IO、1h 单文件总超时）构造接收配置。
    pub fn new(bind_addr: SocketAddr, root_dir: impl Into<PathBuf>, max_files: usize) -> Self {
        Self {
            bind_addr,
            root_dir: root_dir.into(),
            max_files,
            invite_host: None,
            max_file_size_bytes: P2P_DEFAULT_MAX_FILE_SIZE_BYTES,
            handshake_timeout: P2P_DEFAULT_HANDSHAKE_TIMEOUT,
            io_timeout: P2P_DEFAULT_IO_TIMEOUT,
            transfer_timeout: P2P_DEFAULT_TRANSFER_TIMEOUT,
        }
    }
}

/// [`YusuoCore::p2p_send_file_with_config`] 使用的超时配置。
#[derive(Debug, Clone)]
pub struct P2pSendConfig {
    /// QUIC 建连、双向认证与文件清单协商的总超时。
    pub handshake_timeout: Duration,
    /// 单次控制帧与单块文件数据写超时。
    pub io_timeout: Duration,
    /// 单个文件数据发送阶段总超时（数据发送与发送端哈希核对；最终 Done 等待另受 `io_timeout` 约束）。
    pub transfer_timeout: Duration,
}

impl Default for P2pSendConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: P2P_DEFAULT_HANDSHAKE_TIMEOUT,
            io_timeout: P2P_DEFAULT_IO_TIMEOUT,
            transfer_timeout: P2P_DEFAULT_TRANSFER_TIMEOUT,
        }
    }
}

// ---------------------------------------------------------------------------
// 控制帧（长度前缀 JSON；文件字节作为裸流紧随 FileAccepted 之后）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireSignature {
    ed25519_sig_b64: String,
    mldsa65_sig_b64: String,
}

impl WireSignature {
    fn encode(signature: &HybridSignature) -> Self {
        Self {
            ed25519_sig_b64: BASE64_STANDARD.encode(&signature.ed25519_sig),
            mldsa65_sig_b64: BASE64_STANDARD.encode(&signature.mldsa65_sig),
        }
    }

    fn decode(&self) -> CoreResult<HybridSignature> {
        let ed25519_sig = decode_canonical_base64::<ED25519_SIGNATURE_BYTES>(
            &self.ed25519_sig_b64,
            "ed25519_sig_b64",
        )?;
        let mldsa65_sig = decode_canonical_base64::<MLDSA65_SIGNATURE_BYTES>(
            &self.mldsa65_sig_b64,
            "mldsa65_sig_b64",
        )?;
        Ok(HybridSignature {
            ed25519_sig: ed25519_sig.to_vec(),
            mldsa65_sig: mldsa65_sig.to_vec(),
        })
    }
}

/// 发送方 → 接收方的控制帧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientFrame {
    ClientHello {
        protocol: String,
        version: u8,
        sender_device_id: String,
        recipient_device_id: String,
        client_nonce: String,
    },
    ClientAuth {
        signature: WireSignature,
    },
    FileOffer {
        file_name: String,
        size_bytes: u64,
        sha256_hex: String,
        signature: WireSignature,
    },
}

/// 接收方 → 发送方的控制帧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerFrame {
    ServerHello {
        protocol: String,
        version: u8,
        server_device_id: String,
        client_nonce: String,
        server_nonce: String,
        signature: WireSignature,
    },
    AuthOk,
    FileAccepted,
    Done {
        saved_name: String,
        size_bytes: u64,
        sha256_hex: String,
        signature: WireSignature,
    },
    Error {
        code: String,
        message: String,
    },
}

// ---------------------------------------------------------------------------
// 错误构造与基础编解码
// ---------------------------------------------------------------------------

fn protocol_error(detail: impl std::fmt::Display) -> CoreError {
    CoreError::Validation(format!("P2P 协议错误：{detail}"))
}

fn transport_error(detail: impl std::fmt::Display) -> CoreError {
    CoreError::Validation(format!("P2P 连接错误：{detail}"))
}

fn timeout_error(detail: &str) -> CoreError {
    CoreError::Validation(format!("P2P 超时：{detail}"))
}

fn unsafe_name_error(detail: impl std::fmt::Display) -> CoreError {
    CoreError::Validation(format!("P2P 文件名校验失败：{detail}"))
}

fn normalize_uuid_arg(value: &str, field: &str) -> CoreResult<String> {
    let parsed = Uuid::parse_str(value)
        .map_err(|_| CoreError::Validation(format!("{field} 必须是合法 UUID")))?;
    Ok(parsed.to_string())
}

fn require_canonical_uuid(value: &str, field: &str) -> CoreResult<()> {
    let parsed =
        Uuid::parse_str(value).map_err(|_| protocol_error(format!("{field} 必须是合法 UUID")))?;
    if parsed.to_string() != value {
        return Err(protocol_error(format!(
            "{field} 必须是小写带连字符的规范 UUID"
        )));
    }
    Ok(())
}

fn decode_canonical_base64<const N: usize>(value: &str, field: &str) -> CoreResult<[u8; N]> {
    let decoded = BASE64_STANDARD
        .decode(value)
        .map_err(|_| protocol_error(format!("{field} 不是合法标准 Base64")))?;
    if BASE64_STANDARD.encode(&decoded) != value {
        return Err(protocol_error(format!(
            "{field} 必须是规范带填充的标准 Base64"
        )));
    }
    decoded
        .try_into()
        .map_err(|_| protocol_error(format!("{field} 长度必须恰为 {N} 字节")))
}

fn encode_nonce(nonce: &[u8; NONCE_BYTES]) -> String {
    hex::encode(nonce)
}

fn decode_nonce(value: &str, field: &str) -> CoreResult<[u8; NONCE_BYTES]> {
    if value.len() != NONCE_BYTES * 2
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(protocol_error(format!(
            "{field} 必须为 {} 位小写十六进制",
            NONCE_BYTES * 2
        )));
    }
    let decoded =
        hex::decode(value).map_err(|_| protocol_error(format!("{field} 十六进制无效")))?;
    let nonce: [u8; NONCE_BYTES] = decoded
        .try_into()
        .map_err(|_| protocol_error(format!("{field} 必须为 {NONCE_BYTES} 字节")))?;
    if nonce.iter().all(|byte| *byte == 0) {
        return Err(protocol_error(format!("{field} 不得为全零")));
    }
    Ok(nonce)
}

fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn random_bytes<const N: usize>() -> CoreResult<[u8; N]> {
    let mut bytes = [0_u8; N];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| CoreError::Validation("P2P 随机数生成失败".to_string()))?;
    Ok(bytes)
}

fn random_nonce() -> CoreResult<[u8; NONCE_BYTES]> {
    for _ in 0..8 {
        let nonce = random_bytes::<NONCE_BYTES>()?;
        if nonce.iter().any(|byte| *byte != 0) {
            return Ok(nonce);
        }
    }
    Err(CoreError::Validation(
        "P2P 随机数生成失败：无法生成非零 nonce".to_string(),
    ))
}

fn random_token_hex() -> CoreResult<String> {
    Ok(hex::encode(random_bytes::<16>()?))
}

// ---------------------------------------------------------------------------
// 域分离 transcript 与签名消息
// ---------------------------------------------------------------------------

/// 握手 transcript：绑定协议/版本、双方设备 ID、双方 nonce 与 TLS 通道绑定材料。
/// `sender` = 客户端（发送方），`recipient` = 监听端（接收方）。
///
/// 通道绑定材料由双方各自对已建立的 QUIC/TLS 连接调用
/// `Connection::export_keying_material(32 字节, b"YUSUO-P2P-CHANNEL-BINDING-V1", b"")` 得到。
/// 它在同一连接的两端一致、在不同 TLS 连接之间不同；由于 transcript 被双向混合签名且被
/// 文件清单/完成确认签名复用，任何终止并重新发起 TLS 的主动中间人都无法中继任一端的签名。
fn build_transcript(
    protocol: &str,
    version: u8,
    sender_device_id: &str,
    recipient_device_id: &str,
    client_nonce: &[u8; NONCE_BYTES],
    server_nonce: &[u8; NONCE_BYTES],
    channel_binding: &[u8; CHANNEL_BINDING_BYTES],
) -> String {
    format!(
        "{protocol}|{version}|{sender_device_id}|{recipient_device_id}|{}|{}|{}",
        encode_nonce(client_nonce),
        encode_nonce(server_nonce),
        hex::encode(channel_binding)
    )
}

/// 导出当前 QUIC/TLS 通道的 32 字节通道绑定材料（RFC 5705/8446 exporter）。
///
/// SECURITY: 必须由实际承载 [`build_transcript`] 签名握手的同一条 `Connection` 导出；
/// 导出失败或得到全零材料时失败关闭，绝不退化为不带通道绑定的握手。
fn export_channel_binding(connection: &Connection) -> CoreResult<[u8; CHANNEL_BINDING_BYTES]> {
    let mut binding = [0_u8; CHANNEL_BINDING_BYTES];
    connection
        .export_keying_material(&mut binding, CHANNEL_BINDING_LABEL, b"")
        .map_err(|_| {
            CoreError::Validation(
                "P2P 无法从 QUIC/TLS 通道导出通道绑定材料，已拒绝连接".to_string(),
            )
        })?;
    if binding.iter().all(|byte| *byte == 0) {
        return Err(CoreError::Validation(
            "P2P 导出的 TLS 通道绑定材料为全零，已拒绝连接".to_string(),
        ));
    }
    Ok(binding)
}

/// 握手认证签名消息：`YUSUO-P2P-TRANSPORT-AUTH-V1|{role}|{transcript}`。角色分别绑定
/// `server`（监听端）与 `client`（发送端），防止跨角色签名混淆。
fn transport_auth_message(role: &str, transcript: &str) -> String {
    format!("{TRANSPORT_AUTH_DOMAIN}|{role}|{transcript}")
}

/// 文件清单签名消息：绑定 transcript 与文件名/大小/SHA-256。
fn file_offer_message(
    transcript: &str,
    file_name: &str,
    size_bytes: u64,
    sha256_hex: &str,
) -> String {
    format!("{FILE_OFFER_DOMAIN}|{transcript}|{file_name}|{size_bytes}|{sha256_hex}")
}

/// 完成确认签名消息：绑定 transcript 与实际落盘文件名/大小/SHA-256。
fn file_done_message(
    transcript: &str,
    saved_name: &str,
    size_bytes: u64,
    sha256_hex: &str,
) -> String {
    format!("{FILE_DONE_DOMAIN}|{transcript}|{saved_name}|{size_bytes}|{sha256_hex}")
}

fn hybrid_signature_valid(
    public_key: &HybridPublicKey,
    message: &str,
    wire: &WireSignature,
) -> CoreResult<bool> {
    let signature = wire.decode()?;
    Ok(public_key.verify(message.as_bytes(), &signature))
}

// ---------------------------------------------------------------------------
// 文件名校验与不覆盖改名策略
// ---------------------------------------------------------------------------

fn is_windows_reserved_device_name(name: &str) -> bool {
    // Windows 以第一个 `.` 之前的部分（忽略尾随空格/点）判定保留设备名，带扩展名同样保留。
    let first_segment = name.split('.').next().unwrap_or(name);
    let stem = first_segment.trim_end_matches([' ', '.']);
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let bytes = upper.as_bytes();
    bytes.len() == 4
        && (bytes.starts_with(b"COM") || bytes.starts_with(b"LPT"))
        && matches!(bytes[3], b'1'..=b'9')
}

/// 将发送方声明的文件名校验为单一安全基础名；**只接受、不改写**，任何可疑输入一律拒绝。
///
/// 允许普通 Unicode 文件名（如 `季度报告 2026.pdf`）；拒绝：空串、`.`、`..`、超过 255 字节、
/// NUL/控制字符、`< > : " / \ | ? *`、尾随点或空格、非单一普通路径组件（冗余于显式分隔符检查，
/// 并覆盖平台路径语义差异），以及 Windows 保留设备名（`CON`、`NUL`、`COM1`… 含扩展名形式）。
pub fn sanitize_file_name(raw: &str) -> CoreResult<String> {
    if raw.is_empty() {
        return Err(unsafe_name_error("文件名不能为空"));
    }
    if raw == "." || raw == ".." {
        return Err(unsafe_name_error("文件名不能为 . 或 .."));
    }
    if raw.len() > P2P_MAX_FILE_NAME_BYTES {
        return Err(unsafe_name_error(format!(
            "文件名超过 {P2P_MAX_FILE_NAME_BYTES} 字节上限"
        )));
    }
    if raw.chars().any(|ch| ch.is_control()) {
        return Err(unsafe_name_error("文件名不得包含 NUL 或其他控制字符"));
    }
    const WINDOWS_FORBIDDEN: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];
    if let Some(bad) = raw.chars().find(|ch| WINDOWS_FORBIDDEN.contains(ch)) {
        return Err(unsafe_name_error(format!(
            "文件名包含路径分隔符或平台非法字符 {bad:?}"
        )));
    }
    if raw.ends_with('.') || raw.ends_with(' ') {
        return Err(unsafe_name_error("文件名不得以点或空格结尾"));
    }
    // SECURITY: 显式字符检查之外，再用 Path 语义确认它确实只是单个普通基础名。
    let path = Path::new(raw);
    if path.file_name() != Some(std::ffi::OsStr::new(raw)) {
        return Err(unsafe_name_error("文件名必须是单一基础名"));
    }
    let mut components = path.components();
    let single_normal_component = matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(component)), None)
            if component == std::ffi::OsStr::new(raw)
    );
    if !single_normal_component {
        return Err(unsafe_name_error("文件名必须是单一普通路径组件"));
    }
    if is_windows_reserved_device_name(raw) {
        return Err(unsafe_name_error("文件名是 Windows 保留设备名"));
    }
    Ok(raw.to_string())
}

fn truncate_utf8_bytes(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// 确定性不覆盖命名：`attempt == 0` 返回原名；`>= 1` 时优先保留扩展名生成 `stem (n).ext`，
/// 若扩展名过长则退化为 `truncated_original (n)`。结果始终不超过 255 字节且通过安全校验。
fn collision_candidate_name(original: &str, attempt: usize) -> String {
    if attempt == 0 {
        return original.to_string();
    }
    let suffix = format!(" ({attempt})");
    if suffix.len() + 16 > P2P_MAX_FILE_NAME_BYTES {
        // 防御性兜底：attempt 上限远小于该阈值，正常不可达。
        return format!("file{suffix}");
    }
    let path = Path::new(original);
    if let (Some(stem), Some(extension)) = (
        path.file_stem().and_then(|value| value.to_str()),
        path.extension().and_then(|value| value.to_str()),
    ) {
        let extension_part_len = extension.len() + 1; // ".ext"
        if !stem.is_empty()
            && !extension.is_empty()
            && suffix.len() + extension_part_len < P2P_MAX_FILE_NAME_BYTES
        {
            let max_stem_bytes = P2P_MAX_FILE_NAME_BYTES - suffix.len() - extension_part_len;
            let truncated_stem = truncate_utf8_bytes(stem, max_stem_bytes);
            if !truncated_stem.is_empty() {
                return format!("{truncated_stem}{suffix}.{extension}");
            }
        }
    }
    let max_base_bytes = P2P_MAX_FILE_NAME_BYTES.saturating_sub(suffix.len());
    let base = truncate_utf8_bytes(original, max_base_bytes);
    if base.is_empty() {
        format!("file{suffix}")
    } else {
        format!("{base}{suffix}")
    }
}

// ---------------------------------------------------------------------------
// 邀请地址构造
// ---------------------------------------------------------------------------

fn normalize_invite_host(host: &str) -> CoreResult<String> {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 {
        return Err(CoreError::Validation(
            "invite_host 必须为非空、长度不超过 253 的主机名或 IP 地址".to_string(),
        ));
    }
    if host.starts_with('[') && host.ends_with(']') && host.len() > 2 {
        let inner = &host[1..host.len() - 1];
        let parsed: Ipv6Addr = inner
            .parse()
            .map_err(|_| CoreError::Validation("invite_host 的 IPv6 字面量无效".to_string()))?;
        return Ok(format!("[{parsed}]"));
    }
    if let Ok(ipv6) = host.parse::<Ipv6Addr>() {
        return Ok(format!("[{ipv6}]"));
    }
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        return Ok(ipv4.to_string());
    }
    if host.contains(':') {
        return Err(CoreError::Validation(
            "invite_host 不得包含端口或非法冒号；端口由实际监听绑定自动填写".to_string(),
        ));
    }
    let valid_hostname = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    if !valid_hostname {
        return Err(CoreError::Validation(
            "invite_host 必须是合法的 IPv4、IPv6 或主机名".to_string(),
        ));
    }
    Ok(host.to_ascii_lowercase())
}

/// 尽力探测默认路由所选的局域网 IPv4（UDP `connect` 只做路由选择、不发送任何数据包）。
fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("10.255.255.255:1").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(address) if !address.is_unspecified() && !address.is_loopback() => Some(address),
        _ => None,
    }
}

/// 根据实际绑定地址构造邀请：显式 `invite_host` 优先；`0.0.0.0` 时依次包含（可探测到的）
/// 局域网 IPv4 与回环 `127.0.0.1`（同机兜底）；具体绑定地址原样通告。地址去重，端口始终使用
/// 实际绑定端口。非回环地址排在前面，使默认取首个地址的远端发送方/CLI 能直接连到本机。
fn build_invite(
    device_id: &str,
    bound: SocketAddr,
    invite_host: Option<&str>,
) -> CoreResult<P2pInvite> {
    let port = bound.port();
    let mut addresses: Vec<String> = Vec::new();
    let mut push_unique = |address: String| {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    };
    if let Some(host) = invite_host {
        let normalized = normalize_invite_host(host)?;
        push_unique(format!("{normalized}:{port}"));
    }
    if bound.ip().is_unspecified() {
        if bound.is_ipv4() {
            if let Some(lan) = detect_local_ipv4() {
                push_unique(format!("{lan}:{port}"));
            }
            push_unique(format!("127.0.0.1:{port}"));
        } else {
            push_unique(format!("[::1]:{port}"));
        }
    } else {
        push_unique(bound.to_string());
    }
    let invite = P2pInvite {
        version: P2P_INVITE_VERSION,
        protocol: P2P_PROTOCOL.to_string(),
        device_id: device_id.to_string(),
        addresses,
        port,
    };
    invite.validate()?;
    Ok(invite)
}

// ---------------------------------------------------------------------------
// 本机身份与 peer_cache 信任校验
// ---------------------------------------------------------------------------

/// 读取本机设备身份，要求 `allow_p2p == true`，并返回规范化 device_id 与签名密钥句柄。
fn local_p2p_identity(core: &YusuoCore) -> CoreResult<(String, Arc<HybridSigningKey>)> {
    let identity = core.ensure_device_identity()?;
    let device_id = identity
        .get("device_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CoreError::Validation("设备身份缺少 device_id".to_string()))?;
    require_canonical_uuid(device_id, "本机 device_id")
        .map_err(|err| CoreError::Validation(err.to_string()))?;
    if identity
        .get("allow_p2p")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        return Err(CoreError::Forbidden(
            "本机设备未允许 P2P 直连（设备身份的 allow_p2p 不为 true），已拒绝 P2P 操作"
                .to_string(),
        ));
    }
    let signing_key = core.device_signing_key()?;
    Ok((device_id.to_string(), signing_key))
}

fn ensure_peer_record_allows_p2p(record: &PeerVaultKeyRecord, role_label: &str) -> CoreResult<()> {
    if record.revoked {
        return Err(CoreError::Forbidden(format!(
            "P2P 身份认证被拒绝：{role_label}设备公钥已被吊销"
        )));
    }
    if !record.physically_verified {
        return Err(CoreError::Forbidden(format!(
            "P2P 身份认证被拒绝：{role_label}设备尚未通过物理验证（physically_verified=false）"
        )));
    }
    if !record.allow_p2p {
        return Err(CoreError::Forbidden(format!(
            "P2P 身份认证被拒绝：{role_label}设备未允许 P2P 直连（allow_p2p=false）"
        )));
    }
    Ok(())
}

/// 监听端按 ClientHello 声称的 sender_device_id 在本机 `peer_cache` 唯一查找并校验信任标志。
fn allowed_sender_record_by_device_id(
    core: &YusuoCore,
    sender_device_id: &str,
) -> CoreResult<PeerVaultKeyRecord> {
    let records = list_cached_peer_keys(core.store())?;
    let mut matches = records
        .into_iter()
        .filter(|record| record.peer_device_id == sender_device_id);
    let record = matches.next().ok_or_else(|| {
        CoreError::Forbidden(
            "P2P 身份认证被拒绝：未在 peer_cache 中找到该发送方设备，请先通过可信渠道导入并物理验证其公钥"
                .to_string(),
        )
    })?;
    if matches.next().is_some() {
        return Err(CoreError::Forbidden(
            "P2P 身份认证被拒绝：peer_cache 中同一设备 ID 存在多条记录，无法唯一确定信任公钥"
                .to_string(),
        ));
    }
    ensure_peer_record_allows_p2p(&record, "发送方")?;
    Ok(record)
}

/// 发送端按 recipient_device_id 在本机 `peer_cache` 唯一查找并校验接收方信任标志。
fn allowed_recipient_record_by_device_id(
    core: &YusuoCore,
    recipient_device_id: &str,
) -> CoreResult<PeerVaultKeyRecord> {
    let records = list_cached_peer_keys(core.store())?;
    let mut matches = records
        .into_iter()
        .filter(|record| record.peer_device_id == recipient_device_id);
    let record = matches.next().ok_or_else(|| {
        CoreError::Forbidden(
            "P2P 发送被拒绝：接收方设备不在本机 peer_cache 中，请先导入并物理验证其公钥"
                .to_string(),
        )
    })?;
    if matches.next().is_some() {
        return Err(CoreError::Forbidden(
            "P2P 发送被拒绝：peer_cache 中同一接收方设备 ID 存在多条记录，无法唯一确定信任公钥"
                .to_string(),
        ));
    }
    ensure_peer_record_allows_p2p(&record, "接收方")?;
    Ok(record)
}

/// 从 peer_cache 记录解码混合公钥，并做指纹与签名包字段一致性复核（失败关闭）。
fn peer_record_public_key(record: &PeerVaultKeyRecord) -> CoreResult<HybridPublicKey> {
    let ed25519_pub = decode_canonical_base64::<ED25519_PUBLIC_KEY_BYTES>(
        &record.ed25519_pub_b64,
        "peer.ed25519_pub_b64",
    )?;
    let mldsa65_pub = decode_canonical_base64::<MLDSA65_PUBLIC_KEY_BYTES>(
        &record.mldsa65_pub_b64,
        "peer.mldsa65_pub_b64",
    )?;
    let public_key = HybridPublicKey::from_raw(&ed25519_pub, &mldsa65_pub).map_err(|err| {
        CoreError::Forbidden(format!("P2P 身份认证被拒绝：缓存对端公钥无效（{err}）"))
    })?;
    let consistent = public_key.fingerprint_sha256_hex() == record.signer_fingerprint_sha256
        && record.signed_bundle.signer_ed25519_pub_b64 == record.ed25519_pub_b64
        && record.signed_bundle.signer_mldsa65_pub_b64 == record.mldsa65_pub_b64
        && record.signed_bundle.signer_fingerprint_sha256 == record.signer_fingerprint_sha256
        && record.signed_bundle.user_id == record.peer_user_id
        && record.signed_bundle.device_id == record.peer_device_id;
    if !consistent {
        return Err(CoreError::Forbidden(
            "P2P 身份认证被拒绝：peer_cache 记录的公钥/指纹与已签名公钥包不一致".to_string(),
        ));
    }
    Ok(public_key)
}

// ---------------------------------------------------------------------------
// rustls / quinn 配置
// ---------------------------------------------------------------------------

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // WHY: quinn 以 `rustls-ring` 特性构建，本层按 V1.0 方案固定使用 ring 传输套件；TLS 仅负责
    // 传输加密，抗量子身份认证由应用层 Ed25519 + ML-DSA-65 混合签名完成。rustls 0.23.49 将
    // ring 的默认 provider 标记为 deprecated（无 TLS 后量子算法），这里显式允许该告警。
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

/// 跳过 TLS 证书链/主机名验证的客户端证书校验器。
///
/// SECURITY: 这不是身份校验！它只说明 QUIC/TLS 传输层接受共享静态自签传输证书；设备身份完全由
/// 应用层的混合签名握手（绑定 `peer_cache` 中经物理验证的混合公钥）认证。详见模块文档。
#[derive(Debug)]
struct SkipServerCertVerification {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl SkipServerCertVerification {
    fn new(provider: Arc<rustls::crypto::CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl rustls::client::danger::ServerCertVerifier for SkipServerCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // 有意跳过 CA/主机名校验；身份认证由 p2p 握手层的混合签名完成。
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_client_quic_config() -> CoreResult<quinn::ClientConfig> {
    let provider = ring_provider();
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| CoreError::Validation(format!("P2P TLS 客户端配置失败：{err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerCertVerification::new(provider)))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![P2P_ALPN.to_vec()];
    let quic = QuicClientConfig::try_from(crypto)
        .map_err(|_| CoreError::Validation("P2P QUIC 客户端加密套件初始化失败".to_string()))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}

fn build_server_quic_config() -> CoreResult<quinn::ServerConfig> {
    let provider = ring_provider();
    let cert_chain = vec![CertificateDer::from(TRANSPORT_CERT_DER.to_vec())];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TRANSPORT_KEY_DER.to_vec()));
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| CoreError::Validation(format!("P2P TLS 服务端配置失败：{err}")))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|err| CoreError::Validation(format!("P2P TLS 共享传输证书加载失败：{err}")))?;
    crypto.alpn_protocols = vec![P2P_ALPN.to_vec()];
    let quic = QuicServerConfig::try_from(crypto)
        .map_err(|_| CoreError::Validation("P2P QUIC 服务端加密套件初始化失败".to_string()))?;
    let mut transport = quinn::TransportConfig::default();
    // 每次连接只使用一条客户端发起的双向流（一个文件）；不允许单向流，避免额外数据通道。
    transport.max_concurrent_uni_streams(0_u32.into());
    transport.max_concurrent_bidi_streams(1_u32.into());
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    server_config.transport = Arc::new(transport);
    Ok(server_config)
}

// ---------------------------------------------------------------------------
// 长度前缀控制帧读写
// ---------------------------------------------------------------------------

async fn write_frame<T: Serialize>(
    send: &mut SendStream,
    frame: &T,
    limit: Duration,
) -> CoreResult<()> {
    let payload = serde_json::to_vec(frame).map_err(|_| protocol_error("控制帧 JSON 编码失败"))?;
    if payload.is_empty() || payload.len() > P2P_MAX_CONTROL_FRAME_BYTES {
        return Err(protocol_error("控制帧长度超出允许范围"));
    }
    let length = u32::try_from(payload.len()).map_err(|_| protocol_error("控制帧长度超出范围"))?;
    let mut buffer = Vec::with_capacity(4 + payload.len());
    buffer.extend_from_slice(&length.to_be_bytes());
    buffer.extend_from_slice(&payload);
    match timeout(limit, send.write_all(&buffer)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(transport_error(format!("发送控制帧失败：{err}"))),
        Err(_) => Err(timeout_error("发送控制帧超时")),
    }
}

async fn read_frame<T: DeserializeOwned>(recv: &mut RecvStream, limit: Duration) -> CoreResult<T> {
    let mut length_bytes = [0_u8; 4];
    match timeout(limit, recv.read_exact(&mut length_bytes)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(transport_error(format!("读取控制帧长度失败：{err}"))),
        Err(_) => return Err(timeout_error("读取控制帧超时")),
    }
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length == 0 || length > P2P_MAX_CONTROL_FRAME_BYTES {
        return Err(protocol_error(format!("控制帧长度 {length} 非法")));
    }
    let mut payload = vec![0_u8; length];
    match timeout(limit, recv.read_exact(&mut payload)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(transport_error(format!("读取控制帧负载失败：{err}"))),
        Err(_) => return Err(timeout_error("读取控制帧超时")),
    }
    serde_json::from_slice(&payload).map_err(|_| protocol_error("控制帧 JSON 无效或字段不完整"))
}

/// 将远端 Error 帧映射为本地错误；远端文本可能不可信，先去除控制字符并限长再展示。
fn remote_error(code: &str, message: &str) -> CoreError {
    let clean: String = message
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(512)
        .collect();
    let detail = format!("接收方拒绝传输：{clean}");
    match code {
        "AUTH_FORBIDDEN" => CoreError::Forbidden(detail),
        "COMMON_NOT_FOUND" => CoreError::NotFound(detail),
        "COMMON_CONFLICT" => CoreError::Conflict(detail),
        "COMMON_VALIDATION_ERROR" => CoreError::Validation(detail),
        _ => CoreError::Validation(format!("{detail}（远端错误码 {code}）")),
    }
}

// ---------------------------------------------------------------------------
// YusuoCore 公开入口
// ---------------------------------------------------------------------------

impl YusuoCore {
    /// 作为接收端监听并依次接收最多 `max_files` 个文件（默认上限 2 GiB/文件、20s 握手、30s IO、
    /// 1h 单文件总超时）。
    ///
    /// 绑定成功后立即调用一次 `on_ready(&P2pInvite)`（此时 `invite.port` 为实际端口，可直接打印
    /// 邀请 JSON）；随后按到达顺序串行处理 QUIC 连接。**`max_files` 只统计成功落盘的文件**；
    /// 未验证/吊销/禁止 P2P 的对端、坏签名、重放、非法文件名、超限、哈希/大小不符或超时的连接
    /// 会被拒绝并记录 warning，不产生 outcome，监听继续等待下一个连接。收到 `max_files` 个
    /// 成功文件后关闭端点并返回全部 outcome（按完成顺序）。
    ///
    /// 接收目录会在监听前创建并规范化。失败传输的临时文件会被清理，不会覆盖任何已有文件；
    /// 同名冲突时自动改名为 `stem (n).ext`。
    pub async fn p2p_receive_files<F>(
        &self,
        bind_addr: SocketAddr,
        root_dir: &Path,
        max_files: usize,
        invite_host: Option<&str>,
        on_ready: F,
    ) -> CoreResult<Vec<P2pReceiveOutcome>>
    where
        F: FnMut(&P2pInvite) + Send,
    {
        let mut config = P2pReceiveConfig::new(bind_addr, root_dir, max_files);
        config.invite_host = invite_host.map(str::to_string);
        self.p2p_receive_files_with_config(config, on_ready).await
    }

    /// 带完整配置（单文件大小上限、超时、通告主机等）的接收入口。
    pub async fn p2p_receive_files_with_config<F>(
        &self,
        config: P2pReceiveConfig,
        mut on_ready: F,
    ) -> CoreResult<Vec<P2pReceiveOutcome>>
    where
        F: FnMut(&P2pInvite) + Send,
    {
        if config.max_files == 0 {
            return Err(CoreError::Validation(
                "p2p_receive_files 的 max_files 必须 >= 1".to_string(),
            ));
        }
        if config.handshake_timeout.is_zero()
            || config.io_timeout.is_zero()
            || config.transfer_timeout.is_zero()
        {
            return Err(CoreError::Validation(
                "P2P 接收配置的 handshake_timeout / io_timeout / transfer_timeout 必须大于 0"
                    .to_string(),
            ));
        }

        // 1) 本机身份必须存在且允许 P2P；失败时不绑定端口、不回调邀请。
        let (own_device_id, own_signing_key) = local_p2p_identity(self)?;

        // 2) 创建并规范化接收目录；之后所有路径都基于该规范目录的单一安全组件。
        std::fs::create_dir_all(&config.root_dir).map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!(
                    "创建 P2P 接收目录 {} 失败：{err}",
                    config.root_dir.display()
                ),
            ))
        })?;
        let root = std::fs::canonicalize(&config.root_dir).map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!(
                    "规范化 P2P 接收目录 {} 失败：{err}",
                    config.root_dir.display()
                ),
            ))
        })?;
        if !std::fs::metadata(&root)?.is_dir() {
            return Err(CoreError::Validation(format!(
                "P2P 接收路径必须是目录：{}",
                root.display()
            )));
        }

        // 3) 绑定 QUIC 端点；实际端口写入邀请。
        let server_config = build_server_quic_config()?;
        let endpoint = Endpoint::server(server_config, config.bind_addr).map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("P2P 监听绑定 {} 失败：{err}", config.bind_addr),
            ))
        })?;
        let bound_addr = endpoint.local_addr().map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("读取 P2P 实际监听地址失败：{err}"),
            ))
        })?;
        let invite = build_invite(&own_device_id, bound_addr, config.invite_host.as_deref())?;
        on_ready(&invite);

        // 4) 串行接收最多 max_files 个成功文件；失败的连接不计入 max_files。
        let mut outcomes: Vec<P2pReceiveOutcome> = Vec::with_capacity(config.max_files);
        let mut seen_client_nonces: HashSet<[u8; NONCE_BYTES]> = HashSet::new();
        while outcomes.len() < config.max_files {
            let Some(incoming) = endpoint.accept().await else {
                break;
            };
            let connection = match timeout(config.handshake_timeout, incoming).await {
                Ok(Ok(connection)) => connection,
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "P2P 入站连接 QUIC 握手失败");
                    continue;
                }
                Err(_) => {
                    tracing::warn!("P2P 入站连接 QUIC 握手超时，已拒绝");
                    continue;
                }
            };
            match serve_received_connection(
                self,
                &connection,
                &root,
                &own_device_id,
                &own_signing_key,
                &config,
                &mut seen_client_nonces,
            )
            .await
            {
                Ok(outcome) => outcomes.push(outcome),
                Err(err) => {
                    tracing::warn!(error = %err, "P2P 入站连接被拒绝或传输失败，已清理并继续监听");
                }
            }
        }
        endpoint.close(0_u32.into(), b"p2p receive complete");
        let _ = timeout(P2P_CLOSE_GRACE, endpoint.wait_idle()).await;
        Ok(outcomes)
    }

    /// 向 `recipient_device_id`（必须已在本机 `peer_cache` 中物理验证、未吊销且允许 P2P）发送
    /// 单个文件到 `addr`（来自互信接收方的手动邀请），并验证接收方签名的 `Done` 确认。
    ///
    /// `file_name` 为 `None` 时使用 `file_path` 的基础文件名（必须为 UTF-8）。`file_name` 为
    /// `Some` 时必须是安全单一基础名（见 [`sanitize_file_name`]），否则在连接前返回
    /// `CoreError::Validation`。发送前会先完整读取文件一次以计算 SHA-256（随后再次读取发送，
    /// 不把整个文件载入内存）；文件在传输期间被修改会因哈希/大小不符而中止，不会报告成功。
    pub async fn p2p_send_file(
        &self,
        recipient_device_id: &str,
        addr: SocketAddr,
        file_path: &Path,
        file_name: Option<&str>,
    ) -> CoreResult<P2pSendOutcome> {
        self.p2p_send_file_with_config(
            recipient_device_id,
            addr,
            file_path,
            file_name,
            P2pSendConfig::default(),
        )
        .await
    }

    /// 带自定义超时配置的发送入口（其余语义同 [`Self::p2p_send_file`]）。
    pub async fn p2p_send_file_with_config(
        &self,
        recipient_device_id: &str,
        addr: SocketAddr,
        file_path: &Path,
        file_name: Option<&str>,
        config: P2pSendConfig,
    ) -> CoreResult<P2pSendOutcome> {
        if config.handshake_timeout.is_zero()
            || config.io_timeout.is_zero()
            || config.transfer_timeout.is_zero()
        {
            return Err(CoreError::Validation(
                "P2P 发送配置的 handshake_timeout / io_timeout / transfer_timeout 必须大于 0"
                    .to_string(),
            ));
        }

        // 1) 本机身份允许 P2P；接收方记录必须在 peer_cache 中通过物理验证/未吊销/允许 P2P。
        let (own_device_id, own_signing_key) = local_p2p_identity(self)?;
        let normalized_recipient_id =
            normalize_uuid_arg(recipient_device_id, "recipient_device_id")?;
        let recipient = allowed_recipient_record_by_device_id(self, &normalized_recipient_id)?;
        let recipient_public_key = peer_record_public_key(&recipient)?;

        // 2) 文件名：显式名称或源文件基础名，统一经过安全校验；在连接前拒绝非法名。
        let requested_name = match file_name {
            Some(name) => name.to_string(),
            None => file_path
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or_else(|| {
                    CoreError::Validation(
                        "无法从源文件路径推断出 UTF-8 文件名，请显式传入 file_name".to_string(),
                    )
                })?
                .to_string(),
        };
        let safe_name = sanitize_file_name(&requested_name)?;

        // 3) 打开文件并做第一遍只读哈希（快照：恰好 metadata.len() 字节，且随后必须 EOF）。
        let mut file = tokio::fs::File::open(file_path).await.map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("打开待发送文件 {} 失败：{err}", file_path.display()),
            ))
        })?;
        let metadata = file.metadata().await.map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("读取待发送文件 {} 元数据失败：{err}", file_path.display()),
            ))
        })?;
        if !metadata.is_file() {
            return Err(CoreError::Validation(format!(
                "P2P 仅支持发送普通文件（不支持目录、设备或套接字）：{}",
                file_path.display()
            )));
        }
        let size_bytes = metadata.len();
        let sha256_hex = hash_file_snapshot(&mut file, size_bytes).await?;

        // 4) 建立 QUIC 端点并连接；客户端跳过 TLS 证书校验，身份认证在应用层完成。
        let client_bind = if addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let mut endpoint = Endpoint::client(client_bind).map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("P2P 客户端 UDP 绑定失败：{err}"),
            ))
        })?;
        endpoint.set_default_client_config(build_client_quic_config()?);
        let connecting = endpoint
            .connect(addr, P2P_TLS_SERVER_NAME)
            .map_err(|err| CoreError::Validation(format!("P2P 接收方地址 {addr} 无效：{err}")))?;
        let connection = match timeout(config.handshake_timeout, connecting).await {
            Ok(Ok(connection)) => connection,
            Ok(Err(err)) => {
                endpoint.close(0_u32.into(), b"connect failed");
                return Err(transport_error(format!(
                    "连接接收方 {addr} 失败（请确认对端已启动接收、地址/端口可达）：{err}"
                )));
            }
            Err(_) => {
                endpoint.close(0_u32.into(), b"connect timeout");
                return Err(timeout_error("建立 QUIC 连接超时"));
            }
        };

        // 在已建立的 QUIC/TLS 连接上导出 32 字节通道绑定材料，并写入后续全部签名 transcript。
        // 主动中间人终止并重新发起 TLS 时两端 exporter 不同，签名无法跨通道中继。
        let channel_binding = match export_channel_binding(&connection) {
            Ok(binding) => binding,
            Err(err) => {
                connection.close(0_u32.into(), b"channel binding failed");
                let _ = timeout(P2P_CLOSE_GRACE, endpoint.wait_idle()).await;
                return Err(err);
            }
        };
        let mut session = ClientSession {
            own_device_id: &own_device_id,
            own_signing_key: &own_signing_key,
            recipient: &recipient,
            recipient_public_key: &recipient_public_key,
            file: &mut file,
            file_name: &safe_name,
            size_bytes,
            sha256_hex: &sha256_hex,
            config: &config,
            channel_binding: &channel_binding,
        };
        let result = client_file_session(&connection, &mut session).await;
        // 主动关闭连接并短暂等待驱动发出 CONNECTION_CLOSE，让接收端及时结束等待/清理。
        connection.close(
            0_u32.into(),
            if result.is_ok() { b"done" } else { b"error" },
        );
        let _ = timeout(P2P_CLOSE_GRACE, endpoint.wait_idle()).await;
        result
    }
}

// ---------------------------------------------------------------------------
// 接收端连接处理
// ---------------------------------------------------------------------------

/// 监听端一次认证后确认的文件清单上下文。
struct ServerAuthContext {
    peer_device_id: String,
    peer_user_id: String,
    transcript: String,
    file_name: String,
    size_bytes: u64,
    sha256_hex: String,
}

async fn serve_received_connection(
    core: &YusuoCore,
    connection: &Connection,
    root: &Path,
    own_device_id: &str,
    own_signing_key: &HybridSigningKey,
    config: &P2pReceiveConfig,
    seen_client_nonces: &mut HashSet<[u8; NONCE_BYTES]>,
) -> CoreResult<P2pReceiveOutcome> {
    let (mut send, mut recv) = match timeout(config.handshake_timeout, connection.accept_bi()).await
    {
        Ok(Ok(streams)) => streams,
        Ok(Err(err)) => {
            return Err(transport_error(format!("等待发送方打开双向流失败：{err}")));
        }
        Err(_) => {
            connection.close(0_u32.into(), b"timeout");
            return Err(timeout_error("等待发送方打开双向流超时"));
        }
    };

    // 通道绑定必须在实际承载本次握手的 QUIC/TLS 连接上导出；失败则立即拒绝（不退化）。
    let channel_binding = match export_channel_binding(connection) {
        Ok(binding) => binding,
        Err(err) => {
            send_error_and_close(connection, &mut send, &err, config.io_timeout).await;
            return Err(err);
        }
    };

    match server_session(
        core,
        &mut send,
        &mut recv,
        root,
        own_device_id,
        own_signing_key,
        config,
        seen_client_nonces,
        &channel_binding,
    )
    .await
    {
        Ok(outcome) => {
            // Done 帧已写入发送流；finish 标记流结束，等待对端读取后主动关闭连接（有界宽限）。
            let _ = send.finish();
            let _ = timeout(P2P_CLOSE_GRACE, connection.closed()).await;
            Ok(outcome)
        }
        Err(err) => {
            send_error_and_close(connection, &mut send, &err, config.io_timeout).await;
            Err(err)
        }
    }
}

/// 尽力向发送方发送 Error 帧并优雅关闭；Error 帧发送失败不影响接收端清理与继续监听。
async fn send_error_and_close(
    connection: &Connection,
    send: &mut SendStream,
    err: &CoreError,
    io_timeout: Duration,
) {
    let frame = ServerFrame::Error {
        code: err.error_code().to_string(),
        message: err.to_string(),
    };
    let limit = io_timeout.min(Duration::from_secs(5));
    let _ = write_frame(send, &frame, limit).await;
    let _ = send.finish();
    let _ = timeout(P2P_CLOSE_GRACE, connection.closed()).await;
    connection.close(0_u32.into(), b"p2p rejected");
}

/// 接收端单个连接会话：双向认证 → 文件清单（发送方混合签名）→ 流式落盘 → 硬链接发布 →
/// 签名 Done 确认。任何错误都会在返回前清理临时文件。
#[allow(clippy::too_many_arguments)]
async fn server_session(
    core: &YusuoCore,
    send: &mut SendStream,
    recv: &mut RecvStream,
    root: &Path,
    own_device_id: &str,
    own_signing_key: &HybridSigningKey,
    config: &P2pReceiveConfig,
    seen_client_nonces: &mut HashSet<[u8; NONCE_BYTES]>,
    channel_binding: &[u8; CHANNEL_BINDING_BYTES],
) -> CoreResult<P2pReceiveOutcome> {
    let context = match timeout(
        config.handshake_timeout,
        server_authenticate(
            send,
            recv,
            own_device_id,
            own_signing_key,
            config,
            seen_client_nonces,
            core,
            channel_binding,
        ),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err(timeout_error("P2P 身份认证与文件清单协商超时")),
    };

    // 临时文件在接收目录内以独占方式创建（随机 token），不会跟随已有符号链接。
    let (temp_path, temp_file) = create_temp_file(root).await?;
    let saved_name =
        match receive_and_publish(recv, temp_file, &temp_path, &context, root, config).await {
            Ok(saved_name) => saved_name,
            Err(err) => {
                // 确保无论失败发生在哪一步，临时文件都不残留；最终文件从未被发布。
                let _ = tokio::fs::remove_file(&temp_path).await;
                return Err(err);
            }
        };

    let saved_path = root.join(&saved_name);
    let outcome = P2pReceiveOutcome {
        peer_device_id: context.peer_device_id.clone(),
        peer_user_id: context.peer_user_id.clone(),
        file_name: context.file_name.clone(),
        saved_name: saved_name.clone(),
        saved_path,
        size_bytes: context.size_bytes,
        sha256_hex: context.sha256_hex.clone(),
    };

    // 文件已完整落盘后才发送 Done；Done 用本机混合签名绑定 transcript 与实际落盘名。
    let done_message = file_done_message(
        &context.transcript,
        &saved_name,
        context.size_bytes,
        &context.sha256_hex,
    );
    match own_signing_key.sign(done_message.as_bytes()) {
        Ok(signature) => {
            let frame = ServerFrame::Done {
                saved_name,
                size_bytes: context.size_bytes,
                sha256_hex: context.sha256_hex.clone(),
                signature: WireSignature::encode(&signature),
            };
            if let Err(err) = write_frame(send, &frame, config.io_timeout).await {
                // 文件已成功保存；确认帧发送失败时接收端仍如实报告已接收，发送方会因未收到 Done 报错。
                tracing::warn!(error = %err, "P2P 文件已保存，但向发送方发送 Done 确认失败");
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "P2P 文件已保存，但生成本机 Done 签名失败，未能通知发送方");
        }
    }
    Ok(outcome)
}

/// 接收端握手/认证/清单协商。顺序：
/// ClientHello → 校验接收方 ID、peer_cache 信任、nonce 重放 → ServerHello(服务端混合签名) →
/// ClientAuth(客户端混合签名，使用发送方 pinned 公钥验签) → 记录已用 nonce → AuthOk →
/// FileOffer(发送方混合签名绑定文件名/大小/SHA-256) → 校验文件名/大小/哈希格式 → FileAccepted。
#[allow(clippy::too_many_arguments)]
async fn server_authenticate(
    send: &mut SendStream,
    recv: &mut RecvStream,
    own_device_id: &str,
    own_signing_key: &HybridSigningKey,
    config: &P2pReceiveConfig,
    seen_client_nonces: &mut HashSet<[u8; NONCE_BYTES]>,
    core: &YusuoCore,
    channel_binding: &[u8; CHANNEL_BINDING_BYTES],
) -> CoreResult<ServerAuthContext> {
    let limit = config.handshake_timeout;

    // --- ClientHello ---
    let hello = read_frame::<ClientFrame>(recv, limit).await?;
    let ClientFrame::ClientHello {
        protocol,
        version,
        sender_device_id,
        recipient_device_id,
        client_nonce,
    } = hello
    else {
        return Err(protocol_error("首帧必须是 client_hello"));
    };
    if protocol != P2P_PROTOCOL || version != P2P_PROTOCOL_VERSION {
        return Err(protocol_error(format!(
            "发送方 ClientHello 的协议/版本不受支持（protocol={protocol}, version={version}）"
        )));
    }
    require_canonical_uuid(&sender_device_id, "sender_device_id")?;
    require_canonical_uuid(&recipient_device_id, "recipient_device_id")?;
    if recipient_device_id != own_device_id {
        return Err(CoreError::Forbidden(
            "P2P 身份认证被拒绝：ClientHello 声明的接收方设备 ID 与本机不一致".to_string(),
        ));
    }
    // 只信任本机 peer_cache 中经物理验证、未吊销且允许 P2P 的发送方记录。
    let peer = allowed_sender_record_by_device_id(core, &sender_device_id)?;
    let peer_public_key = peer_record_public_key(&peer)?;
    let client_nonce = decode_nonce(&client_nonce, "client_nonce")?;
    if seen_client_nonces.contains(&client_nonce) {
        return Err(CoreError::Forbidden(
            "P2P 身份认证被拒绝：检测到重复使用的客户端 nonce（疑似重放）".to_string(),
        ));
    }

    // --- ServerHello：服务端一次性 nonce + 对绑定双方 ID/nonce 的 transcript 的混合签名 ---
    let server_nonce = loop {
        let candidate = random_nonce()?;
        if candidate != client_nonce {
            break candidate;
        }
    };
    let transcript = build_transcript(
        P2P_PROTOCOL,
        P2P_PROTOCOL_VERSION,
        &sender_device_id,
        own_device_id,
        &client_nonce,
        &server_nonce,
        channel_binding,
    );
    let server_signature =
        own_signing_key.sign(transport_auth_message(ROLE_SERVER, &transcript).as_bytes())?;
    write_frame(
        send,
        &ServerFrame::ServerHello {
            protocol: P2P_PROTOCOL.to_string(),
            version: P2P_PROTOCOL_VERSION,
            server_device_id: own_device_id.to_string(),
            client_nonce: encode_nonce(&client_nonce),
            server_nonce: encode_nonce(&server_nonce),
            signature: WireSignature::encode(&server_signature),
        },
        limit,
    )
    .await?;

    // --- ClientAuth：用发送方 pinned 混合公钥验证客户端签名 ---
    let auth_frame = read_frame::<ClientFrame>(recv, limit).await?;
    let ClientFrame::ClientAuth { signature } = auth_frame else {
        return Err(protocol_error("ServerHello 之后必须发送 client_auth"));
    };
    if !hybrid_signature_valid(
        &peer_public_key,
        &transport_auth_message(ROLE_CLIENT, &transcript),
        &signature,
    )? {
        return Err(CoreError::Forbidden(format!(
            "P2P 身份认证被拒绝：发送方设备 {} 的客户端混合签名校验失败",
            peer.peer_device_id
        )));
    }
    // 只在签名通过后登记 nonce，避免未认证对端污染重放缓存；重复即拒绝。
    if !seen_client_nonces.insert(client_nonce) {
        return Err(CoreError::Forbidden(
            "P2P 身份认证被拒绝：检测到重复使用的客户端 nonce（疑似重放）".to_string(),
        ));
    }
    write_frame(send, &ServerFrame::AuthOk, limit).await?;

    // --- FileOffer：发送方混合签名绑定文件名/大小/SHA-256 到同一 transcript ---
    let offer_frame = read_frame::<ClientFrame>(recv, limit).await?;
    let ClientFrame::FileOffer {
        file_name,
        size_bytes,
        sha256_hex,
        signature,
    } = offer_frame
    else {
        return Err(protocol_error("认证通过后必须发送 file_offer"));
    };
    // 先对原始字段验签，再做语义校验，确保最终接受的每个字段都受发送方混合签名保护。
    let offer_message = file_offer_message(&transcript, &file_name, size_bytes, &sha256_hex);
    if !hybrid_signature_valid(&peer_public_key, &offer_message, &signature)? {
        return Err(CoreError::Forbidden(
            "P2P 文件清单签名校验失败：文件元数据被篡改或并非由已 pin 的发送方签发".to_string(),
        ));
    }
    let safe_name = sanitize_file_name(&file_name)?;
    if !is_lowercase_sha256_hex(&sha256_hex) {
        return Err(CoreError::Validation(
            "P2P 文件清单的 sha256_hex 必须为 64 位小写十六进制".to_string(),
        ));
    }
    if size_bytes > config.max_file_size_bytes {
        return Err(CoreError::Validation(format!(
            "文件大小 {size_bytes} 字节超过接收上限 {} 字节",
            config.max_file_size_bytes
        )));
    }
    write_frame(send, &ServerFrame::FileAccepted, limit).await?;

    Ok(ServerAuthContext {
        peer_device_id: peer.peer_device_id,
        peer_user_id: peer.peer_user_id,
        transcript,
        file_name: safe_name,
        size_bytes,
        sha256_hex,
    })
}

/// 创建接收目录内独占的随机临时文件（`create_new` 保证不会跟随/覆盖已有路径）。
async fn create_temp_file(root: &Path) -> CoreResult<(PathBuf, tokio::fs::File)> {
    for _ in 0..8 {
        let token = random_token_hex()?;
        let path = root.join(format!(
            "{P2P_TEMP_FILE_PREFIX}{token}{P2P_TEMP_FILE_SUFFIX}"
        ));
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
        {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(CoreError::Io(err)),
        }
    }
    Err(CoreError::Conflict(
        "无法在接收目录中创建唯一的 P2P 临时文件".to_string(),
    ))
}

/// 接收文件字节流到临时文件、校验大小/SHA-256 后不覆盖发布。返回实际落盘文件名。
async fn receive_and_publish(
    recv: &mut RecvStream,
    mut temp_file: tokio::fs::File,
    temp_path: &Path,
    context: &ServerAuthContext,
    root: &Path,
    config: &P2pReceiveConfig,
) -> CoreResult<String> {
    let received_sha256 = match timeout(
        config.transfer_timeout,
        receive_file_body(recv, &mut temp_file, context.size_bytes, config.io_timeout),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err(timeout_error("接收文件数据超过单文件总传输时限")),
    };
    temp_file.flush().await.map_err(|err| {
        CoreError::Io(std::io::Error::new(
            err.kind(),
            format!("刷新 P2P 临时文件失败：{err}"),
        ))
    })?;
    // 关闭临时文件句柄后再发布（Windows 上更稳妥，且确保所有写入完成）。
    drop(temp_file);
    if received_sha256 != context.sha256_hex {
        return Err(CoreError::Validation(format!(
            "文件 SHA-256 校验失败：文件清单声明 {}，实际接收 {} 字节的摘要为 {}",
            context.sha256_hex, context.size_bytes, received_sha256
        )));
    }
    publish_no_clobber(temp_path, root, &context.file_name).await
}

/// 从 QUIC 流中精确读取 `size_bytes` 字节并写入临时文件；使用 256 KiB 有界缓冲与分块超时。
async fn receive_file_body(
    recv: &mut RecvStream,
    file: &mut tokio::fs::File,
    size_bytes: u64,
    io_timeout: Duration,
) -> CoreResult<String> {
    let mut hasher = Sha256::new();
    let mut remaining = size_bytes;
    let mut buffer = vec![0_u8; P2P_CHUNK_BYTES];
    while remaining > 0 {
        let want = remaining.min(P2P_CHUNK_BYTES as u64) as usize;
        match timeout(io_timeout, recv.read_exact(&mut buffer[..want])).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return Err(transport_error(format!(
                    "读取文件数据失败（实际字节数少于清单声明或连接中断）：{err}"
                )));
            }
            Err(_) => return Err(timeout_error("读取文件数据分块超时")),
        }
        hasher.update(&buffer[..want]);
        file.write_all(&buffer[..want]).await.map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("写入 P2P 临时文件失败：{err}"),
            ))
        })?;
        remaining -= want as u64;
    }
    Ok(hex::encode(hasher.finalize()))
}

/// 原子且不覆盖地发布临时文件：对候选名执行硬链接（目标已存在时返回 `AlreadyExists`，绝不覆盖
/// 已有文件/符号链接/目录）；成功后再删除临时文件。同名冲突时确定性地尝试 `stem (1).ext`、
/// `stem (2).ext` …；所有失败路径都不会留下半成品最终文件。
async fn publish_no_clobber(
    temp_path: &Path,
    root: &Path,
    requested_name: &str,
) -> CoreResult<String> {
    for attempt in 0..=P2P_MAX_COLLISION_ATTEMPTS {
        let candidate = collision_candidate_name(requested_name, attempt);
        let candidate = sanitize_file_name(&candidate)
            .map_err(|_| CoreError::Conflict("无法为不覆盖发布生成安全的候选文件名".to_string()))?;
        let final_path = root.join(&candidate);
        #[cfg(target_os = "android")]
        {
            // WHY: Android SELinux 禁止 linkat/hard_link（EACCES os error 13）；先检存在再同目录原子 rename。
            if tokio::fs::try_exists(&final_path).await.unwrap_or(false) {
                continue;
            }
            tokio::fs::rename(temp_path, &final_path).await?;
            return Ok(candidate);
        }
        #[cfg(not(target_os = "android"))]
        match tokio::fs::hard_link(temp_path, &final_path).await {
            Ok(()) => {
                if let Err(err) = tokio::fs::remove_file(temp_path).await {
                    // 发布已成功但临时文件清理失败：回滚最终文件，保持“不残留”语义并返回错误。
                    let _ = tokio::fs::remove_file(&final_path).await;
                    return Err(CoreError::Io(std::io::Error::new(
                        err.kind(),
                        format!("删除 P2P 临时文件失败，已回滚发布：{err}"),
                    )));
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CoreError::Io(std::io::Error::new(
                    err.kind(),
                    format!("发布接收文件到 {} 失败：{err}", final_path.display()),
                )));
            }
        }
    }
    Err(CoreError::Conflict(
        "接收目录中同名文件数量过多，无法生成不覆盖的新文件名".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// 发送端连接处理
// ---------------------------------------------------------------------------

/// 发送端一次文件传输所需的会话上下文。
struct ClientSession<'a> {
    own_device_id: &'a str,
    own_signing_key: &'a HybridSigningKey,
    recipient: &'a PeerVaultKeyRecord,
    recipient_public_key: &'a HybridPublicKey,
    file: &'a mut tokio::fs::File,
    file_name: &'a str,
    size_bytes: u64,
    sha256_hex: &'a str,
    config: &'a P2pSendConfig,
    /// 从本次客户端 QUIC/TLS 连接导出的 32 字节通道绑定材料。
    channel_binding: &'a [u8; CHANNEL_BINDING_BYTES],
}

/// 第一遍本地读取：计算恰好 `size_bytes` 字节的 SHA-256，并确认文件没有变长（随后必须 EOF）。
async fn hash_file_snapshot(file: &mut tokio::fs::File, size_bytes: u64) -> CoreResult<String> {
    let mut hasher = Sha256::new();
    let mut remaining = size_bytes;
    let mut buffer = vec![0_u8; P2P_CHUNK_BYTES];
    while remaining > 0 {
        let want = remaining.min(P2P_CHUNK_BYTES as u64) as usize;
        file.read_exact(&mut buffer[..want]).await.map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("读取待发送文件失败（文件可能在准备期间被截断）：{err}"),
            ))
        })?;
        hasher.update(&buffer[..want]);
        remaining -= want as u64;
    }
    let mut extra = [0_u8; 1];
    if file.read(&mut extra).await.map_err(CoreError::Io)? != 0 {
        return Err(CoreError::Conflict(
            "源文件在准备发送期间大小发生变化，请重试".to_string(),
        ));
    }
    Ok(hex::encode(hasher.finalize()))
}

/// 第二遍本地读取并发送到 QUIC 流：读 `size_bytes` 字节（有界 256 KiB 分块），逐块超时。
/// 返回实际发送字节的 SHA-256，由调用方与已签名清单比对；若文件被并发修改则中止且不发送 Done
/// 请求（发送端从不发送 Done；接收端会因哈希/大小不符拒绝并清理）。
async fn send_file_body(
    send: &mut SendStream,
    file: &mut tokio::fs::File,
    size_bytes: u64,
    io_timeout: Duration,
) -> CoreResult<String> {
    let mut hasher = Sha256::new();
    let mut remaining = size_bytes;
    let mut buffer = vec![0_u8; P2P_CHUNK_BYTES];
    while remaining > 0 {
        let want = remaining.min(P2P_CHUNK_BYTES as u64) as usize;
        file.read_exact(&mut buffer[..want]).await.map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("发送期间读取源文件失败（文件可能被截断）：{err}"),
            ))
        })?;
        hasher.update(&buffer[..want]);
        match timeout(io_timeout, send.write_all(&buffer[..want])).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return Err(transport_error(format!("发送文件数据失败：{err}")));
            }
            Err(_) => return Err(timeout_error("发送文件数据分块超时")),
        }
        remaining -= want as u64;
    }
    Ok(hex::encode(hasher.finalize()))
}

/// 发送端完整会话：双向认证（验证 ServerHello 混合签名、提交 ClientAuth）→ 签名 FileOffer →
/// 流式发送 → 验证签名 Done 确认。
async fn client_file_session(
    connection: &Connection,
    session: &mut ClientSession<'_>,
) -> CoreResult<P2pSendOutcome> {
    let handshake_timeout = session.config.handshake_timeout;
    let (mut send, mut recv) = match timeout(handshake_timeout, connection.open_bi()).await {
        Ok(Ok(streams)) => streams,
        Ok(Err(err)) => return Err(transport_error(format!("打开 QUIC 双向流失败：{err}"))),
        Err(_) => return Err(timeout_error("打开 QUIC 双向流超时")),
    };

    // 认证 + 文件清单协商（整个阶段共享 handshake_timeout 上限），不发送任何文件数据。
    let transcript = match timeout(
        handshake_timeout,
        client_authenticate_and_offer(&mut send, &mut recv, session),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err(timeout_error("P2P 身份认证与文件清单协商超时")),
    };

    // 文件已被打开且第一遍哈希完成；回到开头进行第二遍读取并发送。
    session
        .file
        .seek(std::io::SeekFrom::Start(0))
        .await
        .map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("定位待发送文件失败：{err}"),
            ))
        })?;
    let sent_sha256 = match timeout(
        session.config.transfer_timeout,
        send_file_body(
            &mut send,
            &mut *session.file,
            session.size_bytes,
            session.config.io_timeout,
        ),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err(timeout_error("发送文件数据超过单文件总传输时限")),
    };
    if sent_sha256 != session.sha256_hex {
        // 源文件内容在哈希后发生变化：不能请求接收方确认；重置发送流让接收端丢弃未完成数据。
        let _ = send.reset(0_u32.into());
        return Err(CoreError::Conflict(
            "源文件在发送过程中被修改，已中止传输且未发布任何文件".to_string(),
        ));
    }
    send.finish()
        .map_err(|err| transport_error(format!("结束文件数据流失败：{err}")))?;

    // 等待接收方完成确认（Done 或 Error）；Done 必须通过已 pin 接收方混合公钥验签。
    let done_frame = match timeout(
        session.config.io_timeout,
        read_frame::<ServerFrame>(&mut recv, session.config.io_timeout),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err(timeout_error("等待接收方完成确认超时")),
    };
    let (saved_name, done_size_bytes, done_sha256_hex, done_signature) = match done_frame {
        ServerFrame::Done {
            saved_name,
            size_bytes,
            sha256_hex,
            signature,
        } => (saved_name, size_bytes, sha256_hex, signature),
        ServerFrame::Error { code, message } => return Err(remote_error(&code, &message)),
        other => {
            return Err(protocol_error(format!(
                "发送完成后接收方必须返回 done 或 error，实际为 {other:?}"
            )));
        }
    };
    let done_message =
        file_done_message(&transcript, &saved_name, done_size_bytes, &done_sha256_hex);
    if !hybrid_signature_valid(session.recipient_public_key, &done_message, &done_signature)? {
        return Err(CoreError::Forbidden(
            "P2P 完成确认签名无效：Done 帧并非由已 pin 的接收方签发或内容被篡改".to_string(),
        ));
    }
    let saved_name = sanitize_file_name(&saved_name)?;
    if done_size_bytes != session.size_bytes {
        return Err(protocol_error("接收方 Done 确认的文件大小与发送清单不一致"));
    }
    if done_sha256_hex != session.sha256_hex {
        return Err(protocol_error(
            "接收方 Done 确认的 SHA-256 与发送清单不一致",
        ));
    }
    Ok(P2pSendOutcome {
        recipient_device_id: session.recipient.peer_device_id.clone(),
        recipient_user_id: session.recipient.peer_user_id.clone(),
        file_name: session.file_name.to_string(),
        saved_name,
        size_bytes: session.size_bytes,
        sha256_hex: session.sha256_hex.to_string(),
    })
}

/// 发送端握手/认证/清单协商：ClientHello → 验证 ServerHello 的接收方身份与混合签名 →
/// ClientAuth → 等待 AuthOk → 发送带混合签名的 FileOffer → 等待 FileAccepted。
async fn client_authenticate_and_offer(
    send: &mut SendStream,
    recv: &mut RecvStream,
    session: &ClientSession<'_>,
) -> CoreResult<String> {
    let limit = session.config.handshake_timeout;

    // --- ClientHello ---
    let client_nonce = random_nonce()?;
    let client_nonce_hex = encode_nonce(&client_nonce);
    write_frame(
        send,
        &ClientFrame::ClientHello {
            protocol: P2P_PROTOCOL.to_string(),
            version: P2P_PROTOCOL_VERSION,
            sender_device_id: session.own_device_id.to_string(),
            recipient_device_id: session.recipient.peer_device_id.clone(),
            client_nonce: client_nonce_hex.clone(),
        },
        limit,
    )
    .await?;

    // --- ServerHello：先验证已 pin 的接收方设备 ID、nonce 回显与混合签名 ---
    let hello_frame = read_frame::<ServerFrame>(recv, limit).await?;
    let (server_device_id, server_nonce_hex, server_signature) = match hello_frame {
        ServerFrame::ServerHello {
            protocol,
            version,
            server_device_id,
            client_nonce: echoed_client_nonce,
            server_nonce,
            signature,
        } => {
            if protocol != P2P_PROTOCOL || version != P2P_PROTOCOL_VERSION {
                return Err(protocol_error(format!(
                    "接收方 ServerHello 的协议/版本不受支持（protocol={protocol}, version={version}）"
                )));
            }
            if echoed_client_nonce != client_nonce_hex {
                return Err(protocol_error(
                    "接收方 ServerHello 未正确回显本次客户端 nonce",
                ));
            }
            (server_device_id, server_nonce, signature)
        }
        ServerFrame::Error { code, message } => return Err(remote_error(&code, &message)),
        _ => return Err(protocol_error("接收方首帧必须是 server_hello 或 error")),
    };
    if server_device_id != session.recipient.peer_device_id {
        return Err(CoreError::Forbidden(format!(
            "P2P 接收方身份认证失败：ServerHello 设备 ID 与本机 peer_cache 固定的接收方设备 {} 不一致",
            session.recipient.peer_device_id
        )));
    }
    let server_nonce = decode_nonce(&server_nonce_hex, "server_nonce")?;
    if server_nonce == client_nonce {
        return Err(protocol_error(
            "接收方 server_nonce 与 client_nonce 相同，拒绝复用 nonce 的对端",
        ));
    }
    let transcript = build_transcript(
        P2P_PROTOCOL,
        P2P_PROTOCOL_VERSION,
        session.own_device_id,
        &session.recipient.peer_device_id,
        &client_nonce,
        &server_nonce,
        session.channel_binding,
    );
    let server_auth_message = transport_auth_message(ROLE_SERVER, &transcript);
    if !hybrid_signature_valid(
        session.recipient_public_key,
        &server_auth_message,
        &server_signature,
    )? {
        return Err(CoreError::Forbidden(
            "P2P 接收方身份认证失败：ServerHello 混合签名未通过 peer_cache 中物理验证公钥的校验"
                .to_string(),
        ));
    }

    // --- ClientAuth：用本机混合签名密钥签署同一 transcript 的客户端角色消息 ---
    let client_signature = session
        .own_signing_key
        .sign(transport_auth_message(ROLE_CLIENT, &transcript).as_bytes())?;
    write_frame(
        send,
        &ClientFrame::ClientAuth {
            signature: WireSignature::encode(&client_signature),
        },
        limit,
    )
    .await?;
    match read_frame::<ServerFrame>(recv, limit).await? {
        ServerFrame::AuthOk => {}
        ServerFrame::Error { code, message } => return Err(remote_error(&code, &message)),
        other => {
            return Err(protocol_error(format!(
                "client_auth 之后接收方必须返回 auth_ok 或 error，实际为 {other:?}"
            )));
        }
    }

    // --- FileOffer：混合签名绑定 transcript 与文件元数据 ---
    let offer_message = file_offer_message(
        &transcript,
        session.file_name,
        session.size_bytes,
        session.sha256_hex,
    );
    let offer_signature = session.own_signing_key.sign(offer_message.as_bytes())?;
    write_frame(
        send,
        &ClientFrame::FileOffer {
            file_name: session.file_name.to_string(),
            size_bytes: session.size_bytes,
            sha256_hex: session.sha256_hex.to_string(),
            signature: WireSignature::encode(&offer_signature),
        },
        limit,
    )
    .await?;
    match read_frame::<ServerFrame>(recv, limit).await? {
        ServerFrame::FileAccepted => {}
        ServerFrame::Error { code, message } => return Err(remote_error(&code, &message)),
        other => {
            return Err(protocol_error(format!(
                "file_offer 之后接收方必须返回 file_accepted 或 error，实际为 {other:?}"
            )));
        }
    }
    Ok(transcript)
}

#[cfg(test)]
mod tests;
