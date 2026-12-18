//! 模块职责: 语梭 Yusuo 桌面命令行入口 (status / chat / search / vault / p2p / proof verify / sandbox shell & proxy / serve / mcp stdio)。
//! 关键依赖: clap, reqwest, tokio-tungstenite, crossterm, yusuo-core (desktop-api)。
//! 安全不变量: 所有本地 HTTP 调用从仅当前用户可读的 server.json 读取令牌，绝不通过命令行参数明文传令牌。
//! 运维关联: PowerShell 7 / Bash 均可通过 `--json` 与 `ConvertFrom-Json` / `jq` 管道无缝自动化。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size as terminal_size};
use futures_util::{SinkExt, StreamExt};
use reqwest::Method;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio_tungstenite::tungstenite::Message;
use yusuo_core::desktop_api::capability::{
    now_unix_ms, verify_capability_with_issuer_info, CapabilityIssuerPublic,
};
use yusuo_core::desktop_api::discovery::{
    default_discovery_path, read_discovery_file, ServerDiscoveryInfo,
};
use yusuo_core::desktop_api::mcp::{handle_mcp_request, McpJsonRpcRequest};
use yusuo_core::desktop_api::server::start_local_api_server;
use yusuo_core::p2p::{P2pInvite, P2pReceiveConfig};
use yusuo_core::proof::verify_proof_file;
use yusuo_core::vault::{
    decrypt_file, encrypt_file, parse_envelope_container, rewrap_envelope, VaultEnvelopeDocument,
    VaultKeyStore, VaultPublicKey,
};
use yusuo_core::{CoreConfig, PlatformKind, YusuoCore};

#[derive(Debug, Parser)]
#[command(
    name = "yusuo",
    version,
    about = "语梭 Yusuo 抗量子跨端协同 CLI（支持 PowerShell 7 管道、无界面守护与内置 MCP Server）"
)]
struct Cli {
    /// 可选指定自定义 server.json 发现文件路径（默认读取当前用户 runtime/server.json）。
    #[arg(long, global = true)]
    discovery_file: Option<PathBuf>,

    /// 以结构化 JSON 格式输出（便于 PowerShell 7 ConvertFrom-Json 与脚本管道）。
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 查询本机 Core 状态、实测抗量子 TLS 组、同步游标与 LRU 缓存统计。
    Status,
    /// 会话与消息自动化操作。
    Chat {
        #[command(subcommand)]
        action: ChatAction,
    },
    /// 调用本地 SQLite FTS5 trigram 引擎离线全文检索历史消息。
    Search {
        /// 检索关键词（支持中文词组与代码标识符）。
        query: String,
        /// 可选限定会话 ID。
        #[arg(long)]
        conversation_id: Option<String>,
        /// 返回条数上限。
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// 列出云端 5 GB 个人云盘文件与配额（经本机桌面核心的私有存储代理）。
    Files,
    /// 离线验真 `.yusuo-proof` 抗量子联署存证（不联网、不需要登录或本地守护进程）。
    Proof {
        #[command(subcommand)]
        action: ProofAction,
    },
    /// 管理或离线验证桌面本地 API 的 ML-DSA-65 + Ed25519 受限能力令牌。
    Capability {
        #[command(subcommand)]
        action: CapabilityAction,
    },
    /// 量子保险箱：离线文件加解密（keygen / encrypt / decrypt / rewrap），以及经本机 Core 的在线云保险箱操作（login / key / peers / upload / download / share / shares / revoke / download-share）。
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// 经认证的 QUIC P2P 文件直传（手动邀请；双方需已在 peer_cache 物理核验，无云端中转）。
    P2p {
        #[command(subcommand)]
        action: P2pAction,
    },
    /// 远程办公沙箱：本地全双工 PTY 终端、tmux 结对/围观与 SSH 隧道入口。
    Sandbox {
        #[command(subcommand)]
        action: SandboxAction,
    },
    /// 无界面模式启动共享 Rust Core 与 127.0.0.1 本地 HTTP / SSE / MCP 服务。
    Serve {
        /// 显式声明无界面后台运行模式。
        #[arg(long, default_value_t = true)]
        headless: bool,
        /// 自定义本地数据目录。
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 云端 API 地址（默认 https://yusuo.online）。
        #[arg(long, default_value = "https://yusuo.online")]
        server_url: String,
    },
    /// 启动标准输入输出 MCP JSON-RPC 2.0 桥接（供 Antigravity / Cursor 直接挂载）。
    Mcp {
        /// 自定义本地数据目录。
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 云端 API 地址。
        #[arg(long, default_value = "https://yusuo.online")]
        server_url: String,
    },
}

#[derive(Debug, Subcommand)]
enum ChatAction {
    /// 列出本地会话摘要。
    List,
    /// 向指定会话发送文本消息。
    Send {
        /// 目标会话 ID。
        conversation_id: String,
        /// 消息内容。
        content: String,
    },
}

/// 抗量子联署存证的纯离线操作。
#[derive(Debug, Subcommand)]
enum ProofAction {
    /// 重算摘要并验证 Ed25519 + ML-DSA-65 三方联署；可选复核原文和附件文件哈希。
    Verify {
        /// `.yusuo-proof` 文件路径。
        proof: PathBuf,
        /// 可选原始正文文件，必须与存证内 content_sha256 一致。
        #[arg(long)]
        content: Option<PathBuf>,
        /// 可选原始附件文件，必须与存证内 attachment_sha256 一致。
        #[arg(long)]
        attachment: Option<PathBuf>,
    },
}

/// 本地能力令牌的签发、撤销、元数据列表与离线自验签。
#[derive(Debug, Subcommand)]
enum CapabilityAction {
    /// 由桌面核心签发短时最小权限令牌（需读取本机 server.json 所有者凭据）。
    Issue {
        /// 客户端名称标签（1–64 位字母、数字或 -_. 字符，仅用于归属审计）。
        #[arg(long)]
        client_id: String,
        /// 精确 Scope，可重复传入（例如 chat:read 或 chat:send:conv_a）；不接受通配符。
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// 有效期秒数（60–86400）。
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: u64,
    },
    /// 列出当前进程签发的非秘密能力元数据（不返回 token）。
    List,
    /// 立即撤销指定 jti；后续受限请求下一次即返回 401。
    Revoke {
        /// 令牌唯一 ID（签发响应的 jti，非 token 原文）。
        jti: String,
    },
    /// 只凭 token 文件和可信签发者公钥 JSON 做离线自验签，不读取 server.json、不联网。
    Verify {
        /// 仅含 `yscap1...` 文本的令牌文件（避免在命令行参数暴露 token）。
        #[arg(long)]
        token_file: PathBuf,
        /// 受信签发者公钥 JSON（签发响应的 issuer 对象或 server.json 的 capability_issuer）。
        #[arg(long)]
        issuer_file: PathBuf,
        /// 可选显式 UTC 毫秒时间戳用于时间边界测试；省略则取当前时间。
        #[arg(long)]
        now_ms: Option<i64>,
    },
}

/// 量子保险箱 v1 操作：离线文件加解密（keygen / encrypt / decrypt / rewrap）不读取 server.json、不联网、
/// 不要求已登录；在线云保险箱操作（login / logout / key / peers / upload / download / share / shares /
/// revoke / download-share）经运行中的本机 Core 本地 API 执行，需要已登录的 Core 会话。
#[derive(Debug, Subcommand)]
enum VaultAction {
    /// 幂等生成/读取本机保险箱 KEM 主密钥，并可导出公开公钥包供好友重封装信封。
    Keygen {
        /// 本机数据目录（默认与 `yusuo serve` 相同的用户数据目录；密钥库位于其 vault/keys 下）。
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 将可公开分享的 KEM 公钥包写入此文件（绝不包含私钥）。
        #[arg(long)]
        public_out: Option<PathBuf>,
    },
    /// 流式加密文件为 YUSUO-VAULT v1 密文，并生成仅当前用户可解封的 owner 信封文件。
    Encrypt {
        /// 待加密的原始文件。
        input: PathBuf,
        /// 输出密文路径（必须不存在，失败不会留下半成品）。
        #[arg(long)]
        output: PathBuf,
        /// 输出 owner 信封 JSON 路径（用于上传时提交 vault_envelope_b64）。
        #[arg(long)]
        envelope_out: PathBuf,
        /// 本机数据目录（定位 vault/keys 密钥库）。
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// 解封 owner/接收方信封并流式解密文件；任一 AEAD、长度或摘要校验失败则不产生明文输出。
    Decrypt {
        /// 待解密的 YUSUO-VAULT v1 密文文件。
        input: PathBuf,
        /// 信封 JSON/服务端信封响应/裸 Base64；接收方指纹必须与本机密钥库中的私钥匹配。
        #[arg(long)]
        envelope: PathBuf,
        /// 输出明文路径（必须不存在，认证失败不产生文件）。
        #[arg(long)]
        output: PathBuf,
        /// 本机数据目录（定位 vault/keys 密钥库）。
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// 用本机私钥解封自己的 owner 信封，将同一 DEK 用好友公钥重新封装为专属信封（不重新加密密文）。
    Rewrap {
        /// 自己的 owner 信封 JSON/裸 Base64。
        #[arg(long)]
        envelope: PathBuf,
        /// 经可信渠道获得的好友 KEM 公钥包 JSON。
        #[arg(long)]
        recipient_public_key: PathBuf,
        /// 通过可信渠道核实的 64 位接收方公钥指纹；不匹配则拒绝重封装。
        #[arg(long)]
        expected_recipient_fingerprint: String,
        /// 输出接收方专属信封 JSON 路径（必须不存在）。
        #[arg(long)]
        output: PathBuf,
        /// 本机数据目录（定位 vault/keys 密钥库）。
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// 通过本机 Core 登录云端账号（Owner-only 本地 API；口令绝不回显，推荐经 --password-stdin 传入）。
    Login {
        /// 云端账号用户名。
        #[arg(long)]
        username: String,
        /// 云端账号口令（会暴露在进程参数中；脚本/自动化请改用 --password-stdin）。
        #[arg(long, conflicts_with = "password_stdin")]
        password: Option<String>,
        /// 从标准输入读取一行口令（仅去除行尾 CR/LF，不裁剪其他空白，不回显）。
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
    },
    /// 注销本机 Core 当前云端登录会话（本地数据保留）。
    Logout,
    /// 查看本机保险箱 KEM 公钥状态（`publish` 子命令将其发布到云端）。
    Key {
        #[command(subcommand)]
        action: Option<VaultKeyAction>,
    },
    /// 查看本机缓存的对端保险箱公钥（`refresh` 从云端同步，`verify` 记录物理核验指纹）。
    Peers {
        #[command(subcommand)]
        action: Option<VaultPeersAction>,
    },
    /// 加密并上传文件到云端保险箱（需已登录；路径由本机 Core 进程解析，强烈建议传绝对路径）。
    Upload {
        /// 待加密上传的本地文件路径（相对路径相对于本机 Core 的工作目录，而不是 CLI 工作目录）。
        path: PathBuf,
        /// 云端显示文件名（省略则取路径中的文件名）。
        #[arg(long)]
        name: Option<String>,
    },
    /// 从云端保险箱下载并解密文件到本机指定输出路径（输出路径必须不存在，建议传绝对路径）。
    Download {
        /// 云端保险箱文件 UUID。
        file_id: String,
        /// 输出明文路径（相对路径相对于本机 Core 的工作目录，而不是 CLI 工作目录）。
        output_path: PathBuf,
    },
    /// 将保险箱文件分享给接收方（需已缓存接收方公钥；放宽未核验公钥仅 Owner 可执行）。
    Share {
        /// 云端保险箱文件 UUID。
        file_id: String,
        /// 接收方用户 UUID。
        #[arg(long)]
        recipient_user_id: String,
        /// 可选指定接收方设备 UUID。
        #[arg(long)]
        recipient_device_id: Option<String>,
        /// 允许使用尚未物理核验的接收方公钥（放宽信任策略，Owner-only）。
        #[arg(long)]
        allow_unverified: bool,
        /// 分享授权有效期（秒；省略则采用 Core 默认值）。
        #[arg(long)]
        ttl_seconds: Option<u64>,
    },
    /// 列出保险箱分享授权（默认收到的分享 received；--direction sent 查看自己发出的）。
    Shares {
        /// 分享方向：received（收到的）或 sent（发出的）。
        #[arg(long, default_value = "received", value_parser = ["received", "sent"])]
        direction: String,
    },
    /// 撤销指定的保险箱分享授权。
    Revoke {
        /// 分享授权 UUID。
        grant_id: String,
    },
    /// 下载并解密他人分享给我的保险箱文件到本机指定输出路径（输出路径必须不存在，建议传绝对路径）。
    DownloadShare {
        /// 分享授权 UUID。
        grant_id: String,
        /// 输出明文路径（相对路径相对于本机 Core 的工作目录，而不是 CLI 工作目录）。
        output_path: PathBuf,
    },
}

/// 在线查看/发布本机保险箱 KEM 公钥。
#[derive(Debug, Subcommand)]
enum VaultKeyAction {
    /// 将本机保险箱 KEM 公钥发布到云端（需已登录）。
    Publish,
}

/// 在线同步或物理核验对端保险箱公钥。
#[derive(Debug, Subcommand)]
enum VaultPeersAction {
    /// 从云端刷新指定用户的设备公钥缓存；对端公钥变更默认拒绝，需 --accept-key-change 显式确认。
    Refresh {
        /// 对端用户 UUID。
        #[arg(long)]
        user_id: String,
        /// 明确接受对端公钥变更（会清除其物理核验状态，仅 Owner 可执行；请先经可信渠道重新核对指纹）。
        #[arg(long)]
        accept_key_change: bool,
    },
    /// 用经可信渠道核实的指纹把指定设备公钥标记为“已物理核验”（Owner-only）。
    Verify {
        /// 对端用户 UUID。
        #[arg(long)]
        user_id: String,
        /// 对端设备 UUID。
        #[arg(long)]
        device_id: String,
        /// 经可信渠道核实的 64 位十六进制 KEM 公钥指纹。
        #[arg(
            long = "kem-fingerprint",
            visible_alias = "expected-kem-fingerprint-sha256"
        )]
        kem_fingerprint: String,
        /// 可选：经可信渠道核实的 64 位十六进制签名公钥（Ed25519 + ML-DSA-65）指纹。
        #[arg(
            long = "signer-fingerprint",
            visible_alias = "expected-signer-fingerprint-sha256"
        )]
        signer_fingerprint: Option<String>,
    },
}

/// P2P 直连文件传输子命令（服务端仅用于此前的好友与公钥同步；传输时不经过云端）。
#[derive(Debug, Subcommand)]
enum P2pAction {
    /// 作为接收端监听 QUIC，接收来自已物理核验好友的单个/多个文件；绑定后立即输出邀请 JSON。
    Listen {
        /// 本机数据目录（需含设备身份与已物理核验的 peer_cache；通常与线上 Core/Tauri 相同）。
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 接收文件落盘目录（自动创建；已有同名文件会改名保存，绝不覆盖）。
        #[arg(long)]
        root: PathBuf,
        /// UDP 监听地址；默认全部 IPv4 接口的随机端口。仅本机测试可显式 127.0.0.1:0。
        #[arg(long, default_value = "0.0.0.0:0")]
        bind: SocketAddr,
        /// 可选：在邀请 addresses 中补充的对外主机名或 IP（不含端口）。
        #[arg(long)]
        invite_host: Option<String>,
        /// 将邀请 JSON 写入该新文件（必须不存在；便于发送方 --invite 读取）。
        #[arg(long)]
        invite_out: Option<PathBuf>,
        /// 成功接收多少个文件后退出（被拒绝/失败的连接不计数）；默认 1。
        #[arg(long, default_value_t = 1)]
        max_files: usize,
        /// 可选单文件最大字节数（默认 2 GiB；0 非法）。
        #[arg(long)]
        max_file_bytes: Option<u64>,
    },
    /// 向互信接收方发送单个文件；接收方地址来自其手动邀请文件或显式参数。
    Send {
        /// 待发送的本地文件（建议绝对路径；文件名非法时用 --name 指定安全基础名）。
        file: PathBuf,
        /// 本机数据目录（需含设备身份与已物理核验的接收方 peer_cache）。
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 接收方的邀请 JSON 文件（含 device_id 与 addresses）；与 --peer-device-id/--addr 二选一。
        #[arg(long)]
        invite: Option<PathBuf>,
        /// 接收方设备 UUID（邀请未提供时必须显式给出，且必须已在 peer_cache 物理核验）。
        #[arg(long)]
        peer_device_id: Option<String>,
        /// 接收方 QUIC 地址 host:port（覆盖邀请中的首个地址，便于选择局域网/回环地址）。
        #[arg(long)]
        addr: Option<String>,
        /// 可选覆盖发送文件名（安全单一基础名；缺省使用源文件基础名）。
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SandboxAction {
    /// 连接群组 5 GB 沙箱本地终端；默认独立 shell，--pair 共享 tmux，--watch 只读围观。
    Shell {
        /// 目标群组 UUID。
        group_id: String,
        /// 多人结对共享 tmux 会话（缺省会话名 main）。
        #[arg(long, num_args = 0..=1, default_missing_value = "main", conflicts_with = "watch")]
        pair: Option<String>,
        /// 只读围观 tmux 会话（缺省会话名 main）。
        #[arg(long, num_args = 0..=1, default_missing_value = "main", conflicts_with = "pair")]
        watch: Option<String>,
    },
    /// OpenSSH ProxyCommand 双向字节流隧道（标准输入/输出不与终端提示混写）。
    Proxy {
        /// 目标群组 UUID。
        group_id: String,
        /// 预留的 tmux/会话名。
        #[arg(long, default_value = "main")]
        session: String,
    },
}

fn default_data_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = dirs::data_local_dir().ok_or("无法解析本地数据目录")?;
    Ok(base.join("Yusuo").join("data"))
}

fn load_discovery(
    custom: Option<PathBuf>,
) -> Result<ServerDiscoveryInfo, Box<dyn std::error::Error>> {
    let path = match custom {
        Some(p) => p,
        None => default_discovery_path()?,
    };
    let info = read_discovery_file(&path).map_err(|_| {
        format!(
            "未检测到运行中的语梭桌面核心 ({})；请先启动桌面客户端或运行 `yusuo serve --headless`",
            path.display()
        )
    })?;
    Ok(info)
}

fn build_local_http_client() -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    // WHY: 显式禁用系统代理，防止 Clash/系统代理劫持 127.0.0.1 本地 API 通信
    Ok(reqwest::Client::builder().no_proxy().build()?)
}

fn print_output(value: &Value, as_json: bool) -> Result<(), Box<dyn std::error::Error>> {
    if as_json {
        println!("{}", serde_json::to_string(value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

fn resolve_vault_data_dir(
    data_dir: Option<PathBuf>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    match data_dir {
        Some(path) => Ok(path),
        None => default_data_dir(),
    }
}

/// 解析 P2P 发送目标：邀请文件提供接收方 device_id 与候选地址；显式参数可覆盖地址/校验设备。
/// 邀请不是信任锚：Core 发送前仍要求该 device_id 在 peer_cache 中已物理核验、未吊销且允许 P2P。
fn resolve_p2p_send_target(
    invite_path: Option<&Path>,
    peer_device_id: Option<&str>,
    addr_override: Option<&str>,
) -> Result<(String, SocketAddr), Box<dyn std::error::Error>> {
    use std::net::ToSocketAddrs;

    let invite = match invite_path {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|error| format!("无法读取 P2P 邀请文件 {}：{error}", path.display()))?;
            Some(P2pInvite::from_json(&text)?)
        }
        None => None,
    };
    let explicit_device = peer_device_id
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let chosen_device = match (&invite, explicit_device) {
        (Some(invite), Some(explicit)) => {
            if explicit != invite.device_id {
                return Err(format!(
                    "--peer-device-id（{explicit}）与邀请文件中的 device_id（{}）不一致",
                    invite.device_id
                )
                .into());
            }
            invite.device_id.clone()
        }
        (Some(invite), None) => invite.device_id.clone(),
        (None, Some(explicit)) => explicit.to_string(),
        (None, None) => {
            return Err(
                "缺少接收方身份：请提供 --invite <邀请文件>，或同时提供 --peer-device-id 与 --addr"
                    .into(),
            );
        }
    };
    let chosen_addr = addr_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            invite
                .as_ref()
                .and_then(|value| value.addresses.first().cloned())
        })
        .ok_or("缺少接收方地址：邀请文件没有可用地址，请用 --addr host:port 指定")?;
    let mut resolved = chosen_addr
        .to_socket_addrs()
        .map_err(|error| format!("无法解析 P2P 接收方地址 {chosen_addr}：{error}"))?;
    let socket_addr = resolved
        .next()
        .ok_or_else(|| format!("P2P 接收方地址 {chosen_addr} 未解析出任何套接字地址"))?;
    Ok((chosen_device, socket_addr))
}

fn init_p2p_core(data_dir: Option<PathBuf>) -> Result<YusuoCore, Box<dyn std::error::Error>> {
    let data_dir = resolve_vault_data_dir(data_dir)?;
    // P2P 传输不访问云端；server_url 仅用于初始化 Core 配置，真正信任来自本机 peer_cache 与设备身份。
    Ok(YusuoCore::init(CoreConfig::new(
        data_dir,
        "https://yusuo.online",
        PlatformKind::Desktop,
    ))?)
}

fn staging_path_for(final_path: &Path, tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let parent = final_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!(
        ".yusuo-vault-{tag}-{}.staged",
        uuid::Uuid::now_v7()
    )))
}

/// 将字节写入全新的私有暂存文件；不覆盖已有文件，失败时清理暂存半成品。
fn write_raw_private_new(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    if path.exists() {
        return Err(format!("暂存文件已存在，拒绝覆盖：{}", path.display()).into());
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("无法创建输出文件 {}：{error}", path.display()))?;
    {
        use std::io::Write as _;
        if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(format!("写入输出文件 {} 失败：{error}", path.display()).into());
        }
    }
    Ok(())
}

/// 将已完整写盘的暂存文件原子发布到最终路径；目标已存在时绝不覆盖或删除目标。
fn publish_new_file_no_clobber(
    staged_path: &Path,
    final_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Err(error) = std::fs::hard_link(staged_path, final_path) {
        let _ = std::fs::remove_file(staged_path);
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(format!(
                "输出文件在写入期间被其他进程创建，拒绝覆盖：{}",
                final_path.display()
            )
            .into());
        }
        return Err(format!("发布输出文件 {} 失败：{error}", final_path.display()).into());
    }
    let _ = std::fs::remove_file(staged_path);
    Ok(())
}

/// 以“暂存完整写入 → 原子 no-clobber 发布”新建私有输出文件，拒绝覆盖已有路径。
fn write_new_cli_output(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    if path.exists() {
        return Err(format!("输出文件已存在，拒绝覆盖：{}", path.display()).into());
    }
    let staged_path = staging_path_for(path, "output")?;
    write_raw_private_new(&staged_path, bytes)?;
    publish_new_file_no_clobber(&staged_path, path)
}

fn validate_expected_fingerprint(value: &str) -> Result<String, Box<dyn std::error::Error>> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("--expected-recipient-fingerprint 必须为 64 位十六进制 KEM 公钥指纹".into());
    }
    Ok(normalized)
}

fn encode_query_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(*byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// 仅去除标准输入口令行尾的 CR/LF；保留行首/行尾空格及口令中的其他字符。
fn normalize_password_stdin_line(raw: &str) -> &str {
    raw.trim_end_matches(['\r', '\n'])
}

/// 解析 `vault login` 的口令来源：`--password` 与 `--password-stdin` 二选一。
///
/// SECURITY: 返回的口令只用于组装发往本机 Owner-only 本地 API 的请求体，绝不打印、回显或写入日志。
fn resolve_login_password(
    password: Option<String>,
    password_stdin: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    match (password, password_stdin) {
        (Some(password), false) => Ok(password),
        (None, true) => {
            use std::io::BufRead as _;
            let mut line = String::new();
            let read = std::io::stdin().lock().read_line(&mut line)?;
            if read == 0 {
                return Err("标准输入未提供口令：请用 `--password-stdin` 传入一行口令".into());
            }
            Ok(normalize_password_stdin_line(&line).to_string())
        }
        (Some(_), true) => Err("`--password` 与 `--password-stdin` 不能同时使用".into()),
        (None, false) => Err(
            "未提供口令：请使用 `--password-stdin` 从标准输入读取一行口令（推荐），或使用 `--password <口令>`（会暴露在进程参数中）"
                .into(),
        ),
    }
}

/// 构造 `POST /v1/vault/peers/refresh` 请求体（`accept_key_change` 始终显式给出）。
fn vault_refresh_peer_body(user_id: &str, accept_key_change: bool) -> Value {
    json!({
        "user_id": user_id,
        "accept_key_change": accept_key_change,
    })
}

/// 构造 `POST /v1/vault/peers/verify` 请求体；未提供签名指纹时不发送该可选字段。
fn vault_verify_peer_body(
    user_id: &str,
    device_id: &str,
    kem_fingerprint: &str,
    signer_fingerprint: Option<&str>,
) -> Value {
    let mut body = json!({
        "user_id": user_id,
        "device_id": device_id,
        "expected_kem_fingerprint_sha256": kem_fingerprint,
    });
    if let Some(signer_fingerprint) = signer_fingerprint {
        body["expected_signer_fingerprint_sha256"] = json!(signer_fingerprint);
    }
    body
}

/// 构造 `POST /v1/vault/shares` 请求体；未启用的信任放宽与未提供的可选字段不下发对应键。
fn vault_share_request_body(
    file_id: &str,
    recipient_user_id: &str,
    recipient_device_id: Option<&str>,
    allow_unverified: bool,
    ttl_seconds: Option<u64>,
) -> Value {
    let mut body = json!({
        "file_id": file_id,
        "recipient_user_id": recipient_user_id,
    });
    if let Some(recipient_device_id) = recipient_device_id {
        body["recipient_device_id"] = json!(recipient_device_id);
    }
    if allow_unverified {
        body["allow_unverified_recipient_key"] = json!(true);
    }
    if let Some(ttl_seconds) = ttl_seconds {
        body["ttl_seconds"] = json!(ttl_seconds);
    }
    body
}

/// 构造撤销分享授权的本地 API 路径（grant_id 作为单个路径段做 URL 编码）。
fn vault_share_path(grant_id: &str) -> String {
    format!("/v1/vault/shares/{}", encode_query_component(grant_id))
}

/// 构造下载分享文件的本地 API 路径（grant_id 作为单个路径段做 URL 编码）。
fn vault_share_download_path(grant_id: &str) -> String {
    format!(
        "/v1/vault/shares/{}/download",
        encode_query_component(grant_id)
    )
}

/// 向运行中的本机 Core 本地 API 发送 Owner 令牌请求，返回 HTTP 状态码与原始响应文本。
async fn send_local_api(
    client: &reqwest::Client,
    disc: &ServerDiscoveryInfo,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<(reqwest::StatusCode, String), Box<dyn std::error::Error>> {
    let mut req = client
        .request(method, format!("{}{}", disc.base_url(), path))
        .header("X-Yusuo-Token", &disc.token);
    if let Some(payload) = body {
        req = req.json(&payload);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    Ok((status, text))
}

/// 构造带 HTTP 状态与服务器响应体的错误；已知秘密（发现令牌、口令）一律替换为 `[REDACTED]`。
fn local_api_error(
    action: &str,
    status: reqwest::StatusCode,
    body: &str,
    secrets: &[&str],
) -> Box<dyn std::error::Error> {
    let mut sanitized = body.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            sanitized = sanitized.replace(secret, "[REDACTED]");
        }
    }
    format!("{action}失败（HTTP {status}）：{sanitized}").into()
}

/// 解析本地 API 的 JSON 响应；空响应体视为 JSON null。
fn parse_local_api_json(
    action: &str,
    status: reqwest::StatusCode,
    body: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    if body.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(body).map_err(|error| {
        format!("{action}返回了无法解析的 JSON 响应（HTTP {status}）：{error}").into()
    })
}

/// 以 Owner 令牌调用本地 API：非 2xx 时返回包含 HTTP 状态与服务器响应体的错误（令牌已脱敏）。
async fn local_api_json(
    client: &reqwest::Client,
    disc: &ServerDiscoveryInfo,
    method: Method,
    path: &str,
    body: Option<Value>,
    action: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let (status, text) = send_local_api(client, disc, method, path, body).await?;
    if !status.is_success() {
        return Err(local_api_error(
            action,
            status,
            &text,
            &[disc.token.as_str()],
        ));
    }
    parse_local_api_json(action, status, &text)
}

async fn local_status_value(
    client: &reqwest::Client,
    disc: &ServerDiscoveryInfo,
) -> Result<Value, Box<dyn std::error::Error>> {
    let resp = client
        .get(format!("{}/v1/system/status", disc.base_url()))
        .header("X-Yusuo-Token", &disc.token)
        .send()
        .await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        return Err(format!("读取本地 Core 状态失败（{status}）：{text}").into());
    }
    let value: Value = serde_json::from_str(&text)?;
    if value.get("logged_in").and_then(Value::as_bool) != Some(true) {
        return Err("尚未登录云端账号，请先在桌面端登录后再打开群组沙箱终端".into());
    }
    Ok(value)
}

async fn request_pty_ticket(
    client: &reqwest::Client,
    disc: &ServerDiscoveryInfo,
    group_id: &str,
    mode: &str,
    session: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let resp = client
        .post(format!(
            "{}/v1/groups/{}/sandbox/pty-ticket",
            disc.base_url(),
            group_id
        ))
        .header("X-Yusuo-Token", &disc.token)
        .json(&json!({ "mode": mode, "session": session }))
        .send()
        .await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        return Err(format!("申请沙箱终端票据失败（{status}）：{text}").into());
    }
    Ok(serde_json::from_str(&text)?)
}

fn build_websocket_url(
    server_url: &str,
    websocket_path: &str,
    ticket: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let base = server_url.trim_end_matches('/');
    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if base.starts_with("wss://") || base.starts_with("ws://") {
        base.to_string()
    } else {
        return Err("云端地址必须为 http(s):// 或 ws(s):// 开头".into());
    };
    let path = if websocket_path.starts_with('/') {
        websocket_path.to_string()
    } else {
        format!("/{websocket_path}")
    };
    Ok(format!(
        "{ws_base}{path}?ticket={}",
        encode_query_component(ticket)
    ))
}

struct RawScreenGuard;

impl RawScreenGuard {
    fn enter() -> Result<Self, Box<dyn std::error::Error>> {
        enable_raw_mode()?;
        crossterm::execute!(std::io::stdout(), crossterm::terminal::EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for RawScreenGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = crossterm::execute!(std::io::stdout(), crossterm::terminal::LeaveAlternateScreen);
    }
}

async fn run_pty_session(
    ws_url: &str,
    raw_screen: bool,
    input_enabled: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url).await?;
    let _guard = if raw_screen {
        Some(RawScreenGuard::enter()?)
    } else {
        None
    };
    let (mut ws_sink, mut ws_stream) = ws_stream.split();
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut input_buf = [0_u8; 4096];
    let stdin_open = input_enabled;
    let mut last_size: Option<(u16, u16)> = None;
    let mut resize_tick = tokio::time::interval(Duration::from_millis(400));
    resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            incoming = ws_stream.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        stdout.write_all(&bytes).await?;
                        stdout.flush().await?;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        ws_sink.send(Message::Pong(payload)).await?;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(err)) => return Err(err.into()),
                }
            }
            read_result = stdin.read(&mut input_buf), if stdin_open => {
                let count = read_result?;
                if count == 0 {
                    let _ = ws_sink.send(Message::Close(None)).await;
                    break;
                }
                let bytes = &input_buf[..count];
                if let Some(detach_at) = bytes.iter().position(|byte| *byte == 0x1d) {
                    if detach_at > 0 {
                        ws_sink.send(Message::Binary(bytes[..detach_at].to_vec().into())).await?;
                    }
                    break;
                }
                ws_sink.send(Message::Binary(bytes.to_vec().into())).await?;
            }
            _ = resize_tick.tick() => {
                if let Ok(current_size) = terminal_size() {
                    if last_size != Some(current_size) {
                        last_size = Some(current_size);
                        let frame = json!({
                            "type": "resize",
                            "cols": current_size.0,
                            "rows": current_size.1,
                        });
                        if let Ok(text) = serde_json::to_string(&frame) {
                            ws_sink.send(Message::Text(text.into())).await?;
                        }
                    }
                }
            }
            _ = tokio::signal::ctrl_c(), if !input_enabled => {
                break;
            }
        }
    }
    let _ = ws_sink.send(Message::Close(None)).await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Status => {
            let disc = load_discovery(cli.discovery_file)?;
            let client = build_local_http_client()?;
            let resp: Value = client
                .get(format!("{}/v1/system/status", disc.base_url()))
                .header("X-Yusuo-Token", &disc.token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            print_output(&resp, cli.json)?;
        }
        Commands::Chat { action } => {
            let disc = load_discovery(cli.discovery_file)?;
            let client = build_local_http_client()?;
            match action {
                ChatAction::List => {
                    let resp: Value = client
                        .get(format!("{}/v1/conversations", disc.base_url()))
                        .header("X-Yusuo-Token", &disc.token)
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    print_output(&resp, cli.json)?;
                }
                ChatAction::Send {
                    conversation_id,
                    content,
                } => {
                    let resp: Value = client
                        .post(format!(
                            "{}/v1/conversations/{}/messages",
                            disc.base_url(),
                            conversation_id
                        ))
                        .header("X-Yusuo-Token", &disc.token)
                        .json(&json!({ "content": content }))
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    print_output(&resp, cli.json)?;
                }
            }
        }
        Commands::Search {
            query,
            conversation_id,
            limit,
        } => {
            let disc = load_discovery(cli.discovery_file)?;
            let client = build_local_http_client()?;
            let mut req = client
                .get(format!("{}/v1/search", disc.base_url()))
                .header("X-Yusuo-Token", &disc.token)
                .query(&[("q", query), ("limit", limit.to_string())]);
            if let Some(cid) = conversation_id {
                req = req.query(&[("conversation_id", cid)]);
            }
            let resp: Value = req.send().await?.error_for_status()?.json().await?;
            print_output(&resp, cli.json)?;
        }
        Commands::Files => {
            let disc = load_discovery(cli.discovery_file)?;
            let client = build_local_http_client()?;
            let resp: Value = client
                .get(format!("{}/v1/files", disc.base_url()))
                .header("X-Yusuo-Token", &disc.token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            print_output(&resp, cli.json)?;
        }
        Commands::Proof { action } => match action {
            ProofAction::Verify {
                proof,
                content,
                attachment,
            } => {
                let report = verify_proof_file(&proof, content.as_deref(), attachment.as_deref())?;
                print_output(&serde_json::to_value(report)?, cli.json)?;
            }
        },
        Commands::Capability { action } => match action {
            CapabilityAction::Issue {
                client_id,
                scopes,
                ttl_seconds,
            } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let resp = client
                    .post(format!("{}/v1/capabilities", disc.base_url()))
                    .header("X-Yusuo-Token", &disc.token)
                    .json(&json!({
                        "client_id": client_id,
                        "scopes": scopes,
                        "ttl_seconds": ttl_seconds,
                    }))
                    .send()
                    .await?;
                let status = resp.status();
                let text = resp.text().await?;
                if !status.is_success() {
                    return Err(format!("签发本地能力令牌失败（{status}）：{text}").into());
                }
                let value: Value = serde_json::from_str(&text)?;
                print_output(&value, cli.json)?;
            }
            CapabilityAction::List => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let resp = client
                    .get(format!("{}/v1/capabilities", disc.base_url()))
                    .header("X-Yusuo-Token", &disc.token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<Value>()
                    .await?;
                print_output(&resp, cli.json)?;
            }
            CapabilityAction::Revoke { jti } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let resp = client
                    .post(format!(
                        "{}/v1/capabilities/{}/revoke",
                        disc.base_url(),
                        encode_query_component(&jti)
                    ))
                    .header("X-Yusuo-Token", &disc.token)
                    .send()
                    .await?;
                let status = resp.status();
                let text = resp.text().await?;
                if !status.is_success() {
                    return Err(format!("撤销本地能力令牌失败（{status}）：{text}").into());
                }
                let value: Value = serde_json::from_str(&text)?;
                print_output(&value, cli.json)?;
            }
            CapabilityAction::Verify {
                token_file,
                issuer_file,
                now_ms,
            } => {
                let token = std::fs::read_to_string(&token_file)?.trim().to_string();
                let issuer: CapabilityIssuerPublic =
                    serde_json::from_str(&std::fs::read_to_string(&issuer_file)?)?;
                let verified = verify_capability_with_issuer_info(
                    &token,
                    &issuer,
                    now_ms.unwrap_or_else(now_unix_ms),
                )?;
                print_output(
                    &json!({
                        "valid": true,
                        "offline_only": true,
                        "revocation_checked": false,
                        "capability": serde_json::to_value(verified)?,
                    }),
                    cli.json,
                )?;
            }
        },
        Commands::Vault { action } => match action {
            VaultAction::Keygen {
                data_dir,
                public_out,
            } => {
                let data_dir = resolve_vault_data_dir(data_dir)?;
                let store = VaultKeyStore::for_data_dir(&data_dir);
                let public = store.ensure_current_key()?;
                let bundle = public.to_bundle();
                let mut output = json!({
                    "status": "ready",
                    "offline_only": true,
                    "key_protection": store.protection_mode(),
                    "key_store": store.root().to_string_lossy(),
                    "fingerprint_sha256": public.fingerprint_sha256_hex(),
                    "public_bundle": bundle,
                    "private_key_exported": false,
                });
                if let Some(path) = public_out {
                    let public_bytes = serde_json::to_vec_pretty(&bundle)?;
                    write_new_cli_output(&path, &public_bytes)?;
                    output["public_out"] = json!(path.to_string_lossy());
                }
                print_output(&output, cli.json)?;
            }
            VaultAction::Encrypt {
                input,
                output,
                envelope_out,
                data_dir,
            } => {
                let data_dir = resolve_vault_data_dir(data_dir)?;
                let store = VaultKeyStore::for_data_dir(&data_dir);
                let recipient = store
                    .current_public_key()?
                    .ok_or("尚未生成保险箱 KEM 密钥；请先运行 `yusuo vault keygen`，再重试加密")?;
                if output == envelope_out {
                    return Err("密文输出路径与信封输出路径不能相同".into());
                }
                if output.exists() {
                    return Err(
                        format!("密文输出文件已存在，拒绝覆盖：{}", output.display()).into(),
                    );
                }
                if envelope_out.exists() {
                    return Err(format!(
                        "信封输出文件已存在，拒绝覆盖：{}",
                        envelope_out.display()
                    )
                    .into());
                }
                // SECURITY: 先把密文完整写入同目录暂存文件，再原子发布信封，最后无覆盖发布密文；
                // 避免进程在“最终密文已出现、owner 信封尚未落盘”的窗口崩溃，留下 DEK 仅存于内存的孤儿密文。
                let staged_output = staging_path_for(&output, "ciphertext")?;
                let outcome = encrypt_file(&input, &staged_output, &recipient)?;
                let document = VaultEnvelopeDocument::from_envelope(&outcome.envelope);
                let envelope_bytes = serde_json::to_vec_pretty(&document)?;
                if let Err(error) = write_new_cli_output(&envelope_out, &envelope_bytes) {
                    let _ = std::fs::remove_file(&staged_output);
                    return Err(error);
                }
                if let Err(error) = publish_new_file_no_clobber(&staged_output, &output) {
                    // 目标在发布前被竞争创建：清理本次已发布的信封与暂存密文，不改动竞争者的输出。
                    let _ = std::fs::remove_file(&envelope_out);
                    return Err(error);
                }
                print_output(
                    &json!({
                        "status": "encrypted",
                        "offline_only": true,
                        "key_protection": store.protection_mode(),
                        "input": input.to_string_lossy(),
                        "output": output.to_string_lossy(),
                        "envelope_out": envelope_out.to_string_lossy(),
                        "report": outcome.report,
                    }),
                    cli.json,
                )?;
            }
            VaultAction::Decrypt {
                input,
                envelope,
                output,
                data_dir,
            } => {
                let data_dir = resolve_vault_data_dir(data_dir)?;
                let store = VaultKeyStore::for_data_dir(&data_dir);
                let envelope_bytes = std::fs::read(&envelope)
                    .map_err(|error| format!("无法读取信封文件 {}：{error}", envelope.display()))?;
                let parsed_envelope = parse_envelope_container(&envelope_bytes)?;
                let recipient_fingerprint = parsed_envelope.recipient_fingerprint_sha256();
                let keypair = store.unlock(&recipient_fingerprint)?;
                let report = decrypt_file(&input, &output, &parsed_envelope, &keypair)?;
                print_output(
                    &json!({
                        "status": "decrypted",
                        "offline_only": true,
                        "key_protection": store.protection_mode(),
                        "input": input.to_string_lossy(),
                        "output": output.to_string_lossy(),
                        "report": report,
                    }),
                    cli.json,
                )?;
            }
            VaultAction::Rewrap {
                envelope,
                recipient_public_key,
                expected_recipient_fingerprint,
                output,
                data_dir,
            } => {
                let data_dir = resolve_vault_data_dir(data_dir)?;
                let store = VaultKeyStore::for_data_dir(&data_dir);
                let expected_fingerprint =
                    validate_expected_fingerprint(&expected_recipient_fingerprint)?;
                let owner_envelope_bytes = std::fs::read(&envelope).map_err(|error| {
                    format!("无法读取 owner 信封文件 {}：{error}", envelope.display())
                })?;
                let owner_envelope = parse_envelope_container(&owner_envelope_bytes)?;
                let owner_fingerprint = owner_envelope.recipient_fingerprint_sha256();
                let owner_keypair = store.unlock(&owner_fingerprint)?;
                let recipient_json =
                    std::fs::read_to_string(&recipient_public_key).map_err(|error| {
                        format!(
                            "无法读取接收方公钥包 {}：{error}",
                            recipient_public_key.display()
                        )
                    })?;
                let recipient = VaultPublicKey::from_bundle_json(&recipient_json)?;
                if recipient.fingerprint_sha256_hex() != expected_fingerprint {
                    return Err(
                        "接收方公钥包指纹与 --expected-recipient-fingerprint 不一致，拒绝重封装"
                            .into(),
                    );
                }
                let rewrapped = rewrap_envelope(&owner_envelope, &owner_keypair, &recipient)?;
                let document = VaultEnvelopeDocument::from_envelope(&rewrapped.envelope);
                let envelope_bytes = serde_json::to_vec_pretty(&document)?;
                write_new_cli_output(&output, &envelope_bytes)?;
                print_output(
                    &json!({
                        "status": "rewrapped",
                        "offline_only": true,
                        "key_protection": store.protection_mode(),
                        "vault_id": rewrapped.metadata.vault_id().to_string(),
                        "recipient_fingerprint_sha256": recipient.fingerprint_sha256_hex(),
                        "recipient_fingerprint_confirmed": true,
                        "envelope_out": output.to_string_lossy(),
                    }),
                    cli.json,
                )?;
            }
            VaultAction::Login {
                username,
                password,
                password_stdin,
            } => {
                // SECURITY: 先解析口令（缺失时给出明确指引），再访问本地发现文件；口令绝不打印。
                let password = resolve_login_password(password, password_stdin)?;
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let (status, text) = send_local_api(
                    &client,
                    &disc,
                    Method::POST,
                    "/v1/auth/login",
                    Some(json!({ "username": username, "password": password })),
                )
                .await?;
                if !status.is_success() {
                    return Err(local_api_error(
                        "本地登录",
                        status,
                        &text,
                        &[disc.token.as_str(), password.as_str()],
                    ));
                }
                let value = parse_local_api_json("本地登录", status, &text)?;
                print_output(&value, cli.json)?;
            }
            VaultAction::Logout => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let value = local_api_json(
                    &client,
                    &disc,
                    Method::POST,
                    "/v1/auth/logout",
                    None,
                    "本地登出",
                )
                .await?;
                print_output(&value, cli.json)?;
            }
            VaultAction::Key { action } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let (method, path, action_label) = match action {
                    None => (Method::GET, "/v1/vault/key", "读取本机保险箱公钥"),
                    Some(VaultKeyAction::Publish) => {
                        (Method::POST, "/v1/vault/key/publish", "发布保险箱公钥")
                    }
                };
                let value =
                    local_api_json(&client, &disc, method, path, None, action_label).await?;
                print_output(&value, cli.json)?;
            }
            VaultAction::Peers { action } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let value = match action {
                    None => {
                        local_api_json(
                            &client,
                            &disc,
                            Method::GET,
                            "/v1/vault/peers",
                            None,
                            "列出对端保险箱公钥",
                        )
                        .await?
                    }
                    Some(VaultPeersAction::Refresh {
                        user_id,
                        accept_key_change,
                    }) => {
                        local_api_json(
                            &client,
                            &disc,
                            Method::POST,
                            "/v1/vault/peers/refresh",
                            Some(vault_refresh_peer_body(&user_id, accept_key_change)),
                            "刷新对端保险箱公钥",
                        )
                        .await?
                    }
                    Some(VaultPeersAction::Verify {
                        user_id,
                        device_id,
                        kem_fingerprint,
                        signer_fingerprint,
                    }) => {
                        local_api_json(
                            &client,
                            &disc,
                            Method::POST,
                            "/v1/vault/peers/verify",
                            Some(vault_verify_peer_body(
                                &user_id,
                                &device_id,
                                &kem_fingerprint,
                                signer_fingerprint.as_deref(),
                            )),
                            "记录对端保险箱公钥物理核验",
                        )
                        .await?
                    }
                };
                print_output(&value, cli.json)?;
            }
            VaultAction::Upload { path, name } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let mut body = json!({ "path": path.to_string_lossy() });
                if let Some(name) = name {
                    body["name"] = json!(name);
                }
                let value = local_api_json(
                    &client,
                    &disc,
                    Method::POST,
                    "/v1/vault/files/upload",
                    Some(body),
                    "上传保险箱文件",
                )
                .await?;
                print_output(&value, cli.json)?;
            }
            VaultAction::Download {
                file_id,
                output_path,
            } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let value = local_api_json(
                    &client,
                    &disc,
                    Method::POST,
                    "/v1/vault/files/download",
                    Some(json!({
                        "file_id": file_id,
                        "output_path": output_path.to_string_lossy(),
                    })),
                    "下载保险箱文件",
                )
                .await?;
                print_output(&value, cli.json)?;
            }
            VaultAction::Share {
                file_id,
                recipient_user_id,
                recipient_device_id,
                allow_unverified,
                ttl_seconds,
            } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let value = local_api_json(
                    &client,
                    &disc,
                    Method::POST,
                    "/v1/vault/shares",
                    Some(vault_share_request_body(
                        &file_id,
                        &recipient_user_id,
                        recipient_device_id.as_deref(),
                        allow_unverified,
                        ttl_seconds,
                    )),
                    "创建保险箱分享",
                )
                .await?;
                print_output(&value, cli.json)?;
            }
            VaultAction::Shares { direction } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let value = local_api_json(
                    &client,
                    &disc,
                    Method::GET,
                    &format!(
                        "/v1/vault/shares?direction={}",
                        encode_query_component(&direction)
                    ),
                    None,
                    "列出保险箱分享",
                )
                .await?;
                print_output(&value, cli.json)?;
            }
            VaultAction::Revoke { grant_id } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let value = local_api_json(
                    &client,
                    &disc,
                    Method::DELETE,
                    &vault_share_path(&grant_id),
                    None,
                    "撤销保险箱分享",
                )
                .await?;
                print_output(&value, cli.json)?;
            }
            VaultAction::DownloadShare {
                grant_id,
                output_path,
            } => {
                let disc = load_discovery(cli.discovery_file)?;
                let client = build_local_http_client()?;
                let value = local_api_json(
                    &client,
                    &disc,
                    Method::POST,
                    &vault_share_download_path(&grant_id),
                    Some(json!({ "output_path": output_path.to_string_lossy() })),
                    "下载保险箱分享文件",
                )
                .await?;
                print_output(&value, cli.json)?;
            }
        },
        Commands::P2p { action } => match action {
            P2pAction::Listen {
                data_dir,
                root,
                bind,
                invite_host,
                invite_out,
                max_files,
                max_file_bytes,
            } => {
                let core = init_p2p_core(data_dir)?;
                if max_files == 0 {
                    return Err("--max-files 必须大于等于 1".into());
                }
                if let Some(limit) = max_file_bytes {
                    if limit == 0 {
                        return Err("--max-file-bytes 必须大于 0".into());
                    }
                }
                if let Some(path) = &invite_out {
                    if path.exists() {
                        return Err(
                            format!("邀请输出文件已存在，拒绝覆盖：{}", path.display()).into()
                        );
                    }
                    if let Some(parent) =
                        path.parent().filter(|value| !value.as_os_str().is_empty())
                    {
                        if !parent.is_dir() {
                            return Err(format!(
                                "邀请输出文件所在目录不存在：{}",
                                parent.display()
                            )
                            .into());
                        }
                    }
                }
                let mut config = P2pReceiveConfig::new(bind, &root, max_files);
                config.invite_host = invite_host;
                if let Some(limit) = max_file_bytes {
                    config.max_file_size_bytes = limit;
                }
                let invite_error: Arc<std::sync::Mutex<Option<String>>> =
                    Arc::new(std::sync::Mutex::new(None));
                let callback_error = Arc::clone(&invite_error);
                let callback_invite_out = invite_out.clone();
                let as_json = cli.json;
                let outcomes = core
                    .p2p_receive_files_with_config(config, move |invite: &P2pInvite| {
                        let text = if as_json {
                            invite.to_json()
                        } else {
                            invite.to_json_pretty()
                        };
                        match text {
                            Ok(text) => {
                                println!("{text}");
                                // WHY: 自动化脚本通过 stdout 解析邀请后立即启动发送方；必须显式刷新，避免管道缓冲。
                                let _ = std::io::Write::flush(&mut std::io::stdout());
                                if let Some(path) = &callback_invite_out {
                                    let write_result = std::fs::OpenOptions::new()
                                        .write(true)
                                        .create_new(true)
                                        .open(path)
                                        .and_then(|mut file| {
                                            std::io::Write::write_all(
                                                &mut file,
                                                format!("{text}\n").as_bytes(),
                                            )
                                        });
                                    if let Err(error) = write_result {
                                        if let Ok(mut slot) = callback_error.lock() {
                                            *slot = Some(format!(
                                                "写入 P2P 邀请文件 {} 失败：{error}",
                                                path.display()
                                            ));
                                        }
                                    }
                                }
                            }
                            Err(error) => {
                                if let Ok(mut slot) = callback_error.lock() {
                                    *slot = Some(format!("序列化 P2P 邀请失败：{error}"));
                                }
                            }
                        }
                    })
                    .await?;
                let invite_write_error = invite_error.lock().ok().and_then(|slot| slot.clone());
                if let Some(error) = invite_write_error {
                    return Err(error.into());
                }
                let value = json!({
                    "status": "complete",
                    "received": outcomes,
                });
                print_output(&value, cli.json)?;
            }
            P2pAction::Send {
                file,
                data_dir,
                invite,
                peer_device_id,
                addr,
                name,
            } => {
                let core = init_p2p_core(data_dir)?;
                let (recipient_device_id, socket_addr) = resolve_p2p_send_target(
                    invite.as_deref(),
                    peer_device_id.as_deref(),
                    addr.as_deref(),
                )?;
                let outcome = core
                    .p2p_send_file(&recipient_device_id, socket_addr, &file, name.as_deref())
                    .await?;
                let mut value = serde_json::to_value(outcome)?;
                if let Some(object) = value.as_object_mut() {
                    object.insert("status".to_string(), Value::String("sent".to_string()));
                }
                print_output(&value, cli.json)?;
            }
        },
        Commands::Sandbox { action } => {
            let disc = load_discovery(cli.discovery_file)?;
            let client = build_local_http_client()?;
            match action {
                SandboxAction::Shell {
                    group_id,
                    pair,
                    watch,
                } => {
                    let status = local_status_value(&client, &disc).await?;
                    let server_url = status
                        .get("server_url")
                        .and_then(Value::as_str)
                        .ok_or("本地 Core 状态缺少 server_url")?;
                    let (mode, session, input_enabled, raw_screen) = if let Some(name) = pair {
                        ("pair", name, true, true)
                    } else if let Some(name) = watch {
                        ("watch", name, false, false)
                    } else {
                        ("shell", "main".to_string(), true, true)
                    };
                    let ticket =
                        request_pty_ticket(&client, &disc, &group_id, mode, &session).await?;
                    let ticket_value = ticket
                        .get("ticket")
                        .and_then(Value::as_str)
                        .ok_or("云端未返回 PTY 票据")?;
                    let websocket_path = ticket
                        .get("websocket_path")
                        .and_then(Value::as_str)
                        .ok_or("云端未返回 WebSocket 路径")?;
                    let ws_url = build_websocket_url(server_url, websocket_path, ticket_value)?;
                    run_pty_session(&ws_url, raw_screen, input_enabled).await?;
                }
                SandboxAction::Proxy { group_id, session } => {
                    let status = local_status_value(&client, &disc).await?;
                    let server_url = status
                        .get("server_url")
                        .and_then(Value::as_str)
                        .ok_or("本地 Core 状态缺少 server_url")?;
                    let ticket =
                        request_pty_ticket(&client, &disc, &group_id, "shell", &session).await?;
                    let ticket_value = ticket
                        .get("ticket")
                        .and_then(Value::as_str)
                        .ok_or("云端未返回 PTY 票据")?;
                    let websocket_path = ticket
                        .get("websocket_path")
                        .and_then(Value::as_str)
                        .ok_or("云端未返回 WebSocket 路径")?;
                    let ws_url = build_websocket_url(server_url, websocket_path, ticket_value)?;
                    run_pty_session(&ws_url, false, true).await?;
                }
            }
        }
        Commands::Serve {
            headless: _,
            data_dir,
            server_url,
        } => {
            let resolved_data = match data_dir {
                Some(p) => p,
                None => default_data_dir()?,
            };
            let disc_path = match cli.discovery_file {
                Some(p) => p,
                None => default_discovery_path()?,
            };
            let core = Arc::new(YusuoCore::init(CoreConfig::new(
                resolved_data,
                server_url,
                PlatformKind::Desktop,
            ))?);
            let server = start_local_api_server(core, Some(disc_path.clone())).await?;
            let ready_payload = json!({
                "status": "listening",
                "address": server.discovery.base_url(),
                "mcp_endpoint": server.discovery.mcp_endpoint,
                "discovery_file": disc_path.to_string_lossy(),
                "pid": server.discovery.pid,
            });
            print_output(&ready_payload, cli.json)?;

            tokio::signal::ctrl_c().await?;
            server.shutdown();
        }
        Commands::Mcp {
            data_dir,
            server_url,
        } => {
            let resolved_data = match data_dir {
                Some(p) => p,
                None => default_data_dir()?,
            };
            let core = Arc::new(YusuoCore::init(CoreConfig::new(
                resolved_data,
                server_url,
                PlatformKind::Desktop,
            ))?);

            let stdin = BufReader::new(tokio::io::stdin());
            let mut stdout = tokio::io::stdout();
            let mut lines = stdin.lines();
            while let Some(line) = lines.next_line().await? {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rpc_req: McpJsonRpcRequest = match serde_json::from_str(trimmed) {
                    Ok(r) => r,
                    Err(err) => {
                        let err_line = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": format!("JSON 解析失败: {err}") }
                        }))?;
                        stdout.write_all(err_line.as_bytes()).await?;
                        stdout.write_all(b"\n").await?;
                        stdout.flush().await?;
                        continue;
                    }
                };
                let resp = handle_mcp_request(core.clone(), rpc_req).await;
                let out = serde_json::to_string(&resp)?;
                stdout.write_all(out.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        build_websocket_url, local_api_error, normalize_password_stdin_line,
        publish_new_file_no_clobber, resolve_login_password, resolve_p2p_send_target,
        staging_path_for, vault_refresh_peer_body, vault_share_download_path, vault_share_path,
        vault_share_request_body, vault_verify_peer_body, write_new_cli_output,
        write_raw_private_new, CapabilityAction, Cli, Commands, P2pAction, ProofAction,
        SandboxAction, VaultAction, VaultKeyAction, VaultPeersAction,
    };
    use clap::Parser;
    use serde_json::json;
    use std::net::SocketAddr;
    use std::path::PathBuf;

    #[test]
    fn parses_sandbox_shell_pair_watch_and_proxy_modes() -> Result<(), Box<dyn std::error::Error>> {
        let pair_cli = Cli::try_parse_from([
            "yusuo",
            "sandbox",
            "shell",
            "grp-demo",
            "--pair",
            "debug-room",
        ])?;
        match pair_cli.command {
            Commands::Sandbox {
                action:
                    SandboxAction::Shell {
                        group_id,
                        pair,
                        watch,
                    },
            } => {
                assert_eq!(group_id, "grp-demo");
                assert_eq!(pair.as_deref(), Some("debug-room"));
                assert_eq!(watch, None);
            }
            _ => return Err("expected sandbox shell pair".into()),
        }

        let watch_cli = Cli::try_parse_from(["yusuo", "sandbox", "shell", "grp-demo", "--watch"])?;
        match watch_cli.command {
            Commands::Sandbox {
                action: SandboxAction::Shell { pair, watch, .. },
            } => {
                assert_eq!(pair, None);
                assert_eq!(watch.as_deref(), Some("main"));
            }
            _ => return Err("expected sandbox shell watch".into()),
        }

        let proxy_cli = Cli::try_parse_from(["yusuo", "sandbox", "proxy", "grp-demo"])?;
        match proxy_cli.command {
            Commands::Sandbox {
                action: SandboxAction::Proxy { group_id, session },
            } => {
                assert_eq!(group_id, "grp-demo");
                assert_eq!(session, "main");
            }
            _ => return Err("expected sandbox proxy".into()),
        }
        Ok(())
    }

    #[test]
    fn maps_cloud_https_to_wss_and_encodes_ticket() -> Result<(), Box<dyn std::error::Error>> {
        let url = build_websocket_url(
            "https://yusuo.online/",
            "/v1/groups/grp-demo/sandbox/pty",
            "ticket with / special",
        )?;
        assert_eq!(
            url,
            "wss://yusuo.online/v1/groups/grp-demo/sandbox/pty?ticket=ticket%20with%20%2F%20special"
        );
        Ok(())
    }

    #[test]
    fn parses_offline_proof_verify_with_optional_originals(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let parsed = Cli::try_parse_from([
            "yusuo",
            "--json",
            "proof",
            "verify",
            "signed.yusuo-proof",
            "--content",
            "contract.txt",
            "--attachment",
            "brief.pdf",
        ])?;
        assert!(parsed.json);
        match parsed.command {
            Commands::Proof {
                action:
                    ProofAction::Verify {
                        proof,
                        content,
                        attachment,
                    },
            } => {
                assert_eq!(proof, std::path::PathBuf::from("signed.yusuo-proof"));
                assert_eq!(content, Some(std::path::PathBuf::from("contract.txt")));
                assert_eq!(attachment, Some(std::path::PathBuf::from("brief.pdf")));
            }
            _ => return Err("expected offline proof verify".into()),
        }
        Ok(())
    }

    #[test]
    fn parses_capability_issue_repeated_scopes_and_offline_verify(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let issue = Cli::try_parse_from([
            "yusuo",
            "--json",
            "capability",
            "issue",
            "--client-id",
            "cursor-agent",
            "--scope",
            "chat:read",
            "--scope",
            "chat:send:conv_a",
            "--ttl-seconds",
            "600",
        ])?;
        match issue.command {
            Commands::Capability {
                action:
                    CapabilityAction::Issue {
                        client_id,
                        scopes,
                        ttl_seconds,
                    },
            } => {
                assert_eq!(client_id, "cursor-agent");
                assert_eq!(scopes, vec!["chat:read", "chat:send:conv_a"]);
                assert_eq!(ttl_seconds, 600);
            }
            _ => return Err("expected capability issue".into()),
        }
        let verify = Cli::try_parse_from([
            "yusuo",
            "capability",
            "verify",
            "--token-file",
            "token.txt",
            "--issuer-file",
            "issuer.json",
            "--now-ms",
            "1790000000000",
        ])?;
        match verify.command {
            Commands::Capability {
                action:
                    CapabilityAction::Verify {
                        token_file,
                        issuer_file,
                        now_ms,
                    },
            } => {
                assert_eq!(token_file, std::path::PathBuf::from("token.txt"));
                assert_eq!(issuer_file, std::path::PathBuf::from("issuer.json"));
                assert_eq!(now_ms, Some(1_790_000_000_000));
            }
            _ => return Err("expected capability verify".into()),
        }
        Ok(())
    }

    #[test]
    fn parses_vault_offline_keygen_encrypt_decrypt_and_rewrap_commands(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let keygen = Cli::try_parse_from([
            "yusuo",
            "--json",
            "vault",
            "keygen",
            "--data-dir",
            "vault-data",
            "--public-out",
            "bob-vault-pub.json",
        ])?;
        assert!(keygen.json);
        match keygen.command {
            Commands::Vault {
                action:
                    VaultAction::Keygen {
                        data_dir,
                        public_out,
                    },
            } => {
                assert_eq!(data_dir, Some(std::path::PathBuf::from("vault-data")));
                assert_eq!(
                    public_out,
                    Some(std::path::PathBuf::from("bob-vault-pub.json"))
                );
            }
            _ => return Err("expected vault keygen".into()),
        }

        let encrypt = Cli::try_parse_from([
            "yusuo",
            "vault",
            "encrypt",
            "secret.bin",
            "--output",
            "secret.yvlt",
            "--envelope-out",
            "owner-envelope.json",
            "--data-dir",
            "vault-data",
        ])?;
        match encrypt.command {
            Commands::Vault {
                action:
                    VaultAction::Encrypt {
                        input,
                        output,
                        envelope_out,
                        data_dir,
                    },
            } => {
                assert_eq!(input, std::path::PathBuf::from("secret.bin"));
                assert_eq!(output, std::path::PathBuf::from("secret.yvlt"));
                assert_eq!(
                    envelope_out,
                    std::path::PathBuf::from("owner-envelope.json")
                );
                assert_eq!(data_dir, Some(std::path::PathBuf::from("vault-data")));
            }
            _ => return Err("expected vault encrypt".into()),
        }

        let decrypt = Cli::try_parse_from([
            "yusuo",
            "vault",
            "decrypt",
            "secret.yvlt",
            "--envelope",
            "owner-envelope.json",
            "--output",
            "restored.bin",
        ])?;
        match decrypt.command {
            Commands::Vault {
                action:
                    VaultAction::Decrypt {
                        input,
                        envelope,
                        output,
                        data_dir,
                    },
            } => {
                assert_eq!(input, std::path::PathBuf::from("secret.yvlt"));
                assert_eq!(envelope, std::path::PathBuf::from("owner-envelope.json"));
                assert_eq!(output, std::path::PathBuf::from("restored.bin"));
                assert_eq!(data_dir, None);
            }
            _ => return Err("expected vault decrypt".into()),
        }

        let rewrap = Cli::try_parse_from([
            "yusuo",
            "vault",
            "rewrap",
            "--envelope",
            "owner-envelope.json",
            "--recipient-public-key",
            "bob-vault-pub.json",
            "--expected-recipient-fingerprint",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--output",
            "bob-envelope.json",
        ])?;
        match rewrap.command {
            Commands::Vault {
                action:
                    VaultAction::Rewrap {
                        envelope,
                        recipient_public_key,
                        expected_recipient_fingerprint,
                        output,
                        ..
                    },
            } => {
                assert_eq!(envelope, std::path::PathBuf::from("owner-envelope.json"));
                assert_eq!(
                    recipient_public_key,
                    std::path::PathBuf::from("bob-vault-pub.json")
                );
                assert_eq!(
                    expected_recipient_fingerprint,
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                );
                assert_eq!(output, std::path::PathBuf::from("bob-envelope.json"));
            }
            _ => return Err("expected vault rewrap".into()),
        }

        // rewrap 必须显式给出经可信渠道核实的接收方指纹，不能省略后静默信任下载公钥。
        assert!(Cli::try_parse_from([
            "yusuo",
            "vault",
            "rewrap",
            "--envelope",
            "owner-envelope.json",
            "--recipient-public-key",
            "bob-vault-pub.json",
            "--output",
            "bob-envelope.json",
        ])
        .is_err());
        Ok(())
    }

    #[test]
    fn vault_output_helpers_publish_atomically_and_never_clobber_a_racing_file(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let output = dir.path().join("result.json");
        write_new_cli_output(&output, b"first")?;
        assert_eq!(std::fs::read(&output)?, b"first");
        assert!(write_new_cli_output(&output, b"second").is_err());
        assert_eq!(std::fs::read(&output)?, b"first");

        // 模拟“检查目标不存在之后、发布之前”另一个进程写入最终路径：不得覆盖。
        let raced = dir.path().join("raced.json");
        let staged = staging_path_for(&raced, "test")?;
        write_raw_private_new(&staged, b"ours")?;
        std::fs::write(&raced, b"theirs")?;
        assert!(publish_new_file_no_clobber(&staged, &raced).is_err());
        assert_eq!(std::fs::read(&raced)?, b"theirs");
        assert!(!staged.exists());
        assert!(dir
            .path()
            .read_dir()?
            .filter_map(std::result::Result::ok)
            .all(|entry| !entry.file_name().to_string_lossy().ends_with(".staged")));
        Ok(())
    }

    #[test]
    fn parses_vault_online_login_logout_key_and_peers_commands(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let login = Cli::try_parse_from([
            "yusuo",
            "--json",
            "--discovery-file",
            "custom-server.json",
            "vault",
            "login",
            "--username",
            "alice",
            "--password-stdin",
        ])?;
        assert!(login.json);
        assert_eq!(
            login.discovery_file,
            Some(std::path::PathBuf::from("custom-server.json"))
        );
        match login.command {
            Commands::Vault {
                action:
                    VaultAction::Login {
                        username,
                        password,
                        password_stdin,
                    },
            } => {
                assert_eq!(username, "alice");
                assert_eq!(password, None);
                assert!(password_stdin);
            }
            _ => return Err("expected vault login --password-stdin".into()),
        }

        let login_with_password = Cli::try_parse_from([
            "yusuo",
            "vault",
            "login",
            "--username",
            "alice",
            "--password",
            "inline-secret",
        ])?;
        match login_with_password.command {
            Commands::Vault {
                action:
                    VaultAction::Login {
                        username,
                        password,
                        password_stdin,
                    },
            } => {
                assert_eq!(username, "alice");
                assert_eq!(password.as_deref(), Some("inline-secret"));
                assert!(!password_stdin);
            }
            _ => return Err("expected vault login --password".into()),
        }

        // 两种口令来源互斥；用户名缺失直接拒绝；只给 --username 时由运行时给出明确的补口令指引。
        assert!(Cli::try_parse_from([
            "yusuo",
            "vault",
            "login",
            "--username",
            "alice",
            "--password",
            "inline-secret",
            "--password-stdin",
        ])
        .is_err());
        assert!(Cli::try_parse_from(["yusuo", "vault", "login", "--username", "alice"]).is_ok());
        assert!(Cli::try_parse_from(["yusuo", "vault", "login", "--password-stdin"]).is_err());

        let logout = Cli::try_parse_from(["yusuo", "vault", "logout"])?;
        assert!(matches!(
            logout.command,
            Commands::Vault {
                action: VaultAction::Logout
            }
        ));

        // 省略子命令时 `vault key` 读取本机公钥状态；`vault key publish` 上传公钥。
        let key = Cli::try_parse_from(["yusuo", "vault", "key"])?;
        match key.command {
            Commands::Vault {
                action: VaultAction::Key { action },
            } => assert!(action.is_none()),
            _ => return Err("expected vault key".into()),
        }
        let key_publish = Cli::try_parse_from(["yusuo", "vault", "key", "publish"])?;
        match key_publish.command {
            Commands::Vault {
                action:
                    VaultAction::Key {
                        action: Some(VaultKeyAction::Publish),
                    },
            } => {}
            _ => return Err("expected vault key publish".into()),
        }
        assert!(Cli::try_parse_from(["yusuo", "vault", "key", "unknown"]).is_err());

        // 省略子命令时 `vault peers` 列出缓存；`refresh` / `verify` 走子命令。
        let peers = Cli::try_parse_from(["yusuo", "vault", "peers"])?;
        match peers.command {
            Commands::Vault {
                action: VaultAction::Peers { action },
            } => assert!(action.is_none()),
            _ => return Err("expected vault peers".into()),
        }
        let refresh = Cli::try_parse_from([
            "yusuo",
            "vault",
            "peers",
            "refresh",
            "--user-id",
            "01900000-0000-7000-8000-000000000001",
        ])?;
        match refresh.command {
            Commands::Vault {
                action:
                    VaultAction::Peers {
                        action:
                            Some(VaultPeersAction::Refresh {
                                user_id,
                                accept_key_change,
                            }),
                    },
            } => {
                assert_eq!(user_id, "01900000-0000-7000-8000-000000000001");
                assert!(!accept_key_change);
            }
            _ => return Err("expected vault peers refresh".into()),
        }
        let refresh_accept = Cli::try_parse_from([
            "yusuo",
            "vault",
            "peers",
            "refresh",
            "--user-id",
            "01900000-0000-7000-8000-000000000001",
            "--accept-key-change",
        ])?;
        match refresh_accept.command {
            Commands::Vault {
                action:
                    VaultAction::Peers {
                        action:
                            Some(VaultPeersAction::Refresh {
                                accept_key_change, ..
                            }),
                    },
            } => assert!(accept_key_change),
            _ => return Err("expected vault peers refresh --accept-key-change".into()),
        }
        assert!(Cli::try_parse_from(["yusuo", "vault", "peers", "refresh"]).is_err());

        let kem = "a".repeat(64);
        let signer = "b".repeat(64);
        let verify = Cli::try_parse_from([
            "yusuo",
            "vault",
            "peers",
            "verify",
            "--user-id",
            "user-uuid",
            "--device-id",
            "device-uuid",
            "--kem-fingerprint",
            kem.as_str(),
            "--signer-fingerprint",
            signer.as_str(),
        ])?;
        match verify.command {
            Commands::Vault {
                action:
                    VaultAction::Peers {
                        action:
                            Some(VaultPeersAction::Verify {
                                user_id,
                                device_id,
                                kem_fingerprint,
                                signer_fingerprint,
                            }),
                    },
            } => {
                assert_eq!(user_id, "user-uuid");
                assert_eq!(device_id, "device-uuid");
                assert_eq!(kem_fingerprint, kem);
                assert_eq!(signer_fingerprint.as_deref(), Some(signer.as_str()));
            }
            _ => return Err("expected vault peers verify".into()),
        }

        // 长别名与简洁旗标等价：脚本可直接使用本地 API 字段名 `--expected-*-fingerprint-sha256`。
        let verify_alias = Cli::try_parse_from([
            "yusuo",
            "vault",
            "peers",
            "verify",
            "--user-id",
            "user-uuid",
            "--device-id",
            "device-uuid",
            "--expected-kem-fingerprint-sha256",
            kem.as_str(),
            "--expected-signer-fingerprint-sha256",
            signer.as_str(),
        ])?;
        match verify_alias.command {
            Commands::Vault {
                action:
                    VaultAction::Peers {
                        action:
                            Some(VaultPeersAction::Verify {
                                kem_fingerprint,
                                signer_fingerprint,
                                ..
                            }),
                    },
            } => {
                assert_eq!(kem_fingerprint, kem);
                assert_eq!(signer_fingerprint.as_deref(), Some(signer.as_str()));
            }
            _ => return Err("expected vault peers verify with API field aliases".into()),
        }
        let verify_without_signer = Cli::try_parse_from([
            "yusuo",
            "vault",
            "peers",
            "verify",
            "--user-id",
            "user-uuid",
            "--device-id",
            "device-uuid",
            "--kem-fingerprint",
            kem.as_str(),
        ])?;
        match verify_without_signer.command {
            Commands::Vault {
                action:
                    VaultAction::Peers {
                        action:
                            Some(VaultPeersAction::Verify {
                                signer_fingerprint, ..
                            }),
                    },
            } => assert!(signer_fingerprint.is_none()),
            _ => return Err("expected vault peers verify without signer fingerprint".into()),
        }
        assert!(Cli::try_parse_from([
            "yusuo",
            "vault",
            "peers",
            "verify",
            "--user-id",
            "user-uuid",
            "--device-id",
            "device-uuid",
        ])
        .is_err());
        Ok(())
    }

    #[test]
    fn parses_vault_online_upload_download_share_shares_revoke_and_download_share(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let upload = Cli::try_parse_from([
            "yusuo",
            "vault",
            "upload",
            "C:\\data\\report.pdf",
            "--name",
            "季度报告.pdf",
        ])?;
        match upload.command {
            Commands::Vault {
                action: VaultAction::Upload { path, name },
            } => {
                assert_eq!(path, std::path::PathBuf::from("C:\\data\\report.pdf"));
                assert_eq!(name.as_deref(), Some("季度报告.pdf"));
            }
            _ => return Err("expected vault upload".into()),
        }
        let upload_relative =
            Cli::try_parse_from(["yusuo", "vault", "upload", "relative/report.pdf"])?;
        match upload_relative.command {
            Commands::Vault {
                action: VaultAction::Upload { path, name },
            } => {
                assert_eq!(path, std::path::PathBuf::from("relative/report.pdf"));
                assert_eq!(name, None);
            }
            _ => return Err("expected vault upload without name".into()),
        }
        assert!(Cli::try_parse_from(["yusuo", "vault", "upload"]).is_err());

        let download = Cli::try_parse_from([
            "yusuo",
            "vault",
            "download",
            "file-uuid",
            "out/restored.bin",
        ])?;
        match download.command {
            Commands::Vault {
                action:
                    VaultAction::Download {
                        file_id,
                        output_path,
                    },
            } => {
                assert_eq!(file_id, "file-uuid");
                assert_eq!(output_path, std::path::PathBuf::from("out/restored.bin"));
            }
            _ => return Err("expected vault download".into()),
        }
        assert!(Cli::try_parse_from(["yusuo", "vault", "download", "file-uuid"]).is_err());

        let share = Cli::try_parse_from([
            "yusuo",
            "vault",
            "share",
            "file-uuid",
            "--recipient-user-id",
            "user-uuid",
            "--recipient-device-id",
            "device-uuid",
            "--allow-unverified",
            "--ttl-seconds",
            "3600",
        ])?;
        match share.command {
            Commands::Vault {
                action:
                    VaultAction::Share {
                        file_id,
                        recipient_user_id,
                        recipient_device_id,
                        allow_unverified,
                        ttl_seconds,
                    },
            } => {
                assert_eq!(file_id, "file-uuid");
                assert_eq!(recipient_user_id, "user-uuid");
                assert_eq!(recipient_device_id.as_deref(), Some("device-uuid"));
                assert!(allow_unverified);
                assert_eq!(ttl_seconds, Some(3600));
            }
            _ => return Err("expected vault share".into()),
        }
        let share_minimal = Cli::try_parse_from([
            "yusuo",
            "vault",
            "share",
            "file-uuid",
            "--recipient-user-id",
            "user-uuid",
        ])?;
        match share_minimal.command {
            Commands::Vault {
                action:
                    VaultAction::Share {
                        recipient_device_id,
                        allow_unverified,
                        ttl_seconds,
                        ..
                    },
            } => {
                assert_eq!(recipient_device_id, None);
                assert!(!allow_unverified);
                assert_eq!(ttl_seconds, None);
            }
            _ => return Err("expected minimal vault share".into()),
        }
        assert!(Cli::try_parse_from(["yusuo", "vault", "share", "file-uuid"]).is_err());
        assert!(Cli::try_parse_from([
            "yusuo",
            "vault",
            "share",
            "file-uuid",
            "--recipient-user-id",
            "user-uuid",
            "--ttl-seconds",
            "not-a-number",
        ])
        .is_err());

        let shares_default = Cli::try_parse_from(["yusuo", "vault", "shares"])?;
        match shares_default.command {
            Commands::Vault {
                action: VaultAction::Shares { direction },
            } => assert_eq!(direction, "received"),
            _ => return Err("expected vault shares".into()),
        }
        let shares_sent = Cli::try_parse_from(["yusuo", "vault", "shares", "--direction", "sent"])?;
        match shares_sent.command {
            Commands::Vault {
                action: VaultAction::Shares { direction },
            } => assert_eq!(direction, "sent"),
            _ => return Err("expected vault shares --direction sent".into()),
        }
        assert!(Cli::try_parse_from(["yusuo", "vault", "shares", "--direction", "all"]).is_err());

        let revoke = Cli::try_parse_from(["yusuo", "vault", "revoke", "grant-uuid"])?;
        match revoke.command {
            Commands::Vault {
                action: VaultAction::Revoke { grant_id },
            } => assert_eq!(grant_id, "grant-uuid"),
            _ => return Err("expected vault revoke".into()),
        }
        assert!(Cli::try_parse_from(["yusuo", "vault", "revoke"]).is_err());

        let download_share = Cli::try_parse_from([
            "yusuo",
            "vault",
            "download-share",
            "grant-uuid",
            "out/shared.bin",
        ])?;
        match download_share.command {
            Commands::Vault {
                action:
                    VaultAction::DownloadShare {
                        grant_id,
                        output_path,
                    },
            } => {
                assert_eq!(grant_id, "grant-uuid");
                assert_eq!(output_path, std::path::PathBuf::from("out/shared.bin"));
            }
            _ => return Err("expected vault download-share".into()),
        }
        assert!(Cli::try_parse_from(["yusuo", "vault", "download-share", "grant-uuid"]).is_err());
        Ok(())
    }

    #[test]
    fn vault_login_password_helpers_and_local_api_error_redaction_never_expose_secrets(
    ) -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(normalize_password_stdin_line("secret\r\n"), "secret");
        assert_eq!(normalize_password_stdin_line("secret\n"), "secret");
        assert_eq!(normalize_password_stdin_line("secret\r"), "secret");
        assert_eq!(normalize_password_stdin_line("secret"), "secret");
        // 只裁剪行尾 CR/LF：保留首尾空格与口令中的其他空白字符。
        assert_eq!(normalize_password_stdin_line("  pa ss \n"), "  pa ss ");
        assert_eq!(normalize_password_stdin_line(""), "");

        assert_eq!(
            resolve_login_password(Some("inline-secret".to_string()), false)?,
            "inline-secret"
        );
        let missing = resolve_login_password(None, false)
            .err()
            .ok_or("expected missing-password error")?;
        let missing_text = missing.to_string();
        assert!(missing_text.contains("--password-stdin"), "{missing_text}");
        assert!(missing_text.contains("--password"), "{missing_text}");
        assert!(resolve_login_password(Some("inline-secret".to_string()), true).is_err());

        // 错误信息必须包含 HTTP 状态与服务器响应体，同时把发现令牌与口令替换为 [REDACTED]。
        let token = "ysloc_TEST_DISCOVERY_TOKEN_0123456789";
        let password = "TEST_ONLY_login-passphrase-2026";
        let body = json!({
            "code": "AUTH_UNAUTHORIZED",
            "message": format!("bad credential {password} token {token}"),
            "details": {},
        })
        .to_string();
        let error = local_api_error(
            "本地登录",
            reqwest::StatusCode::UNAUTHORIZED,
            &body,
            &[token, password],
        )
        .to_string();
        assert!(error.contains("HTTP 401"), "{error}");
        assert!(error.contains("AUTH_UNAUTHORIZED"), "{error}");
        assert!(error.contains("[REDACTED]"), "{error}");
        assert!(!error.contains(token), "{error}");
        assert!(!error.contains(password), "{error}");
        Ok(())
    }

    #[test]
    fn vault_online_request_bodies_and_paths_match_local_api_contract(
    ) -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            vault_refresh_peer_body("user-uuid", false),
            json!({"user_id": "user-uuid", "accept_key_change": false})
        );
        assert_eq!(
            vault_refresh_peer_body("user-uuid", true),
            json!({"user_id": "user-uuid", "accept_key_change": true})
        );

        let kem = "a".repeat(64);
        let signer = "b".repeat(64);
        let verify_without_signer = vault_verify_peer_body("user-uuid", "device-uuid", &kem, None);
        assert_eq!(
            verify_without_signer,
            json!({
                "user_id": "user-uuid",
                "device_id": "device-uuid",
                "expected_kem_fingerprint_sha256": kem,
            })
        );
        assert!(verify_without_signer
            .get("expected_signer_fingerprint_sha256")
            .is_none());
        let verify_with_signer =
            vault_verify_peer_body("user-uuid", "device-uuid", &kem, Some(&signer));
        assert_eq!(
            verify_with_signer["expected_signer_fingerprint_sha256"],
            json!(signer)
        );

        let minimal_share = vault_share_request_body("file-uuid", "user-uuid", None, false, None);
        assert_eq!(
            minimal_share,
            json!({"file_id": "file-uuid", "recipient_user_id": "user-uuid"})
        );
        for omitted in [
            "recipient_device_id",
            "allow_unverified_recipient_key",
            "ttl_seconds",
        ] {
            assert!(minimal_share.get(omitted).is_none(), "{omitted}");
        }
        let full_share = vault_share_request_body(
            "file-uuid",
            "user-uuid",
            Some("device-uuid"),
            true,
            Some(3600),
        );
        assert_eq!(
            full_share,
            json!({
                "file_id": "file-uuid",
                "recipient_user_id": "user-uuid",
                "recipient_device_id": "device-uuid",
                "allow_unverified_recipient_key": true,
                "ttl_seconds": 3600,
            })
        );

        // grant_id 作为单个路径段做 URL 编码；普通 UUID 原样保留。
        let grant_uuid = "01900000-0000-7000-8000-000000000001";
        assert_eq!(
            vault_share_path(grant_uuid),
            format!("/v1/vault/shares/{grant_uuid}")
        );
        assert_eq!(
            vault_share_download_path(grant_uuid),
            format!("/v1/vault/shares/{grant_uuid}/download")
        );
        assert_eq!(
            vault_share_path("grant/with space?x=1"),
            "/v1/vault/shares/grant%2Fwith%20space%3Fx%3D1"
        );
        assert_eq!(
            vault_share_download_path("grant/with space?x=1"),
            "/v1/vault/shares/grant%2Fwith%20space%3Fx%3D1/download"
        );
        Ok(())
    }

    #[test]
    fn parses_p2p_listen_and_send_commands() -> Result<(), Box<dyn std::error::Error>> {
        let listen = Cli::try_parse_from([
            "yusuo",
            "p2p",
            "listen",
            "--data-dir",
            "p2p-data",
            "--root",
            "inbox",
            "--bind",
            "0.0.0.0:40404",
            "--invite-host",
            "192.168.1.10",
            "--invite-out",
            "invite.json",
            "--max-files",
            "2",
            "--max-file-bytes",
            "1048576",
        ])?;
        match listen.command {
            Commands::P2p {
                action:
                    P2pAction::Listen {
                        data_dir,
                        root,
                        bind,
                        invite_host,
                        invite_out,
                        max_files,
                        max_file_bytes,
                    },
            } => {
                assert_eq!(data_dir, Some(PathBuf::from("p2p-data")));
                assert_eq!(root, PathBuf::from("inbox"));
                assert_eq!(bind, "0.0.0.0:40404".parse::<SocketAddr>()?);
                assert_eq!(invite_host.as_deref(), Some("192.168.1.10"));
                assert_eq!(invite_out, Some(PathBuf::from("invite.json")));
                assert_eq!(max_files, 2);
                assert_eq!(max_file_bytes, Some(1_048_576));
            }
            _ => return Err("expected p2p listen".into()),
        }

        let send = Cli::try_parse_from([
            "yusuo",
            "--json",
            "p2p",
            "send",
            "payload.bin",
            "--data-dir",
            "p2p-data",
            "--invite",
            "invite.json",
            "--addr",
            "127.0.0.1:40404",
            "--name",
            "renamed.bin",
        ])?;
        assert!(send.json);
        match send.command {
            Commands::P2p {
                action:
                    P2pAction::Send {
                        file,
                        data_dir,
                        invite,
                        peer_device_id,
                        addr,
                        name,
                    },
            } => {
                assert_eq!(file, PathBuf::from("payload.bin"));
                assert_eq!(data_dir, Some(PathBuf::from("p2p-data")));
                assert_eq!(invite, Some(PathBuf::from("invite.json")));
                assert_eq!(peer_device_id, None);
                assert_eq!(addr.as_deref(), Some("127.0.0.1:40404"));
                assert_eq!(name.as_deref(), Some("renamed.bin"));
            }
            _ => return Err("expected p2p send".into()),
        }
        Ok(())
    }

    #[test]
    fn p2p_send_target_prefers_invite_and_rejects_mismatches(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let invite_path = directory.path().join("invite.json");
        let device_id = "01900000-0000-7000-8000-000000000011";
        std::fs::write(
            &invite_path,
            json!({
                "version": 1,
                "protocol": "yusuo-p2p-v1",
                "device_id": device_id,
                "addresses": ["127.0.0.1:34567"],
                "port": 34567,
            })
            .to_string(),
        )?;
        let (resolved_device, resolved_addr) =
            resolve_p2p_send_target(Some(&invite_path), None, None)?;
        assert_eq!(resolved_device, device_id);
        assert_eq!(resolved_addr, "127.0.0.1:34567".parse::<SocketAddr>()?);

        // 显式 --addr 覆盖邀请地址；显式 device_id 与邀请一致时允许。
        let (resolved_device, resolved_addr) =
            resolve_p2p_send_target(Some(&invite_path), Some(device_id), Some("127.0.0.1:40000"))?;
        assert_eq!(resolved_device, device_id);
        assert_eq!(resolved_addr, "127.0.0.1:40000".parse::<SocketAddr>()?);
        // 设备不一致、缺少身份、地址非法都必须失败。
        assert!(resolve_p2p_send_target(
            Some(&invite_path),
            Some("01900000-0000-7000-8000-000000000012"),
            None,
        )
        .is_err());
        assert!(resolve_p2p_send_target(None, None, Some("127.0.0.1:40000")).is_err());
        assert!(resolve_p2p_send_target(None, Some(device_id), None).is_err());
        assert!(
            resolve_p2p_send_target(None, Some(device_id), Some("not-a-socket-address")).is_err()
        );
        Ok(())
    }
}
