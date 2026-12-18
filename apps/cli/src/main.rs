//! 模块职责: 语梭 Yusuo 桌面命令行入口 (status / chat / search / vault / proof verify / sandbox shell & proxy / serve / mcp stdio)。
//! 关键依赖: clap, reqwest, tokio-tungstenite, crossterm, yusuo-core (desktop-api)。
//! 安全不变量: 所有本地 HTTP 调用从仅当前用户可读的 server.json 读取令牌，绝不通过命令行参数明文传令牌。
//! 运维关联: PowerShell 7 / Bash 均可通过 `--json` 与 `ConvertFrom-Json` / `jq` 管道无缝自动化。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size as terminal_size};
use futures_util::{SinkExt, StreamExt};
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
    /// 离线量子保险箱：真实 X25519+ML-KEM-768 信封、4 MiB 分块 AES-256-GCM 与接收方重封装。
    Vault {
        #[command(subcommand)]
        action: VaultAction,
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

/// 量子保险箱 v1 的离线文件操作；不读取 server.json、不联网，也不要求已登录。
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
        build_websocket_url, publish_new_file_no_clobber, staging_path_for, write_new_cli_output,
        write_raw_private_new, CapabilityAction, Cli, Commands, ProofAction, SandboxAction,
        VaultAction,
    };
    use clap::Parser;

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
}
