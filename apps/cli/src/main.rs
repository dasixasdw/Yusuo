//! 模块职责: 语梭 Yusuo 桌面命令行入口 (status / chat / search / proof verify / sandbox shell & proxy / serve / mcp stdio)。
//! 关键依赖: clap, reqwest, tokio-tungstenite, crossterm, yusuo-core (desktop-api)。
//! 安全不变量: 所有本地 HTTP 调用从仅当前用户可读的 server.json 读取令牌，绝不通过命令行参数明文传令牌。
//! 运维关联: PowerShell 7 / Bash 均可通过 `--json` 与 `ConvertFrom-Json` / `jq` 管道无缝自动化。

use std::path::PathBuf;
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
    use super::{build_websocket_url, CapabilityAction, Cli, Commands, ProofAction, SandboxAction};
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
}
