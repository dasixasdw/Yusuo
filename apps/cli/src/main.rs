//! 模块职责: 语梭 Yusuo 桌面命令行入口 (yusuo status / chat / search / serve --headless / mcp stdio)。
//! 关键依赖: clap, reqwest, yusuo-core (desktop-api)。
//! 安全不变量: 所有本地 HTTP 调用从仅当前用户可读的 server.json 读取令牌，绝不通过命令行参数明文传令牌。
//! 运维关联: PowerShell 7 / Bash 均可通过 `--json` 与 `ConvertFrom-Json` / `jq` 管道无缝自动化。

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use yusuo_core::desktop_api::discovery::{
    default_discovery_path, read_discovery_file, ServerDiscoveryInfo,
};
use yusuo_core::desktop_api::mcp::{handle_mcp_request, McpJsonRpcRequest};
use yusuo_core::desktop_api::server::start_local_api_server;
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
