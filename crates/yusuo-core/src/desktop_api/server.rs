//! 模块职责: 启动桌面专属 127.0.0.1:<随机端口> Axum 本地 HTTP API、SSE 事件流与 MCP Server。
//! 关键依赖: axum, tokio, tokio-stream, LocalApiSecurityState, ServerDiscoveryInfo。
//! 安全不变量:
//!   // SECURITY: TcpListener 强制仅绑定 127.0.0.1:0（绝不绑定 0.0.0.0）；全部路由强制套用 local_api_security_guard。
//! 运维关联: SSE /v1/events 显式附带 X-Accel-Buffering: no 与 Cache-Control: no-cache。

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

use crate::core::YusuoCore;
use crate::desktop_api::discovery::{
    remove_discovery_file_if_owned, write_discovery_file, ServerDiscoveryInfo,
};
use crate::desktop_api::mcp::{handle_mcp_request, McpJsonRpcRequest};
use crate::desktop_api::security::{local_api_security_guard, LocalApiSecurityState};
use crate::error::{CoreError, CoreResult};
use crate::models::{PlatformKind, SearchQuery};

#[derive(Debug, Deserialize)]
struct SearchParams {
    q: String,
    conversation_id: Option<String>,
    sender_id: Option<String>,
    #[serde(rename = "type")]
    msg_type: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SendMessageBody {
    content: String,
    client_msg_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MessagesQuery {
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SandboxFilesQuery {
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SandboxExecBody {
    command: String,
}

#[derive(Debug, Deserialize, Default)]
struct SandboxPtyTicketBody {
    mode: Option<String>,
    session: Option<String>,
}

/// 生成 256-bit URL 安全本地 API 令牌。
pub fn generate_local_token() -> String {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    format!("ysloc_{}", URL_SAFE_NO_PAD.encode(raw))
}

fn core_err_to_response(err: CoreError) -> Response {
    let status =
        StatusCode::from_u16(err.http_status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        status,
        Json(json!({
            "code": err.error_code(),
            "message": err.to_string(),
            "request_id": format!("local_{}", uuid::Uuid::now_v7().simple()),
            "details": {}
        })),
    )
        .into_response()
}

/// 构造带五层安全守卫中间件的本地 Axum Router（便于直接用于单元/安全测试与实盘监听）。
pub fn build_local_api_router(core: Arc<YusuoCore>, raw_token: &str, bound_port: u16) -> Router {
    let sec_state = LocalApiSecurityState::new(raw_token, bound_port, core.clone());

    Router::new()
        .route("/v1/system/status", get(handle_system_status))
        .route("/v1/conversations", get(handle_list_conversations))
        .route(
            "/v1/conversations/:id/messages",
            get(handle_list_messages).post(handle_send_message),
        )
        .route("/v1/messages/:id/recall", post(handle_recall_message))
        .route("/v1/search", get(handle_search))
        .route("/v1/files", get(handle_list_drive_files))
        .route(
            "/v1/groups/:group_id/sandbox/status",
            get(handle_sandbox_status),
        )
        .route(
            "/v1/groups/:group_id/sandbox/files",
            get(handle_sandbox_files),
        )
        .route(
            "/v1/groups/:group_id/sandbox/exec",
            post(handle_sandbox_exec),
        )
        .route(
            "/v1/groups/:group_id/sandbox/pty-ticket",
            post(handle_sandbox_pty_ticket),
        )
        .route("/v1/audit-logs", get(handle_audit_logs))
        .route("/v1/events", get(handle_sse_events))
        .route("/mcp", post(handle_mcp_http))
        .layer(middleware::from_fn_with_state(
            sec_state,
            local_api_security_guard,
        ))
        .with_state(core)
}

async fn handle_system_status(State(core): State<Arc<YusuoCore>>) -> Response {
    match core.system_status() {
        Ok(status) => Json(status).into_response(),
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_list_conversations(State(core): State<Arc<YusuoCore>>) -> Response {
    match core.list_conversations() {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_list_messages(
    State(core): State<Arc<YusuoCore>>,
    Path(conversation_id): Path<String>,
    Query(params): Query<MessagesQuery>,
) -> Response {
    match core.list_messages(&conversation_id, params.limit.unwrap_or(50)) {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_send_message(
    State(core): State<Arc<YusuoCore>>,
    Path(conversation_id): Path<String>,
    Json(body): Json<SendMessageBody>,
) -> Response {
    match core
        .send_text_message(&conversation_id, &body.content, body.client_msg_id)
        .await
    {
        Ok(msg) => {
            let _ = core
                .store()
                .append_audit_log("local_api", "chat.send", &conversation_id, true);
            (StatusCode::CREATED, Json(msg)).into_response()
        }
        Err(err) => {
            let _ =
                core.store()
                    .append_audit_log("local_api", "chat.send", &conversation_id, false);
            core_err_to_response(err)
        }
    }
}

async fn handle_recall_message(
    State(core): State<Arc<YusuoCore>>,
    Path(message_id): Path<String>,
) -> Response {
    match core.recall_message(&message_id).await {
        Ok(recalled) => {
            let _ = core
                .store()
                .append_audit_log("local_api", "chat.recall", &message_id, true);
            Json(json!({ "message_id": message_id, "recalled": recalled })).into_response()
        }
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_search(
    State(core): State<Arc<YusuoCore>>,
    Query(params): Query<SearchParams>,
) -> Response {
    let query = SearchQuery {
        q: params.q,
        conversation_id: params.conversation_id,
        sender_id: params.sender_id,
        msg_type: params.msg_type,
        limit: params.limit,
        ..SearchQuery::default()
    };
    match core.search_messages(&query) {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_audit_logs(State(core): State<Arc<YusuoCore>>) -> Response {
    match core.list_local_audit_logs(100) {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_list_drive_files(State(core): State<Arc<YusuoCore>>) -> Response {
    match core.list_drive_files().await {
        Ok(payload) => Json(payload).into_response(),
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_sandbox_status(
    State(core): State<Arc<YusuoCore>>,
    Path(group_id): Path<String>,
) -> Response {
    match core.sandbox_status(&group_id).await {
        Ok(status) => Json(status).into_response(),
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_sandbox_files(
    State(core): State<Arc<YusuoCore>>,
    Path(group_id): Path<String>,
    Query(params): Query<SandboxFilesQuery>,
) -> Response {
    match core
        .sandbox_list_files(&group_id, params.path.as_deref().unwrap_or("/"))
        .await
    {
        Ok(files) => Json(files).into_response(),
        Err(err) => core_err_to_response(err),
    }
}

async fn handle_sandbox_exec(
    State(core): State<Arc<YusuoCore>>,
    Path(group_id): Path<String>,
    Json(body): Json<SandboxExecBody>,
) -> Response {
    match core.sandbox_exec(&group_id, &body.command).await {
        Ok(result) => {
            let _ = core
                .store()
                .append_audit_log("local_api", "sandbox.exec", &group_id, true);
            Json(result).into_response()
        }
        Err(err) => {
            let _ = core
                .store()
                .append_audit_log("local_api", "sandbox.exec", &group_id, false);
            core_err_to_response(err)
        }
    }
}

async fn handle_sandbox_pty_ticket(
    State(core): State<Arc<YusuoCore>>,
    Path(group_id): Path<String>,
    Json(body): Json<SandboxPtyTicketBody>,
) -> Response {
    let mode = body.mode.unwrap_or_else(|| "shell".to_string());
    let session = body.session.unwrap_or_else(|| "main".to_string());
    match core.sandbox_pty_ticket(&group_id, &mode, &session).await {
        Ok(ticket) => {
            let _ =
                core.store()
                    .append_audit_log("local_api", "sandbox.pty_ticket", &group_id, true);
            Json(ticket).into_response()
        }
        Err(err) => {
            let _ =
                core.store()
                    .append_audit_log("local_api", "sandbox.pty_ticket", &group_id, false);
            core_err_to_response(err)
        }
    }
}

async fn handle_sse_events(State(core): State<Arc<YusuoCore>>) -> Response {
    let rx = core.subscribe_events();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => {
            let payload = serde_json::to_string(&ev.data).unwrap_or_else(|_| "{}".to_string());
            Some(Ok::<Event, Infallible>(
                Event::default()
                    .id(ev.seq.to_string())
                    .event(ev.event)
                    .data(payload),
            ))
        }
        Err(_) => None,
    });
    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
        .into_response();
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-cache"));
    resp
}

async fn handle_mcp_http(
    State(core): State<Arc<YusuoCore>>,
    Json(req): Json<McpJsonRpcRequest>,
) -> Json<Value> {
    let resp = handle_mcp_request(core, req).await;
    Json(serde_json::to_value(resp).unwrap_or_else(|_| json!({ "jsonrpc": "2.0" })))
}

/// 正在运行的桌面本地 API 服务器句柄（Drop 或调用 shutdown 时优雅退出并清理 server.json）。
pub struct RunningLocalApiServer {
    /// 写入到 server.json 的完整发现信息。
    pub discovery: ServerDiscoveryInfo,
    discovery_path: Option<PathBuf>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningLocalApiServer {
    /// 主动优雅停止本地 HTTP API 并清理本进程写入的 server.json。
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(ref path) = self.discovery_path {
            remove_discovery_file_if_owned(path, self.discovery.pid);
        }
    }
}

impl Drop for RunningLocalApiServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(ref path) = self.discovery_path {
            remove_discovery_file_if_owned(path, self.discovery.pid);
        }
    }
}

/// 在 `127.0.0.1:<随机端口>` 启动桌面本地 HTTP API + SSE + MCP Server，并可选落盘 `server.json`。
pub async fn start_local_api_server(
    core: Arc<YusuoCore>,
    discovery_path: Option<PathBuf>,
) -> CoreResult<RunningLocalApiServer> {
    if core.platform() != PlatformKind::Desktop {
        return Err(CoreError::Forbidden(
            "安全红线：移动端严禁启动本地 HTTP 监听端口".to_string(),
        ));
    }

    // SECURITY: 严格绑定 127.0.0.1:0（操作系统分配随机空闲端口），绝不监听 0.0.0.0
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(bind_addr).await?;
    let port = listener.local_addr()?.port();
    let token = generate_local_token();
    let pid = std::process::id();

    let discovery = ServerDiscoveryInfo {
        pid,
        host: "127.0.0.1".to_string(),
        port,
        token: token.clone(),
        mcp_endpoint: format!("http://127.0.0.1:{port}/mcp"),
    };

    if let Some(ref path) = discovery_path {
        write_discovery_file(path, &discovery)?;
    }
    core.set_local_api_address(Some(discovery.base_url()));

    let app = build_local_api_router(core, &token, port);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(RunningLocalApiServer {
        discovery,
        discovery_path,
        shutdown_tx: Some(shutdown_tx),
    })
}
