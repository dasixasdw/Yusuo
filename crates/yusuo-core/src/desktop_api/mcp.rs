//! 模块职责: 实现内置 MCP Server（JSON-RPC 2.0 Streamable HTTP 端点 `/mcp`），面向 Antigravity / Cursor 等 AI Agent。
//! 关键依赖: YusuoCore, serde_json。
//! 安全不变量: 每次 MCP 工具调用均强制落盘本地 local_api_audit_logs，并在写操作前校验客户端已获授权。
//! 运维关联: 工具名严格对齐 06-01 第四.4 节清单（yusuo_list_conversations / yusuo_search_messages / yusuo_send_message / yusuo_recall_message / yusuo_list_files）。

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::core::YusuoCore;
use crate::desktop_api::capability::LocalApiPrincipal;
use crate::models::SearchQuery;

/// MCP JSON-RPC 2.0 请求结构。
#[derive(Debug, Deserialize)]
pub struct McpJsonRpcRequest {
    /// 协议版本（默认 `"2.0"`）。
    pub jsonrpc: Option<String>,
    /// 请求 ID。
    pub id: Option<Value>,
    /// MCP 方法名（`initialize` / `tools/list` / `tools/call`）。
    pub method: String,
    /// 可选方法参数。
    #[serde(default)]
    pub params: Value,
}

/// MCP JSON-RPC 2.0 标准响应结构。
#[derive(Debug, Serialize)]
pub struct McpJsonRpcResponse {
    /// 固定 `"2.0"`。
    pub jsonrpc: &'static str,
    /// 对应请求 ID。
    pub id: Value,
    /// 成功结果载荷。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// 错误载荷。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// 分发单次 MCP JSON-RPC 2.0 请求（可同时被 HTTP `/mcp` 与 CLI `yusuo mcp stdio` 复用）。
pub async fn handle_mcp_request(
    core: Arc<YusuoCore>,
    req: McpJsonRpcRequest,
) -> McpJsonRpcResponse {
    handle_mcp_request_with_principal(core, req, &LocalApiPrincipal::Owner).await
}

/// 供本地 HTTP `/mcp` 使用的受限分发入口：每次 `tools/call` 前严格校验精确 Scope。
///
/// WHY: CLI stdio `yusuo mcp` 是同一 OS 用户直接启动的可信入口，保留 `handle_mcp_request` 兼容；
/// HTTP 入口则必须按能力主体拒绝未授权工具调用并记录拒绝审计，不能先执行后判断。
pub async fn handle_mcp_request_with_principal(
    core: Arc<YusuoCore>,
    req: McpJsonRpcRequest,
    principal: &LocalApiPrincipal,
) -> McpJsonRpcResponse {
    let id = req.id.unwrap_or(Value::Null);
    match req.method.as_str() {
        "initialize" => McpJsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": "2024-11-05",
                "serverInfo": {
                    "name": "yusuo-local-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "capabilities": {
                    "tools": {}
                }
            })),
            error: None,
        },
        "tools/list" => McpJsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "tools": [
                    {
                        "name": "yusuo_list_conversations",
                        "description": "列出当前用户本地 SQLite 中的全部会话摘要（离线毫秒响应）",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "yusuo_search_messages",
                        "description": "调用本地 SQLite FTS5 trigram 全文检索历史消息（支持中文与代码关键词）",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "q": { "type": "string", "description": "检索关键词" },
                                "conversation_id": { "type": "string" },
                                "limit": { "type": "integer" }
                            },
                            "required": ["q"]
                        }
                    },
                    {
                        "name": "yusuo_send_message",
                        "description": "向指定会话发送文本消息（经本地发送状态机与幂等键投递）",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "conversation_id": { "type": "string" },
                                "content": { "type": "string" }
                            },
                            "required": ["conversation_id", "content"]
                        }
                    },
                    {
                        "name": "yusuo_recall_message",
                        "description": "在 60 秒窗口内撤回指定消息并从本地 FTS5 抹除原文",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "message_id": { "type": "string" }
                            },
                            "required": ["message_id"]
                        }
                    },
                    {
                        "name": "yusuo_system_status",
                        "description": "查看本地 Core 状态、同步游标、实测抗量子 TLS 组与 LRU 缓存统计",
                        "inputSchema": { "type": "object", "properties": {} }
                    }
                ]
            })),
            error: None,
        },
        "tools/call" => {
            let tool_name = req
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let caller = principal.audit_caller("mcp");
            let required_scope = required_tool_scope(tool_name, &args);
            let scope_allowed = required_scope
                .as_deref()
                .is_some_and(|scope| principal.allows_scope(scope));
            if !scope_allowed && !(principal.is_owner() && required_scope.is_none()) {
                let audit_target = required_scope.as_deref().unwrap_or(tool_name);
                let _ = core.store().append_audit_log(
                    &caller,
                    "auth.scope_denied",
                    audit_target,
                    false,
                );
                return McpJsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: None,
                    error: Some(json!({
                        "code": -32003,
                        "message": "本地能力令牌缺少调用该工具所需的权限",
                        "data": {
                            "error_code": "AUTH_FORBIDDEN_SCOPE",
                            "required_scope": required_scope,
                        }
                    })),
                };
            }

            let call_res = execute_tool(core.clone(), tool_name, args).await;
            match call_res {
                Ok(data) => {
                    let _ = core
                        .store()
                        .append_audit_log(&caller, tool_name, "ok", true);
                    let text_repr = serde_json::to_string_pretty(&data).unwrap_or_default();
                    McpJsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: Some(json!({
                            "content": [{ "type": "text", "text": text_repr }],
                            "structuredContent": data,
                        })),
                        error: None,
                    }
                }
                Err(err) => {
                    let _ =
                        core.store()
                            .append_audit_log(&caller, tool_name, err.error_code(), false);
                    McpJsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: None,
                        error: Some(json!({
                            "code": -32000,
                            "message": err.to_string(),
                            "data": { "error_code": err.error_code() }
                        })),
                    }
                }
            }
        }
        other => McpJsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(json!({
                "code": -32601,
                "message": format!("未知的 MCP 方法: {other}"),
            })),
        },
    }
}

fn required_tool_scope(tool_name: &str, args: &Value) -> Option<String> {
    match tool_name {
        "yusuo_list_conversations" | "yusuo_search_messages" => Some("chat:read".to_string()),
        "yusuo_send_message" => args
            .get("conversation_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(|value| format!("chat:send:{value}")),
        "yusuo_recall_message" => args
            .get("message_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(|value| format!("chat:recall:{value}")),
        "yusuo_system_status" => Some("system:status".to_string()),
        _ => None,
    }
}

async fn execute_tool(
    core: Arc<YusuoCore>,
    tool_name: &str,
    args: Value,
) -> crate::error::CoreResult<Value> {
    match tool_name {
        "yusuo_list_conversations" => {
            let list = core.list_conversations()?;
            Ok(json!({ "items": list }))
        }
        "yusuo_search_messages" => {
            let q = args
                .get("q")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let conversation_id = args
                .get("conversation_id")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let hits = core.search_messages(&SearchQuery {
                q,
                conversation_id,
                limit,
                ..SearchQuery::default()
            })?;
            Ok(json!({ "items": hits }))
        }
        "yusuo_send_message" => {
            let conv_id = args
                .get("conversation_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let content = args
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let msg = core.send_text_message(conv_id, content, None).await?;
            Ok(serde_json::to_value(msg)?)
        }
        "yusuo_recall_message" => {
            let mid = args
                .get("message_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let ok = core.recall_message(mid).await?;
            Ok(json!({ "message_id": mid, "recalled": ok }))
        }
        "yusuo_system_status" => Ok(serde_json::to_value(core.system_status()?)?),
        _ => Err(crate::error::CoreError::NotFound(format!(
            "不支持的 MCP 工具: {tool_name}"
        ))),
    }
}
