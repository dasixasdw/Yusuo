//! 模块职责: 桌面端专属本地 HTTP API、SSE 事件流、服务发现 (server.json) 与内置 MCP Server。
//! 关键依赖: axum, tokio-stream (仅在 Cargo feature `desktop-api` 启用时编译，移动端完全剔除)。
//! 安全不变量: 严格仅绑定 127.0.0.1 随机端口，强制校验 X-Yusuo-Token、Host 与 Origin 防 CSRF/DNS 重绑定。
//! 运维关联: PowerShell 7 / Bash / CLI / Antigravity MCP 通过 server.json 自动发现本地服务。

pub mod capability;
#[cfg(test)]
mod capability_router_tests;
pub mod discovery;
pub mod mcp;
pub mod security;
pub mod server;
