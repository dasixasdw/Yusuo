//! 模块职责: 实现桌面本地 API 五层安全防线（仅绑 127.0.0.1、防 DNS 重绑定 Host 校验、防浏览器 CSRF Origin 拦截、
//!          常量时间 X-Yusuo-Token 鉴权与本地审计日志）。
//! 关键依赖: axum, sha2。
//! 安全不变量:
//!   // SECURITY: 仅绑 127.0.0.1；强制校验 Host 仅允许 127.0.0.1:<port> 或 localhost:<port>；
//!   // SECURITY: 拒绝任何非白名单 Origin（防止任意网页借浏览器向本机发起跨站 CSRF）；绝不开放 CORS 通配头。
//! 运维关联: 被拦截的非法请求均返回标准 ErrorResponse JSON（401 / 403）并落入本地 local_api_audit_logs。

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::core::YusuoCore;
use crate::desktop_api::capability::{
    now_unix_ms, CapabilityAuthority, LocalApiPrincipal, CAPABILITY_TOKEN_PREFIX,
};

/// 本地 API 允许的极小内嵌 Origin 白名单（仅允许 Tauri 桌面自身 WebView，拒绝所有公网网站）。
const ALLOWED_ORIGINS: &[&str] = &[
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
];

/// 本地 API 安全中间件共享状态。
#[derive(Clone)]
pub struct LocalApiSecurityState {
    /// 本次启动生成的 256-bit 本地令牌哈希摘要（用于常量时间比对）。
    token_sha256: [u8; 32],
    /// 实际绑定的本地端口号（用于 Host 头精确匹配）。
    bound_port: u16,
    /// 共享核心引用（用于写入本地审计日志）。
    core: Arc<YusuoCore>,
    /// 当前进程的能力令牌签发权威（含可信混合公钥；私钥不进入请求扩展）。
    authority: Arc<CapabilityAuthority>,
}

impl LocalApiSecurityState {
    /// 构造安全中间件状态。
    pub fn new(
        raw_token: &str,
        bound_port: u16,
        core: Arc<YusuoCore>,
        authority: Arc<CapabilityAuthority>,
    ) -> Self {
        let digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
        Self {
            token_sha256: digest,
            bound_port,
            core,
            authority,
        }
    }

    fn verify_token_ct(&self, candidate: &str) -> bool {
        let cand: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
        // SECURITY: 常量时间逐字节异或比较，防本地侧信道计时探测
        let mut diff: u8 = 0;
        for (a, b) in self.token_sha256.iter().zip(cand.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    fn is_valid_host(&self, host_header: &str) -> bool {
        let lower = host_header.trim().to_ascii_lowercase();
        let allowed_ip = format!("127.0.0.1:{}", self.bound_port);
        let allowed_localhost = format!("localhost:{}", self.bound_port);
        // 测试环境 Tower ServiceExt::oneshot 未指定端口时允许裸 127.0.0.1 / localhost（仅当 bound_port == 0）
        if self.bound_port == 0 && (lower == "127.0.0.1" || lower == "localhost") {
            return true;
        }
        lower == allowed_ip || lower == allowed_localhost
    }
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({
            "code": code,
            "message": message,
            "request_id": format!("local_{}", uuid::Uuid::now_v7().simple()),
            "details": {}
        })),
    )
        .into_response()
}

/// 桌面本地 API 强制安全守卫中间件（防 CSRF、防 DNS 重绑定、强令牌校验）。
pub async fn local_api_security_guard(
    State(sec): State<LocalApiSecurityState>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();

    // SECURITY: 1) 严格校验 Host 头仅限 127.0.0.1:<port> 或 localhost:<port>，彻底阻断 DNS Rebinding 攻击
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| sec.is_valid_host(h))
        .unwrap_or(false);
    if !host_ok {
        let _ = sec
            .core
            .store()
            .append_audit_log("local_api", "rejected_host", &path, false);
        return error_response(
            StatusCode::FORBIDDEN,
            "AUTH_FORBIDDEN",
            "非法 Host 请求头：本地 API 仅接受 127.0.0.1 或 localhost 访问",
        );
    }

    // SECURITY: 2) 拒绝所有携带非白名单 Origin 头的浏览器跨站请求（绝不开放 CORS）
    if let Some(origin_val) = req.headers().get(header::ORIGIN) {
        let origin_ok = origin_val
            .to_str()
            .ok()
            .map(|o| ALLOWED_ORIGINS.contains(&o.trim()))
            .unwrap_or(false);
        if !origin_ok {
            let _ = sec
                .core
                .store()
                .append_audit_log("local_api", "rejected_origin", &path, false);
            return error_response(
                StatusCode::FORBIDDEN,
                "AUTH_FORBIDDEN",
                "拒绝非白名单浏览器 Origin 请求（本地 API 禁止网页跨站调用）",
            );
        }
    }

    // SECURITY: 3) 校验 X-Yusuo-Token（或 Authorization: Bearer <token>）
    let supplied_token = req
        .headers()
        .get("x-yusuo-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .or_else(|| {
            req.headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|h| h.strip_prefix("Bearer "))
                .map(str::trim)
        });

    // SECURITY: 旧随机令牌继续作为全权限 Owner；能力令牌必须经真实混合验签 + 时效 +
    // 本机 SQLite 签发/撤销实时核验，任何一步失败均 401，绝不把未验签 claims 传给路由。
    let principal = supplied_token.and_then(|candidate| {
        if sec.verify_token_ct(candidate) {
            return Some(LocalApiPrincipal::Owner);
        }
        let looks_like_capability = candidate
            .strip_prefix(CAPABILITY_TOKEN_PREFIX)
            .is_some_and(|rest| rest.starts_with('.'));
        if !looks_like_capability {
            return None;
        }
        let now_ms = now_unix_ms();
        let verified = sec.authority.verify_token(candidate, now_ms).ok()?;
        let active = sec
            .core
            .store()
            .is_capability_active(&verified.jti, now_ms)
            .unwrap_or(false);
        active.then_some(LocalApiPrincipal::Capability(verified))
    });
    let Some(principal) = principal else {
        let _ = sec
            .core
            .store()
            .append_audit_log("local_api", "rejected_token", &path, false);
        return error_response(
            StatusCode::UNAUTHORIZED,
            "AUTH_UNAUTHORIZED",
            "缺少或无效的 X-Yusuo-Token 本地所有者/能力令牌",
        );
    };
    req.extensions_mut().insert(principal);

    next.run(req).await
}
