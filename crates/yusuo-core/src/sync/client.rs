//! 模块职责: 封装面向云端 FastAPI 网关的异步 HTTPS 客户端（基于 rustls，记录实测 X-Yusuo-TLS-Group）。
//! 关键依赖: reqwest (rustls-tls), serde_json。
//! 安全不变量: 严禁将 Bearer 令牌写入 URL Query；所有错误信封统一解析为 CoreError::CloudApi。
//! 运维关联: 契约与 apps/server/openapi.json (Stage 1–5) 严格对齐。

use std::sync::RwLock;
use std::time::Duration;

use reqwest::{Client, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{CoreError, CoreResult};

/// 云端标准错误响应信封。
#[derive(Debug, Deserialize)]
struct CloudErrorEnvelope {
    code: String,
    message: String,
}

/// 云端增量同步响应摘要。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CloudSyncDelta {
    /// 增量事件数组。
    pub items: Vec<Value>,
    /// 本批最大 event_id 游标。
    pub next_cursor: i64,
    /// 是否仍有后续分页。
    pub has_more: bool,
    /// 离线超 30 天时返回 true 指示全量重拉会话摘要。
    pub full_resync_required: bool,
}

/// 云端登录返回摘要。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CloudLoginResult {
    /// 15 分钟对称会话令牌。
    pub access_token: String,
    /// 当前登录用户信息 JSON。
    pub user: Value,
    /// 当前设备信息 JSON。
    pub device: Value,
    /// 实测网关回传的 TLS 协商组。
    pub negotiated_tls_group: String,
}

/// 面向云端网关的异步 HTTP 客户端。
pub struct CloudApiClient {
    http: Client,
    base_url: RwLock<String>,
    last_tls_group: RwLock<String>,
}

impl CloudApiClient {
    /// 构建基于 rustls 的云端 API 客户端。
    pub fn new(base_url: String) -> CoreResult<Self> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent("YusuoCore/0.1.0")
            .build()?;
        Ok(Self {
            http,
            base_url: RwLock::new(base_url.trim_end_matches('/').to_string()),
            last_tls_group: RwLock::new("unknown".to_string()),
        })
    }

    /// 读取当前云端基础地址。
    pub fn base_url(&self) -> String {
        self.base_url
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "https://api.yusuo.online".to_string())
    }

    /// 更新云端基础地址（如切换域名/IP 或切换 `:443` / `:8443`）。
    pub fn set_base_url(&self, url: &str) {
        if let Ok(mut guard) = self.base_url.write() {
            *guard = url.trim_end_matches('/').to_string();
        }
    }

    /// 读取最近一次云端请求响应头中的 `X-Yusuo-TLS-Group`。
    pub fn last_negotiated_tls_group(&self) -> String {
        self.last_tls_group
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "unknown".to_string())
    }

    fn capture_tls_header(&self, resp: &Response) -> String {
        let group = resp
            .headers()
            .get("x-yusuo-tls-group")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        if let Ok(mut guard) = self.last_tls_group.write() {
            *guard = group.clone();
        }
        group
    }

    async fn parse_json_response(&self, resp: Response) -> CoreResult<(Value, String)> {
        let tls_group = self.capture_tls_header(&resp);
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if (200..300).contains(&status) {
            let val = if text.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&text)?
            };
            return Ok((val, tls_group));
        }

        if let Ok(env) = serde_json::from_str::<CloudErrorEnvelope>(&text) {
            return Err(CoreError::CloudApi {
                status,
                code: env.code,
                message: env.message,
            });
        }
        Err(CoreError::CloudApi {
            status,
            code: "COMMON_INTERNAL_ERROR".to_string(),
            message: format!("云端返回状态码 {status}"),
        })
    }

    /// 探测云端存活探针 `GET /healthz`。
    pub async fn healthz(&self) -> CoreResult<(Value, String)> {
        let url = format!("{}/healthz", self.base_url());
        let resp = self.http.get(url).send().await?;
        self.parse_json_response(resp).await
    }

    /// 账密登录并绑定当前设备公钥。
    pub async fn password_login(
        &self,
        username: &str,
        password: &str,
        device_payload: Value,
    ) -> CoreResult<CloudLoginResult> {
        let url = format!("{}/v1/auth/password/login", self.base_url());
        let resp = self
            .http
            .post(url)
            .json(&json!({
                "username": username,
                "password": password,
                "device": device_payload,
            }))
            .send()
            .await?;
        let (val, tls_group) = self.parse_json_response(resp).await?;
        let access_token = val
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::Validation("云端登录响应缺少 access_token".to_string()))?
            .to_string();
        Ok(CloudLoginResult {
            access_token,
            user: val.get("user").cloned().unwrap_or(Value::Null),
            device: val.get("device").cloned().unwrap_or(Value::Null),
            negotiated_tls_group: tls_group,
        })
    }

    /// 单次 O(1) 拉取全会话增量变更 `GET /v1/sync/delta`。
    pub async fn get_sync_delta(
        &self,
        access_token: &str,
        cursor: i64,
        limit: usize,
    ) -> CoreResult<CloudSyncDelta> {
        let url = format!(
            "{}/v1/sync/delta?cursor={}&limit={}",
            self.base_url(),
            cursor,
            limit.clamp(1, 500)
        );
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(serde_json::from_value(val)?)
    }

    /// 向云端发送消息（携带幂等键 client_msg_id）。
    pub async fn send_message(
        &self,
        access_token: &str,
        conversation_id: &str,
        client_msg_id: &str,
        content: &str,
        mentions_json: Option<&str>,
        reply_to_msg_id: Option<&str>,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/conversations/{}/messages",
            self.base_url(),
            conversation_id
        );
        let mut payload = json!({
            "client_msg_id": client_msg_id,
            "msg_type": "text",
            "content": content,
        });
        if let Some(raw) = mentions_json {
            if let Ok(mentions) = serde_json::from_str::<Value>(raw) {
                payload["mentions"] = mentions;
            }
        }
        if let Some(reply_id) = reply_to_msg_id {
            payload["reply_to_msg_id"] = json!(reply_id);
        }
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&payload)
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 60 秒内撤回消息 `POST /v1/messages/{id}/recall`。
    pub async fn recall_message(&self, access_token: &str, message_id: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/messages/{}/recall", self.base_url(), message_id);
        let resp = self.http.post(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 拉取云端 5 GB 个人云盘目录列表 `GET /v1/files`。
    pub async fn list_drive_files(&self, access_token: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/files", self.base_url());
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 拉取超级管理员系统健康与存储水位 `GET /v1/admin/system/health`。
    pub async fn admin_system_health(&self, access_token: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/admin/system/health", self.base_url());
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }
}
