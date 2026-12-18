//! 模块职责: 封装面向云端 FastAPI 网关的异步 HTTPS 客户端（基于 rustls，记录实测 X-Yusuo-TLS-Group）。
//! 关键依赖: reqwest (rustls-tls), serde_json。
//! 安全不变量: 严禁将 Bearer 令牌写入 URL Query；所有错误信封统一解析为 CoreError::CloudApi。
//! 运维关联: 契约与 apps/server/openapi.json (Stage 1–5) 严格对齐。

use std::path::Path;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use reqwest::{Client, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

use crate::error::{CoreError, CoreResult};
use crate::models::{TlsProbeResult, TlsProfile};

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
    /// 会话令牌有效秒数（服务端默认 900 秒）。
    pub expires_in_seconds: i64,
}

/// 面向云端网关的异步 HTTP 客户端。
pub struct CloudApiClient {
    http: Client,
    /// 长超时传输客户端：仅用于经本地 Core 代理的大文件上传/下载（最大 2 GiB）。
    http_transfer: Client,
    base_url: RwLock<String>,
    last_tls_group: RwLock<String>,
}

impl CloudApiClient {
    /// 构建基于 rustls 的云端 API 客户端。
    pub fn new(base_url: String) -> CoreResult<Self> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent(format!("YusuoCore/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        let http_transfer = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(1800))
            .user_agent(format!("YusuoCore/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            http,
            http_transfer,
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

    /// 切换传输配置档或注销时重置已记录的 TLS 协商组，避免旧会话状态残留。
    pub fn reset_negotiated_tls_group(&self) {
        if let Ok(mut guard) = self.last_tls_group.write() {
            *guard = "unknown".to_string();
        }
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

    /// 仅接受云端返回的相对 `/v1/...` 代理端点并拼接到当前 base URL，避免把 Bearer 令牌发往任意主机。
    fn resolve_api_endpoint(&self, endpoint: &str) -> CoreResult<String> {
        let trimmed = endpoint.trim();
        if !trimmed.starts_with("/v1/")
            || trimmed.starts_with("//")
            || trimmed.contains("..")
            || trimmed.len() > 2048
        {
            return Err(CoreError::Validation(
                "云端返回的文件代理端点不合法（必须为相对 /v1/ 路径）".to_string(),
            ));
        }
        Ok(format!("{}{}", self.base_url(), trimmed))
    }

    async fn response_error(&self, resp: Response) -> CoreError {
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if let Ok(envelope) = serde_json::from_str::<CloudErrorEnvelope>(&text) {
            return CoreError::CloudApi {
                status,
                code: envelope.code,
                message: envelope.message,
            };
        }
        CoreError::CloudApi {
            status,
            code: "COMMON_INTERNAL_ERROR".to_string(),
            message: format!("云端返回状态码 {status}"),
        }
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
            expires_in_seconds: val
                .get("expires_in_seconds")
                .and_then(Value::as_i64)
                .unwrap_or(900),
        })
    }

    /// 注册普通用户账号 `POST /v1/auth/register`（密码至少 10 位，用户名 3–64 位）。
    pub async fn register_account(
        &self,
        username: &str,
        password: &str,
        display_name: &str,
        email: Option<&str>,
    ) -> CoreResult<Value> {
        let url = format!("{}/v1/auth/register", self.base_url());
        let mut payload = json!({
            "username": username,
            "password": password,
            "display_name": display_name,
        });
        if let Some(mail) = email.map(str::trim).filter(|value| !value.is_empty()) {
            payload["email"] = json!(mail);
        }
        let resp = self.http.post(url).json(&payload).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 注销当前会话令牌 `POST /v1/auth/logout`。
    pub async fn logout(&self, access_token: &str) -> CoreResult<()> {
        let url = format!("{}/v1/auth/logout", self.base_url());
        let resp = self.http.post(url).bearer_auth(access_token).send().await?;
        let _ = self.parse_json_response(resp).await?;
        Ok(())
    }

    /// 调用云端唯一 AI 网关 `POST /v1/ai/chat` 并聚合 SSE `delta` 文本。
    ///
    /// WHY: 桌面核心先以完整文本返回给 UI 展示（底层仍走标准 SSE 流），后续可在事件层扩展逐字增量。
    pub async fn ai_chat_collect(&self, access_token: &str, messages: Value) -> CoreResult<Value> {
        let url = format!("{}/v1/ai/chat", self.base_url());
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .header("Accept", "text/event-stream")
            .json(&json!({ "messages": messages }))
            .send()
            .await?;
        let tls_group = self.capture_tls_header(&resp);
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if !(200..300).contains(&status) {
            if let Ok(env) = serde_json::from_str::<CloudErrorEnvelope>(&text) {
                return Err(CoreError::CloudApi {
                    status,
                    code: env.code,
                    message: env.message,
                });
            }
            return Err(CoreError::CloudApi {
                status,
                code: "COMMON_INTERNAL_ERROR".to_string(),
                message: "云端 AI 服务暂不可用".to_string(),
            });
        }
        let mut content = String::new();
        let mut model: Option<String> = None;
        let mut total_tokens: i64 = 0;
        for block in text.replace("\r\n", "\n").split("\n\n") {
            let mut event_name = "message";
            let mut data_lines: Vec<&str> = Vec::new();
            for line in block.lines() {
                if let Some(rest) = line.strip_prefix("event:") {
                    event_name = rest.trim();
                } else if let Some(rest) = line.strip_prefix("data:") {
                    data_lines.push(rest.trim());
                }
            }
            if data_lines.is_empty() {
                continue;
            }
            let data: Value = serde_json::from_str(&data_lines.join("\n")).unwrap_or(Value::Null);
            match event_name {
                "delta" => {
                    if let Some(piece) = data.get("content").and_then(Value::as_str) {
                        content.push_str(piece);
                    }
                }
                "done" => {
                    model = data
                        .get("model")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                    total_tokens = data
                        .get("total_tokens")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                }
                "error" => {
                    let code = data
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("AI_UPSTREAM_UNAVAILABLE")
                        .to_string();
                    let message = data
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("云端 AI 服务暂不可用。")
                        .to_string();
                    return Err(CoreError::CloudApi {
                        status: 503,
                        code,
                        message,
                    });
                }
                _ => {}
            }
        }
        Ok(json!({
            "content": content,
            "model": model,
            "total_tokens": total_tokens,
            "tls_group": tls_group,
        }))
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

    /// 获取或懒初始化个人备忘 / 文件传输助手云端会话（返回真实 UUID）。
    pub async fn get_self_conversation(&self, access_token: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/conversations/self", self.base_url());
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 获取好友列表（含纯内存在线状态）与待处理入站好友申请 `GET /v1/friends`。
    pub async fn list_friends(&self, access_token: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/friends", self.base_url());
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 发起好友申请 `POST /v1/friends/requests`。
    pub async fn send_friend_request(
        &self,
        access_token: &str,
        target_user_id: &str,
        note: Option<&str>,
    ) -> CoreResult<Value> {
        let url = format!("{}/v1/friends/requests", self.base_url());
        let mut payload = json!({ "target_user_id": target_user_id.trim() });
        if let Some(n) = note.map(str::trim).filter(|s| !s.is_empty()) {
            payload["note"] = json!(n);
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

    /// 响应好友申请 `POST /v1/friends/requests/{request_id}/respond`。
    pub async fn respond_friend_request(
        &self,
        access_token: &str,
        request_id: &str,
        action: &str,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/friends/requests/{}/respond",
            self.base_url(),
            request_id.trim()
        );
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({ "action": action }))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 创建或复用单聊会话 `POST /v1/conversations/direct`。
    pub async fn create_direct_conversation(
        &self,
        access_token: &str,
        target_user_id: &str,
        e2ee_enabled: bool,
    ) -> CoreResult<Value> {
        let url = format!("{}/v1/conversations/direct", self.base_url());
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({
                "target_user_id": target_user_id.trim(),
                "e2ee_enabled": e2ee_enabled,
            }))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 创建群聊会话 `POST /v1/conversations/groups`。
    pub async fn create_group_conversation(
        &self,
        access_token: &str,
        title: &str,
        member_ids: &[String],
        e2ee_enabled: bool,
    ) -> CoreResult<Value> {
        let url = format!("{}/v1/conversations/groups", self.base_url());
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({
                "title": title.trim(),
                "member_ids": member_ids,
                "e2ee_enabled": e2ee_enabled,
            }))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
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

    /// 发起云盘/保险箱上传预占 `POST /v1/files/uploads/init`。
    pub async fn init_drive_upload(
        &self,
        access_token: &str,
        payload: &Value,
    ) -> CoreResult<Value> {
        let url = format!("{}/v1/files/uploads/init", self.base_url());
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(payload)
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 向服务端代理端点上传完整内容或单个分片（`PUT`，长超时客户端）。
    pub async fn upload_drive_bytes(
        &self,
        access_token: &str,
        endpoint: &str,
        bytes: Vec<u8>,
    ) -> CoreResult<Value> {
        let url = self.resolve_api_endpoint(endpoint)?;
        let resp = self
            .http_transfer
            .put(url)
            .bearer_auth(access_token)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 完成分片上传合并 `POST /v1/files/{id}/complete`。
    pub async fn complete_drive_upload(
        &self,
        access_token: &str,
        endpoint: &str,
    ) -> CoreResult<Value> {
        let url = self.resolve_api_endpoint(endpoint)?;
        let resp = self
            .http_transfer
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({}))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 删除本人云盘文件（`permanent=true` 时用于上传失败回滚预占）。
    pub async fn delete_drive_file(
        &self,
        access_token: &str,
        file_id: &str,
        permanent: bool,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/files/{}?permanent={}",
            self.base_url(),
            percent_encode_query(file_id),
            if permanent { "true" } else { "false" }
        );
        let resp = self
            .http
            .delete(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 读取本人保险箱信封 `GET /v1/vault/files/{file_id}/envelope`。
    pub async fn get_vault_owner_envelope(
        &self,
        access_token: &str,
        file_id: &str,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/vault/files/{}/envelope",
            self.base_url(),
            percent_encode_query(file_id)
        );
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 创建保险箱好友专属信封授权 `POST /v1/vault/files/{file_id}/share`。
    pub async fn create_vault_share(
        &self,
        access_token: &str,
        file_id: &str,
        payload: &Value,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/vault/files/{}/share",
            self.base_url(),
            percent_encode_query(file_id)
        );
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(payload)
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 列出当前用户有效保险箱授权 `GET /v1/vault/shares?direction=...`。
    pub async fn list_vault_shares(
        &self,
        access_token: &str,
        direction: &str,
    ) -> CoreResult<Value> {
        if !matches!(direction, "received" | "sent") {
            return Err(CoreError::Validation(
                "保险箱授权方向必须为 received 或 sent".to_string(),
            ));
        }
        let url = format!(
            "{}/v1/vault/shares?direction={}",
            self.base_url(),
            direction
        );
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 撤销保险箱授权 `DELETE /v1/vault/shares/{grant_id}`。
    pub async fn revoke_vault_share(
        &self,
        access_token: &str,
        grant_id: &str,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/vault/shares/{}",
            self.base_url(),
            percent_encode_query(grant_id)
        );
        let resp = self
            .http
            .delete(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 发布本设备签名的 Vault KEM 公钥包 `PUT /v1/vault/keys/me`。
    pub async fn publish_vault_key_bundle(
        &self,
        access_token: &str,
        signed_bundle: &Value,
    ) -> CoreResult<Value> {
        let url = format!("{}/v1/vault/keys/me", self.base_url());
        let resp = self
            .http
            .put(url)
            .bearer_auth(access_token)
            .json(signed_bundle)
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 获取当前用户全部有效设备的签名公钥包 `GET /v1/vault/keys/me`。
    pub async fn get_my_vault_key_bundles(&self, access_token: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/vault/keys/me", self.base_url());
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 获取好友/自己的有效设备签名公钥包 `GET /v1/vault/keys/{user_id}`。
    pub async fn get_vault_key_bundles(
        &self,
        access_token: &str,
        user_id: &str,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/vault/keys/{}",
            self.base_url(),
            percent_encode_query(user_id)
        );
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 将云端代理下载的密文流式写入全新临时文件；超过 max_bytes 立即中止并删除半成品。
    pub async fn download_drive_content_to_file(
        &self,
        access_token: &str,
        endpoint: &str,
        destination: &Path,
        max_bytes: u64,
    ) -> CoreResult<u64> {
        let url = self.resolve_api_endpoint(endpoint)?;
        let mut resp = self
            .http_transfer
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        let _ = self.capture_tls_header(&resp);
        if !resp.status().is_success() {
            return Err(self.response_error(resp).await);
        }
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)
            .await?;
        let mut total = 0_u64;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    total = total
                        .checked_add(chunk.len() as u64)
                        .ok_or_else(|| CoreError::Validation("云端下载长度溢出".to_string()))?;
                    if total > max_bytes {
                        drop(file);
                        let _ = tokio::fs::remove_file(destination).await;
                        return Err(CoreError::Validation(
                            "云端下载内容超过本地保险箱上限，已中止".to_string(),
                        ));
                    }
                    if let Err(error) = file.write_all(&chunk).await {
                        drop(file);
                        let _ = tokio::fs::remove_file(destination).await;
                        return Err(error.into());
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(destination).await;
                    return Err(error.into());
                }
            }
        }
        if let Err(error) = file.flush().await {
            drop(file);
            let _ = tokio::fs::remove_file(destination).await;
            return Err(error.into());
        }
        let _ = file.sync_all().await;
        Ok(total)
    }

    /// 拉取超级管理员系统健康与存储水位 `GET /v1/admin/system/health`。
    pub async fn admin_system_health(&self, access_token: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/admin/system/health", self.base_url());
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 读取超管 AI 配置脱敏视图 `GET /v1/admin/ai-config`。
    pub async fn admin_ai_config(&self, access_token: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/admin/ai-config", self.base_url());
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 超管分页检索全站用户 `GET /v1/admin/users`。
    pub async fn admin_list_users(&self, access_token: &str, limit: usize) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/admin/users?offset=0&limit={}",
            self.base_url(),
            limit.clamp(1, 100)
        );
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 超管检索全站安全审计日志 `GET /v1/admin/audit-logs`。
    pub async fn admin_audit_logs(&self, access_token: &str, limit: usize) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/admin/audit-logs?limit={}",
            self.base_url(),
            limit.clamp(1, 100)
        );
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 读取群组 5 GB 沙箱状态 `GET /v1/groups/{id}/sandbox/status`。
    pub async fn sandbox_status(&self, access_token: &str, group_id: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/groups/{}/sandbox/status", self.base_url(), group_id);
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 读取群组沙箱三维容量预检 `GET /v1/groups/{id}/sandbox/preflight`。
    pub async fn sandbox_preflight(&self, access_token: &str, group_id: &str) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/groups/{}/sandbox/preflight",
            self.base_url(),
            group_id
        );
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 群主开启群沙箱 `POST /v1/groups/{id}/sandbox/enable`。
    pub async fn sandbox_enable(&self, access_token: &str, group_id: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/groups/{}/sandbox/enable", self.base_url(), group_id);
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({}))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 群主/管理员手动快照并休眠 `POST /v1/groups/{id}/sandbox/stop`。
    pub async fn sandbox_stop(&self, access_token: &str, group_id: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/groups/{}/sandbox/stop", self.base_url(), group_id);
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({}))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 执行 `/terminal` 非交互命令并返回已完成终端卡片摘要。
    pub async fn sandbox_exec(
        &self,
        access_token: &str,
        group_id: &str,
        command: &str,
    ) -> CoreResult<Value> {
        let url = format!("{}/v1/groups/{}/sandbox/exec", self.base_url(), group_id);
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({ "command": command }))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 浏览群工作区目录 `GET /v1/groups/{id}/sandbox/files?path=...`。
    pub async fn sandbox_list_files(
        &self,
        access_token: &str,
        group_id: &str,
        path: &str,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/groups/{}/sandbox/files?path={}",
            self.base_url(),
            group_id,
            percent_encode_query(path)
        );
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 申请 30 秒一次性 PTY/tmux 终端 WebSocket 票据。
    pub async fn sandbox_pty_ticket(
        &self,
        access_token: &str,
        group_id: &str,
        mode: &str,
        session: &str,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/groups/{}/sandbox/pty-ticket",
            self.base_url(),
            group_id
        );
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({ "mode": mode, "session": session }))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 超管列出全部群组沙箱 `GET /v1/admin/sandboxes`。
    pub async fn admin_list_sandboxes(&self, access_token: &str) -> CoreResult<Value> {
        let url = format!("{}/v1/admin/sandboxes", self.base_url());
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 超管一键切换出网策略 `POST /v1/admin/sandboxes/{id}/egress-policy`。
    pub async fn admin_set_sandbox_egress(
        &self,
        access_token: &str,
        group_id: &str,
        policy: &str,
        reason: Option<&str>,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/admin/sandboxes/{}/egress-policy",
            self.base_url(),
            group_id
        );
        let mut payload = json!({ "policy": policy });
        if let Some(reason_value) = reason.map(str::trim).filter(|value| !value.is_empty()) {
            payload["reason"] = json!(reason_value);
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

    /// 超管强制停止并暂停沙箱 `POST /v1/admin/sandboxes/{id}/force-stop`。
    pub async fn admin_force_stop_sandbox(
        &self,
        access_token: &str,
        group_id: &str,
    ) -> CoreResult<Value> {
        let url = format!(
            "{}/v1/admin/sandboxes/{}/force-stop",
            self.base_url(),
            group_id
        );
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({}))
            .send()
            .await?;
        let (val, _) = self.parse_json_response(resp).await?;
        Ok(val)
    }

    /// 发起一次 3 秒超时冷连接探针（`GET <endpoint>/healthz`），校验连通性与防降级协商组。
    pub async fn probe_tls_endpoint(
        &self,
        endpoint: &str,
        expected_profile: TlsProfile,
    ) -> TlsProbeResult {
        let base = endpoint.trim().trim_end_matches('/').to_string();
        let probe_url = format!("{base}/healthz");
        let cold_client = match Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(3))
            .pool_max_idle_per_host(0)
            .user_agent(format!("YusuoCore/{}", env!("CARGO_PKG_VERSION")))
            .build()
        {
            Ok(client) => client,
            Err(error) => {
                return TlsProbeResult {
                    endpoint: base,
                    expected_profile,
                    ok: false,
                    negotiated_tls_group: "unknown".to_string(),
                    latency_ms: 0.0,
                    key_exchange_overhead_bytes: 0,
                    error_code: Some("TLS_PORT_BLOCKED".to_string()),
                    message: format!("构建冷连接探针失败：{error}"),
                };
            }
        };

        let started = Instant::now();
        match cold_client.get(&probe_url).send().await {
            Ok(resp) => {
                let latency_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                let group = resp
                    .headers()
                    .get("x-yusuo-tls-group")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unknown".to_string());
                let overhead = estimate_kex_overhead_bytes(&group, expected_profile);
                if !resp.status().is_success() {
                    return TlsProbeResult {
                        endpoint: base,
                        expected_profile,
                        ok: false,
                        negotiated_tls_group: group,
                        latency_ms,
                        key_exchange_overhead_bytes: overhead,
                        error_code: Some("TLS_PORT_BLOCKED".to_string()),
                        message: format!("探针端点返回异常状态码 {}", resp.status().as_u16()),
                    };
                }
                if !tls_group_matches_profile(expected_profile, &group) {
                    return TlsProbeResult {
                        endpoint: base,
                        expected_profile,
                        ok: false,
                        negotiated_tls_group: group.clone(),
                        latency_ms,
                        key_exchange_overhead_bytes: overhead,
                        error_code: Some("TLS_GROUP_MISMATCH".to_string()),
                        message: format!(
                            "服务端协商组 ({group}) 与所选模式 ({}) 不符，已阻断静默降级",
                            expected_profile.as_str()
                        ),
                    };
                }
                TlsProbeResult {
                    endpoint: base,
                    expected_profile,
                    ok: true,
                    negotiated_tls_group: group,
                    latency_ms,
                    key_exchange_overhead_bytes: overhead,
                    error_code: None,
                    message: "连通性与抗量子协商组校验通过".to_string(),
                }
            }
            Err(_) => {
                let latency_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                let message = if expected_profile == TlsProfile::ExperimentalPolarLac {
                    "当前网络可能拦截实验端口 8443 或实验网关未部署，建议一键切回标准模式"
                        .to_string()
                } else {
                    "连接目标网关超时或被拒绝（3 秒探针未收到响应）".to_string()
                };
                TlsProbeResult {
                    endpoint: base,
                    expected_profile,
                    ok: false,
                    negotiated_tls_group: "unknown".to_string(),
                    latency_ms,
                    key_exchange_overhead_bytes: 0,
                    error_code: Some("TLS_PORT_BLOCKED".to_string()),
                    message,
                }
            }
        }
    }
}

/// 校验服务端回传的 `X-Yusuo-TLS-Group` 是否满足当前所选配置档的抗降级要求。
pub fn tls_group_matches_profile(profile: TlsProfile, negotiated_group: &str) -> bool {
    let normalized = negotiated_group.trim().to_ascii_lowercase();
    match profile {
        TlsProfile::StandardMlKem => {
            // 标准模式允许 X25519MLKEM768 或兼容回退 X25519（本地无反代开发/测试环境为 unknown）。
            normalized != "x25519-polarlac"
        }
        TlsProfile::ExperimentalPolarLac => {
            // SECURITY: 实验 Polar-LAC 模式强校验，绝不允许静默降级到普通 TLS 通道。
            normalized == "x25519-polarlac"
        }
    }
}

/// 按协商组估算混合密钥交换载荷字节开销（供安全面板测速图表展示）。
pub fn estimate_kex_overhead_bytes(negotiated_group: &str, fallback_profile: TlsProfile) -> u32 {
    let normalized = negotiated_group.trim().to_ascii_lowercase();
    if normalized.contains("polarlac") {
        // X25519 (32B) + Polar-LAC experimental public key/ciphertext (~1120B)
        1152
    } else if normalized.contains("mlkem768") {
        // X25519 (32B) + ML-KEM-768 (1184B)
        1216
    } else if normalized == "x25519" {
        32
    } else {
        match fallback_profile {
            TlsProfile::StandardMlKem => 1216,
            TlsProfile::ExperimentalPolarLac => 1152,
        }
    }
}

fn percent_encode_query(value: &str) -> String {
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
