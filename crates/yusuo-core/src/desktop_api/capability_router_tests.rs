//! 模块职责: 以真实 Axum 路由验证 Stage 9 本地能力令牌的签发、范围强制、MCP 限制、撤销与旧令牌兼容。
//! 关键依赖: tower::ServiceExt, axum body, aws-lc-rs 真实混合签名。
//! 安全不变量: 能力令牌缺 Scope 时必须在业务副作用发生前返回 403，撤销/轮换后下一次请求必须 401。

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use crate::core::YusuoCore;
use crate::crypto::HybridPublicKey;
use crate::desktop_api::capability::{now_unix_ms, verify_capability_token, CAPABILITY_ALGORITHM};
use crate::desktop_api::server::build_local_api_router;
use crate::models::{LocalApiCapability, LocalConversation};
use crate::storage::sqlite::LocalStore;
use crate::{CoreConfig, CoreResult, PlatformKind};

const OWNER_TOKEN: &str = "TEST_ONLY_STAGE9_OWNER_TOKEN";

fn conversation(id: &str, title: &str) -> LocalConversation {
    LocalConversation {
        id: id.to_string(),
        conv_type: "self".to_string(),
        title: title.to_string(),
        is_pinned: false,
        muted_until_ms: None,
        marked_unread: false,
        unread_count: 0,
        has_mention: false,
        last_seq: 0,
        last_read_seq: 0,
        last_message_preview: None,
        last_message_at_ms: None,
        e2ee_enabled: false,
    }
}

fn seeded_core(dir: &Path) -> CoreResult<Arc<YusuoCore>> {
    let core = Arc::new(YusuoCore::init(CoreConfig::new(
        dir.to_path_buf(),
        "https://yusuo.online",
        PlatformKind::Desktop,
    ))?);
    core.store()
        .upsert_conversation(&conversation("conv_a", "会话 A"))?;
    core.store()
        .upsert_conversation(&conversation("conv_b", "会话 B"))?;
    Ok(core)
}

fn request(
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1")
        .header("x-yusuo-token", token);
    let body = if let Some(value) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&value)?)
    } else {
        Body::empty()
    };
    Ok(builder.body(body)?)
}

async fn send_json(
    router: &Router,
    request: Request<Body>,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let response = router.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 2 * 1024 * 1024).await?;
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    Ok((status, value))
}

async fn issue(
    router: &Router,
    client_id: &str,
    scopes: &[&str],
    ttl_seconds: u64,
) -> Result<Value, Box<dyn std::error::Error>> {
    let scopes = scopes
        .iter()
        .map(|scope| (*scope).to_string())
        .collect::<Vec<_>>();
    let (status, body) = send_json(
        router,
        request(
            "POST",
            "/v1/capabilities",
            OWNER_TOKEN,
            Some(json!({
                "client_id": client_id,
                "scopes": scopes,
                "ttl_seconds": ttl_seconds,
            })),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "issue failed: {body}");
    Ok(body)
}

fn token_of(issued: &Value) -> Result<&str, Box<dyn std::error::Error>> {
    issued["token"]
        .as_str()
        .ok_or_else(|| "issuance response missing token".into())
}

const TEST_LOGIN_PASSWORD: &str = "TEST_ONLY_local-auth-passphrase-2026";
const FAKE_CLOUD_ACCESS_TOKEN: &str = "cloud-access-token-TEST-ONLY-0123456789";
const FAKE_CLOUD_USER_ID: &str = "01900000-0000-7000-8000-0000000000aa";

/// 本地假云端状态：记录登录/登出请求是否真的到达云端，用于证明拒绝路径没有任何远端副作用。
#[derive(Default)]
struct FakeCloudState {
    login_attempts: AtomicUsize,
    logout_attempts: AtomicUsize,
    logout_bearer_ok: AtomicBool,
}

async fn fake_cloud_login(
    State(state): State<Arc<FakeCloudState>>,
    Json(body): Json<Value>,
) -> Response {
    state.login_attempts.fetch_add(1, Ordering::SeqCst);
    let valid = body.get("username").and_then(Value::as_str) == Some("alice")
        && body.get("password").and_then(Value::as_str) == Some(TEST_LOGIN_PASSWORD);
    if valid {
        (
            StatusCode::OK,
            Json(json!({
                "access_token": FAKE_CLOUD_ACCESS_TOKEN,
                "expires_in_seconds": 900,
                "user": {
                    "id": FAKE_CLOUD_USER_ID,
                    "username": "alice",
                    "role": "user",
                    "display_name": "Alice",
                    "must_change_password": false,
                },
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "code": "AUTH_INVALID_CREDENTIALS",
                "message": "invalid username or password",
            })),
        )
            .into_response()
    }
}

async fn fake_cloud_logout(
    State(state): State<Arc<FakeCloudState>>,
    headers: axum::http::HeaderMap,
) -> Response {
    state.logout_attempts.fetch_add(1, Ordering::SeqCst);
    let authorized = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(|value| value == format!("Bearer {FAKE_CLOUD_ACCESS_TOKEN}"))
        .unwrap_or(false);
    state.logout_bearer_ok.store(authorized, Ordering::SeqCst);
    if authorized {
        (StatusCode::OK, Json(json!({"ok": true}))).into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "code": "AUTH_UNAUTHORIZED",
                "message": "missing bearer token",
            })),
        )
            .into_response()
    }
}

/// 在 127.0.0.1 随机端口启动仅实现 password/login 与 logout 的假云端，供本地认证路由做真实往返测试。
async fn spawn_fake_cloud(
) -> Result<(String, Arc<FakeCloudState>, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>>
{
    let state = Arc::new(FakeCloudState::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = Router::new()
        .route("/v1/auth/password/login", post(fake_cloud_login))
        .route("/v1/auth/logout", post(fake_cloud_logout))
        .with_state(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((format!("http://{addr}"), state, handle))
}

#[tokio::test]
async fn issues_offline_verifiable_token_and_enforces_exact_scopes_across_http_and_mcp(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let core = seeded_core(dir.path())?;
    let router = build_local_api_router(core.clone(), OWNER_TOKEN, 0)?;
    let issued = issue(
        &router,
        "cursor-agent",
        &["chat:read", "chat:send:conv_a"],
        3600,
    )
    .await?;
    let token = token_of(&issued)?;
    let jti = issued["jti"].as_str().ok_or("missing jti")?;
    assert!(token.starts_with("yscap1."));
    assert_eq!(issued["issuer"]["alg"], CAPABILITY_ALGORITHM);
    assert_eq!(
        issued["expires_at_ms"].as_i64().ok_or("missing exp")?
            - issued["issued_at_ms"].as_i64().ok_or("missing iat")?,
        3_600_000
    );

    // 离线自验签：验证端只需要受信公钥与 kid，不接触私钥或 SQLite。
    let issuer = &issued["issuer"];
    let issuer_kid = issuer["kid"].as_str().ok_or("missing kid")?;
    let issuer_pub = HybridPublicKey::from_raw(
        &STANDARD
            .decode(issuer["ed25519_pub"].as_str().ok_or("missing ed pub")?)
            .map_err(|_| "invalid issuer ed base64")?,
        &STANDARD
            .decode(issuer["mldsa65_pub"].as_str().ok_or("missing ml pub")?)
            .map_err(|_| "invalid issuer ml base64")?,
    )?;
    let verified_offline = verify_capability_token(token, &issuer_pub, issuer_kid, now_unix_ms())?;
    assert_eq!(verified_offline.jti, jti);
    assert_eq!(verified_offline.client_id, "cursor-agent");
    assert_eq!(
        verified_offline.scopes,
        vec!["chat:read", "chat:send:conv_a"]
    );

    // 无对应 Scope 的读请求必须被 403 拒绝，并留下无 token 明文的拒绝审计。
    let (status, body) =
        send_json(&router, request("GET", "/v1/system/status", token, None)?).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "AUTH_FORBIDDEN_SCOPE");
    assert_eq!(body["details"]["required_scope"], "system:status");
    let (status, audit) = send_json(
        &router,
        request("GET", "/v1/audit-logs", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let items = audit["items"].as_array().ok_or("missing audit items")?;
    assert!(items.iter().any(|item| {
        item["action"] == "auth.scope_denied"
            && item["allowed"] == false
            && item["caller"] == format!("cap:cursor-agent:{jti}")
    }));
    assert!(!audit.to_string().contains(token));

    // 精确授权：发到 conv_a 成功；发到 conv_b 在写调用前被 403 拒绝且无消息副作用。
    let (status, body) = send_json(
        &router,
        request(
            "POST",
            "/v1/conversations/conv_a/messages",
            token,
            Some(json!({"content": "capability allowed message"})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "send allowed failed: {body}");
    let (status, denied) = send_json(
        &router,
        request(
            "POST",
            "/v1/conversations/conv_b/messages",
            token,
            Some(json!({"content": "must not be persisted"})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied["details"]["required_scope"], "chat:send:conv_b");
    assert!(core.list_messages("conv_b", 50)?.is_empty());
    assert_eq!(core.list_messages("conv_a", 50)?.len(), 1);
    let (status, _) = send_json(
        &router,
        request("GET", "/v1/conversations/conv_b/messages", token, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // 能力令牌不能签发/列出/撤销其他令牌，也不能读取全量审计或订阅 SSE。
    for (method, uri, body) in [
        ("GET", "/v1/capabilities", None),
        ("GET", "/v1/audit-logs", None),
        ("GET", "/v1/events", None),
        (
            "POST",
            "/v1/capabilities",
            Some(json!({"client_id": "escalate", "scopes": ["chat:read"]})),
        ),
        ("POST", "/v1/capabilities/not-a-jti/revoke", None),
    ] {
        let (status, denied) = send_json(&router, request(method, uri, token, body)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {denied}");
        assert_eq!(denied["code"], "AUTH_FORBIDDEN_SCOPE");
    }

    // MCP HTTP 与 REST 同权限：initialize/tools/list 可用，但工具调用必须按目标校验。
    let (status, initialize) = send_json(
        &router,
        request(
            "POST",
            "/mcp",
            token,
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        initialize["result"]["serverInfo"]["name"],
        "yusuo-local-mcp"
    );
    let (_, tools) = send_json(
        &router,
        request(
            "POST",
            "/mcp",
            token,
            Some(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})),
        )?,
    )
    .await?;
    assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(5));
    let (_, mcp_allowed) = send_json(
        &router,
        request(
            "POST",
            "/mcp",
            token,
            Some(json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "yusuo_send_message",
                    "arguments": {"conversation_id": "conv_a", "content": "mcp allowed"}
                }
            })),
        )?,
    )
    .await?;
    assert!(
        mcp_allowed["error"].is_null(),
        "mcp allowed failed: {mcp_allowed}"
    );
    assert_eq!(core.list_messages("conv_a", 50)?.len(), 2);
    let (_, mcp_denied) = send_json(
        &router,
        request(
            "POST",
            "/mcp",
            token,
            Some(json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {
                    "name": "yusuo_send_message",
                    "arguments": {"conversation_id": "conv_b", "content": "must not persist"}
                }
            })),
        )?,
    )
    .await?;
    assert_eq!(
        mcp_denied["error"]["data"]["error_code"],
        "AUTH_FORBIDDEN_SCOPE"
    );
    assert!(core.list_messages("conv_b", 50)?.is_empty());
    let (_, mcp_status_denied) = send_json(
        &router,
        request(
            "POST",
            "/mcp",
            token,
            Some(json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "yusuo_system_status", "arguments": {}}
            })),
        )?,
    )
    .await?;
    assert_eq!(
        mcp_status_denied["error"]["data"]["error_code"],
        "AUTH_FORBIDDEN_SCOPE"
    );

    // 所有者可列出元数据，但列表响应绝不含 token 原文。
    let (status, capabilities) = send_json(
        &router,
        request("GET", "/v1/capabilities", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(capabilities["items"].as_array().map(Vec::len), Some(1));
    assert!(capabilities["items"][0].get("token").is_none());
    assert!(!capabilities.to_string().contains(token));
    Ok(())
}

#[tokio::test]
async fn revocation_is_live_and_idempotent_restart_keeps_persisted_issuer_and_payload_rejects_escalation(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let core = seeded_core(dir.path())?;
    let router = build_local_api_router(core.clone(), OWNER_TOKEN, 0)?;
    let issued = issue(&router, "readonly-agent", &["chat:read"], 3600).await?;
    let token = token_of(&issued)?;
    let jti = issued["jti"].as_str().ok_or("missing jti")?;
    let original_kid = issued["issuer"]["kid"]
        .as_str()
        .ok_or("missing issuer kid")?
        .to_string();

    let (status, _) = send_json(&router, request("GET", "/v1/conversations", token, None)?).await?;
    assert_eq!(status, StatusCode::OK);
    // 能力不能自行撤销（不能把撤销接口当作用户授权面）。
    let (status, _) = send_json(
        &router,
        request(
            "POST",
            &format!("/v1/capabilities/{jti}/revoke"),
            token,
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, revoked) = send_json(
        &router,
        request(
            "POST",
            &format!("/v1/capabilities/{jti}/revoke"),
            OWNER_TOKEN,
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "revoke failed: {revoked}");
    let first_revoked_at = revoked["revoked_at_ms"]
        .as_i64()
        .ok_or("missing revoked_at")?;
    let (status, again) = send_json(
        &router,
        request(
            "POST",
            &format!("/v1/capabilities/{jti}/revoke"),
            OWNER_TOKEN,
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["revoked_at_ms"].as_i64(), Some(first_revoked_at));
    let (status, denied) =
        send_json(&router, request("GET", "/v1/conversations", token, None)?).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"], "AUTH_UNAUTHORIZED");

    // 未知标识与非法签发参数失败关闭；把 ML-DSA 签名位翻 1 bit 也必须 401。
    let (status, _) = send_json(
        &router,
        request(
            "POST",
            "/v1/capabilities/unknown-jti/revoke",
            OWNER_TOKEN,
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for bad in [
        json!({"client_id": "agent", "scopes": ["*"]}),
        json!({"client_id": "agent", "scopes": ["chat:send:*"]}),
        json!({"client_id": "agent", "scopes": []}),
        json!({"client_id": "agent", "scopes": ["chat:read"], "ttl_seconds": 59}),
        json!({"client_id": "agent", "scopes": ["chat:read"], "ttl_seconds": 86_401}),
        json!({"client_id": "bad:client", "scopes": ["chat:read"]}),
        json!({"client_id": "agent", "scopes": ["chat:read"], "extra": true}),
    ] {
        let (status, _) = send_json(
            &router,
            request("POST", "/v1/capabilities", OWNER_TOKEN, Some(bad))?,
        )
        .await?;
        assert!(
            matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "invalid issuance returned unexpected status {status}"
        );
    }
    let fresh = issue(&router, "tamper-test", &["chat:read"], 3600).await?;
    let fresh_token = token_of(&fresh)?;
    let parts = fresh_token
        .split('.')
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let mut signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts.get(3).ok_or("missing sig")?)
        .map_err(|_| "invalid token signature b64")?;
    signature[0] ^= 1;
    let tampered = format!(
        "{}.{}.{}.{}",
        parts[0],
        parts[1],
        parts[2],
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature)
    );
    let (status, _) = send_json(
        &router,
        request("GET", "/v1/conversations", &tampered, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 模拟桌面进程重启：签发种子已由本机安全区持久化，重启后 kid 不变，仍有效的旧令牌继续受信。
    let restarted = build_local_api_router(core.clone(), OWNER_TOKEN, 0)?;
    let (status, _) = send_json(
        &restarted,
        request("GET", "/v1/conversations", fresh_token, None)?,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "持久化签发权威在重启后应保持旧能力令牌有效"
    );
    let restarted_issued = issue(&restarted, "restart-probe", &["chat:read"], 3600).await?;
    assert_eq!(
        restarted_issued["issuer"]["kid"].as_str(),
        Some(original_kid.as_str())
    );
    // 旧所有者随机令牌仍保持兼容并可用。
    let (status, _) = send_json(
        &restarted,
        request("GET", "/v1/conversations", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn vault_local_routes_enforce_exact_scopes_and_owner_key_status_is_secret_free(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let core = seeded_core(dir.path())?;
    let router = build_local_api_router(core.clone(), OWNER_TOKEN, 0)?;

    // 本地密钥状态与 peer_cache 列表不依赖云端登录；所有者可直接查看，且响应绝不含私钥。
    let (status, key) =
        send_json(&router, request("GET", "/v1/vault/key", OWNER_TOKEN, None)?).await?;
    assert_eq!(status, StatusCode::OK, "owner local key failed: {key}");
    assert_eq!(key["fingerprint_sha256"].as_str().map(str::len), Some(64));
    assert!(key["public_bundle"]["x25519_public_key_b64"].is_string());
    assert_eq!(key["private_key_exported"], false);
    assert!(!key.to_string().contains("private_key_b64"));
    assert!(!key.to_string().contains("seed"));
    let (status, peers) = send_json(
        &router,
        request("GET", "/v1/vault/peers", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(peers["items"].as_array().map(Vec::len), Some(0));

    let uuid_a = "01900000-0000-7000-8000-000000000001";
    let uuid_b = "01900000-0000-7000-8000-000000000002";
    let vault_denied_cases: Vec<(&str, String, Option<Value>, &str)> = vec![
        (
            "GET",
            "/v1/vault/key".to_string(),
            None,
            "vault:key:publish",
        ),
        (
            "POST",
            "/v1/vault/key/publish".to_string(),
            None,
            "vault:key:publish",
        ),
        (
            "POST",
            "/v1/vault/peers/refresh".to_string(),
            Some(json!({"user_id": uuid_a})),
            "vault:peer:sync",
        ),
        (
            "POST",
            "/v1/vault/peers/verify".to_string(),
            Some(json!({
                "user_id": uuid_a,
                "device_id": uuid_b,
                "expected_kem_fingerprint_sha256": "0".repeat(64),
            })),
            "owner-only",
        ),
        (
            "POST",
            "/v1/vault/files/upload".to_string(),
            Some(json!({"path": "/nonexistent/vault-input.bin"})),
            "owner-only",
        ),
        (
            "POST",
            "/v1/vault/files/download".to_string(),
            Some(json!({"file_id": uuid_a, "output_path": "/nonexistent/out.bin"})),
            "owner-only",
        ),
        (
            "POST",
            "/v1/vault/shares".to_string(),
            Some(json!({"file_id": uuid_a, "recipient_user_id": uuid_b})),
            "vault:share:create",
        ),
        (
            "GET",
            "/v1/vault/shares?direction=received".to_string(),
            None,
            "vault:share:read",
        ),
        (
            "DELETE",
            format!("/v1/vault/shares/{uuid_a}"),
            None,
            "vault:share:revoke",
        ),
        (
            "POST",
            format!("/v1/vault/shares/{uuid_a}/download"),
            Some(json!({"output_path": "/nonexistent/shared.bin"})),
            "owner-only",
        ),
    ];

    // `vault:peer:read` 只能读 peer_cache，不得执行任何其他保险箱动作。
    let issued_reader = issue(&router, "vault-reader", &["vault:peer:read"], 3600).await?;
    let reader_token = token_of(&issued_reader)?;
    let (status, _) = send_json(
        &router,
        request("GET", "/v1/vault/peers", reader_token, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    for (method, uri, body, expected_scope) in &vault_denied_cases {
        let (status, denied) = send_json(
            &router,
            request(method, uri.as_str(), reader_token, body.clone())?,
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} should be scope-denied: {denied}"
        );
        assert_eq!(denied["code"], "AUTH_FORBIDDEN_SCOPE");
        assert_eq!(denied["details"]["required_scope"], *expected_scope);
    }

    // 正确 exact scope 可到达本地密钥/列表处理；云端动作在未登录云端时返回 401 而非 403。
    let issued_key_agent = issue(&router, "vault-key-agent", &["vault:key:publish"], 3600).await?;
    let key_token = token_of(&issued_key_agent)?;
    let (status, _) = send_json(&router, request("GET", "/v1/vault/key", key_token, None)?).await?;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send_json(
        &router,
        request("POST", "/v1/vault/key/publish", key_token, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "publish result: {body}");
    let (status, _) = send_json(
        &router,
        request(
            "POST",
            "/v1/vault/peers/refresh",
            key_token,
            Some(json!({"user_id": uuid_a})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 已移除的高危能力 Scope 不能再签发（原始路径/物理核验/允许未核验均 Owner-only）。
    for removed_scope in [
        "vault:file:upload",
        "vault:file:download",
        "vault:peer:verify",
    ] {
        let (status, denied) = send_json(
            &router,
            request(
                "POST",
                "/v1/capabilities",
                OWNER_TOKEN,
                Some(json!({"client_id": "risk-agent", "scopes": [removed_scope]})),
            )?,
        )
        .await?;
        assert!(
            matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "removed scope {removed_scope} should not be issuable: {denied}"
        );
    }

    // 每个可委派 Vault Scope 均实际到达对应处理分支（未登录云端 -> 401，不是缺 scope 的 403）。
    let issued_sync = issue(&router, "vault-sync-agent", &["vault:peer:sync"], 3600).await?;
    let sync_token = token_of(&issued_sync)?;
    let (status, _) = send_json(
        &router,
        request(
            "POST",
            "/v1/vault/peers/refresh",
            sync_token,
            Some(json!({"user_id": uuid_a})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // 接受公钥变更会重置物理核验状态：即使持有 peer:sync 也必须 Owner。
    let (status, denied) = send_json(
        &router,
        request(
            "POST",
            "/v1/vault/peers/refresh",
            sync_token,
            Some(json!({"user_id": uuid_a, "accept_key_change": true})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied["details"]["required_scope"], "owner-only");

    let issued_share = issue(&router, "vault-share-agent", &["vault:share:create"], 3600).await?;
    let share_token = token_of(&issued_share)?;
    let (status, _) = send_json(
        &router,
        request(
            "POST",
            "/v1/vault/shares",
            share_token,
            Some(json!({"file_id": uuid_a, "recipient_user_id": uuid_b})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, denied) = send_json(
        &router,
        request(
            "POST",
            "/v1/vault/shares",
            share_token,
            Some(json!({
                "file_id": uuid_a,
                "recipient_user_id": uuid_b,
                "allow_unverified_recipient_key": true
            })),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied["details"]["required_scope"], "owner-only");

    let issued_read = issue(&router, "vault-read-agent", &["vault:share:read"], 3600).await?;
    let read_token = token_of(&issued_read)?;
    let (status, _) = send_json(
        &router,
        request(
            "GET",
            "/v1/vault/shares?direction=received",
            read_token,
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send_json(
        &router,
        request(
            "POST",
            &format!("/v1/vault/shares/{uuid_a}/download"),
            read_token,
            Some(json!({"output_path": "/nonexistent/shared.bin"})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let issued_revoke = issue(&router, "vault-revoke-agent", &["vault:share:revoke"], 3600).await?;
    let revoke_token = token_of(&issued_revoke)?;
    let (status, _) = send_json(
        &router,
        request(
            "DELETE",
            &format!("/v1/vault/shares/{uuid_a}"),
            revoke_token,
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Owner-only 物理核验在 Owner 令牌下确实进入业务（空缓存 -> 404）。
    let (status, body) = send_json(
        &router,
        request(
            "POST",
            "/v1/vault/peers/verify",
            OWNER_TOKEN,
            Some(json!({
                "user_id": uuid_a,
                "device_id": uuid_b,
                "expected_kem_fingerprint_sha256": "0".repeat(64),
            })),
        )?,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "owner verify without cache: {body}"
    );
    Ok(())
}

#[test]
fn capability_metadata_storage_enforces_expiry_and_sticky_revocation(
) -> Result<(), Box<dyn std::error::Error>> {
    let store = LocalStore::open_in_memory()?;
    let capability = LocalApiCapability {
        jti: "cap-jti-1".to_string(),
        client_id: "storage-test".to_string(),
        scopes: vec!["chat:read".to_string()],
        issued_at_ms: 1_000,
        expires_at_ms: 2_000,
        revoked_at_ms: None,
    };
    store.insert_capability(&capability)?;
    assert!(!store.is_capability_active("cap-jti-1", 999)?);
    assert!(store.is_capability_active("cap-jti-1", 1_000)?);
    assert!(store.is_capability_active("cap-jti-1", 1_999)?);
    assert!(!store.is_capability_active("cap-jti-1", 2_000)?);
    assert!(!store.is_capability_active("unknown-jti", 1_500)?);
    let listed = store.list_capabilities(100)?;
    assert_eq!(listed, vec![capability]);
    let revoked = store
        .revoke_capability("cap-jti-1", 1_500)?
        .ok_or("missing inserted capability")?;
    assert_eq!(revoked.revoked_at_ms, Some(1_500));
    assert!(!store.is_capability_active("cap-jti-1", 1_500)?);
    let revoked_again = store
        .revoke_capability("cap-jti-1", 1_700)?
        .ok_or("missing revoked capability")?;
    assert_eq!(revoked_again.revoked_at_ms, Some(1_500));
    assert!(store.revoke_capability("unknown-jti", 1_700)?.is_none());
    // 原始 DDL/元数据中只保存 jti/scopes，没有 token 或签名列。
    let persisted = store
        .get_capability("cap-jti-1")?
        .ok_or("missing capability")?;
    assert_eq!(persisted.scopes, vec!["chat:read"]);
    assert_eq!(persisted.client_id, "storage-test");
    Ok(())
}

#[tokio::test]
async fn local_auth_routes_are_owner_only_validated_and_audit_never_contains_password(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let (cloud_url, cloud, cloud_handle) = spawn_fake_cloud().await?;
    let core = Arc::new(YusuoCore::init(CoreConfig::new(
        dir.path().to_path_buf(),
        cloud_url.clone(),
        PlatformKind::Desktop,
    ))?);
    let router = build_local_api_router(core.clone(), OWNER_TOKEN, 0)?;

    // 既有 `/v1/system/status` 在新增认证路由后保持可用，且初始为未登录。
    let (status, before_login) = send_json(
        &router,
        request("GET", "/v1/system/status", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before_login["logged_in"], false);

    // 能力令牌即使携带全部可委派 Scope，也不能登录/登出（Owner-only）；非法请求体同样先得到 403。
    let issued = issue(
        &router,
        "auth-escalation-agent",
        &[
            "system:status",
            "chat:read",
            "vault:key:publish",
            "vault:peer:read",
            "vault:peer:sync",
            "vault:share:create",
            "vault:share:read",
            "vault:share:revoke",
        ],
        3600,
    )
    .await?;
    let capability_token = token_of(&issued)?;
    let valid_login_body = json!({"username": "alice", "password": TEST_LOGIN_PASSWORD});
    for (method, uri, body) in [
        ("POST", "/v1/auth/login", Some(valid_login_body.clone())),
        (
            "POST",
            "/v1/auth/login",
            Some(json!({"username": "alice", "password": TEST_LOGIN_PASSWORD, "extra": true})),
        ),
        ("POST", "/v1/auth/logout", None),
    ] {
        let (status, denied) =
            send_json(&router, request(method, uri, capability_token, body)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {denied}");
        assert_eq!(denied["code"], "AUTH_FORBIDDEN_SCOPE");
        assert_eq!(denied["details"]["required_scope"], "owner-only");
    }
    assert_eq!(cloud.login_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(cloud.logout_attempts.load(Ordering::SeqCst), 0);
    assert!(!core.system_status()?.logged_in);

    // 严格请求体：缺字段、未知字段、错误类型与非 JSON 均在进入 Core 前被 400/422 拒绝。
    let malformed_bodies = [
        json!({"username": "alice"}),
        json!({"password": TEST_LOGIN_PASSWORD}),
        json!({"username": "alice", "password": TEST_LOGIN_PASSWORD, "extra": true}),
        json!({"username": "alice", "password": TEST_LOGIN_PASSWORD, "role": "super_admin"}),
        json!({"username": "alice", "password": 12345}),
        json!({"username": ["alice"], "password": TEST_LOGIN_PASSWORD}),
        json!({}),
    ];
    for bad_body in malformed_bodies {
        let (status, rejected) = send_json(
            &router,
            request(
                "POST",
                "/v1/auth/login",
                OWNER_TOKEN,
                Some(bad_body.clone()),
            )?,
        )
        .await?;
        assert!(
            matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "malformed login body {bad_body} returned unexpected status {status}: {rejected}"
        );
        assert!(!rejected.to_string().contains(TEST_LOGIN_PASSWORD));
    }
    let raw_malformed = Request::builder()
        .method("POST")
        .uri("/v1/auth/login")
        .header("host", "127.0.0.1")
        .header("x-yusuo-token", OWNER_TOKEN)
        .header("content-type", "application/json")
        .body(Body::from("{not-valid-json"))?;
    let (status, _) = send_json(&router, raw_malformed).await?;
    assert!(
        matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "malformed raw JSON returned unexpected status {status}"
    );
    assert_eq!(cloud.login_attempts.load(Ordering::SeqCst), 0);
    assert!(!core.system_status()?.logged_in);

    // Owner + 合法请求体确实到达 Core 与云端：错误口令得到 401（不是 403），且响应不回显任何秘密。
    let wrong_password = "TEST_ONLY_wrong-password-2026";
    let (status, failed) = send_json(
        &router,
        request(
            "POST",
            "/v1/auth/login",
            OWNER_TOKEN,
            Some(json!({"username": "alice", "password": wrong_password})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong password: {failed}");
    assert_eq!(failed["code"], "AUTH_INVALID_CREDENTIALS");
    assert!(!failed.to_string().contains(wrong_password));
    assert!(!failed.to_string().contains(TEST_LOGIN_PASSWORD));
    assert!(!failed.to_string().contains(FAKE_CLOUD_ACCESS_TOKEN));
    assert_eq!(cloud.login_attempts.load(Ordering::SeqCst), 1);
    assert!(!core.system_status()?.logged_in);

    // 审计：失败登录记 auth.local_login(denied, target=alice)；能力拒绝记 auth.scope_denied；绝无口令。
    let (status, audit_after_failure) = send_json(
        &router,
        request("GET", "/v1/audit-logs", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let failure_audit_text = audit_after_failure.to_string();
    assert!(!failure_audit_text.contains(TEST_LOGIN_PASSWORD));
    assert!(!failure_audit_text.contains(wrong_password));
    assert!(!failure_audit_text.contains(FAKE_CLOUD_ACCESS_TOKEN));
    let failed_items = audit_after_failure["items"]
        .as_array()
        .ok_or("missing audit items")?;
    assert!(failed_items.iter().any(|item| {
        item["action"] == "auth.local_login"
            && item["allowed"] == false
            && item["target_id"] == "alice"
            && item["caller"] == "local_api"
    }));
    assert!(failed_items.iter().any(|item| {
        item["action"] == "auth.scope_denied"
            && item["allowed"] == false
            && item["target_id"] == "/v1/auth/login"
    }));
    assert!(!failed_items
        .iter()
        .any(|item| item["action"] == "auth.local_logout"));

    // Owner 正确口令登录：返回与 `/v1/system/status` 相同的 SystemStatus，且不回显口令/云端令牌。
    let (status, login_body) = send_json(
        &router,
        request(
            "POST",
            "/v1/auth/login",
            OWNER_TOKEN,
            Some(valid_login_body),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "owner login failed: {login_body}");
    assert_eq!(login_body["logged_in"], true);
    assert_eq!(login_body["current_username"], "alice");
    assert_eq!(login_body["current_role"], "user");
    assert_eq!(login_body["display_name"], "Alice");
    assert_eq!(login_body["must_change_password"], false);
    assert_eq!(login_body["server_url"], cloud_url);
    assert!(login_body["token_expires_at_ms"].as_i64().is_some());
    assert!(!login_body.to_string().contains(TEST_LOGIN_PASSWORD));
    assert!(!login_body.to_string().contains(FAKE_CLOUD_ACCESS_TOKEN));
    assert_eq!(cloud.login_attempts.load(Ordering::SeqCst), 2);
    let (status, status_after_login) = send_json(
        &router,
        request("GET", "/v1/system/status", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        login_body, status_after_login,
        "login 响应应与 /v1/system/status 的 SystemStatus 完全一致"
    );
    let (status, audit_after_login) = send_json(
        &router,
        request("GET", "/v1/audit-logs", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let success_items = audit_after_login["items"]
        .as_array()
        .ok_or("missing audit items")?;
    assert!(success_items.iter().any(|item| {
        item["action"] == "auth.local_login"
            && item["allowed"] == true
            && item["target_id"] == "alice"
            && item["caller"] == "local_api"
    }));
    let audit_text = audit_after_login.to_string();
    assert!(!audit_text.contains(TEST_LOGIN_PASSWORD));
    assert!(!audit_text.contains(wrong_password));
    assert!(!audit_text.contains(FAKE_CLOUD_ACCESS_TOKEN));
    assert!(!audit_text.contains(OWNER_TOKEN));

    // Owner 登出：云端确实收到 Bearer 注销请求，返回最新 SystemStatus（logged_in=false）。
    let (status, logout_body) = send_json(
        &router,
        request("POST", "/v1/auth/logout", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "owner logout failed: {logout_body}");
    assert_eq!(logout_body["logged_in"], false);
    assert_eq!(logout_body["current_username"], Value::Null);
    assert_eq!(cloud.logout_attempts.load(Ordering::SeqCst), 1);
    assert!(cloud.logout_bearer_ok.load(Ordering::SeqCst));
    let (status, status_after_logout) = send_json(
        &router,
        request("GET", "/v1/system/status", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(logout_body, status_after_logout);
    // 重复登出保持幂等：本地已无会话令牌，不再访问云端。
    let (status, logout_again) = send_json(
        &router,
        request("POST", "/v1/auth/logout", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(logout_again["logged_in"], false);
    assert_eq!(cloud.logout_attempts.load(Ordering::SeqCst), 1);

    // 超长用户名：审计目标截断到 128 字符，且错误审计绝不包含口令。
    let long_username = "u".repeat(200);
    let long_password = "TEST_ONLY_long-username-probe-2026";
    let (status, _) = send_json(
        &router,
        request(
            "POST",
            "/v1/auth/login",
            OWNER_TOKEN,
            Some(json!({"username": long_username, "password": long_password})),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, audit_final) = send_json(
        &router,
        request("GET", "/v1/audit-logs", OWNER_TOKEN, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let final_text = audit_final.to_string();
    assert!(!final_text.contains(long_password));
    assert!(!final_text.contains(TEST_LOGIN_PASSWORD));
    assert!(!final_text.contains(wrong_password));
    let expected_truncated_target = "u".repeat(128);
    let final_items = audit_final["items"]
        .as_array()
        .ok_or("missing audit items")?;
    assert!(final_items.iter().any(|item| {
        item["action"] == "auth.local_login"
            && item["allowed"] == false
            && item["target_id"].as_str() == Some(expected_truncated_target.as_str())
    }));
    assert!(final_items.iter().any(|item| {
        item["action"] == "auth.local_logout"
            && item["allowed"] == true
            && item["target_id"] == "alice"
    }));
    assert!(final_items.iter().any(|item| {
        item["action"] == "auth.local_logout"
            && item["allowed"] == true
            && item["target_id"] == "local_session"
    }));
    // 审计原始表同样不落任何口令。
    let persisted_audit = core.list_local_audit_logs(200)?;
    let persisted_text = serde_json::to_string(&persisted_audit)?;
    assert!(!persisted_text.contains(TEST_LOGIN_PASSWORD));
    assert!(!persisted_text.contains(long_password));
    assert!(!persisted_text.contains(wrong_password));

    cloud_handle.abort();
    Ok(())
}
