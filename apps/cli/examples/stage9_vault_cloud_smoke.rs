//! Stage 9 保险箱真实云端端到端烟雾：
//! 真实 FastAPI 服务（本地磁盘对象存储/隔离 SQLite）+ 两个真实 YusuoCore 实例。
//! 覆盖：真实设备身份安全存储、签名公钥包发布/验签/peer_cache/物理核验、8 MiB+ 分片加密上传、
//! 本人下载解密、免口令重封装分享、接收方下载解密、撤销失效、以及本地 HTTP API Owner 路由实测。
//!
//! 不进入 CI 自动测试（需要外部真实服务）；由开发者显式运行：
//! `cargo run -p yusuo-cli --example stage9_vault_cloud_smoke -- <server_url> <work_dir>`

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::Client;
use serde_json::{json, Value};
use yusuo_core::desktop_api::server::start_local_api_server;
use yusuo_core::{CoreConfig, PlatformKind, YusuoCore};

type SmokeResult<T> = Result<T, Box<dyn Error>>;

fn plaintext_bytes(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|index| {
            let mixed = (index as u32)
                .wrapping_mul(31)
                .wrapping_add(u32::from(seed));
            u8::try_from(mixed % 251).unwrap_or(0)
        })
        .collect()
}

async fn expect_json(
    response: reqwest::Response,
    expected_status: u16,
    label: &str,
) -> SmokeResult<Value> {
    let status = response.status();
    let text = response.text().await?;
    if status.as_u16() != expected_status {
        return Err(format!("{label} 失败：HTTP {status} {text}").into());
    }
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_str(&text)?)
}

fn device_registration_payload(identity: &Value) -> Value {
    let mut payload = identity.clone();
    if let Some(object) = payload.as_object_mut() {
        object.remove("identity_version");
        object.remove("key_protection");
    }
    payload
}

fn text<'a>(value: &'a Value, pointer: &str, label: &str) -> SmokeResult<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{label} 缺少字段 {pointer}").into())
}

async fn register_and_raw_login(
    http: &Client,
    base_url: &str,
    username: &str,
    password: &str,
    identity: &Value,
) -> SmokeResult<(String, String)> {
    let _ = expect_json(
        http.post(format!("{base_url}/v1/auth/register"))
            .json(&json!({
                "username": username,
                "password": password,
                "display_name": format!("Stage9 Vault {username}"),
            }))
            .send()
            .await?,
        201,
        "注册账号",
    )
    .await?;
    let login = expect_json(
        http.post(format!("{base_url}/v1/auth/password/login"))
            .json(&json!({
                "username": username,
                "password": password,
                "device": device_registration_payload(identity),
            }))
            .send()
            .await?,
        200,
        "原始设备登录",
    )
    .await?;
    Ok((
        text(&login, "/access_token", "登录响应")?.to_string(),
        text(&login, "/user/id", "登录响应")?.to_string(),
    ))
}

async fn make_friends(
    http: &Client,
    base_url: &str,
    alice_token: &str,
    bob_token: &str,
    bob_id: &str,
) -> SmokeResult<()> {
    let requested = expect_json(
        http.post(format!("{base_url}/v1/friends/requests"))
            .bearer_auth(alice_token)
            .json(&json!({"target_user_id": bob_id, "note": "Stage 9 vault e2e smoke"}))
            .send()
            .await?,
        201,
        "好友申请",
    )
    .await?;
    let request_id = text(&requested, "/id", "好友申请响应")?;
    let _ = expect_json(
        http.post(format!(
            "{base_url}/v1/friends/requests/{request_id}/respond"
        ))
        .bearer_auth(bob_token)
        .json(&json!({"action": "accept"}))
        .send()
        .await?,
        200,
        "接受好友",
    )
    .await?;
    Ok(())
}

async fn local_api(
    http: &Client,
    base_url: &str,
    owner_token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> SmokeResult<Value> {
    let url = format!("{base_url}{path}");
    let mut builder = match method {
        "GET" => http.get(&url),
        "POST" => http.post(&url),
        "DELETE" => http.delete(&url),
        other => return Err(format!("不支持的本地 API 方法 {other}").into()),
    };
    builder = builder.header("X-Yusuo-Token", owner_token);
    if let Some(value) = body {
        builder = builder.json(&value);
    }
    let response = builder.send().await?;
    let status = response.status();
    let text_body = response.text().await?;
    if !status.is_success() {
        return Err(format!("本地 API {method} {path} 失败：HTTP {status} {text_body}").into());
    }
    if text_body.trim().is_empty() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_str(&text_body)?)
}

fn core_at(directory: &Path, server_url: &str) -> SmokeResult<YusuoCore> {
    Ok(YusuoCore::init(CoreConfig::new(
        directory.to_path_buf(),
        server_url,
        PlatformKind::Desktop,
    ))?)
}

async fn run(base_url: &str, work_dir: &Path) -> SmokeResult<()> {
    fs::create_dir_all(work_dir)?;
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let suffix = format!("{}_{}", millis, std::process::id());
    let alice_username = format!("vault_a_{suffix}");
    let bob_username = format!("vault_b_{suffix}");
    let password = "TEST_ONLY_Stage9Vault!2026";

    let alice = Arc::new(core_at(&work_dir.join("alice"), base_url)?);
    let bob = Arc::new(core_at(&work_dir.join("bob"), base_url)?);
    let alice_identity = alice.ensure_device_identity()?;
    let bob_identity = bob.ensure_device_identity()?;
    assert_eq!(alice_identity["identity_version"], 2);
    println!(
        "{}",
        json!({
            "stage": "device_identity",
            "alice_device_id": alice_identity["device_id"],
            "alice_key_protection": alice_identity["key_protection"],
            "bob_device_id": bob_identity["device_id"],
        })
    );

    let http = Client::builder()
        .no_proxy()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(180))
        .build()?;
    let (alice_raw_token, alice_id) =
        register_and_raw_login(&http, base_url, &alice_username, password, &alice_identity).await?;
    let (bob_raw_token, bob_id) =
        register_and_raw_login(&http, base_url, &bob_username, password, &bob_identity).await?;
    make_friends(&http, base_url, &alice_raw_token, &bob_raw_token, &bob_id).await?;
    let alice_status = alice.login_with_password(&alice_username, password).await?;
    let bob_status = bob.login_with_password(&bob_username, password).await?;
    assert!(alice_status.logged_in && bob_status.logged_in);
    println!(
        "{}",
        json!({"stage": "login", "alice_user_id": alice_id, "bob_user_id": bob_id})
    );

    // 发布双方签名公钥包；Alice 拉取 Bob 的目录记录、验证签名并核验指纹。
    let alice_published = alice.publish_vault_key().await?;
    let bob_published = bob.publish_vault_key().await?;
    assert_eq!(alice_published["published"], true);
    assert_eq!(bob_published["published"], true);
    let refreshed = alice.vault_refresh_peer_keys(&bob_id, false).await?;
    let bob_record = refreshed["items"]
        .as_array()
        .and_then(|items| items.first())
        .ok_or("云端目录未返回 Bob 的签名公钥包")?;
    assert_eq!(bob_record["physically_verified"], false);
    let bob_kem_fp = text(bob_record, "/kem_fingerprint_sha256", "Bob peer record")?.to_string();
    let bob_signer_fp =
        text(bob_record, "/signer_fingerprint_sha256", "Bob peer record")?.to_string();
    let bob_device_id = text(bob_record, "/peer_device_id", "Bob peer record")?.to_string();

    // 未物理核验时默认拒绝分享（即使公钥签名本身已通过密码学验证）。
    let main_plain_path = work_dir.join("alice-vault-main.bin");
    let main_plain = plaintext_bytes(8 * 1024 * 1024 + 777, 17);
    fs::write(&main_plain_path, &main_plain)?;
    let upload = alice
        .vault_upload_file(&main_plain_path, Some("stage9-vault-main.bin"))
        .await?;
    let main_file_id = text(&upload, "/file_id", "上传结果")?.to_string();
    assert_eq!(upload["status"], "uploaded");
    assert_eq!(upload["plaintext_size"], main_plain.len() as u64);
    assert_eq!(upload["upload_strategy"], "multipart");
    let pre_verify_share = alice
        .vault_share_file(&main_file_id, &bob_id, None, false, Some(3600))
        .await;
    assert!(pre_verify_share.is_err());

    // 用户核对指纹后写入物理核验状态；刷新同一公钥包必须保留该信任。
    let verified =
        alice.vault_verify_peer_key(&bob_id, &bob_device_id, &bob_kem_fp, Some(&bob_signer_fp))?;
    assert!(verified.physically_verified);
    let refreshed_again = alice.vault_refresh_peer_keys(&bob_id, false).await?;
    assert_eq!(
        refreshed_again["items"][0]["physically_verified"],
        Value::Bool(true)
    );
    assert_eq!(refreshed_again["key_changed"], false);
    println!(
        "{}",
        json!({
            "stage": "key_directory_peer_cache",
            "bob_device_id": bob_device_id,
            "bob_kem_fingerprint_sha256": bob_kem_fp,
            "bob_signer_fingerprint_sha256": bob_signer_fp,
            "physically_verified": true,
            "single_upload_strategy": upload["upload_strategy"],
            "ciphertext_size": upload["ciphertext_size"],
            "chunk_count": upload["chunk_count"],
        })
    );

    // Alice 本人下载并解密（回读服务端 owner 信封 + 下载同一份分片密文）。
    let alice_download_path = work_dir.join("alice-decrypted.bin");
    let alice_downloaded = alice
        .vault_download_file(&main_file_id, &alice_download_path)
        .await?;
    assert_eq!(alice_downloaded["report"]["integrity_verified"], true);
    assert_eq!(fs::read(&alice_download_path)?, main_plain);

    // 免口令分享给 Bob：Alice 重封装 DEK，服务端零拷贝授权；Bob 用自己安全区私钥解封并解密。
    let share = alice
        .vault_share_file(&main_file_id, &bob_id, None, false, Some(3600))
        .await?;
    assert_eq!(share["recipient_physically_verified"], true);
    assert_eq!(share["recipient_kem_fingerprint_sha256"], bob_kem_fp);
    let grant_id = text(&share, "/grant/id", "分享结果")?.to_string();
    let bob_received = bob.vault_list_shares("received").await?;
    assert_eq!(bob_received["items"].as_array().map(Vec::len), Some(1));
    let bob_download_path = work_dir.join("bob-decrypted.bin");
    let bob_downloaded = bob
        .vault_download_shared_file(&grant_id, &bob_download_path)
        .await?;
    assert_eq!(bob_downloaded["report"]["integrity_verified"], true);
    assert_eq!(fs::read(&bob_download_path)?, main_plain);
    println!(
        "{}",
        json!({
            "stage": "core_upload_share_download",
            "grant_id": grant_id,
            "alice_decrypt_integrity": alice_downloaded["report"]["integrity_verified"],
            "bob_decrypt_integrity": bob_downloaded["report"]["integrity_verified"],
        })
    );

    // 本地 API Owner 路由实测：上传小文件、本人下载、创建分享、列出授权、撤销。
    let discovery_path = work_dir.join("alice-local-server.json");
    let local = start_local_api_server(alice.clone(), Some(discovery_path)).await?;
    let local_base = local.discovery.base_url();
    let owner_token = local.discovery.token.clone();
    let local_key = local_api(
        &http,
        &local_base,
        &owner_token,
        "GET",
        "/v1/vault/key",
        None,
    )
    .await?;
    assert_eq!(local_key["private_key_exported"], false);
    let local_peers = local_api(
        &http,
        &local_base,
        &owner_token,
        "GET",
        "/v1/vault/peers",
        None,
    )
    .await?;
    assert!(local_peers["items"]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item["peer_user_id"] == bob_id)));

    let small_path = work_dir.join("api-vault-small.bin");
    let small_plain = plaintext_bytes(4096 + 31, 99);
    fs::write(&small_path, &small_plain)?;
    let api_upload = local_api(
        &http,
        &local_base,
        &owner_token,
        "POST",
        "/v1/vault/files/upload",
        Some(json!({"path": small_path.to_string_lossy(), "name": "stage9-vault-api-small.bin"})),
    )
    .await?;
    let small_file_id = text(&api_upload, "/file_id", "本地 API 上传")?.to_string();
    assert_eq!(api_upload["status"], "uploaded");
    let api_download_path = work_dir.join("api-vault-small-decrypted.bin");
    let api_download = local_api(
        &http,
        &local_base,
        &owner_token,
        "POST",
        "/v1/vault/files/download",
        Some(json!({"file_id": small_file_id, "output_path": api_download_path.to_string_lossy()})),
    )
    .await?;
    assert_eq!(api_download["report"]["integrity_verified"], true);
    assert_eq!(fs::read(&api_download_path)?, small_plain);
    let api_share = local_api(
        &http,
        &local_base,
        &owner_token,
        "POST",
        "/v1/vault/shares",
        Some(json!({"file_id": small_file_id, "recipient_user_id": bob_id, "ttl_seconds": 3600})),
    )
    .await?;
    let api_grant_id = text(&api_share, "/grant/id", "本地 API 分享")?.to_string();
    let api_bob_path = work_dir.join("api-bob-decrypted.bin");
    let api_bob_download = bob
        .vault_download_shared_file(&api_grant_id, &api_bob_path)
        .await?;
    assert_eq!(api_bob_download["report"]["integrity_verified"], true);
    assert_eq!(fs::read(&api_bob_path)?, small_plain);
    let api_revoked = local_api(
        &http,
        &local_base,
        &owner_token,
        "DELETE",
        &format!("/v1/vault/shares/{api_grant_id}"),
        None,
    )
    .await?;
    assert!(api_revoked["revoked_at"].is_string());
    let revoked_download_path = work_dir.join("api-bob-after-revoke.bin");
    assert!(bob
        .vault_download_shared_file(&api_grant_id, &revoked_download_path)
        .await
        .is_err());
    assert!(!revoked_download_path.exists());
    local.shutdown();
    println!(
        "{}",
        json!({
            "stage": "local_api_owner_routes",
            "small_file_id": small_file_id,
            "api_grant_id": api_grant_id,
            "api_upload_download_share_revoke": "ok",
        })
    );

    // 撤销第一份授权的接收方访问，确认服务端实时失效。
    let revoked = alice.vault_revoke_share(&grant_id).await?;
    assert!(revoked["revoked_at"].is_string());
    assert_eq!(
        bob.vault_list_shares("received").await?["items"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    let after_revoke_path = work_dir.join("bob-after-revoke.bin");
    assert!(bob
        .vault_download_shared_file(&grant_id, &after_revoke_path)
        .await
        .is_err());
    assert!(!after_revoke_path.exists());

    println!(
        "{}",
        json!({
            "status": "Stage9 vault cloud smoke PASSED",
            "alice_user": alice_username,
            "bob_user": bob_username,
            "main_file_id": main_file_id,
            "plaintext_bytes": main_plain.len(),
            "ciphertext_bytes": upload["ciphertext_size"],
            "chunks": upload["chunk_count"],
            "revoked_grant_id": grant_id,
            "work_dir": work_dir.to_string_lossy(),
        })
    );
    Ok(())
}

#[tokio::main]
async fn main() -> SmokeResult<()> {
    let mut arguments = std::env::args().skip(1);
    let server_url = arguments
        .next()
        .ok_or("用法: stage9_vault_cloud_smoke <server_url> <work_dir>")?;
    let work_dir = PathBuf::from(
        arguments
            .next()
            .ok_or("用法: stage9_vault_cloud_smoke <server_url> <work_dir>")?,
    );
    run(server_url.trim_end_matches('/'), &work_dir).await
}
