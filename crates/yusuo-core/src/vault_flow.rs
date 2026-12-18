//! 模块职责: 在 YusuoCore 中编排量子保险箱真实产品流程：本地密钥/签名公钥包发布、peer_cache 同步与核验、
//! 加密上传、加密下载、安全重封装分享、接收方下载解密与撤销。
//! 关键依赖: vault.rs (客户端密码格式), vault_trust.rs (签名公钥包与 peer_cache), sync/client.rs (云端代理 API)。
//! 安全不变量:
//!   1. 明文只在本地加解密；服务端只收到密文、owner 信封、接收方专属信封与签名公钥包。
//!   2. 分享前必须从 peer_cache 选择接收方签名公钥，并验证签名/指纹；默认要求已物理核验，未核验需显式允许。
//!   3. 上传失败时尽力回滚服务端 PENDING 预占并清理本地临时密文；下载/解密失败不留下明文输出或暂存密文。
//!   4. 所有云端代理端点必须是服务端返回的相对 `/v1/...` 路径；Bearer 令牌绝不发往任意 URL。
//!
//! 运维关联: Tauri 命令、本地 HTTP API 与 CLI 在线保险箱操作共享此唯一业务门面。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::core::YusuoCore;
use crate::error::{CoreError, CoreResult};
use crate::storage::sqlite::LocalStore;
use crate::vault::{
    decrypt_file, encrypt_file, parse_envelope_container, rewrap_envelope, VaultEnvelope,
    VaultKemKeyPair, VaultKeyStore, VAULT_ENVELOPE_VERSION,
};
use crate::vault_trust::{
    cache_signed_bundle, list_cached_peer_keys, list_peer_keys_for_user,
    mark_peer_key_physically_verified, revoke_peer_key, select_peer_key, sign_bundle,
    PeerVaultKeyRecord, VaultSignedPublicKeyBundle,
};

/// 服务端单文件上限 2 GiB（密文按实际字节计）；下载时作为硬上限防止恶意超长流耗尽磁盘。
const VAULT_DRIVE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const VAULT_DEFAULT_SHARE_TTL_SECONDS: u64 = 86_400;
const VAULT_MIN_SHARE_TTL_SECONDS: u64 = 3_600;
const VAULT_MAX_SHARE_TTL_SECONDS: u64 = 604_800;
const VAULT_MAX_PART_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const VAULT_MAX_PARTS: u64 = 10_000;
/// 服务端仅在密文 ≤8 MiB 时选择 `single`；客户端再设本地硬上限，防恶意/故障服务端
/// 把大文件错标为单次上传导致一次性 `read` 分配数 GiB 内存。
const VAULT_MAX_SINGLE_UPLOAD_BYTES: u64 = 8 * 1024 * 1024;

fn vault_key_store(core: &YusuoCore) -> VaultKeyStore {
    VaultKeyStore::for_data_dir(core.data_dir())
}

fn ensure_vault_staging_dir(core: &YusuoCore) -> CoreResult<PathBuf> {
    let directory = core.data_dir().join("vault").join("staging");
    fs::create_dir_all(&directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&directory, fs::Permissions::from_mode(0o700));
    }
    Ok(directory)
}

fn new_vault_staging_path(core: &YusuoCore, label: &str) -> CoreResult<PathBuf> {
    Ok(ensure_vault_staging_dir(core)?.join(format!("{label}-{}.tmp", Uuid::now_v7())))
}

fn cleanup_local_file(path: &Path) {
    let _ = fs::remove_file(path);
}

fn normalize_uuid(value: &str, field: &str) -> CoreResult<String> {
    let parsed = Uuid::parse_str(value.trim())
        .map_err(|_| CoreError::Validation(format!("{field} 必须为合法 UUID")))?;
    Ok(parsed.to_string())
}

fn normalize_fingerprint_hex(value: &str, field: &str) -> CoreResult<String> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CoreError::Validation(format!(
            "{field} 必须为 64 位十六进制 SHA-256 指纹"
        )));
    }
    Ok(normalized)
}

fn validate_vault_file_name(value: &str) -> CoreResult<String> {
    let cleaned = value.trim();
    if cleaned.is_empty()
        || cleaned.chars().count() > 255
        || cleaned.contains('/')
        || cleaned.contains('\\')
        || cleaned.contains('\0')
        || matches!(cleaned, "." | "..")
        || cleaned.chars().any(char::is_control)
    {
        return Err(CoreError::Validation(
            "保险箱文件名不能为空、超过 255 字符或包含路径分隔符/控制字符".to_string(),
        ));
    }
    Ok(cleaned.to_string())
}

fn parse_envelope_from_json(value: &Value) -> CoreResult<VaultEnvelope> {
    let encoded = serde_json::to_vec(value)?;
    let envelope = parse_envelope_container(&encoded)?;
    if let Some(version) = value.get("envelope_version").and_then(Value::as_str) {
        if version != VAULT_ENVELOPE_VERSION {
            return Err(CoreError::Validation(
                "服务端返回的保险箱信封版本不受支持".to_string(),
            ));
        }
    }
    Ok(envelope)
}

async fn upload_file_part(file: &mut tokio::fs::File, max_len: usize) -> CoreResult<Vec<u8>> {
    let mut buffer = vec![0_u8; max_len];
    let mut filled = 0_usize;
    while filled < buffer.len() {
        let read = file.read(&mut buffer[filled..]).await?;
        if read == 0 {
            break;
        }
        filled = filled
            .checked_add(read)
            .ok_or_else(|| CoreError::Validation("分片读取长度溢出".to_string()))?;
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// 将一次权威目录响应原子地应用到指定用户的 `peer_cache`：
///
/// 先对所有来包完成真实验签/用户归属/重复设备检查，再在写入前预检全部潜在冲突
/// （任一冲突都不产生部分更新）；随后写入/刷新活跃设备，并把本次权威列表缺席的既有
/// 未吊销设备标记为 `revoked`（服务端已撤销/移除的设备不能再被选中作为分享目标）。
///
/// 返回该用户刷新后的全部缓存记录（含已吊销记录，供 UI 完整替换展示）以及是否发生密钥变更。
pub(crate) fn reconcile_peer_key_directory(
    store: &LocalStore,
    user_id: &str,
    active_bundles: &[VaultSignedPublicKeyBundle],
    now_ms: i64,
    accept_key_change: bool,
) -> CoreResult<(Vec<PeerVaultKeyRecord>, bool)> {
    let user_id = normalize_uuid(user_id, "user_id")?;
    let mut active_ids: HashSet<String> = HashSet::with_capacity(active_bundles.len());
    for signed in active_bundles {
        let verified = signed.verify()?;
        if verified.user_id() != user_id {
            return Err(CoreError::Validation(
                "签名公钥包中的 user_id 与目录目标不一致，拒绝刷新".to_string(),
            ));
        }
        if !active_ids.insert(verified.device_id().to_string()) {
            return Err(CoreError::Validation(
                "权威公钥目录返回了重复的 device_id，拒绝部分应用".to_string(),
            ));
        }
    }
    let existing = list_peer_keys_for_user(store, &user_id)?;
    // Preflight: 在第一次写库前发现所有冲突，避免“前几个设备已更新、后一个设备报错”的半更新状态。
    for signed in active_bundles {
        let verified = signed.verify()?;
        let Some(record) = existing
            .iter()
            .find(|record| record.peer_device_id == verified.device_id())
        else {
            continue;
        };
        if record.revoked {
            return Err(CoreError::Conflict(
                "对端公钥已吊销，拒绝重新导入；需要重新建立信任关系".to_string(),
            ));
        }
        let changed = record.kem_fingerprint_sha256 != verified.kem_fingerprint()
            || record.signer_fingerprint_sha256 != verified.signer_fingerprint();
        if changed && !accept_key_change {
            return Err(CoreError::Conflict(
                "对端密钥已变更，必须重新验证（重新扫码核对量子安全纹）后才能接受新密钥；本次缓存保持不变"
                    .to_string(),
            ));
        }
    }
    let mut key_changed = false;
    for signed in active_bundles {
        let outcome = cache_signed_bundle(store, signed, now_ms, accept_key_change)?;
        key_changed |= outcome.key_changed;
    }
    // 服务端目录是活跃设备的权威视图：未出现的旧设备（被吊销/移除）必须在本机失效。
    for record in &existing {
        if !record.revoked && !active_ids.contains(&record.peer_device_id) {
            let _ = revoke_peer_key(store, &user_id, &record.peer_device_id)?;
        }
    }
    let records = list_peer_keys_for_user(store, &user_id)?;
    Ok((records, key_changed))
}

/// 下载代理密文到本地暂存文件、解封并原子解密；无论成功失败都清理暂存密文。
async fn download_and_decrypt_vault_content(
    core: &YusuoCore,
    token: &str,
    download_endpoint: &str,
    envelope: &VaultEnvelope,
    keypair: VaultKemKeyPair,
    output_path: &Path,
) -> CoreResult<crate::vault::VaultDecryptionReport> {
    let staged_ciphertext = new_vault_staging_path(core, "download")?;
    let downloaded = core
        .cloud()
        .download_drive_content_to_file(
            token,
            download_endpoint,
            &staged_ciphertext,
            VAULT_DRIVE_MAX_BYTES,
        )
        .await;
    if let Err(error) = downloaded {
        cleanup_local_file(&staged_ciphertext);
        return Err(error);
    }
    let staged_for_decrypt = staged_ciphertext.clone();
    let output_for_decrypt = output_path.to_path_buf();
    let envelope_for_decrypt = envelope.clone();
    let decrypt_result = tokio::task::spawn_blocking(move || {
        decrypt_file(
            &staged_for_decrypt,
            &output_for_decrypt,
            &envelope_for_decrypt,
            &keypair,
        )
    })
    .await;
    cleanup_local_file(&staged_ciphertext);
    decrypt_result.map_err(|_| CoreError::Validation("保险箱解密任务异常中止".to_string()))?
}

impl YusuoCore {
    /// 返回本机 Vault KEM 公钥状态（幂等确保密钥存在；不导出私钥）。
    pub fn vault_local_key(&self) -> CoreResult<Value> {
        let store = vault_key_store(self);
        let public = store.ensure_current_key()?;
        Ok(json!({
            "fingerprint_sha256": public.fingerprint_sha256_hex(),
            "public_bundle": public.to_bundle(),
            "key_protection": store.protection_mode(),
            "key_store": store.root().to_string_lossy(),
            "private_key_exported": false,
        }))
    }

    /// 生成本设备签名 Vault KEM 公钥包（用户必须已登录以获得 user_id；当前设备密钥来自安全区）。
    pub fn sign_vault_key_bundle(
        &self,
        issued_at_ms: Option<i64>,
    ) -> CoreResult<VaultSignedPublicKeyBundle> {
        let user_id = self.active_user_id()?;
        let identity = self.ensure_device_identity()?;
        let device_id = identity
            .get("device_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::Validation("设备身份缺少 device_id".to_string()))?;
        let store = vault_key_store(self);
        let public = store.ensure_current_key()?;
        let signing_key = self.device_signing_key()?;
        sign_bundle(
            &signing_key,
            &user_id,
            device_id,
            issued_at_ms.unwrap_or_else(|| Utc::now().timestamp_millis()),
            &public,
        )
    }

    /// 生成并发布当前设备签名公钥包 `PUT /v1/vault/keys/me`。
    pub async fn publish_vault_key(&self) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        let signed = self.sign_vault_key_bundle(None)?;
        let signed_value = serde_json::to_value(&signed)?;
        let response = self
            .cloud()
            .publish_vault_key_bundle(&token, &signed_value)
            .await?;
        Ok(json!({
            "published": true,
            "signed_bundle": signed_value,
            "response": response,
        }))
    }

    /// 从云端目录拉取指定用户的签名公钥包，逐个真实验签后写入本地 `peer_cache`。
    ///
    /// `accept_key_change=false` 时若对端 KEM/签名公钥指纹相对缓存发生变化会返回 409，不覆盖旧信任；
    /// 显式传 `true` 才替换并将 `physically_verified` 清零，要求重新核验。
    pub async fn vault_refresh_peer_keys(
        &self,
        user_id: &str,
        accept_key_change: bool,
    ) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        let target_user_id = normalize_uuid(user_id, "user_id")?;
        let payload = self
            .cloud()
            .get_vault_key_bundles(&token, &target_user_id)
            .await?;
        let items = payload
            .get("items")
            .and_then(Value::as_array)
            .ok_or_else(|| CoreError::Validation("云端公钥目录响应缺少 items".to_string()))?;
        let active_bundles = items
            .iter()
            .map(|item| {
                serde_json::from_value::<VaultSignedPublicKeyBundle>(item.clone())
                    .map_err(|_| CoreError::Validation("云端返回的签名公钥包结构无效".to_string()))
            })
            .collect::<CoreResult<Vec<_>>>()?;
        let now_ms = Utc::now().timestamp_millis();
        let active_device_count = active_bundles.len();
        let (records, key_changed) = reconcile_peer_key_directory(
            self.store(),
            &target_user_id,
            &active_bundles,
            now_ms,
            accept_key_change,
        )?;
        Ok(json!({
            "user_id": target_user_id,
            "items": records,
            "key_changed": key_changed,
            "active_device_count": active_device_count,
        }))
    }

    /// 列出本机 `peer_cache` 中缓存的全部对端 Vault 公钥记录。
    pub fn vault_list_peer_keys(&self) -> CoreResult<Vec<crate::vault_trust::PeerVaultKeyRecord>> {
        list_cached_peer_keys(self.store())
    }

    /// 在用户核对指纹后，把指定对端设备公钥标记为物理核验通过。
    pub fn vault_verify_peer_key(
        &self,
        user_id: &str,
        device_id: &str,
        expected_kem_fingerprint_sha256: &str,
        expected_signer_fingerprint_sha256: Option<&str>,
    ) -> CoreResult<crate::vault_trust::PeerVaultKeyRecord> {
        let expected_kem = normalize_fingerprint_hex(
            expected_kem_fingerprint_sha256,
            "expected_kem_fingerprint_sha256",
        )?;
        let expected_signer = match expected_signer_fingerprint_sha256 {
            Some(fingerprint) => Some(normalize_fingerprint_hex(
                fingerprint,
                "expected_signer_fingerprint_sha256",
            )?),
            None => None,
        };
        mark_peer_key_physically_verified(
            self.store(),
            user_id,
            device_id,
            &expected_kem,
            expected_signer.as_deref(),
        )
    }

    /// 本地加密并上传保险箱文件：4 MiB 分块 AES-256-GCM + owner KEM 信封，支持单次/分片代理上传。
    ///
    /// 返回驱动文件元数据与公开加密报告；绝不返回 DEK 或私钥。失败时尽力永久删除服务端 PENDING 记录。
    pub async fn vault_upload_file(
        &self,
        input_path: &Path,
        file_name: Option<&str>,
    ) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        let input_metadata = fs::metadata(input_path).map_err(|error| {
            CoreError::Validation(format!(
                "无法读取待加密输入文件 {}：{error}",
                input_path.display()
            ))
        })?;
        if !input_metadata.is_file() {
            return Err(CoreError::Validation(
                "保险箱加密输入必须为常规文件路径".to_string(),
            ));
        }
        let resolved_name = match file_name {
            Some(name) => validate_vault_file_name(name)?,
            None => {
                let from_path = input_path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| CoreError::Validation("无法从路径推导合法文件名".to_string()))?;
                validate_vault_file_name(from_path)?
            }
        };
        let store = vault_key_store(self);
        let recipient = store.current_public_key()?.ok_or_else(|| {
            CoreError::Validation("尚未生成保险箱密钥，请先生成/发布公钥".to_string())
        })?;
        let staged_ciphertext = new_vault_staging_path(self, "encrypt")?;
        let input_for_encrypt = input_path.to_path_buf();
        let staged_for_encrypt = staged_ciphertext.clone();
        let recipient_for_encrypt = recipient.clone();
        let encryption = tokio::task::spawn_blocking(move || {
            encrypt_file(
                &input_for_encrypt,
                &staged_for_encrypt,
                &recipient_for_encrypt,
            )
        })
        .await;
        let outcome = match encryption {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => {
                cleanup_local_file(&staged_ciphertext);
                return Err(error);
            }
            Err(_) => {
                cleanup_local_file(&staged_ciphertext);
                return Err(CoreError::Validation("保险箱加密任务异常中止".to_string()));
            }
        };

        let mut pending_file_id: Option<String> = None;
        let mut completed = false;
        let upload_result: CoreResult<Value> = async {
            let init_payload = json!({
                "name": resolved_name,
                "size_bytes": outcome.report.ciphertext_size,
                "sha256": outcome.report.ciphertext_sha256,
                "mime_type": "application/octet-stream",
                "is_vault": true,
                "vault_envelope_b64": outcome.envelope.to_base64(),
            });
            let init = self
                .cloud()
                .init_drive_upload(&token, &init_payload)
                .await?;
            let file_id = init
                .get("file")
                .and_then(|file| file.get("id"))
                .and_then(Value::as_str)
                .ok_or_else(|| CoreError::Validation("上传初始化响应缺少 file.id".to_string()))?
                .to_string();
            pending_file_id = Some(file_id.clone());
            if init.get("instant_dedup").and_then(Value::as_bool) == Some(true) {
                return Err(CoreError::Validation(
                    "服务端不应为保险箱启用秒传，已拒绝继续上传".to_string(),
                ));
            }
            let strategy = init
                .get("upload_strategy")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CoreError::Validation("上传初始化响应缺少 upload_strategy".to_string())
                })?;
            let upload_endpoint = init
                .get("upload_endpoint")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CoreError::Validation("上传初始化响应缺少 upload_endpoint".to_string())
                })?;
            let drive_file = match strategy {
                "single" => {
                    if outcome.report.ciphertext_size > VAULT_MAX_SINGLE_UPLOAD_BYTES {
                        return Err(CoreError::Validation(
                            "服务端将超过 8 MiB 的保险箱密文标记为单次上传，拒绝一次性读入内存"
                                .to_string(),
                        ));
                    }
                    let bytes = tokio::fs::read(&staged_ciphertext).await?;
                    self.cloud()
                        .upload_drive_bytes(&token, upload_endpoint, bytes)
                        .await?
                }
                "multipart" => {
                    let part_size = init
                        .get("part_size_bytes")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            CoreError::Validation("分片上传响应缺少 part_size_bytes".to_string())
                        })?;
                    if part_size == 0 || part_size > VAULT_MAX_PART_SIZE_BYTES {
                        return Err(CoreError::Validation(
                            "服务端返回的分片大小超出安全范围".to_string(),
                        ));
                    }
                    if !upload_endpoint.contains("{part_number}") {
                        return Err(CoreError::Validation(
                            "分片上传端点缺少 part_number 占位符".to_string(),
                        ));
                    }
                    let complete_endpoint = init
                        .get("complete_endpoint")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                        CoreError::Validation("分片上传响应缺少 complete_endpoint".to_string())
                    })?;
                    let mut file = tokio::fs::File::open(&staged_ciphertext).await?;
                    let part_size_usize = usize::try_from(part_size)
                        .map_err(|_| CoreError::Validation("分片大小超出平台范围".to_string()))?;
                    let mut part_number = 1_u64;
                    loop {
                        let buffer = upload_file_part(&mut file, part_size_usize).await?;
                        if buffer.is_empty() {
                            break;
                        }
                        if part_number > VAULT_MAX_PARTS {
                            return Err(CoreError::Validation(
                                "保险箱密文分片数量超过服务端上限".to_string(),
                            ));
                        }
                        let part_endpoint =
                            upload_endpoint.replace("{part_number}", &part_number.to_string());
                        let _ = self
                            .cloud()
                            .upload_drive_bytes(&token, &part_endpoint, buffer)
                            .await?;
                        part_number = part_number
                            .checked_add(1)
                            .ok_or_else(|| CoreError::Validation("分片序号溢出".to_string()))?;
                    }
                    self.cloud()
                        .complete_drive_upload(&token, complete_endpoint)
                        .await?
                }
                _ => {
                    return Err(CoreError::Validation(
                        "服务端返回了未知的保险箱上传策略".to_string(),
                    ));
                }
            };
            if drive_file.get("id").and_then(Value::as_str) != Some(file_id.as_str()) {
                return Err(CoreError::Validation(
                    "上传完成响应中的 file_id 与初始化不一致".to_string(),
                ));
            }
            if drive_file.get("is_vault").and_then(Value::as_bool) != Some(true) {
                return Err(CoreError::Validation(
                    "上传完成响应未标记为保险箱文件".to_string(),
                ));
            }
            completed = true;
            Ok(json!({
                "status": "uploaded",
                "file_id": file_id,
                "name": resolved_name,
                "drive_file": drive_file,
                "vault_id": outcome.report.vault_id,
                "owner_fingerprint_sha256": outcome.report.recipient_fingerprint_sha256,
                "plaintext_size": outcome.report.plaintext_size,
                "ciphertext_size": outcome.report.ciphertext_size,
                "plaintext_sha256": outcome.report.plaintext_sha256,
                "ciphertext_sha256": outcome.report.ciphertext_sha256,
                "chunk_size_bytes": outcome.report.chunk_size_bytes,
                "chunk_count": outcome.report.chunk_count,
                "upload_strategy": strategy,
            }))
        }
        .await;
        cleanup_local_file(&staged_ciphertext);
        if upload_result.is_err() && !completed {
            if let Some(file_id) = pending_file_id.as_deref() {
                let _ = self.cloud().delete_drive_file(&token, file_id, true).await;
            }
        }
        upload_result
    }

    /// 下载本人保险箱密文、回读 owner 信封，并用本机安全区私钥解密到指定输出路径。
    pub async fn vault_download_file(
        &self,
        file_id: &str,
        output_path: &Path,
    ) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        let normalized_file_id = normalize_uuid(file_id, "file_id")?;
        let envelope_payload = self
            .cloud()
            .get_vault_owner_envelope(&token, &normalized_file_id)
            .await?;
        let envelope = parse_envelope_from_json(&envelope_payload)?;
        let keypair = vault_key_store(self).unlock(&envelope.recipient_fingerprint_sha256())?;
        let endpoint = format!("/v1/files/{normalized_file_id}/content");
        let report = download_and_decrypt_vault_content(
            self,
            &token,
            &endpoint,
            &envelope,
            keypair,
            output_path,
        )
        .await?;
        Ok(json!({
            "status": "downloaded",
            "file_id": normalized_file_id,
            "output": output_path.to_string_lossy(),
            "report": report,
        }))
    }

    /// 创建保险箱免口令分享授权：从 peer_cache 选择接收方签名公钥，重封装同一 DEK 并调用服务端授权。
    pub async fn vault_share_file(
        &self,
        file_id: &str,
        recipient_user_id: &str,
        recipient_device_id: Option<&str>,
        allow_unverified_recipient_key: bool,
        ttl_seconds: Option<u64>,
    ) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        let file_id = normalize_uuid(file_id, "file_id")?;
        let recipient_user_id = normalize_uuid(recipient_user_id, "recipient_user_id")?;
        let current_user_id = self.active_user_id()?;
        if recipient_user_id == current_user_id {
            return Err(CoreError::Validation(
                "不能向自己创建保险箱分享授权".to_string(),
            ));
        }
        let normalized_device_id = match recipient_device_id {
            Some(device_id) => Some(normalize_uuid(device_id, "recipient_device_id")?),
            None => None,
        };
        let ttl = ttl_seconds.unwrap_or(VAULT_DEFAULT_SHARE_TTL_SECONDS);
        if !(VAULT_MIN_SHARE_TTL_SECONDS..=VAULT_MAX_SHARE_TTL_SECONDS).contains(&ttl) {
            return Err(CoreError::Validation(
                "保险箱分享有效期必须在 3600–604800 秒之间".to_string(),
            ));
        }
        let recipient_record = select_peer_key(
            self.store(),
            &recipient_user_id,
            normalized_device_id.as_deref(),
            false,
        )?;
        if !recipient_record.physically_verified && !allow_unverified_recipient_key {
            return Err(CoreError::Forbidden(
                "接收方公钥尚未物理核验；请先核对指纹并执行 vault verify-peer，或显式允许未核验公钥"
                    .to_string(),
            ));
        }
        let verified_recipient = recipient_record.signed_bundle.verify()?;
        if verified_recipient.user_id() != recipient_user_id {
            return Err(CoreError::Validation(
                "peer_cache 中接收方公钥的 user_id 与目标不一致".to_string(),
            ));
        }
        let owner_envelope_payload = self
            .cloud()
            .get_vault_owner_envelope(&token, &file_id)
            .await?;
        let owner_envelope = parse_envelope_from_json(&owner_envelope_payload)?;
        let owner_keypair =
            vault_key_store(self).unlock(&owner_envelope.recipient_fingerprint_sha256())?;
        let rewrapped = rewrap_envelope(
            &owner_envelope,
            &owner_keypair,
            &verified_recipient.vault_key,
        )?;
        let share_payload = json!({
            "recipient_user_id": recipient_user_id,
            "envelope_b64": rewrapped.envelope.to_base64(),
            "envelope_version": VAULT_ENVELOPE_VERSION,
            "ttl_seconds": ttl,
        });
        let grant = self
            .cloud()
            .create_vault_share(&token, &file_id, &share_payload)
            .await?;
        Ok(json!({
            "grant": grant,
            "file_id": file_id,
            "vault_id": rewrapped.metadata.vault_id().to_string(),
            "recipient_user_id": recipient_user_id,
            "recipient_device_id": recipient_record.peer_device_id,
            "recipient_kem_fingerprint_sha256": recipient_record.kem_fingerprint_sha256,
            "recipient_signer_fingerprint_sha256": recipient_record.signer_fingerprint_sha256,
            "recipient_physically_verified": recipient_record.physically_verified,
            "ttl_seconds": ttl,
        }))
    }

    /// 列出当前用户有效保险箱授权（`received` 或 `sent`）；过期/撤销/拉黑由服务端实时过滤。
    pub async fn vault_list_shares(&self, direction: &str) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        if !matches!(direction, "received" | "sent") {
            return Err(CoreError::Validation(
                "保险箱授权方向必须为 received 或 sent".to_string(),
            ));
        }
        self.cloud().list_vault_shares(&token, direction).await
    }

    /// 撤销自己发出的保险箱授权；重复撤销由服务端保留首次 `revoked_at`。
    pub async fn vault_revoke_share(&self, grant_id: &str) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        let grant_id = normalize_uuid(grant_id, "grant_id")?;
        self.cloud().revoke_vault_share(&token, &grant_id).await
    }

    /// 下载并解密好友分享的保险箱文件：取出接收方专属信封、用本机指纹匹配私钥解封、下载同一原密文。
    pub async fn vault_download_shared_file(
        &self,
        grant_id: &str,
        output_path: &Path,
    ) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        let normalized_grant_id = normalize_uuid(grant_id, "grant_id")?;
        let received = self.vault_list_shares("received").await?;
        let items = received
            .get("items")
            .and_then(Value::as_array)
            .ok_or_else(|| CoreError::Validation("保险箱收到授权列表缺少 items".to_string()))?;
        let grant = items
            .iter()
            .find(|item| {
                item.get("id").and_then(Value::as_str) == Some(normalized_grant_id.as_str())
            })
            .ok_or_else(|| {
                CoreError::NotFound("保险箱分享授权不存在、已撤销、已过期或无权访问".to_string())
            })?;
        let envelope_b64 = grant
            .get("envelope_b64")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::Validation("收到授权缺少接收方专属信封".to_string()))?;
        let envelope = parse_envelope_from_json(&json!({
            "envelope_version": grant.get("envelope_version").cloned().unwrap_or(Value::String(VAULT_ENVELOPE_VERSION.to_string())),
            "envelope_b64": envelope_b64,
        }))?;
        let keypair = vault_key_store(self).unlock(&envelope.recipient_fingerprint_sha256())?;
        let download_endpoint = grant
            .get("download_endpoint")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::Validation("收到授权缺少下载端点".to_string()))?;
        let report = download_and_decrypt_vault_content(
            self,
            &token,
            download_endpoint,
            &envelope,
            keypair,
            output_path,
        )
        .await?;
        Ok(json!({
            "status": "downloaded",
            "grant_id": normalized_grant_id,
            "file_id": grant.get("file_id").cloned().unwrap_or(Value::Null),
            "file_name": grant.get("file_name").cloned().unwrap_or(Value::Null),
            "grantor_id": grant.get("grantor_id").cloned().unwrap_or(Value::Null),
            "expires_at": grant.get("expires_at").cloned().unwrap_or(Value::Null),
            "output": output_path.to_string_lossy(),
            "report": report,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::HybridSigningKey;
    use crate::vault::VaultKemKeyPair;
    use crate::vault_trust::{
        cache_signed_bundle, list_peer_keys_for_user, mark_peer_key_physically_verified,
        select_peer_key,
    };

    const USER_ID: &str = "01900000-0000-7000-8000-000000000001";
    const DEVICE_ONE: &str = "01900000-0000-7000-8000-000000000011";
    const DEVICE_TWO: &str = "01900000-0000-7000-8000-000000000012";

    fn signed(
        device_id: &str,
        issued_at_ms: i64,
    ) -> CoreResult<(VaultSignedPublicKeyBundle, String, String)> {
        let signer = HybridSigningKey::generate()?;
        let kem = VaultKemKeyPair::generate()?;
        let signed = sign_bundle(&signer, USER_ID, device_id, issued_at_ms, kem.public_key())?;
        let kem_fp = kem.public_key().fingerprint_sha256_hex();
        let signer_fp = signer.public_key().fingerprint_sha256_hex();
        Ok((signed, kem_fp, signer_fp))
    }

    #[test]
    fn directory_refresh_revokes_absent_devices_so_revoked_key_cannot_be_selected(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let store = LocalStore::open_in_memory()?;
        let (device_one_bundle, kem_one, signer_one) = signed(DEVICE_ONE, 1_000)?;
        cache_signed_bundle(&store, &device_one_bundle, 2_000, false)?;
        let verified = mark_peer_key_physically_verified(
            &store,
            USER_ID,
            DEVICE_ONE,
            &kem_one,
            Some(&signer_one),
        )?;
        assert!(verified.physically_verified);

        // 服务端已吊销 D1 并只返回新设备 D2；刷新后 D1 必须在本地失效，不能继续被选为分享目标。
        let (device_two_bundle, _kem_two, _signer_two) = signed(DEVICE_TWO, 3_000)?;
        let active = vec![device_two_bundle.clone()];
        let (records, key_changed) =
            reconcile_peer_key_directory(&store, USER_ID, &active, 4_000, false)?;
        assert!(!key_changed);
        let stale = records
            .iter()
            .find(|record| record.peer_device_id == DEVICE_ONE)
            .ok_or("missing revoked old device record")?;
        assert!(stale.revoked);
        let fresh = records
            .iter()
            .find(|record| record.peer_device_id == DEVICE_TWO)
            .ok_or("missing new active device record")?;
        assert!(!fresh.revoked);
        assert!(!fresh.physically_verified);
        let selected = select_peer_key(&store, USER_ID, None, false)?;
        assert_eq!(selected.peer_device_id, DEVICE_TWO);
        // 仅允许已核验时无候选；旧 D1 已被排除。
        assert!(select_peer_key(&store, USER_ID, None, true).is_err());
        // 被服务端移除/吊销的旧包不得通过再次导入复活（即使显式接受变更）。
        assert!(cache_signed_bundle(&store, &device_one_bundle, 5_000, true).is_err());
        assert_eq!(list_peer_keys_for_user(&store, USER_ID)?.len(), 2);
        Ok(())
    }

    #[test]
    fn directory_refresh_preflights_all_conflicts_before_any_cache_write(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let store = LocalStore::open_in_memory()?;
        let (old_device_one, kem_one, signer_one) = signed(DEVICE_ONE, 1_000)?;
        cache_signed_bundle(&store, &old_device_one, 2_000, false)?;
        mark_peer_key_physically_verified(
            &store,
            USER_ID,
            DEVICE_ONE,
            &kem_one,
            Some(&signer_one),
        )?;

        // 同一 D1 换密钥（默认不接受）+ 新 D2：整个批次必须失败且不写入任何记录。
        let (changed_device_one, _changed_kem, _changed_signer) = signed(DEVICE_ONE, 3_000)?;
        let (device_two, _kem_two, _signer_two) = signed(DEVICE_TWO, 3_000)?;
        let result = reconcile_peer_key_directory(
            &store,
            USER_ID,
            &[changed_device_one, device_two],
            4_000,
            false,
        );
        assert!(result.is_err());
        let records = list_peer_keys_for_user(&store, USER_ID)?;
        assert_eq!(records.len(), 1, "冲突批次不得写入后续设备");
        let only = records.first().ok_or("missing old record")?;
        assert_eq!(only.peer_device_id, DEVICE_ONE);
        assert_eq!(only.kem_fingerprint_sha256, kem_one);
        assert!(only.physically_verified);
        assert!(!only.revoked);
        assert!(select_peer_key(&store, USER_ID, Some(DEVICE_TWO), false).is_err());

        // 显式接受公钥变更后整批应用：旧物理核验状态清零，D2 写入且旧 D1 仅一次替换。
        let (changed_device_one, _changed_kem, _changed_signer) = signed(DEVICE_ONE, 3_000)?;
        let (device_two, _kem_two, _signer_two) = signed(DEVICE_TWO, 3_000)?;
        let (records, key_changed) = reconcile_peer_key_directory(
            &store,
            USER_ID,
            &[changed_device_one, device_two],
            5_000,
            true,
        )?;
        assert!(key_changed);
        let refreshed_one = records
            .iter()
            .find(|record| record.peer_device_id == DEVICE_ONE)
            .ok_or("missing refreshed D1")?;
        assert!(!refreshed_one.physically_verified);
        assert!(!refreshed_one.revoked);
        assert!(records
            .iter()
            .any(|record| record.peer_device_id == DEVICE_TWO));
        Ok(())
    }
}
