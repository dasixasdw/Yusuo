//! 模块职责: 提供跨平台的少量高价值本机机密（设备身份种子、能力令牌签发种子）保护存储。
//! 关键依赖: aws-lc-rs CSPRNG、zeroize、yusuo-platform（Windows DPAPI / Android Keystore / Unix geteuid）。
//! 安全不变量:
//!   1. Windows 使用当前用户作用域 DPAPI；Android 使用 Android Keystore 中不可导出的 AES-256-GCM 密钥
//!      （每个机密一个独立别名）；其他 Unix 使用经属主/权限校验的 0600 回退，绝不冒充 OS Keychain。
//!   2. Android 只接受 Android Keystore 魔数：明文 FILE 回退与 Windows DPAPI 文件一律拒绝，绝不静默降级。
//!   3. 机密文件完整暂存后以硬链接原子发布；读取发现损坏/权限异常/保护格式不符时失败关闭，不静默轮换。
//!   4. 仅持久化调用方指定的种子；错误与日志绝不输出机密字节。
//!
//! 运维关联: `core.rs` 的设备身份与 `desktop_api` 的能力签发权威共享本存储；Vault KEM 密钥库仍由 `vault.rs` 独立管理。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aws_lc_rs::rand;
#[cfg(not(any(windows, target_os = "android")))]
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{CoreError, CoreResult};

const SECRET_DPAPI_MAGIC: &[u8] = b"YUSUO-SECURE-SECRET-V1-DPAPI\n";
const SECRET_FILE_MAGIC: &[u8] = b"YUSUO-SECURE-SECRET-V1-FILE\n";
// 仅 Android 运行路径与单元测试需要；主机非测试构建不编译，避免 dead_code 告警。
#[cfg(any(target_os = "android", test))]
const SECRET_ANDROID_MAGIC: &[u8] = b"YUSUO-SECURE-SECRET-V1-ANDROID-KEYSTORE\n";
const SECRET_LOCK_WAIT: Duration = Duration::from_secs(10);
const SECRET_LOCK_STALE: Duration = Duration::from_secs(120);
const SECRET_NAME_MAX_BYTES: usize = 64;
const SECRET_MIN_BYTES: usize = 1;
const SECRET_MAX_BYTES: usize = 4096;

fn secret_error(message: &str) -> CoreError {
    CoreError::Validation(format!("安全存储校验失败：{message}"))
}

fn validate_secret_name(name: &str) -> CoreResult<()> {
    if name.is_empty()
        || name.len() > SECRET_NAME_MAX_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(CoreError::Validation(
            "安全存储名称必须为 1–64 位小写字母、数字或下划线".to_string(),
        ));
    }
    Ok(())
}

fn validate_secret_len(expected_len: usize) -> CoreResult<()> {
    if !(SECRET_MIN_BYTES..=SECRET_MAX_BYTES).contains(&expected_len) {
        return Err(CoreError::Validation(format!(
            "安全存储机密长度必须在 {SECRET_MIN_BYTES}–{SECRET_MAX_BYTES} 字节之间"
        )));
    }
    Ok(())
}

/// 基于数据目录的机密存储；默认根目录为 `<data_dir>/secrets/`。
#[derive(Debug, Clone)]
pub struct SecureSecretStore {
    root: PathBuf,
}

impl SecureSecretStore {
    /// 构造指向指定目录的机密存储。
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// 按数据目录约定定位机密存储。
    pub fn for_data_dir(data_dir: &Path) -> Self {
        Self::new(data_dir.join("secrets"))
    }

    /// 返回机密存储根目录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回当前平台机密保护方式标签。
    pub fn protection_mode(&self) -> &'static str {
        if cfg!(windows) || cfg!(target_os = "android") {
            yusuo_platform::user_secret_protection_label()
        } else {
            "unix-file-mode-0600"
        }
    }

    fn secret_path(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.secret"))
    }

    fn ensure_private_root(&self) -> CoreResult<()> {
        fs::create_dir_all(&self.root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))?;
        }
        verify_private_root_policy(&self.root)
    }

    /// 读取既有机密；不存在返回 `None`，损坏或策略不满足返回错误。
    pub fn load(&self, name: &str, expected_len: usize) -> CoreResult<Option<Zeroizing<Vec<u8>>>> {
        validate_secret_name(name)?;
        validate_secret_len(expected_len)?;
        let path = self.secret_path(name);
        if !path.exists() {
            return Ok(None);
        }
        verify_private_root_policy(&self.root)?;
        verify_secret_file_policy(&path)?;
        let file_bytes = Zeroizing::new(fs::read(&path)?);
        let plaintext = unprotect_secret_payload(name, &file_bytes)?;
        if plaintext.len() != expected_len {
            return Err(secret_error("机密文件解密后长度与预期不符"));
        }
        Ok(Some(plaintext))
    }

    /// 幂等读取或首次生成机密；并发首次调用由跨进程锁串行化，所有调用者得到同一机密。
    pub fn load_or_create(
        &self,
        name: &str,
        expected_len: usize,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        validate_secret_name(name)?;
        validate_secret_len(expected_len)?;
        if let Some(secret) = self.load(name, expected_len)? {
            return Ok(secret);
        }
        self.ensure_private_root()?;
        let _lock = SecretLock::acquire(&self.root, name)?;
        if let Some(secret) = self.load(name, expected_len)? {
            return Ok(secret);
        }
        let mut secret = Zeroizing::new(vec![0_u8; expected_len]);
        rand::fill(&mut secret[..]).map_err(|_| {
            CoreError::Validation("操作系统 CSPRNG 生成安全存储机密失败".to_string())
        })?;
        let protected = Zeroizing::new(protect_secret_payload(name, &secret)?);
        let path = self.secret_path(name);
        match write_new_private_atomic(&path, &protected) {
            Ok(()) => Ok(secret),
            Err(CoreError::Conflict(_)) => self
                .load(name, expected_len)?
                .ok_or_else(|| secret_error("机密在并发生成期间丢失")),
            Err(error) => Err(error),
        }
    }
}

struct SecretLock {
    path: PathBuf,
}

impl SecretLock {
    fn acquire(root: &Path, name: &str) -> CoreResult<Self> {
        let path = root.join(format!(".{name}.lock"));
        let deadline = Instant::now() + SECRET_LOCK_WAIT;
        loop {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(mut file) => {
                    let _ = file.write_all(format!("{}\n", std::process::id()).as_bytes());
                    let _ = file.sync_all();
                    return Ok(Self { path });
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    let stale = fs::metadata(&path)
                        .ok()
                        .and_then(|metadata| metadata.modified().ok())
                        .and_then(|modified| modified.elapsed().ok())
                        .is_some_and(|elapsed| elapsed > SECRET_LOCK_STALE);
                    if stale {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(CoreError::Conflict(
                            "另一个进程正在初始化安全存储机密，请稍后重试".to_string(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for SecretLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn write_new_private_atomic(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    if path.exists() {
        return Err(CoreError::Conflict(format!(
            "安全存储文件已存在：{}",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|parent_path| !parent_path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staged_path = parent.join(format!(".secret-{}.staging", Uuid::now_v7()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&staged_path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&staged_path);
        return Err(error.into());
    }
    drop(file);
    #[cfg(target_os = "android")]
    {
        // WHY: Android SELinux (untrusted_app) 禁止 linkat/hard_link（会返回 EACCES os error 13）；
        // 调用方已持有 SecretLock 并在上方检查过 path.exists()，此处改用同目录原子 rename。
        if path.exists() {
            let _ = fs::remove_file(&staged_path);
            return Err(CoreError::Conflict(format!(
                "安全存储文件已存在：{}",
                path.display()
            )));
        }
        fs::rename(&staged_path, path).map_err(|error| {
            let _ = fs::remove_file(&staged_path);
            CoreError::from(error)
        })
    }
    #[cfg(not(target_os = "android"))]
    match fs::hard_link(&staged_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&staged_path);
            Ok(())
        }
        Err(error) => {
            let _ = fs::remove_file(&staged_path);
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(CoreError::Conflict(format!(
                    "安全存储文件已存在：{}",
                    path.display()
                )));
            }
            Err(error.into())
        }
    }
}

#[cfg(unix)]
fn current_uid() -> CoreResult<u32> {
    yusuo_platform::current_effective_user_id().map_err(|error| {
        CoreError::Validation(format!(
            "无法确认当前 Unix 用户身份，拒绝使用安全存储回退：{error}"
        ))
    })
}

#[cfg(unix)]
fn verify_private_root_policy(root: &Path) -> CoreResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let expected_uid = current_uid()?;
    let metadata =
        fs::symlink_metadata(root).map_err(|_| secret_error("机密存储目录不存在或不可访问"))?;
    if !metadata.file_type().is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != expected_uid
    {
        return Err(secret_error(
            "机密存储目录必须为当前用户所有的真实目录且 group/other 无权限（期望 0700）",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_private_root_policy(_root: &Path) -> CoreResult<()> {
    Ok(())
}

#[cfg(unix)]
fn verify_secret_file_policy(path: &Path) -> CoreResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let expected_uid = current_uid()?;
    let metadata = fs::symlink_metadata(path).map_err(|_| secret_error("机密文件不可访问"))?;
    if !metadata.file_type().is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != expected_uid
    {
        return Err(secret_error(
            "机密文件必须为当前用户所有的常规文件且 group/other 无权限（期望 0600），不得为符号链接",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_secret_file_policy(_path: &Path) -> CoreResult<()> {
    Ok(())
}

#[cfg(windows)]
fn protect_secret_payload(name: &str, secret: &[u8]) -> CoreResult<Vec<u8>> {
    let _ = name;
    let protected = yusuo_platform::protect_user_secret(secret).map_err(|error| {
        CoreError::Validation(format!("Windows DPAPI 保护本机机密失败：{error}"))
    })?;
    let mut file_bytes = Vec::with_capacity(SECRET_DPAPI_MAGIC.len() + protected.len());
    file_bytes.extend_from_slice(SECRET_DPAPI_MAGIC);
    file_bytes.extend_from_slice(&protected);
    Ok(file_bytes)
}

#[cfg(target_os = "android")]
fn protect_secret_payload(name: &str, secret: &[u8]) -> CoreResult<Vec<u8>> {
    // SECURITY: 每个逻辑机密使用独立 Android Keystore 别名（yusuo_v1_<name>）；此处失败必须向上报错，
    // 由调用方失败关闭，绝不回退为 0600 明文文件。
    let protected = yusuo_platform::protect_named_user_secret(name, secret).map_err(|error| {
        CoreError::Validation(format!("Android Keystore 保护本机机密失败：{error}"))
    })?;
    Ok(android_keystore_file_bytes(&protected))
}

#[cfg(not(any(windows, target_os = "android")))]
fn protect_secret_payload(name: &str, secret: &[u8]) -> CoreResult<Vec<u8>> {
    let _ = name;
    let digest = Sha256::digest(secret);
    let mut file_bytes = Vec::with_capacity(SECRET_FILE_MAGIC.len() + secret.len() + digest.len());
    file_bytes.extend_from_slice(SECRET_FILE_MAGIC);
    file_bytes.extend_from_slice(secret);
    // 非 Windows 0600 回退无法提供密钥化认证；追加未密钥 SHA-256 以检测意外截断/位翻转。
    // 能改写该文件的同用户攻击者仍可重算校验和，不能据此宣称抗恶意篡改（安全区边界）。
    file_bytes.extend_from_slice(&digest);
    Ok(file_bytes)
}

#[cfg(windows)]
fn unprotect_secret_payload(name: &str, file_bytes: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    let _ = name;
    if file_bytes.starts_with(SECRET_FILE_MAGIC) {
        return Err(secret_error("机密文件未受 Windows DPAPI 保护，拒绝使用"));
    }
    let protected = file_bytes
        .strip_prefix(SECRET_DPAPI_MAGIC)
        .ok_or_else(|| secret_error("机密文件头无效（期望 Windows DPAPI 保护格式）"))?;
    let plaintext = yusuo_platform::unprotect_user_secret(protected).map_err(|error| {
        CoreError::Validation(format!(
            "Windows DPAPI 解封本机机密失败（文件损坏、换用户或被篡改）：{error}"
        ))
    })?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(target_os = "android")]
fn unprotect_secret_payload(name: &str, file_bytes: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    let protected = android_keystore_payload(file_bytes)?;
    let plaintext =
        yusuo_platform::unprotect_named_user_secret(name, protected).map_err(|error| {
            CoreError::Validation(format!(
                "Android Keystore 解封本机机密失败（密钥不可用、文件损坏或被篡改）：{error}"
            ))
        })?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(not(any(windows, target_os = "android")))]
fn unprotect_secret_payload(name: &str, file_bytes: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    let _ = name;
    if file_bytes.starts_with(SECRET_DPAPI_MAGIC) {
        return Err(secret_error("当前平台不支持 Windows DPAPI 机密文件"));
    }
    let secret = file_bytes
        .strip_prefix(SECRET_FILE_MAGIC)
        .ok_or_else(|| secret_error("机密文件头无效"))?;
    if secret.len() <= 32 {
        return Err(secret_error("机密文件长度无效或已截断"));
    }
    let (payload, expected_digest) = secret.split_at(secret.len() - 32);
    let actual_digest = Sha256::digest(payload);
    if actual_digest.as_slice() != expected_digest {
        return Err(secret_error(
            "机密文件完整性校验失败（文件损坏或被未受支持的方式修改）",
        ));
    }
    Ok(Zeroizing::new(payload.to_vec()))
}

/// 把 Android Keystore 返回的版本化密文块封装为带 Android 魔数的机密文件字节。
#[cfg(any(target_os = "android", test))]
fn android_keystore_file_bytes(protected: &[u8]) -> Vec<u8> {
    let mut file_bytes = Vec::with_capacity(SECRET_ANDROID_MAGIC.len() + protected.len());
    file_bytes.extend_from_slice(SECRET_ANDROID_MAGIC);
    file_bytes.extend_from_slice(protected);
    file_bytes
}

/// Android 加载策略：只接受 Android Keystore 魔数，明确拒绝 0600 明文回退与 Windows DPAPI 文件。
///
/// 该纯格式策略在主机测试中同样编译并受测，确保 Android 不会把其他平台的保护格式误当作有效机密。
#[cfg(any(target_os = "android", test))]
fn android_keystore_payload(file_bytes: &[u8]) -> CoreResult<&[u8]> {
    if file_bytes.starts_with(SECRET_FILE_MAGIC) {
        return Err(secret_error(
            "Android 上拒绝使用未受 Android Keystore 保护的明文回退机密文件",
        ));
    }
    if file_bytes.starts_with(SECRET_DPAPI_MAGIC) {
        return Err(secret_error("Android 不支持 Windows DPAPI 机密文件"));
    }
    let payload = file_bytes
        .strip_prefix(SECRET_ANDROID_MAGIC)
        .ok_or_else(|| secret_error("机密文件头无效（期望 Android Keystore 保护格式）"))?;
    if payload.is_empty() {
        return Err(secret_error("Android Keystore 密文负载为空"));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests;
