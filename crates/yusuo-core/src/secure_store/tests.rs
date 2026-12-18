use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;

use tempfile::tempdir;

use super::*;

fn store(base: &Path) -> SecureSecretStore {
    SecureSecretStore::for_data_dir(base)
}

#[test]
fn load_or_create_is_idempotent_protected_and_corruption_fails_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let base = tempdir()?;
    let secrets = store(base.path());
    assert!(secrets.load("device_identity_v1", 64)?.is_none());
    let first = secrets.load_or_create("device_identity_v1", 64)?;
    assert_eq!(first.len(), 64);
    let second = secrets.load_or_create("device_identity_v1", 64)?;
    assert_eq!(&first[..], &second[..]);
    let path = secrets.secret_path("device_identity_v1");
    let file_bytes = fs::read(&path)?;
    assert_ne!(&file_bytes[..], &first[..]);

    #[cfg(windows)]
    {
        assert!(file_bytes.starts_with(SECRET_DPAPI_MAGIC));
        assert!(!file_bytes
            .windows(first.len())
            .any(|window| window == &first[..]));
    }
    #[cfg(all(unix, not(target_os = "android")))]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(file_bytes.starts_with(SECRET_FILE_MAGIC));
        assert_eq!(
            fs::metadata(&path)?.permissions().mode() & 0o077,
            0,
            "机密文件不得向 group/other 开放"
        );
        assert_eq!(
            fs::metadata(secrets.root())?.permissions().mode() & 0o077,
            0,
            "机密目录不得向 group/other 开放"
        );
    }
    #[cfg(target_os = "android")]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(file_bytes.starts_with(SECRET_ANDROID_MAGIC));
        assert!(!file_bytes.starts_with(SECRET_FILE_MAGIC));
        assert!(!file_bytes.starts_with(SECRET_DPAPI_MAGIC));
        // Android 文件只能是 Android Keystore 密文封装，绝不能包含种子原始字节。
        assert!(!file_bytes
            .windows(first.len())
            .any(|window| window == &first[..]));
        // 0600/0700 仍作为纵深防御保留，但不再是机密的保护机制。
        assert_eq!(
            fs::metadata(&path)?.permissions().mode() & 0o077,
            0,
            "机密密文文件不得向 group/other 开放"
        );
        assert_eq!(
            fs::metadata(secrets.root())?.permissions().mode() & 0o077,
            0,
            "机密目录不得向 group/other 开放"
        );
    }

    // 损坏或截断的既有文件必须失败关闭，load_or_create 不得静默换新机密。
    let mut corrupted = file_bytes.clone();
    if let Some(last) = corrupted.last_mut() {
        *last ^= 1;
    }
    fs::write(&path, corrupted)?;
    assert!(secrets.load("device_identity_v1", 64).is_err());
    assert!(secrets.load_or_create("device_identity_v1", 64).is_err());
    assert_eq!(fs::read(&path)?.len(), file_bytes.len());
    Ok(())
}

#[test]
fn concurrent_load_or_create_returns_one_shared_secret() -> Result<(), Box<dyn std::error::Error>> {
    let base = tempdir()?;
    let secrets = store(base.path());
    let workers = 8_usize;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let secrets = secrets.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let _ = barrier.wait();
            secrets.load_or_create("capability_issuer_v1", 64)
        }));
    }
    let mut outputs = Vec::with_capacity(workers);
    for handle in handles {
        let secret = handle.join().map_err(|_| "secret thread panicked")??;
        outputs.push(secret.to_vec());
    }
    assert!(outputs.iter().all(|value| value == &outputs[0]));
    assert_eq!(
        secrets.load("capability_issuer_v1", 64)?.as_deref(),
        Some(&outputs[0])
    );
    assert!(!secrets.root().join(".capability_issuer_v1.lock").exists());
    Ok(())
}

#[test]
fn invalid_names_lengths_and_wrong_expected_length_are_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    let base = tempdir()?;
    let secrets = store(base.path());
    for bad_name in [
        "",
        "../escape",
        "UPPER",
        "with-dash",
        "with space",
        &"a".repeat(65),
    ] {
        assert!(secrets.load_or_create(bad_name, 32).is_err(), "{bad_name}");
    }
    for bad_len in [0_usize, SECRET_MAX_BYTES + 1] {
        assert!(secrets.load_or_create("valid_name", bad_len).is_err());
    }
    let created = secrets.load_or_create("valid_name", 32)?;
    assert_eq!(created.len(), 32);
    assert!(secrets.load("valid_name", 31).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_secret_store_rejects_loose_permissions() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let base = tempdir()?;
    let secrets = store(base.path());
    let _secret = secrets.load_or_create("device_identity_v1", 64)?;
    let path = secrets.secret_path("device_identity_v1");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert!(secrets.load("device_identity_v1", 64).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    assert!(secrets.load("device_identity_v1", 64)?.is_some());
    fs::set_permissions(secrets.root(), fs::Permissions::from_mode(0o755))?;
    assert!(secrets.load("device_identity_v1", 64).is_err());
    fs::set_permissions(secrets.root(), fs::Permissions::from_mode(0o700))?;
    assert!(secrets.load("device_identity_v1", 64)?.is_some());
    Ok(())
}

#[test]
fn protection_mode_label_matches_platform_backend() {
    let secrets = SecureSecretStore::new(Path::new("unused-for-label-check"));
    #[cfg(windows)]
    {
        let label = yusuo_platform::user_secret_protection_label();
        assert!(
            label == "windows-tpm2-cng" || label == "windows-dpapi-current-user",
            "unexpected windows protection label: {label}"
        );
        assert_eq!(secrets.protection_mode(), label);
        assert!(yusuo_platform::user_secret_protection_available());
    }
    #[cfg(target_os = "android")]
    {
        assert_eq!(secrets.protection_mode(), "android-keystore-aes-gcm");
        assert_eq!(
            secrets.protection_mode(),
            yusuo_platform::user_secret_protection_label()
        );
        assert!(yusuo_platform::user_secret_protection_available());
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        assert_eq!(secrets.protection_mode(), "unix-file-mode-0600");
        assert!(!yusuo_platform::user_secret_protection_available());
    }
}

/// Android 加载策略的纯格式单元测试：可在主机（非 Android）运行，不依赖 JNI/Keystore 运行时。
#[test]
fn android_keystore_format_policy_accepts_only_android_magic() {
    let blob = [0x01_u8, 0x0a, 0x0b, 0x0c, 0x0d];
    let wrapped = android_keystore_file_bytes(&blob);
    assert!(wrapped.starts_with(SECRET_ANDROID_MAGIC));
    assert_eq!(android_keystore_payload(&wrapped).ok(), Some(&blob[..]));

    // 0600 明文回退文件（即使带未密钥 SHA-256 校验）也不得被 Android 加载路径接受。
    let plaintext_fallback = [
        SECRET_FILE_MAGIC,
        b"plaintext-device-seed".as_slice(),
        &[0_u8; 32],
    ]
    .concat();
    assert!(plaintext_fallback.starts_with(SECRET_FILE_MAGIC));
    assert!(android_keystore_payload(&plaintext_fallback).is_err());

    // Windows DPAPI 文件同样被 Android 明确拒绝。
    let dpapi_file = [SECRET_DPAPI_MAGIC, b"dpapi-ciphertext".as_slice()].concat();
    assert!(android_keystore_payload(&dpapi_file).is_err());

    // 原始明文、未知魔数、空负载均拒绝。
    assert!(android_keystore_payload(b"plaintext-device-seed").is_err());
    assert!(android_keystore_payload(b"YUSUO-SECURE-SECRET-V1-UNKNOWN\npayload").is_err());
    assert!(android_keystore_payload(b"").is_err());
    assert!(android_keystore_payload(SECRET_ANDROID_MAGIC).is_err());

    // 三种保护格式魔数必须互不相同，避免跨平台误认。
    assert_ne!(SECRET_ANDROID_MAGIC, SECRET_FILE_MAGIC);
    assert_ne!(SECRET_ANDROID_MAGIC, SECRET_DPAPI_MAGIC);
    assert_ne!(SECRET_DPAPI_MAGIC, SECRET_FILE_MAGIC);
}

#[cfg(not(target_os = "android"))]
#[test]
fn non_android_loaders_reject_android_keystore_magic() {
    // Windows 分支在调用 DPAPI 前按魔数拒绝；非 Android Unix 的 FILE 分支同样拒绝未知魔数。
    let android_file = [SECRET_ANDROID_MAGIC, b"not-a-real-keystore-blob".as_slice()].concat();
    assert!(unprotect_secret_payload("device_identity_v1", &android_file).is_err());
}
