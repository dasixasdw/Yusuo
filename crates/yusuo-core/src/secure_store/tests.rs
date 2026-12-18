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
    #[cfg(unix)]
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
