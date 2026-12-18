use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::Value;
use tempfile::tempdir;

use super::*;

fn sample_keypair() -> Result<VaultKemKeyPair, Box<dyn std::error::Error>> {
    Ok(VaultKemKeyPair::generate()?)
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(path, bytes)?;
    Ok(())
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(fs::read(path)?)
}

fn deterministic_bytes(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| u8::try_from((index * 31 + index / 251) % 251).unwrap_or(0))
        .collect()
}

fn sample_metadata(size: u64) -> Result<VaultFileMetadata, Box<dyn std::error::Error>> {
    Ok(VaultFileMetadata {
        vault_id: *Uuid::now_v7().as_bytes(),
        plaintext_size: size,
        plaintext_sha256: fixed_array(
            &Sha256::digest(b"YUSUO-VAULT-TEST-METADATA"),
            "test digest",
        )?,
    })
}

#[test]
fn public_key_bundle_roundtrip_and_internal_inconsistency_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    let keypair = sample_keypair()?;
    let public = keypair.public_key();
    let fingerprint = public.fingerprint_sha256_hex();
    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(fingerprint, fingerprint.to_ascii_lowercase());

    let bundle = public.to_bundle();
    assert_eq!(bundle.format, VAULT_PUBLIC_KEY_FORMAT);
    assert_eq!(bundle.version, 1);
    assert_eq!(bundle.algorithm, "X25519+ML-KEM-768");
    let reparsed = VaultPublicKey::from_bundle_json(&serde_json::to_string(&bundle)?)?;
    assert_eq!(&reparsed, public);
    assert_eq!(reparsed.fingerprint_sha256_hex(), fingerprint);

    let mut wrong_fingerprint = bundle.clone();
    wrong_fingerprint.fingerprint_sha256 = "0".repeat(64);
    assert!(VaultPublicKey::from_bundle(&wrong_fingerprint).is_err());

    let mut wrong_algorithm = bundle.clone();
    wrong_algorithm.algorithm = "X25519".to_string();
    assert!(VaultPublicKey::from_bundle(&wrong_algorithm).is_err());

    let mut wrong_version = bundle.clone();
    wrong_version.version = 2;
    assert!(VaultPublicKey::from_bundle(&wrong_version).is_err());

    let mut wrong_format = bundle.clone();
    wrong_format.format = "other".to_string();
    assert!(VaultPublicKey::from_bundle(&wrong_format).is_err());

    let mut short_key = bundle;
    short_key.x25519_public_key_b64 = BASE64_STANDARD.encode([1_u8; 31]);
    assert!(VaultPublicKey::from_bundle(&short_key).is_err());

    // 禁止未知字段，避免未来协议字段被旧客户端静默忽略。
    let mut value = serde_json::to_value(public.to_bundle())?;
    if let Some(object) = value.as_object_mut() {
        object.insert("unexpected".to_string(), Value::Bool(true));
    }
    assert!(VaultPublicKey::from_bundle_json(&value.to_string()).is_err());
    Ok(())
}

#[test]
fn secret_payload_roundtrip_and_tampered_payload_rejected() -> Result<(), Box<dyn std::error::Error>>
{
    let original = sample_keypair()?;
    let serialized = original.serialize_secret_bytes();
    let restored = VaultKemKeyPair::from_secret_bytes(&serialized)?;
    assert_eq!(
        restored.public_key().fingerprint_sha256_hex(),
        original.public_key().fingerprint_sha256_hex()
    );

    let mut wrong_magic = serialized.to_vec();
    wrong_magic[0] ^= 1;
    assert!(VaultKemKeyPair::from_secret_bytes(&wrong_magic).is_err());
    let mut truncated = serialized.to_vec();
    truncated.truncate(truncated.len() - 1);
    assert!(VaultKemKeyPair::from_secret_bytes(&truncated).is_err());
    Ok(())
}

#[test]
fn kem_and_aead_envelope_roundtrip_rejects_wrong_recipient_and_every_field_tamper(
) -> Result<(), Box<dyn std::error::Error>> {
    let alice = sample_keypair()?;
    let bob = sample_keypair()?;
    let metadata = sample_metadata(123_456)?;
    let file_key = VaultFileKey::generate()?;
    let envelope = wrap_file_key(bob.public_key(), &metadata, &file_key)?;
    assert_eq!(envelope.as_bytes().len(), VAULT_ENVELOPE_BYTES);
    assert_eq!(envelope.vault_id(), metadata.vault_id());
    assert_eq!(
        envelope.recipient_fingerprint_sha256(),
        bob.public_key().fingerprint_sha256_hex()
    );
    assert_eq!(
        VaultEnvelope::from_bytes(envelope.as_bytes())?.to_base64(),
        envelope.to_base64()
    );
    assert_eq!(
        parse_envelope_container(
            serde_json::to_string(&VaultEnvelopeDocument::from_envelope(&envelope))?.as_bytes()
        )?
        .as_bytes(),
        envelope.as_bytes()
    );

    let (unwrapped_key, unwrapped_metadata) = bob.unwrap_file_key(&envelope)?;
    assert_eq!(unwrapped_key.dek[..], file_key.dek[..]);
    assert_eq!(unwrapped_key.base_nonce, file_key.base_nonce);
    assert_eq!(unwrapped_metadata, metadata);
    assert!(alice.unwrap_file_key(&envelope).is_err());

    // 覆盖魔数、版本、套件、指纹、vault_id、临时公钥、ML-KEM 密文、nonce、载荷首尾等每一个区域。
    let offsets = [0_usize, 8, 10, 12, 44, 60, 92, 1179, 1180, 1191, 1192, 1291];
    for offset in offsets {
        let mut tampered = envelope.as_bytes().to_vec();
        tampered[offset] ^= 0x01;
        let rejected = match VaultEnvelope::from_bytes(&tampered) {
            Err(_) => true,
            Ok(candidate) => bob.unwrap_file_key(&candidate).is_err(),
        };
        assert!(rejected, "信封偏移 {offset} 翻转 1 bit 必须被拒绝");
    }

    let mut truncated = envelope.as_bytes().to_vec();
    truncated.pop();
    assert!(VaultEnvelope::from_bytes(&truncated).is_err());
    let mut extended = envelope.as_bytes().to_vec();
    extended.push(0);
    assert!(VaultEnvelope::from_bytes(&extended).is_err());

    // 结构解析成功后，若把信封容器版本/指纹/Base64 做非规范改写也必须拒绝。
    let mut non_canonical = VaultEnvelopeDocument::from_envelope(&envelope);
    non_canonical.envelope_b64.push('=');
    assert!(non_canonical.parse().is_err());
    let mut wrong_version = VaultEnvelopeDocument::from_envelope(&envelope);
    wrong_version.envelope_version = "x25519-mlkem768-v2".to_string();
    assert!(wrong_version.parse().is_err());
    Ok(())
}

#[test]
fn file_encryption_roundtrips_empty_boundaries_and_multiple_chunks(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let keypair = sample_keypair()?;
    let recipient = keypair.public_key();
    let sizes = [
        0_usize,
        1,
        4096,
        VAULT_CHUNK_SIZE - 1,
        VAULT_CHUNK_SIZE,
        VAULT_CHUNK_SIZE + 1,
        2 * VAULT_CHUNK_SIZE + 17,
    ];
    for (index, size) in sizes.iter().enumerate() {
        let plaintext = deterministic_bytes(*size);
        let input = dir.path().join(format!("plain-{index}.bin"));
        let ciphertext = dir.path().join(format!("vault-{index}.yvlt"));
        let restored = dir.path().join(format!("restored-{index}.bin"));
        write_bytes(&input, &plaintext)?;
        let outcome = encrypt_file(&input, &ciphertext, recipient)?;
        let expected_chunks = u64::try_from(size.div_ceil(VAULT_CHUNK_SIZE))?;
        assert_eq!(outcome.report.chunk_count, expected_chunks);
        assert_eq!(outcome.report.plaintext_size, u64::try_from(*size)?);
        assert_eq!(outcome.report.plaintext_sha256, sha256_hex(&plaintext));
        assert_eq!(
            outcome.report.ciphertext_size,
            u64::try_from(
                VAULT_CIPHERTEXT_HEADER_BYTES
                    + size
                    + expected_chunks as usize * VAULT_CHUNK_TAG_BYTES
            )?
        );
        assert_eq!(
            u64::try_from(read_bytes(&ciphertext)?.len())?,
            outcome.report.ciphertext_size
        );
        assert_eq!(
            outcome.report.ciphertext_sha256,
            sha256_hex(&read_bytes(&ciphertext)?)
        );
        let decrypted = decrypt_file(&ciphertext, &restored, &outcome.envelope, &keypair)?;
        assert!(decrypted.integrity_verified);
        assert_eq!(decrypted.chunk_count, expected_chunks);
        assert_eq!(decrypted.plaintext_size, u64::try_from(*size)?);
        assert_eq!(decrypted.plaintext_sha256, sha256_hex(&plaintext));
        assert_eq!(decrypted.ciphertext_size, outcome.report.ciphertext_size);
        assert_eq!(read_bytes(&restored)?, plaintext);

        // 密文不得直接包含完整明文（非空文件）。
        if size > &64 {
            let ciphertext_bytes = read_bytes(&ciphertext)?;
            assert!(!ciphertext_bytes
                .windows(64)
                .any(|window| window == &plaintext[..64]));
        }
    }

    // 再次加密同一明文：vault_id、DEK、nonce 与整份密文都应随机化，而不是确定性复用。
    let input = dir.path().join("plain-2.bin");
    let first = dir.path().join("random-a.yvlt");
    let second = dir.path().join("random-b.yvlt");
    let a = encrypt_file(&input, &first, recipient)?;
    let b = encrypt_file(&input, &second, recipient)?;
    assert_ne!(a.envelope.as_bytes(), b.envelope.as_bytes());
    assert_ne!(a.report.vault_id, b.report.vault_id);
    assert_ne!(a.report.ciphertext_sha256, b.report.ciphertext_sha256);
    Ok(())
}

#[test]
fn decrypt_fails_closed_on_tamper_reorder_truncation_extension_header_and_wrong_key(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let owner = sample_keypair()?;
    let other = sample_keypair()?;
    let size = 2 * VAULT_CHUNK_SIZE + 17;
    let plaintext = deterministic_bytes(size);
    let input = dir.path().join("large.bin");
    let ciphertext_path = dir.path().join("large.yvlt");
    write_bytes(&input, &plaintext)?;
    let outcome = encrypt_file(&input, &ciphertext_path, owner.public_key())?;
    let ciphertext = read_bytes(&ciphertext_path)?;
    assert_eq!(outcome.report.chunk_count, 3);

    let mut bit_flip = ciphertext.clone();
    bit_flip[VAULT_CIPHERTEXT_HEADER_BYTES + 123] ^= 1;

    let mut tag_flip = ciphertext.clone();
    let last = tag_flip.len() - 1;
    tag_flip[last] ^= 1;

    let mut truncated = ciphertext.clone();
    truncated.truncate(truncated.len() - 1);

    let mut extended = ciphertext.clone();
    extended.push(0xAA);

    // 交换前两个等长（4 MiB+16B）分块密文：每个分块标签本身有效，但 AAD 序号不匹配。
    let first_chunk_start = VAULT_CIPHERTEXT_HEADER_BYTES;
    let chunk_record_len = VAULT_CHUNK_SIZE + VAULT_CHUNK_TAG_BYTES;
    let second_chunk_start = first_chunk_start + chunk_record_len;
    let mut reordered = ciphertext.clone();
    let first_chunk = reordered[first_chunk_start..second_chunk_start].to_vec();
    let second_chunk =
        reordered[second_chunk_start..second_chunk_start + chunk_record_len].to_vec();
    reordered[first_chunk_start..second_chunk_start].copy_from_slice(&second_chunk);
    reordered[second_chunk_start..second_chunk_start + chunk_record_len]
        .copy_from_slice(&first_chunk);

    let mut header_vault_id = ciphertext.clone();
    header_vault_id[HEADER_VAULT_ID_RANGE.start] ^= 1;

    let mut header_size = ciphertext.clone();
    header_size[HEADER_PLAINTEXT_SIZE_RANGE.start + 7] ^= 1;

    let mut header_sha = ciphertext.clone();
    header_sha[HEADER_PLAINTEXT_SHA_RANGE.start] ^= 1;

    let mut metadata_tamper = outcome.envelope.as_bytes().to_vec();
    metadata_tamper[ENV_VAULT_ID_RANGE.start] ^= 1;
    let tampered_envelope = VaultEnvelope::from_bytes(&metadata_tamper)?;

    let cases: Vec<(&str, Vec<u8>, &VaultEnvelope, &VaultKemKeyPair)> = vec![
        ("bit_flip", bit_flip, &outcome.envelope, &owner),
        ("tag_flip", tag_flip, &outcome.envelope, &owner),
        ("truncated", truncated, &outcome.envelope, &owner),
        ("extended", extended, &outcome.envelope, &owner),
        ("reordered", reordered, &outcome.envelope, &owner),
        (
            "header_vault_id",
            header_vault_id,
            &outcome.envelope,
            &owner,
        ),
        ("header_size", header_size, &outcome.envelope, &owner),
        ("header_sha", header_sha, &outcome.envelope, &owner),
        (
            "metadata_tamper",
            ciphertext.clone(),
            &tampered_envelope,
            &owner,
        ),
        ("wrong_key", ciphertext.clone(), &outcome.envelope, &other),
    ];
    for (name, data, envelope, keypair) in cases {
        let case_path = dir.path().join(format!("case-{name}.yvlt"));
        let output_path = dir.path().join(format!("plaintext-{name}.out"));
        write_bytes(&case_path, &data)?;
        let result = decrypt_file(&case_path, &output_path, envelope, keypair);
        assert!(result.is_err(), "篡改用例 {name} 必须失败");
        assert!(!output_path.exists(), "篡改用例 {name} 不得留下明文输出");
    }

    // 保留下来的合法输入仍能解密，证明负向用例不是因环境损坏而失败。
    let good_output = dir.path().join("good.out");
    decrypt_file(&ciphertext_path, &good_output, &outcome.envelope, &owner)?;
    assert_eq!(read_bytes(&good_output)?, plaintext);
    assert!(dir
        .path()
        .read_dir()?
        .filter_map(std::result::Result::ok)
        .all(|entry| !entry.file_name().to_string_lossy().contains(".partial")));

    // 输出已存在时必须拒绝覆盖，不改变原有文件内容。
    let existing = dir.path().join("existing.out");
    write_bytes(&existing, b"do-not-overwrite")?;
    assert!(decrypt_file(&ciphertext_path, &existing, &outcome.envelope, &owner).is_err());
    assert_eq!(read_bytes(&existing)?, b"do-not-overwrite");
    // 输入输出相同路径也必须拒绝。
    assert!(decrypt_file(
        &ciphertext_path,
        &ciphertext_path,
        &outcome.envelope,
        &owner
    )
    .is_err());
    Ok(())
}

#[test]
fn rewrap_grants_same_dek_to_recipient_without_reencrypting_ciphertext(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let alice = sample_keypair()?;
    let bob = sample_keypair()?;
    let plaintext = b"Yusuo vault rewrap test: one ciphertext object, recipient-specific envelope.";
    let input = dir.path().join("share-plain.txt");
    let ciphertext = dir.path().join("share.yvlt");
    let restored = dir.path().join("bob-restored.txt");
    write_bytes(&input, plaintext)?;
    let encrypted = encrypt_file(&input, &ciphertext, alice.public_key())?;
    let ciphertext_before = read_bytes(&ciphertext)?;

    let rewrapped = rewrap_envelope(&encrypted.envelope, &alice, bob.public_key())?;
    assert_eq!(rewrapped.metadata, {
        let (_, metadata) = alice.unwrap_file_key(&encrypted.envelope)?;
        metadata
    });
    assert_eq!(
        rewrapped.envelope.recipient_fingerprint_sha256(),
        bob.public_key().fingerprint_sha256_hex()
    );
    assert_ne!(rewrapped.envelope.as_bytes(), encrypted.envelope.as_bytes());
    // 重封装不持有/改写密文对象，仍能由 Bob 用专属信封解密同一份密文。
    assert_eq!(read_bytes(&ciphertext)?, ciphertext_before);
    let report = decrypt_file(&ciphertext, &restored, &rewrapped.envelope, &bob)?;
    assert!(report.integrity_verified);
    assert_eq!(read_bytes(&restored)?, plaintext);
    assert!(decrypt_file(
        &ciphertext,
        &dir.path().join("alice-cannot.out"),
        &rewrapped.envelope,
        &alice
    )
    .is_err());

    // Bob 的专属信封不能被 Alice 自己用于重封装给 Bob（必须先解封自己的信封）。
    assert!(rewrap_envelope(&rewrapped.envelope, &alice, bob.public_key()).is_err());
    // 不能把 Alice 的 owner 信封直接解封给错误接收方后再用错误私钥解封。
    let mut tampered = rewrapped.envelope.as_bytes().to_vec();
    tampered[ENV_MLKEM_CT_RANGE.start] ^= 1;
    let candidate = VaultEnvelope::from_bytes(&tampered)?;
    assert!(bob.unwrap_file_key(&candidate).is_err());
    Ok(())
}

#[test]
fn key_store_is_idempotent_persistent_and_uses_platform_protection(
) -> Result<(), Box<dyn std::error::Error>> {
    let base = tempdir()?;
    let store = VaultKeyStore::for_data_dir(base.path());
    assert!(store.current_public_key()?.is_none());
    let first = store.ensure_current_key()?;
    let second = store.ensure_current_key()?;
    assert_eq!(first, second);
    assert_eq!(
        store
            .current_public_key()?
            .map(|public| public.fingerprint_sha256_hex()),
        Some(first.fingerprint_sha256_hex())
    );

    // 重开新实例模拟进程重启后仍可读取同一当前密钥。
    let reopened = VaultKeyStore::for_data_dir(base.path());
    let public_after_restart = reopened
        .current_public_key()?
        .ok_or("missing current key")?;
    assert_eq!(public_after_restart, first);
    let fingerprint = first.fingerprint_sha256_hex();
    let keypair = reopened.unlock(&fingerprint)?;
    assert_eq!(keypair.public_key(), &first);
    // 指纹大小写不影响按文件定位，但输出始终规范化小写。
    let uppercase = reopened.unlock(&fingerprint.to_ascii_uppercase())?;
    assert_eq!(uppercase.public_key(), &first);

    let secret_path = reopened.secret_path(&fingerprint);
    let secret_file = read_bytes(&secret_path)?;
    #[cfg(any(windows, target_os = "android"))]
    let secret_payload = keypair.serialize_secret_bytes();
    assert_eq!(reopened.protection_mode(), {
        if cfg!(windows) {
            "windows-dpapi-current-user"
        } else if cfg!(target_os = "android") {
            "android-keystore-aes-gcm"
        } else {
            "unix-file-mode-0600"
        }
    });
    #[cfg(windows)]
    {
        assert!(secret_file.starts_with(KEYSTORE_DPAPI_MAGIC));
        assert!(!secret_file.starts_with(KEYSTORE_FILE_MAGIC));
        // DPAPI 输出不能包含私钥原始字节；这比在 JSON 中 Base64 明文保存更强。
        assert!(!secret_file
            .windows(secret_payload.len())
            .any(|window| window == &secret_payload[..]));
    }
    #[cfg(all(unix, not(target_os = "android")))]
    {
        assert!(secret_file.starts_with(KEYSTORE_FILE_MAGIC));
        assert_private_file_mode(&secret_path)?;
        assert_private_file_mode(&reopened.public_path(&fingerprint))?;
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(reopened.root())?.permissions().mode() & 0o077,
            0
        );
    }
    #[cfg(target_os = "android")]
    {
        assert!(secret_file.starts_with(KEYSTORE_ANDROID_MAGIC));
        assert!(!secret_file.starts_with(KEYSTORE_FILE_MAGIC));
        assert!(!secret_file.starts_with(KEYSTORE_DPAPI_MAGIC));
        // 文件只能是 Android Keystore 密文封装，不得包含 KEM 私钥原始字节。
        assert!(!secret_file
            .windows(secret_payload.len())
            .any(|window| window == &secret_payload[..]));
        // 0600/0700 仍作为纵深防御保留，但不再是私钥的保护机制。
        assert_private_file_mode(&secret_path)?;
        assert_private_file_mode(&reopened.public_path(&fingerprint))?;
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(reopened.root())?.permissions().mode() & 0o077,
            0
        );
    }

    // 损坏私钥文件（翻转最后 1 bit）必须失败关闭，不能回退生成新密钥。
    let mut corrupted = secret_file.clone();
    if let Some(last) = corrupted.last_mut() {
        *last ^= 1;
    }
    let corrupt_store = VaultKeyStore::for_data_dir(&base.path().join("corrupt"));
    fs::create_dir_all(corrupt_store.root())?;
    write_bytes(&corrupt_store.secret_path(&fingerprint), &corrupted)?;
    let corrupted_result = corrupt_store.unlock(&fingerprint);
    assert!(corrupted_result.is_err());
    // 恢复正确文件后，密钥损坏的密钥库也必须能发现当前指针丢失并失败，而不是静默覆盖。
    let current_path = corrupt_store.current_record_path();
    let record = br#"{"format":"yusuo-vault-keyring","version":1,"algorithm":"X25519+ML-KEM-768","current_fingerprint_sha256":"deadbeef"}"#;
    write_bytes(&current_path, record)?;
    assert!(corrupt_store.current_public_key().is_err());
    assert!(corrupt_store.ensure_current_key().is_err());

    // 当前指针与公钥都完好、但匹配私钥缺失时，必须拒绝继续使用/加密，而不是报告 ready。
    let missing_store = VaultKeyStore::for_data_dir(&base.path().join("missing-secret"));
    missing_store.ensure_private_root()?;
    fs::copy(
        reopened.current_record_path(),
        missing_store.current_record_path(),
    )?;
    fs::copy(
        reopened.public_path(&fingerprint),
        missing_store.public_path(&fingerprint),
    )?;
    assert!(missing_store.current_public_key().is_err());
    assert!(missing_store.ensure_current_key().is_err());
    Ok(())
}

#[test]
fn concurrent_keygen_serializes_and_every_caller_observes_the_same_key(
) -> Result<(), Box<dyn std::error::Error>> {
    let base = tempdir()?;
    let store = VaultKeyStore::for_data_dir(base.path());
    let workers = 8_usize;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let store = store.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let _ = barrier.wait();
            store.ensure_current_key()
        }));
    }
    let mut fingerprints = Vec::with_capacity(workers);
    for handle in handles {
        let public = handle.join().map_err(|_| "keygen thread panicked")??;
        fingerprints.push(public.fingerprint_sha256_hex());
    }
    assert_eq!(fingerprints.len(), workers);
    assert!(fingerprints.iter().all(|value| value == &fingerprints[0]));
    let current = store
        .current_public_key()?
        .ok_or("missing current key after concurrent keygen")?;
    assert_eq!(current.fingerprint_sha256_hex(), fingerprints[0]);
    assert!(!store.root().join(KEYGEN_LOCK_FILE).exists());
    assert!(store
        .root()
        .read_dir()?
        .filter_map(std::result::Result::ok)
        .all(|entry| { !entry.file_name().to_string_lossy().ends_with(".partial") }));
    Ok(())
}

#[test]
fn partial_output_commit_is_atomic_no_clobber_for_racing_destination(
) -> Result<(), Box<dyn std::error::Error>> {
    let base = tempdir()?;
    let target = base.path().join("raced-output.bin");
    let mut partial = PartialOutput::create(&target)?;
    {
        use std::io::Write as _;
        let mut file = partial.take_file()?;
        file.write_all(b"ciphertext-from-encrypt")?;
        file.flush()?;
    }
    // 模拟“检查不存在之后、发布之前”另一个进程创建目标文件。
    write_bytes(&target, b"sentinel-owned-by-other-process")?;
    let error = partial
        .commit()
        .err()
        .ok_or("expected no-clobber failure when destination appears")?;
    assert!(error.to_string().contains("拒绝覆盖"), "{error}");
    assert_eq!(read_bytes(&target)?, b"sentinel-owned-by-other-process");
    assert!(base
        .path()
        .read_dir()?
        .filter_map(std::result::Result::ok)
        .all(|entry| !entry.file_name().to_string_lossy().ends_with(".partial")));
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_key_store_rejects_loose_permissions_and_symlinked_secret(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let base = tempdir()?;
    let store = VaultKeyStore::for_data_dir(base.path());
    let public = store.ensure_current_key()?;
    let fingerprint = public.fingerprint_sha256_hex();
    let secret_path = store.secret_path(&fingerprint);
    let root = store.root().to_path_buf();

    // 0644：同组/其他用户可读 => 拒绝，恢复 0600 后可用。
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o644))?;
    assert!(store.unlock(&fingerprint).is_err());
    assert!(store.current_public_key().is_err());
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600))?;
    assert!(store.unlock(&fingerprint).is_ok());

    // 根目录 0755 => 拒绝（即便私钥文件为 0600）。
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    assert!(store.unlock(&fingerprint).is_err());
    assert!(store.current_public_key().is_err());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    assert!(store.unlock(&fingerprint).is_ok());

    // 私钥路径被替换为 symlink => 不是“当前用户所有的常规文件”，必须拒绝。
    let moved = root.join("moved-secret.bin");
    fs::rename(&secret_path, &moved)?;
    fs::set_permissions(&moved, fs::Permissions::from_mode(0o600))?;
    symlink(&moved, &secret_path)?;
    assert!(store.unlock(&fingerprint).is_err());
    assert!(store.current_public_key().is_err());
    fs::remove_file(&secret_path)?;
    fs::rename(&moved, &secret_path)?;
    assert!(store.unlock(&fingerprint).is_ok());
    Ok(())
}

#[test]
fn opens_cross_language_vault_fixture() -> Result<(), Box<dyn std::error::Error>> {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("vault-v1-cross-language.json");
    let fixture_bytes = fs::read(&fixture_path).map_err(|_| {
        vault_format_error(
            "缺少跨语言 vault 测试向量；请运行 scripts/stage9_vault_interop.py generate",
        )
    })?;
    let fixture: Value = serde_json::from_slice(&fixture_bytes)?;
    assert_eq!(fixture["format"], "yusuo-vault-cross-language-fixture");
    assert_eq!(fixture["version"], 1);
    let recipient = &fixture["recipient"];
    let x_secret = BASE64_STANDARD
        .decode(
            recipient["x25519_secret_b64"]
                .as_str()
                .ok_or("missing x25519_secret_b64")?,
        )
        .map_err(|_| vault_format_error("fixture x25519_secret_b64 无效"))?;
    let ml_secret = BASE64_STANDARD
        .decode(
            recipient["mlkem768_secret_b64"]
                .as_str()
                .ok_or("missing mlkem768_secret_b64")?,
        )
        .map_err(|_| vault_format_error("fixture mlkem768_secret_b64 无效"))?;
    let keypair = VaultKemKeyPair::from_secret_parts(&x_secret, &ml_secret)?;
    let embedded_public: VaultPublicKeyBundle =
        serde_json::from_value(recipient["public_bundle"].clone())?;
    let embedded_public = VaultPublicKey::from_bundle(&embedded_public)?;
    assert_eq!(keypair.public_key(), &embedded_public);
    assert_eq!(
        keypair.public_key().fingerprint_sha256_hex(),
        recipient["fingerprint_sha256"]
            .as_str()
            .ok_or("missing fingerprint")?
    );

    let envelope_b64 = fixture["envelope_b64"]
        .as_str()
        .ok_or("missing envelope_b64")?;
    let envelope = parse_envelope_container(envelope_b64.as_bytes())?;
    assert_eq!(
        envelope.recipient_fingerprint_sha256(),
        keypair.public_key().fingerprint_sha256_hex()
    );
    let ciphertext = BASE64_STANDARD
        .decode(
            fixture["ciphertext_b64"]
                .as_str()
                .ok_or("missing ciphertext_b64")?,
        )
        .map_err(|_| vault_format_error("fixture ciphertext_b64 无效"))?;
    let plaintext = BASE64_STANDARD
        .decode(
            fixture["plaintext_b64"]
                .as_str()
                .ok_or("missing plaintext_b64")?,
        )
        .map_err(|_| vault_format_error("fixture plaintext_b64 无效"))?;
    assert_eq!(
        ciphertext.len(),
        usize::try_from(fixture["ciphertext_size"].as_u64().unwrap_or(0))?
    );

    let dir = tempdir()?;
    let ciphertext_path = dir.path().join("python-to-rust.yvlt");
    let output_path = dir.path().join("python-to-rust.out");
    write_bytes(&ciphertext_path, &ciphertext)?;
    let report = decrypt_file(&ciphertext_path, &output_path, &envelope, &keypair)?;
    assert!(report.integrity_verified);
    assert_eq!(read_bytes(&output_path)?, plaintext);
    assert_eq!(
        report.plaintext_sha256,
        fixture["plaintext_sha256"].as_str().unwrap_or("")
    );
    assert_eq!(report.vault_id, fixture["vault_id"].as_str().unwrap_or(""));

    // 翻转 Python 生成的密文任意 1 bit：Rust 端必须拒绝且不写出明文。
    let mut tampered = ciphertext;
    let position = VAULT_CIPHERTEXT_HEADER_BYTES + 5;
    tampered[position] ^= 1;
    let tampered_path = dir.path().join("python-tampered.yvlt");
    let tampered_out = dir.path().join("python-tampered.out");
    write_bytes(&tampered_path, &tampered)?;
    assert!(decrypt_file(&tampered_path, &tampered_out, &envelope, &keypair).is_err());
    assert!(!tampered_out.exists());
    Ok(())
}

/// Android 加载策略的纯格式单元测试：可在主机（非 Android）运行，不依赖 JNI/Keystore 运行时。
#[test]
fn android_key_material_format_policy_accepts_only_android_magic() {
    let blob = [0x01_u8, 0x0a, 0x0b, 0x0c, 0x0d];
    let wrapped = android_key_material_file_bytes(&blob);
    assert!(wrapped.starts_with(KEYSTORE_ANDROID_MAGIC));
    assert_eq!(android_key_material_payload(&wrapped).ok(), Some(&blob[..]));

    // 0600 明文 FILE 私钥文件必须被 Android 拒绝（即使它仍是其他平台的合法格式）。
    let file_fallback = [KEYSTORE_FILE_MAGIC, b"raw-kem-secret".as_slice()].concat();
    assert!(file_fallback.starts_with(KEYSTORE_FILE_MAGIC));
    assert!(android_key_material_payload(&file_fallback).is_err());

    // Windows DPAPI 保险箱私钥文件同样被 Android 明确拒绝。
    let dpapi_file = [KEYSTORE_DPAPI_MAGIC, b"dpapi-ciphertext".as_slice()].concat();
    assert!(android_key_material_payload(&dpapi_file).is_err());

    // 原始明文、未知魔数与空负载均拒绝。
    assert!(android_key_material_payload(b"raw-kem-secret").is_err());
    assert!(android_key_material_payload(b"YUSUO-VAULT-KEYSTORE-V1-UNKNOWN\npayload").is_err());
    assert!(android_key_material_payload(KEYSTORE_ANDROID_MAGIC).is_err());

    // 三种保护格式魔数必须互不相同，避免跨平台误认。
    assert_ne!(KEYSTORE_ANDROID_MAGIC, KEYSTORE_FILE_MAGIC);
    assert_ne!(KEYSTORE_ANDROID_MAGIC, KEYSTORE_DPAPI_MAGIC);
    assert_ne!(KEYSTORE_DPAPI_MAGIC, KEYSTORE_FILE_MAGIC);

    // 每个指纹映射到不同且符合平台名称约束的 Keystore 别名片段（实际别名再加 yusuo_v1_ 前缀）。
    let alias_a = vault_key_material_secret_name("0123456789abcdef");
    let alias_b = vault_key_material_secret_name("fedcba9876543210");
    assert_ne!(alias_a, alias_b);
    assert!("yusuo_v1_".len() + alias_a.len() <= 96);
    assert!(alias_a
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'));
}

#[cfg(not(target_os = "android"))]
#[test]
fn non_android_key_material_loaders_reject_android_magic() {
    // Windows 分支在调用 DPAPI 前按魔数拒绝；非 Android Unix 的 FILE 分支同样拒绝未知魔数。
    let android_file = [
        KEYSTORE_ANDROID_MAGIC,
        b"not-a-real-keystore-blob".as_slice(),
    ]
    .concat();
    assert!(unprotect_key_material(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &android_file
    )
    .is_err());
}
