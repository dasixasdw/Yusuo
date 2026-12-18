//! Windows CNG TPM 2.0 (`MS_PLATFORM_CRYPTO_PROVIDER`) 机密封装实现。
//!
//! 机制:
//! - 在 `Microsoft Platform Crypto Provider`（TPM 2.0 硬件安全模块）中持久化一把不可导出的
//!   RSA-2048 密钥（`Yusuo.Platform.TPM2.KEK.v1`）。
//! - 每次保护机密时，生成随机 256-bit DEK 与 96-bit Nonce，用 BCrypt AES-256-GCM 加密明文
//!   （AAD 绑定 `YUSUO-WIN-TPM2-V1|<name>`），再用 TPM RSA-2048 OAEP-SHA256 封装 DEK。
//! - 解封时由 TPM 硬件解封 DEK 后再以 AES-256-GCM 校验并解密明文；篡改、名称不匹配或 TPM 不可用均失败关闭。
//! - 本模块仅在受审计的 `imp` 子模块中允许 `unsafe_code`，全部 CNG 句柄通过 RAII 释放，明文 DEK 在退出前清零。

#![allow(unsafe_code)]

use std::ptr;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptDecrypt, BCryptDestroyKey, BCryptEncrypt, BCryptGenRandom,
    BCryptGenerateSymmetricKey, BCryptOpenAlgorithmProvider, BCryptSetProperty,
    NCryptCreatePersistedKey, NCryptDecrypt, NCryptEncrypt, NCryptFinalizeKey, NCryptFreeObject,
    NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty, BCRYPT_AES_ALGORITHM,
    BCRYPT_ALG_HANDLE, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO,
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION, BCRYPT_CHAINING_MODE, BCRYPT_CHAIN_MODE_GCM,
    BCRYPT_KEY_HANDLE, BCRYPT_OAEP_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_KEY_HANDLE,
    NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
};
use zeroize::Zeroize;

use crate::PlatformError;

/// TPM 2.0 封装密文魔数前缀；用于区分硬件 TPM 2.0 密文与旧版 DPAPI 密文。
pub(crate) const TPM2_BLOB_MAGIC: &[u8] = b"YUSUO-WIN-TPM2-V1";
const TPM2_KEY_NAME: &str = "Yusuo.Platform.TPM2.KEK.v1";
const TPM2_RSA_BITS: u32 = 2048;
const DEK_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

static TPM2_AVAILABLE: OnceLock<bool> = OnceLock::new();
/// 硬件 TPM 2.0 单次仅能串行处理有限命令，使用进程内互斥锁避免并发 `NTE_DEVICE_NOT_READY` / `TPM_RC_RETRY`。
static TPM2_HW_LOCK: Mutex<()> = Mutex::new(());

fn to_wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn cng_error(context: &'static str, code: &'static str, status: i32) -> PlatformError {
    PlatformError::new(
        code,
        format!("{context}失败（NTSTATUS 0x{:08X}）", status as u32),
    )
}

struct OwnedNCryptProv(NCRYPT_PROV_HANDLE);
impl Drop for OwnedNCryptProv {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: 句柄由 NCryptOpenStorageProvider 返回，且仅释放一次。
            unsafe {
                let _ = NCryptFreeObject(self.0);
            }
            self.0 = 0;
        }
    }
}

struct OwnedNCryptKey(NCRYPT_KEY_HANDLE);
impl Drop for OwnedNCryptKey {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: 句柄由 NCryptOpenKey/NCryptCreatePersistedKey 返回，且仅释放一次。
            unsafe {
                let _ = NCryptFreeObject(self.0);
            }
            self.0 = 0;
        }
    }
}

struct OwnedBCryptAlg(BCRYPT_ALG_HANDLE);
impl Drop for OwnedBCryptAlg {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄由 BCryptOpenAlgorithmProvider 返回，且仅释放一次。
            unsafe {
                let _ = BCryptCloseAlgorithmProvider(self.0, 0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct OwnedBCryptKey(BCRYPT_KEY_HANDLE);
impl Drop for OwnedBCryptKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄由 BCryptGenerateSymmetricKey 返回，且仅释放一次。
            unsafe {
                let _ = BCryptDestroyKey(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

fn open_tpm_provider() -> Result<OwnedNCryptProv, PlatformError> {
    let mut provider: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: MS_PLATFORM_CRYPTO_PROVIDER 为合法以 NUL 结尾的宽字符串常量，provider 为有效输出指针。
    let status =
        unsafe { NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if status != 0 || provider == 0 {
        return Err(cng_error(
            "打开 Windows TPM 2.0 平台加密提供程序",
            "PLATFORM_TPM_UNAVAILABLE",
            status,
        ));
    }
    Ok(OwnedNCryptProv(provider))
}

fn open_or_create_tpm_kek(
    provider: &OwnedNCryptProv,
    create_if_missing: bool,
) -> Result<OwnedNCryptKey, PlatformError> {
    let key_name = to_wide_null(TPM2_KEY_NAME);
    let mut key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: provider 句柄有效，key_name 为以 NUL 结尾的 UTF-16 缓冲区，key 为有效输出指针。
    let open_status = unsafe {
        NCryptOpenKey(
            provider.0,
            &mut key,
            key_name.as_ptr(),
            0,
            NCRYPT_SILENT_FLAG,
        )
    };
    if open_status == 0 && key != 0 {
        return Ok(OwnedNCryptKey(key));
    }
    if !create_if_missing {
        return Err(cng_error(
            "打开 Windows TPM 2.0 硬件密钥",
            "PLATFORM_TPM_KEY_MISSING",
            open_status,
        ));
    }

    let mut new_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: 在 TPM 硬件提供程序内创建持久化 RSA 密钥（默认不可导出）。
    let create_status = unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut new_key,
            BCRYPT_RSA_ALGORITHM,
            key_name.as_ptr(),
            0,
            0,
        )
    };
    if create_status != 0 || new_key == 0 {
        return Err(cng_error(
            "创建 Windows TPM 2.0 持久化密钥",
            "PLATFORM_TPM_KEY_CREATE_FAILED",
            create_status,
        ));
    }
    let owned_key = OwnedNCryptKey(new_key);
    let bits = TPM2_RSA_BITS.to_le_bytes();
    // SAFETY: NCRYPT_LENGTH_PROPERTY 接收 4 字节小端 u32 密钥长度。
    let prop_status = unsafe {
        NCryptSetProperty(
            owned_key.0,
            NCRYPT_LENGTH_PROPERTY,
            bits.as_ptr(),
            bits.len() as u32,
            0,
        )
    };
    if prop_status != 0 {
        return Err(cng_error(
            "设置 Windows TPM 2.0 密钥长度",
            "PLATFORM_TPM_KEY_CREATE_FAILED",
            prop_status,
        ));
    }
    // SAFETY: 完成密钥固化；失败时 OwnedNCryptKey 自动释放句柄。
    let finalize_status = unsafe { NCryptFinalizeKey(owned_key.0, NCRYPT_SILENT_FLAG) };
    if finalize_status != 0 {
        // 并发创建场景下重试一次打开。
        let mut raced_key: NCRYPT_KEY_HANDLE = 0;
        let retry_status = unsafe {
            NCryptOpenKey(
                provider.0,
                &mut raced_key,
                key_name.as_ptr(),
                0,
                NCRYPT_SILENT_FLAG,
            )
        };
        if retry_status == 0 && raced_key != 0 {
            return Ok(OwnedNCryptKey(raced_key));
        }
        return Err(cng_error(
            "固化 Windows TPM 2.0 硬件密钥",
            "PLATFORM_TPM_KEY_CREATE_FAILED",
            finalize_status,
        ));
    }
    Ok(owned_key)
}

fn probe_tpm2() -> bool {
    let Ok(provider) = open_tpm_provider() else {
        return false;
    };
    open_or_create_tpm_kek(&provider, true).is_ok()
}

/// 探测当前 Windows 主机是否可用硬件 TPM 2.0 平台加密提供程序（结果进程内缓存）。
pub(crate) fn is_available() -> bool {
    *TPM2_AVAILABLE.get_or_init(|| {
        let _guard = TPM2_HW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        probe_tpm2()
    })
}

/// 判断密文是否带有 Windows TPM 2.0 魔数头。
pub(crate) fn is_tpm2_blob(ciphertext: &[u8]) -> bool {
    ciphertext.starts_with(TPM2_BLOB_MAGIC)
}

fn fill_random(buffer: &mut [u8]) -> Result<(), PlatformError> {
    // SAFETY: BCRYPT_USE_SYSTEM_PREFERRED_RNG 允许 alg 句柄为空指针，buffer 有效且长度匹配。
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(cng_error(
            "调用 Windows CNG 生成随机字节",
            "PLATFORM_TPM_RNG_FAILED",
            status,
        ));
    }
    Ok(())
}

fn wrap_dek_with_tpm(key: &OwnedNCryptKey, dek: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let mut padding = BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: ptr::null_mut(),
        cbLabel: 0,
    };
    let mut required_len: u32 = 0;
    // SAFETY: 查询 OAEP-SHA256 密文长度，输出指针为空。
    let size_status = unsafe {
        NCryptEncrypt(
            key.0,
            dek.as_ptr(),
            dek.len() as u32,
            (&mut padding as *mut BCRYPT_OAEP_PADDING_INFO).cast(),
            ptr::null_mut(),
            0,
            &mut required_len,
            NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
        )
    };
    if size_status != 0 || required_len == 0 {
        return Err(cng_error(
            "查询 Windows TPM 2.0 DEK 封装长度",
            "PLATFORM_TPM_WRAP_FAILED",
            size_status,
        ));
    }
    let mut wrapped = vec![0_u8; required_len as usize];
    let mut written: u32 = 0;
    // SAFETY: wrapped 已按 required_len 分配，执行 TPM RSA-OAEP-SHA256 加密。
    let enc_status = unsafe {
        NCryptEncrypt(
            key.0,
            dek.as_ptr(),
            dek.len() as u32,
            (&mut padding as *mut BCRYPT_OAEP_PADDING_INFO).cast(),
            wrapped.as_mut_ptr(),
            wrapped.len() as u32,
            &mut written,
            NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
        )
    };
    if enc_status != 0 || written == 0 {
        return Err(cng_error(
            "使用 Windows TPM 2.0 封装 DEK",
            "PLATFORM_TPM_WRAP_FAILED",
            enc_status,
        ));
    }
    wrapped.truncate(written as usize);
    Ok(wrapped)
}

fn unwrap_dek_with_tpm(
    key: &OwnedNCryptKey,
    wrapped: &[u8],
) -> Result<[u8; DEK_LEN], PlatformError> {
    let mut padding = BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: ptr::null_mut(),
        cbLabel: 0,
    };
    let mut required_len: u32 = 0;
    // SAFETY: 查询 OAEP-SHA256 解密后长度。
    let size_status = unsafe {
        NCryptDecrypt(
            key.0,
            wrapped.as_ptr(),
            wrapped.len() as u32,
            (&mut padding as *mut BCRYPT_OAEP_PADDING_INFO).cast(),
            ptr::null_mut(),
            0,
            &mut required_len,
            NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
        )
    };
    if size_status != 0 || required_len == 0 {
        return Err(cng_error(
            "查询 Windows TPM 2.0 DEK 解封长度",
            "PLATFORM_TPM_UNWRAP_FAILED",
            size_status,
        ));
    }
    let mut raw = vec![0_u8; required_len as usize];
    let mut written: u32 = 0;
    // SAFETY: 由 TPM 硬件私钥解封 DEK。
    let dec_status = unsafe {
        NCryptDecrypt(
            key.0,
            wrapped.as_ptr(),
            wrapped.len() as u32,
            (&mut padding as *mut BCRYPT_OAEP_PADDING_INFO).cast(),
            raw.as_mut_ptr(),
            raw.len() as u32,
            &mut written,
            NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
        )
    };
    if dec_status != 0 || written as usize != DEK_LEN {
        raw.zeroize();
        return Err(cng_error(
            "使用 Windows TPM 2.0 解封 DEK",
            "PLATFORM_TPM_UNWRAP_FAILED",
            dec_status,
        ));
    }
    let mut dek = [0_u8; DEK_LEN];
    dek.copy_from_slice(&raw[..DEK_LEN]);
    raw.zeroize();
    Ok(dek)
}

fn open_aes_gcm_key(
    dek: &[u8; DEK_LEN],
) -> Result<(OwnedBCryptAlg, OwnedBCryptKey), PlatformError> {
    let mut alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
    // SAFETY: 打开系统 AES 算法提供程序。
    let open_status =
        unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_AES_ALGORITHM, ptr::null(), 0) };
    if open_status != 0 || alg.is_null() {
        return Err(cng_error(
            "打开 Windows CNG AES 算法提供程序",
            "PLATFORM_TPM_AEAD_FAILED",
            open_status,
        ));
    }
    let owned_alg = OwnedBCryptAlg(alg);
    // BCRYPT_CHAIN_MODE_GCM 为静态宽字符串常量，长度为 "ChainingModeGCM\0" 的字节数。
    let gcm_mode = to_wide_null("ChainingModeGCM");
    let gcm_bytes =
        unsafe { std::slice::from_raw_parts(gcm_mode.as_ptr().cast::<u8>(), gcm_mode.len() * 2) };
    let _ = BCRYPT_CHAIN_MODE_GCM;
    // SAFETY: 设置 AES 算法为 GCM 分组模式。
    let mode_status = unsafe {
        BCryptSetProperty(
            owned_alg.0,
            BCRYPT_CHAINING_MODE,
            gcm_bytes.as_ptr(),
            gcm_bytes.len() as u32,
            0,
        )
    };
    if mode_status != 0 {
        return Err(cng_error(
            "配置 Windows CNG AES-GCM 模式",
            "PLATFORM_TPM_AEAD_FAILED",
            mode_status,
        ));
    }
    let mut sym_key: BCRYPT_KEY_HANDLE = ptr::null_mut();
    // SAFETY: 导入 256-bit DEK 为 BCrypt 对称密钥句柄。
    let key_status = unsafe {
        BCryptGenerateSymmetricKey(
            owned_alg.0,
            &mut sym_key,
            ptr::null_mut(),
            0,
            dek.as_ptr(),
            dek.len() as u32,
            0,
        )
    };
    if key_status != 0 || sym_key.is_null() {
        return Err(cng_error(
            "生成 Windows CNG AES-256 密钥",
            "PLATFORM_TPM_AEAD_FAILED",
            key_status,
        ));
    }
    Ok((owned_alg, OwnedBCryptKey(sym_key)))
}

fn build_aad(name: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(TPM2_BLOB_MAGIC.len() + 1 + name.len());
    aad.extend_from_slice(TPM2_BLOB_MAGIC);
    aad.push(b'|');
    aad.extend_from_slice(name.as_bytes());
    aad
}

fn aes_gcm_encrypt(
    dek: &[u8; DEK_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), PlatformError> {
    let (_alg, sym_key) = open_aes_gcm_key(dek)?;
    let mut tag = [0_u8; TAG_LEN];
    let mut auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce.as_ptr().cast_mut(),
        cbNonce: nonce.len() as u32,
        pbAuthData: aad.as_ptr().cast_mut(),
        cbAuthData: aad.len() as u32,
        pbTag: tag.as_mut_ptr(),
        cbTag: tag.len() as u32,
        pbMacContext: ptr::null_mut(),
        cbMacContext: 0,
        cbAAD: 0,
        cbData: 0,
        dwFlags: 0,
    };
    let mut ciphertext = vec![0_u8; plaintext.len()];
    let mut written: u32 = 0;
    // SAFETY: 全部输入输出缓冲区与 auth_info 生命周期覆盖本次调用。
    let status = unsafe {
        BCryptEncrypt(
            sym_key.0,
            plaintext.as_ptr(),
            plaintext.len() as u32,
            (&mut auth_info as *mut BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO).cast(),
            ptr::null_mut(),
            0,
            ciphertext.as_mut_ptr(),
            ciphertext.len() as u32,
            &mut written,
            0,
        )
    };
    if status != 0 || written as usize != plaintext.len() {
        return Err(cng_error(
            "执行 Windows CNG AES-256-GCM 加密",
            "PLATFORM_TPM_AEAD_FAILED",
            status,
        ));
    }
    Ok((ciphertext, tag))
}

fn aes_gcm_decrypt(
    dek: &[u8; DEK_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    tag: &[u8; TAG_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, PlatformError> {
    let (_alg, sym_key) = open_aes_gcm_key(dek)?;
    let mut tag_copy = *tag;
    let mut auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce.as_ptr().cast_mut(),
        cbNonce: nonce.len() as u32,
        pbAuthData: aad.as_ptr().cast_mut(),
        cbAuthData: aad.len() as u32,
        pbTag: tag_copy.as_mut_ptr(),
        cbTag: tag_copy.len() as u32,
        pbMacContext: ptr::null_mut(),
        cbMacContext: 0,
        cbAAD: 0,
        cbData: 0,
        dwFlags: 0,
    };
    let mut plaintext = vec![0_u8; ciphertext.len()];
    let mut written: u32 = 0;
    // SAFETY: 全部缓冲区有效；GCM 认证标签校验失败时返回非零状态，且立即清零 plaintext。
    let status = unsafe {
        BCryptDecrypt(
            sym_key.0,
            ciphertext.as_ptr(),
            ciphertext.len() as u32,
            (&mut auth_info as *mut BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO).cast(),
            ptr::null_mut(),
            0,
            plaintext.as_mut_ptr(),
            plaintext.len() as u32,
            &mut written,
            0,
        )
    };
    if status != 0 || written as usize != ciphertext.len() {
        plaintext.zeroize();
        return Err(cng_error(
            "执行 Windows CNG AES-256-GCM 解密校验",
            "PLATFORM_TPM_UNPROTECT_FAILED",
            status,
        ));
    }
    Ok(plaintext)
}

/// 使用硬件 TPM 2.0 保护机密字节；硬件不可用时返回 `PLATFORM_TPM_UNAVAILABLE` 以便上层显式回退 DPAPI。
pub(crate) fn protect(name: &str, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    if !is_available() {
        return Err(PlatformError::new(
            "PLATFORM_TPM_UNAVAILABLE",
            "当前 Windows 主机未检测到可用的硬件 TPM 2.0 提供程序",
        ));
    }
    let _guard = TPM2_HW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let provider = open_tpm_provider()?;
    let kek = open_or_create_tpm_kek(&provider, true)?;

    let mut dek = [0_u8; DEK_LEN];
    let mut nonce = [0_u8; NONCE_LEN];
    fill_random(&mut dek)?;
    fill_random(&mut nonce)?;

    let aad = build_aad(name);
    let encrypt_result = aes_gcm_encrypt(&dek, &nonce, &aad, plaintext);
    let wrap_result = wrap_dek_with_tpm(&kek, &dek);
    dek.zeroize();

    let (ciphertext, tag) = encrypt_result?;
    let wrapped_dek = wrap_result?;
    let wrapped_len = u16::try_from(wrapped_dek.len()).map_err(|_| {
        PlatformError::new(
            "PLATFORM_TPM_WRAP_FAILED",
            "Windows TPM 2.0 封装后的 DEK 长度异常",
        )
    })?;

    let mut blob = Vec::with_capacity(
        TPM2_BLOB_MAGIC.len() + 2 + wrapped_dek.len() + NONCE_LEN + TAG_LEN + ciphertext.len(),
    );
    blob.extend_from_slice(TPM2_BLOB_MAGIC);
    blob.extend_from_slice(&wrapped_len.to_be_bytes());
    blob.extend_from_slice(&wrapped_dek);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&tag);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// 使用硬件 TPM 2.0 解封密文；篡改、截断、名称不匹配或 TPM 不可用一律失败关闭。
pub(crate) fn unprotect(name: &str, blob: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let header_min = TPM2_BLOB_MAGIC.len() + 2 + NONCE_LEN + TAG_LEN + 1;
    if !is_tpm2_blob(blob) || blob.len() < header_min {
        return Err(PlatformError::new(
            "PLATFORM_TPM_BLOB_INVALID",
            "Windows TPM 2.0 密文格式无效或已截断",
        ));
    }
    let rest = &blob[TPM2_BLOB_MAGIC.len()..];
    let wrapped_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    let payload_offset = 2 + wrapped_len + NONCE_LEN + TAG_LEN;
    if wrapped_len == 0 || rest.len() <= payload_offset {
        return Err(PlatformError::new(
            "PLATFORM_TPM_BLOB_INVALID",
            "Windows TPM 2.0 密文长度字段越界",
        ));
    }
    let wrapped_dek = &rest[2..2 + wrapped_len];
    let mut nonce = [0_u8; NONCE_LEN];
    nonce.copy_from_slice(&rest[2 + wrapped_len..2 + wrapped_len + NONCE_LEN]);
    let mut tag = [0_u8; TAG_LEN];
    tag.copy_from_slice(&rest[2 + wrapped_len + NONCE_LEN..payload_offset]);
    let ciphertext = &rest[payload_offset..];

    let _guard = TPM2_HW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let provider = open_tpm_provider()?;
    let kek = open_or_create_tpm_kek(&provider, false)?;
    let mut dek = unwrap_dek_with_tpm(&kek, wrapped_dek)?;
    let aad = build_aad(name);
    let plaintext = aes_gcm_decrypt(&dek, &nonce, &aad, &tag, ciphertext);
    dek.zeroize();
    plaintext
}
