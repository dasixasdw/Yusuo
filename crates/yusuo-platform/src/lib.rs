//! 模块职责: 为语梭平台提供最小化、可审计的操作系统机密保护适配。
//! 关键依赖: Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`)、Android Keystore（经 JNI 调用
//! `online.yusuo.client.YusuoKeystore` 的 AES-256-GCM）与 Unix `geteuid`；非 Windows/Android 平台不伪造安全区实现。
//! 安全不变量:
//!   1. 本 crate 是 workspace `unsafe_code = "forbid"` 的显式受审计例外，`unsafe` 仅允许出现在
//!      DPAPI FFI 模块、Android Keystore JNI 模块与只读 Unix `geteuid` 查询模块；后者仅用于在 0600 回退路径
//!      校验密钥文件属主。
//!   2. Windows 仅提供当前用户作用域 DPAPI；Android 仅使用 Android Keystore 中不可导出的 AES-256-GCM 密钥
//!      （优先 StrongBox，不可用时回退 TEE/常规 AndroidKeyStore）；不使用机器级 DPAPI，也不静默降级到明文。
//!   3. 错误只包含平台错误码与固定上下文，绝不回显待保护机密或 Java 异常详情。
//!
//! 运维关联: `secure_store.rs` 的设备身份/能力签发种子、`vault.rs` 的本地 KEM 主私钥保护与
//! Unix 回退权限/属主校验均复用本适配层。

use std::fmt;

/// 平台机密保护错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformError {
    code: &'static str,
    message: String,
}

impl PlatformError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// 返回稳定的机器可读错误码（不含任何机密）。
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for PlatformError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for PlatformError {}

/// 当前平台是否具备真正的操作系统机密保护实现。
pub fn user_secret_protection_available() -> bool {
    cfg!(windows) || cfg!(target_os = "android")
}

/// 当前平台机密保护方式的稳定标签（只描述适配层能力）。
pub fn user_secret_protection_label() -> &'static str {
    #[cfg(windows)]
    {
        if windows_tpm::is_available() {
            "windows-tpm2-cng"
        } else {
            "windows-dpapi-current-user"
        }
    }
    #[cfg(target_os = "android")]
    {
        "android-keystore-aes-gcm"
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        "os-secret-protection-unavailable"
    }
}

/// 当前 Windows 主机是否启用了硬件 TPM 2.0 机密封装（非 Windows 固定返回 `false`）。
pub fn windows_tpm2_available() -> bool {
    #[cfg(windows)]
    {
        windows_tpm::is_available()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 使用当前操作系统用户作用域保护一段机密字节（默认逻辑名称 [`DEFAULT_SECRET_NAME`]）。
///
/// Windows 上调用 DPAPI `CryptProtectData` 并绑定应用域熵；Android 上使用 `yusuo_v1_default`
/// 对应的 Android Keystore AES-256-GCM 密钥；其他平台明确返回错误，由上层决定是否使用受限文件权限的
/// 开发回退，绝不把本函数当作跨平台安全区。
pub fn protect_user_secret(plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    protect_named_user_secret(DEFAULT_SECRET_NAME, plaintext)
}

/// 使用当前操作系统用户作用域保护一段机密字节，并使用稳定的逻辑名称区分密钥。
///
/// - Windows：名称被忽略（DPAPI 使用固定的应用熵），行为与 [`protect_user_secret`] 完全一致。
/// - Android：名称映射为独立 Keystore 别名（`yusuo_v1_<name>`），每个机密拥有自己的 AES-256-GCM 密钥；
///   名称必须为 1–96 位小写字母、数字或下划线，否则返回固定校验错误。
/// - 其他平台：明确返回不可用错误，由上层决定是否使用受限文件权限的开发回退。
pub fn protect_named_user_secret(name: &str, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    if plaintext.is_empty() {
        return Err(PlatformError::new(
            "PLATFORM_SECRET_EMPTY",
            "待保护机密不能为空",
        ));
    }
    #[cfg(windows)]
    {
        if windows_tpm::is_available() {
            match windows_tpm::protect(name, plaintext) {
                Ok(blob) => return Ok(blob),
                Err(error) if error.code() == "PLATFORM_TPM_UNAVAILABLE" => {}
                Err(error) => return Err(error),
            }
        }
        dpapi::protect(plaintext)
    }
    #[cfg(target_os = "android")]
    {
        android_keystore::protect(name, plaintext)
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = name;
        Err(PlatformError::new(
            "PLATFORM_SECRET_PROTECTION_UNAVAILABLE",
            "当前平台未实现操作系统级机密保护",
        ))
    }
}

/// 解封由 [`protect_user_secret`] 在当前平台用户作用域生成的密文。
///
/// Windows 上使用当前用户 DPAPI 解封；Android 上使用 `yusuo_v1_default` 对应的 Keystore 密钥解封；
/// 其他平台明确返回不可用错误。
pub fn unprotect_user_secret(ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    unprotect_named_user_secret(DEFAULT_SECRET_NAME, ciphertext)
}

/// 解封由 [`protect_named_user_secret`] 以相同逻辑名称生成的密文。
///
/// Android 上必须使用与加密时相同的名称，否则无法找到对应 Keystore 密钥而失败关闭；
/// Windows 与其他平台的行为分别与 [`unprotect_user_secret`] 保持一致。
pub fn unprotect_named_user_secret(
    name: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, PlatformError> {
    if ciphertext.is_empty() {
        return Err(PlatformError::new(
            "PLATFORM_SECRET_EMPTY",
            "待解封的机密密文不能为空",
        ));
    }
    #[cfg(windows)]
    {
        if windows_tpm::is_tpm2_blob(ciphertext) {
            return windows_tpm::unprotect(name, ciphertext);
        }
        dpapi::unprotect(ciphertext)
    }
    #[cfg(target_os = "android")]
    {
        android_keystore::unprotect(name, ciphertext)
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = name;
        Err(PlatformError::new(
            "PLATFORM_SECRET_PROTECTION_UNAVAILABLE",
            "当前平台未实现操作系统级机密解封",
        ))
    }
}

/// [`protect_user_secret`] / [`unprotect_user_secret`] 在 Android 上使用的默认 Keystore 别名片段。
const DEFAULT_SECRET_NAME: &str = "default";

#[cfg(target_os = "android")]
mod android_keystore;

#[cfg(windows)]
mod windows_tpm;

/// 返回当前进程的 Unix 有效用户 ID；非 Unix 平台返回不支持错误。
///
/// 仅供 0600 文件回退路径做属主一致校验使用，不返回或记录任何敏感信息。
pub fn current_effective_user_id() -> Result<u32, PlatformError> {
    #[cfg(unix)]
    {
        unix_identity::current_effective_user_id()
    }
    #[cfg(not(unix))]
    {
        Err(PlatformError::new(
            "PLATFORM_UNIX_IDENTITY_UNAVAILABLE",
            "当前平台不支持 Unix 用户身份查询",
        ))
    }
}

#[cfg(unix)]
mod unix_identity {
    //! 只读 `geteuid()` 的最小 FFI 封装：无参数、无失败、无状态修改。
    #[allow(unsafe_code)]
    pub(super) fn current_effective_user_id() -> Result<u32, crate::PlatformError> {
        // SAFETY: POSIX geteuid() 无参数、无内存访问、无错误返回；仅读取当前进程有效用户 ID。
        let uid = unsafe { libc::geteuid() };
        Ok(uid)
    }
}

#[cfg(windows)]
mod dpapi {
    //! Windows 用户作用域 DPAPI 的最小 FFI 封装。
    //!
    //! 本模块的每个 `unsafe` 块都限定在单次 Win32 调用或紧邻的指针读取上，
    //! 并由 RAII `OwnedBlob` 保证 DPAPI 分配的缓冲区在正常/错误路径都会被 `LocalFree`。

    #[allow(unsafe_code)]
    mod imp {
        use std::ptr;
        use std::slice;

        use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };
        use zeroize::Zeroize;

        use crate::PlatformError;

        /// 应用专属的 DPAPI 可选熵；它并非机密，只用于把本应用保险箱密钥库与同用户其他 DPAPI 用途隔离。
        const VAULT_DPAPI_ENTROPY: &[u8] = b"Yusuo.Platform.VaultKeystore.DPAPI.v1";

        struct OwnedBlob(CRYPT_INTEGER_BLOB);

        impl Drop for OwnedBlob {
            fn drop(&mut self) {
                if !self.0.pbData.is_null() {
                    // SAFETY: pbData 由对应 DPAPI 调用通过 LocalAlloc 分配，且此处仅释放一次。
                    unsafe {
                        LocalFree(self.0.pbData.cast());
                    }
                    self.0.pbData = ptr::null_mut();
                    self.0.cbData = 0;
                }
            }
        }

        fn blob_from_slice(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, PlatformError> {
            let length = u32::try_from(data.len()).map_err(|_| {
                PlatformError::new(
                    "PLATFORM_SECRET_TOO_LARGE",
                    "机密或密文长度超过 Windows DPAPI 单次调用上限",
                )
            })?;
            if data.is_empty() {
                return Err(PlatformError::new(
                    "PLATFORM_SECRET_EMPTY",
                    "待处理机密数据不能为空",
                ));
            }
            Ok(CRYPT_INTEGER_BLOB {
                cbData: length,
                pbData: data.as_ptr().cast_mut(),
            })
        }

        fn last_win32_error(context: &'static str, code: &'static str) -> PlatformError {
            // SAFETY: GetLastError 无参数、无线程安全前置条件，读取当前线程最近一次 Win32 错误码。
            let error_code = unsafe { GetLastError() };
            PlatformError::new(code, format!("{context}失败（Win32 错误码 {error_code}）"))
        }

        pub(crate) fn protect(plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
            let input = blob_from_slice(plaintext)?;
            let entropy = blob_from_slice(VAULT_DPAPI_ENTROPY)?;
            let mut output = CRYPT_INTEGER_BLOB::default();

            // SAFETY: 输入与熵缓冲区在调用期间有效；output 初始化为零并由 DPAPI 写入，
            // 调用后立即交给 OwnedBlob 负责释放；不传 UI 提示结构，避免后台静默失败弹窗。
            let succeeded = unsafe {
                CryptProtectData(
                    &input,
                    ptr::null(),
                    &entropy,
                    ptr::null(),
                    ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            };
            if succeeded == 0 {
                return Err(last_win32_error(
                    "调用 Windows DPAPI 保护机密",
                    "PLATFORM_DPAPI_PROTECT_FAILED",
                ));
            }
            let output = OwnedBlob(output);
            let output_len = usize::try_from(output.0.cbData).map_err(|_| {
                PlatformError::new(
                    "PLATFORM_DPAPI_OUTPUT_INVALID",
                    "Windows DPAPI 返回了非法输出长度",
                )
            })?;
            if output_len == 0 || output.0.pbData.is_null() {
                return Err(PlatformError::new(
                    "PLATFORM_DPAPI_OUTPUT_INVALID",
                    "Windows DPAPI 返回了空输出",
                ));
            }
            // SAFETY: 成功调用保证 pbData 指向 cbData 字节的已初始化缓冲区，且 OwnedBlob 存活到此拷贝完成。
            let protected = unsafe { slice::from_raw_parts(output.0.pbData, output_len) }.to_vec();
            Ok(protected)
        }

        pub(crate) fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError> {
            let input = blob_from_slice(ciphertext)?;
            let entropy = blob_from_slice(VAULT_DPAPI_ENTROPY)?;
            let mut output = CRYPT_INTEGER_BLOB::default();

            // SAFETY: 输入与熵缓冲区在调用期间有效；不请求描述字符串；成功时 output 指向
            // DPAPI 分配的明文缓冲区并交由 OwnedBlob 释放；失败时不读取 output。
            let succeeded = unsafe {
                CryptUnprotectData(
                    &input,
                    ptr::null_mut(),
                    &entropy,
                    ptr::null(),
                    ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            };
            if succeeded == 0 {
                return Err(last_win32_error(
                    "调用 Windows DPAPI 解封机密",
                    "PLATFORM_DPAPI_UNPROTECT_FAILED",
                ));
            }
            let output = OwnedBlob(output);
            let output_len = usize::try_from(output.0.cbData).map_err(|_| {
                PlatformError::new(
                    "PLATFORM_DPAPI_OUTPUT_INVALID",
                    "Windows DPAPI 返回了非法输出长度",
                )
            })?;
            if output.0.pbData.is_null() {
                return Err(PlatformError::new(
                    "PLATFORM_DPAPI_OUTPUT_INVALID",
                    "Windows DPAPI 返回了空指针",
                ));
            }
            // SAFETY: 成功调用保证 pbData 指向 cbData 字节的已初始化明文缓冲区，且 OwnedBlob 存活到拷贝结束。
            let plaintext = unsafe { slice::from_raw_parts(output.0.pbData, output_len) }.to_vec();
            // SECURITY: 在 LocalFree 前显式擦除 DPAPI 分配的明文缓冲区，减少解密明文驻留时间。
            // SAFETY: 同一有效缓冲区、长度来自 DPAPI；OwnedBlob 仍拥有该内存，尚未释放。
            unsafe { slice::from_raw_parts_mut(output.0.pbData, output_len) }.zeroize();
            Ok(plaintext)
        }
    }

    pub(super) use imp::{protect, unprotect};
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_rejects_tampering_and_never_returns_plaintext_blob(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let secret = b"YUSUO DPAPI test-only secret, never a real key";
        let protected = protect_user_secret(secret)?;
        assert_ne!(protected, secret);
        assert_eq!(unprotect_user_secret(&protected)?, secret);

        let mut tampered = protected;
        let last_index = tampered.len() - 1;
        tampered[last_index] ^= 0x80;
        assert!(unprotect_user_secret(&tampered).is_err());
        // 具名接口在 Windows 上当存在硬件 TPM 2.0 时绑定逻辑名称；无 TPM 时回退当前用户 DPAPI。
        let named = protect_named_user_secret("device_identity_v1", secret)?;
        assert_eq!(
            unprotect_named_user_secret("device_identity_v1", &named)?,
            secret
        );
        if windows_tpm2_available() {
            assert_eq!(user_secret_protection_label(), "windows-tpm2-cng");
            // TPM 密文绑定了逻辑名称，使用错误名称解封必须失败关闭。
            assert!(unprotect_named_user_secret("other_secret_v1", &named).is_err());
        } else {
            assert_eq!(user_secret_protection_label(), "windows-dpapi-current-user");
            assert_eq!(unprotect_user_secret(&named)?, secret);
        }
        // 旧版纯 DPAPI 密文在启用 TPM 的主机上仍保持向后兼容可读。
        let legacy_dpapi = dpapi::protect(secret)?;
        assert_eq!(
            unprotect_named_user_secret("legacy_v1", &legacy_dpapi)?,
            secret
        );
        assert_ne!(protect_user_secret(secret)?, secret);
        assert!(user_secret_protection_available());
        assert!(protect_user_secret(&[]).is_err());
        assert!(unprotect_user_secret(&[]).is_err());
        Ok(())
    }
}

#[cfg(all(test, not(any(windows, target_os = "android"))))]
mod fallback_tests {
    use super::*;

    #[test]
    fn non_android_unix_keeps_explicit_unavailable_protection() {
        assert!(!user_secret_protection_available());
        assert_eq!(
            user_secret_protection_label(),
            "os-secret-protection-unavailable"
        );
        let unavailable = Some("PLATFORM_SECRET_PROTECTION_UNAVAILABLE");
        assert_eq!(
            protect_user_secret(b"secret")
                .err()
                .map(|error| error.code()),
            unavailable
        );
        assert_eq!(
            protect_named_user_secret("device_identity_v1", b"secret")
                .err()
                .map(|error| error.code()),
            unavailable
        );
        assert_eq!(
            unprotect_user_secret(b"ciphertext")
                .err()
                .map(|error| error.code()),
            unavailable
        );
        assert_eq!(
            unprotect_named_user_secret("device_identity_v1", b"ciphertext")
                .err()
                .map(|error| error.code()),
            unavailable
        );
        assert_eq!(
            protect_user_secret(&[]).err().map(|error| error.code()),
            Some("PLATFORM_SECRET_EMPTY")
        );
    }
}
