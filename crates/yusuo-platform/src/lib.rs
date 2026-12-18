//! 模块职责: 为语梭平台提供最小化、可审计的操作系统机密保护适配。
//! 关键依赖: Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) 与 Unix `geteuid`；非 Windows 平台不伪造安全区实现。
//! 安全不变量:
//!   1. 本 crate 是 workspace `unsafe_code = "forbid"` 的显式受审计例外，`unsafe` 仅允许出现在
//!      DPAPI FFI 模块与只读 Unix `geteuid` 查询模块；后者仅用于在 0600 回退路径校验密钥文件属主。
//!   2. 仅提供当前 Windows 用户作用域保护；不使用机器级 DPAPI，也不静默降级到明文。
//!   3. 错误只包含 Windows 错误码与固定上下文，绝不回显待保护机密。
//!
//! 运维关联: `vault.rs` 的本地 KEM 主私钥保护与 Unix 回退权限/属主校验复用本适配层；后续设备身份密钥迁移可继续复用。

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
    cfg!(windows)
}

/// 当前平台机密保护方式的稳定标签（只描述适配层能力）。
pub fn user_secret_protection_label() -> &'static str {
    if cfg!(windows) {
        "windows-dpapi-current-user"
    } else {
        "os-secret-protection-unavailable"
    }
}

/// 使用当前操作系统用户作用域保护一段机密字节。
///
/// Windows 上调用 DPAPI `CryptProtectData` 并绑定应用域熵；其他平台明确返回错误，
/// 由上层决定是否使用受限文件权限的开发回退，绝不把本函数当作跨平台安全区。
pub fn protect_user_secret(plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    if plaintext.is_empty() {
        return Err(PlatformError::new(
            "PLATFORM_SECRET_EMPTY",
            "待保护机密不能为空",
        ));
    }
    #[cfg(windows)]
    {
        dpapi::protect(plaintext)
    }
    #[cfg(not(windows))]
    {
        Err(PlatformError::new(
            "PLATFORM_SECRET_PROTECTION_UNAVAILABLE",
            "当前平台未实现操作系统级机密保护",
        ))
    }
}

/// 解封由 [`protect_user_secret`] 在当前 Windows 用户作用域生成的密文。
pub fn unprotect_user_secret(ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    if ciphertext.is_empty() {
        return Err(PlatformError::new(
            "PLATFORM_SECRET_EMPTY",
            "待解封的机密密文不能为空",
        ));
    }
    #[cfg(windows)]
    {
        dpapi::unprotect(ciphertext)
    }
    #[cfg(not(windows))]
    {
        Err(PlatformError::new(
            "PLATFORM_SECRET_PROTECTION_UNAVAILABLE",
            "当前平台未实现操作系统级机密解封",
        ))
    }
}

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
        assert!(protect_user_secret(&[]).is_err());
        assert!(unprotect_user_secret(&[]).is_err());
        Ok(())
    }
}
