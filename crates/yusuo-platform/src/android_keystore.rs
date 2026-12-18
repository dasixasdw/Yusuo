//! 模块职责: 通过 JNI 调用 Kotlin `online.yusuo.client.YusuoKeystore`，使用 Android Keystore 中
//! 不可导出的 AES-256-GCM 密钥保护本机机密（优先 StrongBox，不可用时回退 TEE/常规 AndroidKeyStore）。
//! 关键依赖: jni 0.21、ndk-context 0.1（由 tao Android 运行时在 Activity 创建时初始化）。
//! 安全不变量:
//!   1. 仅当运行时 JavaVM 与应用 Context 均可用时才调用 Keystore；任何一步失败都固定错误码失败关闭，
//!      绝不静默回退到 0600 明文文件。`ndk_context::android_context()` 在未初始化时会 panic，
//!      本模块用 `catch_unwind` 捕获并转换为固定错误，不允许该 panic 逃逸到业务层。
//!   2. JNIEnv 不跨线程保存；每次调用通过 `attach_current_thread` 临时附加当前线程。
//!   3. 应用类通过 `Application.getClassLoader().loadClass(...)` 加载，避免原生线程的
//!      `FindClass` 只能看到 bootstrap 类加载器而找不到应用类的问题。
//!   4. 错误消息仅含固定文案与错误码，不回显明文、密文、Java 异常详情或密钥材料。

use std::ffi::c_void;
use std::panic::AssertUnwindSafe;

use jni::objects::{JByteArray, JClass, JObject, JString, JValue};
use jni::{JNIEnv, JavaVM};

use crate::PlatformError;

/// Kotlin 桥接对象全限定名。
const KEYSTORE_CLASS: &str = "online.yusuo.client.YusuoKeystore";
/// 桥接方法签名：`(String name, byte[] input) -> byte[]`。
const KEYSTORE_METHOD_SIGNATURE: &str = "(Ljava/lang/String;[B)[B";
const ENCRYPT_METHOD: &str = "encrypt";
const DECRYPT_METHOD: &str = "decrypt";
/// 机密/别名片段允许的最大字节数；Kotlin 侧会再加 `yusuo_v1_` 前缀。
const SECRET_NAME_MAX_BYTES: usize = 96;
/// Android Keystore 返回值的最小长度：1 字节版本 + 12 字节 IV + 16 字节 GCM 标签。
const MIN_KEYSTORE_BLOB_BYTES: usize = 1 + 12 + 16;
const KEYSTORE_BLOB_VERSION: u8 = 1;

/// JNI 调用内部的失败分类；只用于选择固定错误码，绝不携带 Java 异常文本。
enum JniCallError {
    BridgeUnavailable,
    KeystoreCall,
    Jni,
}

impl From<jni::errors::Error> for JniCallError {
    fn from(_: jni::errors::Error) -> Self {
        Self::Jni
    }
}

#[derive(Clone, Copy)]
enum KeystoreOperation {
    Protect,
    Unprotect,
}

impl KeystoreOperation {
    fn method(self) -> &'static str {
        match self {
            Self::Protect => ENCRYPT_METHOD,
            Self::Unprotect => DECRYPT_METHOD,
        }
    }

    fn failure_code(self) -> &'static str {
        match self {
            Self::Protect => "PLATFORM_ANDROID_KEYSTORE_PROTECT_FAILED",
            Self::Unprotect => "PLATFORM_ANDROID_KEYSTORE_UNPROTECT_FAILED",
        }
    }

    fn failure_message(self) -> &'static str {
        match self {
            Self::Protect => "Android Keystore 保护机密失败（设备密钥库不可用或操作被拒绝）",
            Self::Unprotect => "Android Keystore 解封机密失败（密钥不可用、密文损坏或被篡改）",
        }
    }
}

struct AndroidRuntime {
    vm: JavaVM,
    application_context: *mut c_void,
}

fn keystore_error(code: &'static str, message: &'static str) -> PlatformError {
    PlatformError::new(code, message)
}

fn validate_secret_name(name: &str) -> Result<(), PlatformError> {
    if name.is_empty()
        || name.len() > SECRET_NAME_MAX_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(keystore_error(
            "PLATFORM_ANDROID_SECRET_NAME_INVALID",
            "Android Keystore 机密名称必须为 1–96 位小写字母、数字或下划线",
        ));
    }
    Ok(())
}

/// 取得 tao 写入 ndk-context 的 JavaVM 与应用 Context 全局引用。
///
/// `ndk_context::android_context()` 在尚未初始化时会 panic，因此用 `catch_unwind` 转为固定错误；
/// 该 panic 不包含任何机密信息，正常情况下 tao 在 `onCreate` 中先完成初始化再启动 Rust 入口。
#[allow(unsafe_code)]
fn android_runtime() -> Result<AndroidRuntime, PlatformError> {
    let context = std::panic::catch_unwind(AssertUnwindSafe(ndk_context::android_context))
        .map_err(|_| {
            keystore_error(
                "PLATFORM_ANDROID_CONTEXT_UNAVAILABLE",
                "Android 运行时上下文尚未初始化，无法访问 Android Keystore",
            )
        })?;
    let raw_vm = context.vm();
    let raw_context = context.context();
    if raw_vm.is_null() || raw_context.is_null() {
        return Err(keystore_error(
            "PLATFORM_ANDROID_CONTEXT_UNAVAILABLE",
            "Android 运行时上下文不可用，无法访问 Android Keystore",
        ));
    }
    // SAFETY: raw_vm 来自 tao 在 Activity 创建时写入 ndk-context 的进程级 JavaVM 指针；
    // JavaVM::from_raw 仅检查非空且不接管所有权，JVM 生命周期由 Android 运行时管理。
    let vm = unsafe { JavaVM::from_raw(raw_vm.cast()) }.map_err(|_| {
        keystore_error(
            "PLATFORM_ANDROID_VM_UNAVAILABLE",
            "无法获取 Android JVM 实例，拒绝访问 Android Keystore",
        )
    })?;
    Ok(AndroidRuntime {
        vm,
        application_context: raw_context,
    })
}

/// 将 ndk-context 持有的应用级 Context 全局引用包装为借用的 `JObject`。
///
/// # Safety
///
/// `raw_context` 必须来自 `ndk_context::android_context().context()`：tao 在 `onCreate` 中创建的
/// `Application` Context 全局引用，在 Activity 销毁前保持有效。`JObject` 没有 `Drop`，本包装既不拥有
/// 也不释放该全局引用，因此不会造成引用计数错误或悬空访问。
#[allow(unsafe_code)]
fn application_context_object(raw_context: *mut c_void) -> JObject<'static> {
    // SAFETY: 见函数文档；该指针是有效的 JNI 全局引用，生命周期覆盖本次同步 JNI 调用。
    unsafe { JObject::from_raw(raw_context.cast()) }
}

/// 尽力擦除 Java 侧临时字节数组（入参明文/输出明文），缩短明文在 Java 堆中的驻留时间。
/// 擦除失败不影响主流程结果：局部引用随后由局部帧释放。
fn wipe_java_byte_array(env: &JNIEnv, array: &JByteArray, length: usize) {
    if length == 0 {
        return;
    }
    let zeros = vec![0_i8; length];
    let _ = env.set_byte_array_region(array, 0, &zeros);
}

fn call_keystore(
    operation: KeystoreOperation,
    name: &str,
    input: &[u8],
) -> Result<Vec<u8>, PlatformError> {
    let runtime = android_runtime()?;
    // 每次调用临时附加当前线程；AttachGuard 在函数返回时自动释放，不保留 JNIEnv。
    let mut guard = runtime.vm.attach_current_thread().map_err(|_| {
        keystore_error(
            "PLATFORM_ANDROID_JVM_ATTACH_FAILED",
            "无法将当前线程附加到 Android JVM，拒绝访问 Android Keystore",
        )
    })?;
    let env: &mut JNIEnv = &mut guard;
    let outcome = env.with_local_frame(16, |env| {
        let call = (|| -> Result<Vec<u8>, JniCallError> {
            // WHY: 原生线程的 FindClass 使用 bootstrap 类加载器，找不到应用类；改为经应用 Context 的
            // ClassLoader.loadClass 获取 `online.yusuo.client.YusuoKeystore` 的 Class 对象。
            let app_context = application_context_object(runtime.application_context);
            let class_loader = env
                .call_method(
                    &app_context,
                    "getClassLoader",
                    "()Ljava/lang/ClassLoader;",
                    &[],
                )
                .and_then(|value| value.l())
                .map_err(|_| JniCallError::BridgeUnavailable)?;
            let class_name = env
                .new_string(KEYSTORE_CLASS)
                .map_err(|_| JniCallError::BridgeUnavailable)?;
            let class_object = env
                .call_method(
                    &class_loader,
                    "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;",
                    &[JValue::Object(&class_name)],
                )
                .and_then(|value| value.l())
                .map_err(|_| JniCallError::BridgeUnavailable)?;
            let class = JClass::from(class_object);

            let secret_name: JString = env
                .new_string(name)
                .map_err(|_| JniCallError::KeystoreCall)?;
            let input_array = env
                .byte_array_from_slice(input)
                .map_err(|_| JniCallError::KeystoreCall)?;
            let args = [JValue::Object(&secret_name), JValue::Object(&input_array)];
            let call_result = env
                .call_static_method(&class, operation.method(), KEYSTORE_METHOD_SIGNATURE, &args)
                .and_then(|value| value.l());
            if call_result.is_err() {
                // 先清除挂起异常，之后才可安全调用 SetByteArrayRegion 擦除 Java 侧明文入参。
                let _ = env.exception_clear();
            }
            // SECURITY: 无论 Keystore 调用成功与否都尽力擦除 Java 侧明文入参；仅在本局部帧内引用。
            wipe_java_byte_array(env, &input_array, input.len());
            let output = JByteArray::from(call_result.map_err(|_| JniCallError::KeystoreCall)?);
            let bytes = env
                .convert_byte_array(&output)
                .map_err(|_| JniCallError::KeystoreCall)?;
            if matches!(operation, KeystoreOperation::Unprotect) {
                wipe_java_byte_array(env, &output, bytes.len());
            }
            Ok(bytes)
        })();
        if call.is_err() {
            // 清除挂起的 Java 异常；不查询、不记录异常消息或堆栈，避免任何潜在敏感信息进入日志。
            let _ = env.exception_clear();
        }
        call
    });
    match outcome {
        Ok(bytes) => Ok(bytes),
        Err(JniCallError::BridgeUnavailable) => Err(keystore_error(
            "PLATFORM_ANDROID_KEYSTORE_BRIDGE_UNAVAILABLE",
            "无法加载 Android Keystore 桥接类（运行时上下文不可用或类加载失败）",
        )),
        Err(JniCallError::KeystoreCall | JniCallError::Jni) => Err(keystore_error(
            operation.failure_code(),
            operation.failure_message(),
        )),
    }
}

/// 使用 Android Keystore 中与 `name` 对应的 AES-256-GCM 密钥保护机密。
///
/// 返回 Kotlin 生成的版本化密文块 `[version=1][12B IV][ciphertext+tag]`；上层再附加平台魔数。
pub(crate) fn protect(name: &str, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    validate_secret_name(name)?;
    if plaintext.is_empty() {
        return Err(keystore_error(
            "PLATFORM_SECRET_EMPTY",
            "待保护机密不能为空",
        ));
    }
    if i32::try_from(plaintext.len()).is_err() {
        return Err(keystore_error(
            "PLATFORM_SECRET_TOO_LARGE",
            "待保护机密长度超过 Android Keystore 单次调用上限",
        ));
    }
    let protected = call_keystore(KeystoreOperation::Protect, name, plaintext)?;
    if protected.len() < MIN_KEYSTORE_BLOB_BYTES
        || protected.first() != Some(&KEYSTORE_BLOB_VERSION)
    {
        return Err(keystore_error(
            "PLATFORM_ANDROID_KEYSTORE_OUTPUT_INVALID",
            "Android Keystore 返回了非法密文格式",
        ));
    }
    Ok(protected)
}

/// 使用 Android Keystore 中与 `name` 对应的 AES-256-GCM 密钥解封版本化密文块。
pub(crate) fn unprotect(name: &str, ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    validate_secret_name(name)?;
    if ciphertext.is_empty() {
        return Err(keystore_error(
            "PLATFORM_SECRET_EMPTY",
            "待解封的机密密文不能为空",
        ));
    }
    if i32::try_from(ciphertext.len()).is_err() {
        return Err(keystore_error(
            "PLATFORM_SECRET_TOO_LARGE",
            "待解封的机密密文长度超过 Android Keystore 单次调用上限",
        ));
    }
    let plaintext = call_keystore(KeystoreOperation::Unprotect, name, ciphertext)?;
    if plaintext.is_empty() {
        return Err(keystore_error(
            "PLATFORM_ANDROID_KEYSTORE_OUTPUT_INVALID",
            "Android Keystore 返回了空明文",
        ));
    }
    Ok(plaintext)
}
