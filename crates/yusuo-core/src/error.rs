//! 模块职责: 定义跨四端共享 Rust 核心的统一错误类型与机器可读错误码。
//! 关键依赖: thiserror。
//! 安全不变量: 对外暴露的错误消息严禁包含本地私钥、会话令牌或 SQL 内部细节。
//! 运维关联: 错误码与云端 01-engineering-standards.md 全局错误码规范保持一致。

use thiserror::Error;

/// 共享 Rust Core 统一业务与基础设施错误枚举。
#[derive(Debug, Error)]
pub enum CoreError {
    /// 本地 SQLite 数据库读写失败。
    #[error("本地数据库操作失败: {0}")]
    Storage(#[from] rusqlite::Error),

    /// JSON 序列化或反序列化失败。
    #[error("数据编解码失败: {0}")]
    Serde(#[from] serde_json::Error),

    /// 本地磁盘 IO 操作失败。
    #[error("本地文件操作失败: {0}")]
    Io(#[from] std::io::Error),

    /// HTTP 网络请求失败。
    #[error("网络请求失败: {0}")]
    Network(#[from] reqwest::Error),

    /// 参数校验失败。
    #[error("{0}")]
    Validation(String),

    /// 资源不存在。
    #[error("{0}")]
    NotFound(String),

    /// 认证缺失或令牌无效。
    #[error("{0}")]
    Unauthorized(String),

    /// 权限或安全策略拒绝（如非法 Origin、超 60 秒撤回、缺少 Scope）。
    #[error("{0}")]
    Forbidden(String),

    /// 状态冲突（如重放或重复操作）。
    #[error("{0}")]
    Conflict(String),

    /// 云端 API 返回业务错误。
    #[error("云端接口错误 ({code}): {message}")]
    CloudApi {
        /// 云端 HTTP 状态码。
        status: u16,
        /// 云端标准错误码。
        code: String,
        /// 云端错误说明。
        message: String,
    },
}

impl CoreError {
    /// 将核心错误映射为与云端一致的全局大写错误码。
    pub fn error_code(&self) -> &str {
        match self {
            Self::Validation(_) => "COMMON_VALIDATION_ERROR",
            Self::NotFound(_) => "COMMON_NOT_FOUND",
            Self::Unauthorized(_) => "AUTH_UNAUTHORIZED",
            Self::Forbidden(_) => "AUTH_FORBIDDEN",
            Self::Conflict(_) => "COMMON_CONFLICT",
            Self::CloudApi { code, .. } => code.as_str(),
            Self::Network(_) => "COMMON_SERVICE_UNAVAILABLE",
            Self::Storage(_) | Self::Serde(_) | Self::Io(_) => "COMMON_INTERNAL_ERROR",
        }
    }

    /// 将核心错误映射为语义化 HTTP 状态码（供桌面本地 API 复用）。
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::Validation(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::CloudApi { status, .. } => *status,
            Self::Network(_) => 503,
            Self::Storage(_) | Self::Serde(_) | Self::Io(_) => 500,
        }
    }
}

/// Core 统一结果别名。
pub type CoreResult<T> = Result<T, CoreError>;
