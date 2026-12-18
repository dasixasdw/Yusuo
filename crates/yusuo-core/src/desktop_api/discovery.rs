//! 模块职责: 原子写入与读取仅当前用户可读的桌面运行时发现文件 server.json。
//! 关键依赖: dirs, serde_json, std::fs。
//! 安全不变量: Unix 下强制 0600 权限；Windows 置于当前用户 %APPDATA%\Yusuo\runtime 专属目录，
//!           严禁写入系统公共临时目录或共享路径。
//! 运维关联: 供 yusuo CLI、PowerShell 7 脚本与外部 AI Agent 自动发现本地端口与认证令牌。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::desktop_api::capability::CapabilityIssuerPublic;
use crate::error::{CoreError, CoreResult};

/// 桌面本地服务发现文件契约（对应 06-01 第四.2 节）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerDiscoveryInfo {
    /// 宿主 Core 进程 PID。
    pub pid: u32,
    /// 监听地址（恒为 127.0.0.1）。
    pub host: String,
    /// 操作系统分配的本地随机端口。
    pub port: u16,
    /// 本次启动随机生成的 256-bit X-Yusuo-Token。
    pub token: String,
    /// 内置 MCP Streamable HTTP 端点地址。
    pub mcp_endpoint: String,
    /// 当前进程临时能力签发公钥（旧版 server.json 可缺省；绝不含私钥）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_issuer: Option<CapabilityIssuerPublic>,
}

impl ServerDiscoveryInfo {
    /// 返回基础 HTTP 地址（如 `http://127.0.0.1:54321`）。
    pub fn base_url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }
}

/// 计算当前平台标准 `server.json` 落盘路径。
///
/// - Windows: `%APPDATA%\Yusuo\runtime\server.json`
/// - macOS: `~/Library/Application Support/Yusuo/runtime/server.json`
/// - Linux: `~/.config/yusuo/runtime/server.json`
pub fn default_discovery_path() -> CoreResult<PathBuf> {
    let base = dirs::config_dir()
        .ok_or_else(|| CoreError::Validation("无法解析当前用户配置目录".to_string()))?;
    Ok(base.join("Yusuo").join("runtime").join("server.json"))
}

/// 原子写入 `server.json` 并在 Unix 下收紧权限至 0600。
pub fn write_discovery_file(path: &Path, info: &ServerDiscoveryInfo) -> CoreResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let payload = serde_json::to_string_pretty(info)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, payload)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }

    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// 读取并解析本地 `server.json`。
pub fn read_discovery_file(path: &Path) -> CoreResult<ServerDiscoveryInfo> {
    let raw = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

/// 进程退出时清理 `server.json`（仅当文件中的 PID 与当前进程一致时才删除，防止误删新实例）。
pub fn remove_discovery_file_if_owned(path: &Path, expected_pid: u32) {
    if let Ok(info) = read_discovery_file(path) {
        if info.pid == expected_pid {
            let _ = std::fs::remove_file(path);
        }
    }
}
