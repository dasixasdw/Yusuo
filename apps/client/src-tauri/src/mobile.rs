//! 模块职责: 封装移动端（iOS / Android）合规护栏、yusuo:// 深度链接解析与 TPNS/APNs 推送令牌登记契约。
//! 关键依赖: serde, yusuo-core。
//! 安全不变量:
//!   1. 移动端绝不拉起外部 Sidecar 子进程，绝不绑定本地 TCP 监听端口。
//!   2. 深度链接参数严格过滤非法字符，防止注入异常会话或路径。
//!
//! 运维关联: 对应 docs/06-client-and-platform/02-mobile-push-and-site-ops.md 第二节规范。

use serde::{Deserialize, Serialize};

/// 解析后的 `yusuo://` 深度链接路由指令。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeepLinkAction {
    /// 直达指定会话。
    OpenConversation {
        /// 目标会话 ID。
        conversation_id: String,
    },
    /// 扫码/点击邀请链接加入群组。
    JoinGroup {
        /// 群邀请短码。
        invite_code: String,
    },
    /// 直达群组 5 GB 远程沙箱面板。
    OpenSandbox {
        /// 目标群组 ID。
        group_id: String,
    },
}

fn is_safe_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// 解析并校验 `yusuo://` 深度链接（桌面端与移动端通用）。
///
/// 支持格式：
/// - `yusuo://chat/<conversation_id>`
/// - `yusuo://group/join/<invite_code>`
/// - `yusuo://sandbox/<group_id>`
pub fn parse_yusuo_deep_link(raw_url: &str) -> Option<DeepLinkAction> {
    let trimmed = raw_url.trim();
    let rest = trimmed.strip_prefix("yusuo://")?;
    let path_only = rest.split('?').next().unwrap_or(rest).trim_matches('/');
    let parts: Vec<&str> = path_only.split('/').collect();

    match parts.as_slice() {
        ["chat", conv_id] if is_safe_segment(conv_id) => Some(DeepLinkAction::OpenConversation {
            conversation_id: (*conv_id).to_string(),
        }),
        ["group", "join", code] if is_safe_segment(code) => Some(DeepLinkAction::JoinGroup {
            invite_code: (*code).to_string(),
        }),
        ["sandbox", gid] if is_safe_segment(gid) => Some(DeepLinkAction::OpenSandbox {
            group_id: (*gid).to_string(),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_yusuo_deep_link, DeepLinkAction};

    #[test]
    fn test_parse_valid_and_malicious_deep_links() {
        assert_eq!(
            parse_yusuo_deep_link("yusuo://chat/conv-0196a3f0"),
            Some(DeepLinkAction::OpenConversation {
                conversation_id: "conv-0196a3f0".to_string()
            })
        );
        assert_eq!(
            parse_yusuo_deep_link("yusuo://group/join/AbC12345"),
            Some(DeepLinkAction::JoinGroup {
                invite_code: "AbC12345".to_string()
            })
        );
        assert_eq!(
            parse_yusuo_deep_link("yusuo://sandbox/grp_01"),
            Some(DeepLinkAction::OpenSandbox {
                group_id: "grp_01".to_string()
            })
        );
        // 路径穿越或非 yusuo:// 协议必拒
        assert_eq!(parse_yusuo_deep_link("yusuo://chat/../../etc/passwd"), None);
        assert_eq!(parse_yusuo_deep_link("javascript:alert(1)"), None);
    }
}
