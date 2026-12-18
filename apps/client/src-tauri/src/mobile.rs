//! 模块职责: 封装 Android 移动端合规护栏、yusuo:// 深度链接解析与 TPNS 推送令牌登记契约（iOS 支持计划已取消，历史兼容代码保留）。
//! 关键依赖: serde, yusuo-core。
//! 安全不变量:
//!   1. 移动端绝不拉起外部 Sidecar 子进程，绝不绑定本地 TCP 监听端口。
//!   2. 深度链接参数严格过滤非法字符，防止注入异常会话或路径。
//!
//! 运维关联: 对应 docs/06-client-and-platform/02-mobile-push-and-site-ops.md 第二节规范。

use serde::{Deserialize, Serialize};
use serde_json::Value;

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

/// 移动端离线推送的「唤醒指令」载荷（TPNS / APNs 通知栏载荷）。
///
/// # SECURITY: 推送载荷绝不携带聊天明文正文或发送者敏感信息，仅携带路由所需会话标识；
/// 用户点击通知后由前台调用 `GET /v1/sync/delta` 增量拉取真实消息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PushWakePayload {
    /// 有新消息（仅提示，不含正文）。
    NewMessage {
        /// 目标会话 ID。
        conversation_id: String,
    },
    /// 有人 @ 了我。
    Mention {
        /// 目标会话 ID。
        conversation_id: String,
    },
    /// 消息在 60 秒内被撤回后的静默撤销指令。
    Recall {
        /// 目标会话 ID。
        conversation_id: String,
        /// 被撤回的消息 ID。
        message_id: String,
    },
}

impl PushWakePayload {
    /// 返回该唤醒指令对应的会话 ID。
    pub fn conversation_id(&self) -> &str {
        match self {
            Self::NewMessage { conversation_id }
            | Self::Mention { conversation_id }
            | Self::Recall {
                conversation_id, ..
            } => conversation_id,
        }
    }

    /// 返回点击通知后应跳转的 `yusuo://chat/<conversation_id>` 深度链接。
    pub fn deep_link(&self) -> String {
        format!("yusuo://chat/{}", self.conversation_id())
    }

    /// 返回通知栏展示文案（固定安全文案，不拼接任何聊天内容）。
    pub fn notification_text(&self) -> &'static str {
        match self {
            Self::NewMessage { .. } => "您有新消息",
            Self::Mention { .. } => "有人 @ 了您",
            Self::Recall { .. } => "一条消息已撤回",
        }
    }
}

/// 推送载荷中绝对禁止出现的明文正文字段（用于内容安全回归校验）。
const FORBIDDEN_PUSH_FIELDS: &[&str] = &[
    "content",
    "text",
    "body_text",
    "message_text",
    "plain_text",
    "message_content",
];

/// 解析并强校验移动端推送唤醒载荷，拒绝任何携带聊天正文字段的负载。
///
/// # SECURITY: 任何包含 `content` / `text` / `message_text` 等字段的推送一律拒绝，
/// 避免厂商通道或通知栏泄露聊天明文。
pub fn parse_push_wake_payload(raw_json: &str) -> Result<PushWakePayload, String> {
    let value: Value =
        serde_json::from_str(raw_json).map_err(|_| "推送载荷不是合法 JSON".to_string())?;
    let Some(obj) = value.as_object() else {
        return Err("推送载荷必须是 JSON 对象".to_string());
    };
    for field in FORBIDDEN_PUSH_FIELDS {
        if obj.contains_key(*field) {
            return Err(format!("安全拒绝：推送载荷不得包含明文字段 {field}"));
        }
    }
    let payload: PushWakePayload =
        serde_json::from_value(value).map_err(|_| "推送载荷类型或字段不合法".to_string())?;
    if !is_safe_segment(payload.conversation_id()) {
        return Err("推送载荷中的会话 ID 不合法".to_string());
    }
    if let PushWakePayload::Recall { message_id, .. } = &payload {
        if !is_safe_segment(message_id) {
            return Err("推送载荷中的消息 ID 不合法".to_string());
        }
    }
    Ok(payload)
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
    use super::{parse_push_wake_payload, parse_yusuo_deep_link, DeepLinkAction};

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

    #[test]
    fn test_push_wake_payload_never_carries_plaintext_message_content(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let new_message =
            parse_push_wake_payload(r#"{"kind":"new_message","conversation_id":"conv-0196a3f0"}"#);
        let payload = new_message.map_err(std::io::Error::other)?;
        assert_eq!(payload.conversation_id(), "conv-0196a3f0");
        assert_eq!(payload.deep_link(), "yusuo://chat/conv-0196a3f0");
        assert_eq!(payload.notification_text(), "您有新消息");

        let mention = parse_push_wake_payload(r#"{"kind":"mention","conversation_id":"grp_01"}"#)
            .map_err(std::io::Error::other)?;
        assert_eq!(mention.notification_text(), "有人 @ 了您");
        let recall = parse_push_wake_payload(
            r#"{"kind":"recall","conversation_id":"grp_01","message_id":"msg-01"}"#,
        )
        .map_err(std::io::Error::other)?;
        assert_eq!(recall.notification_text(), "一条消息已撤回");

        // 推送中携带聊天正文字段必须被安全拒绝。
        assert!(parse_push_wake_payload(
            r#"{"kind":"new_message","conversation_id":"conv-1","content":"私密聊天内容"}"#
        )
        .is_err());
        assert!(parse_push_wake_payload(
            r#"{"kind":"mention","conversation_id":"conv-1","text":"明文"}"#
        )
        .is_err());
        // 非法路由与会话 ID 穿越同样拒绝。
        assert!(parse_push_wake_payload(
            r#"{"kind":"new_message","conversation_id":"../../etc/passwd"}"#
        )
        .is_err());
        assert!(
            parse_push_wake_payload(r#"{"kind":"unknown","conversation_id":"conv-1"}"#).is_err()
        );
        Ok(())
    }
}
