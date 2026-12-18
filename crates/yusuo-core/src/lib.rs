//! 模块职责: 语梭 Yusuo 跨桌面与移动端共享 Rust 核心库统一导出入口。
//! 关键依赖: rusqlite (WAL + FTS5), reqwest (rustls), tokio, 可选 desktop-api (axum)。
//! 安全不变量: 移动端默认不启用 desktop-api 特征，编译产物零本地监听端口与零子进程。
//! 运维关联: 对应线性开发手册 Stage 6 Exit Gate（10 万条本地 FTS5 检索 < 50ms、本地 API 防 CSRF/Origin 403）。

pub mod core;
pub mod crypto;
#[cfg(feature = "desktop-api")]
pub mod desktop_api;
pub mod e2ee;
pub mod error;
pub mod models;
pub mod p2p;
pub mod proof;
pub mod secure_store;
pub mod storage;
pub mod sync;
pub mod vault;
pub mod vault_flow;
pub mod vault_trust;

pub use crate::core::{CoreConfig, YusuoCore};
pub use crate::crypto::{
    HybridPublicKey, HybridSignature, HybridSigningKey, ED25519_PUBLIC_KEY_BYTES,
    ED25519_SIGNATURE_BYTES, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES,
};
pub use crate::error::{CoreError, CoreResult};
pub use crate::models::{
    ClientPreferences, ConversationDraft, CoreEvent, ForwardBundle, ForwardRecord, LocalAuditEntry,
    LocalConversation, LocalFavorite, LocalMessage, LocalReaction, LocalSendStatus, LocalSticker,
    LruCacheStats, PlatformKind, QuantumFingerprintView, SearchHit, SearchQuery,
    SecurityPanelStatus, SystemStatus, TlsBenchmarkChannelResult, TlsHandshakeBenchmarkResult,
    TlsProbeResult, TlsProfile, TlsSwitchResult, UserProfile, DESKTOP_LRU_CAP_BYTES,
    MAX_STICKER_BYTES, MOBILE_LRU_CAP_BYTES,
};

#[cfg(test)]
mod tests {
    #[cfg(feature = "desktop-api")]
    use std::sync::Arc;
    use std::time::Instant;

    use chrono::Utc;
    use tempfile::tempdir;

    use crate::secure_store::SecureSecretStore;
    use crate::{
        CoreConfig, LocalConversation, LocalMessage, PlatformKind, SearchQuery, TlsProfile,
        YusuoCore,
    };

    #[test]
    fn test_offline_fts5_100k_messages_chinese_and_code_search_under_50ms(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let core = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;

        let now = Utc::now().timestamp_millis();
        let mut batch = Vec::with_capacity(100_000);
        for i in 0..100_000_i64 {
            let content = if i == 54_321 {
                "昨晚更新了部署脚本与 X25519MLKEM768 网关配置，请运维核对".to_string()
            } else if i == 88_888 {
                "使用 cargo clippy --all-targets 检查本地核心代码".to_string()
            } else {
                format!("日常群聊记录编号 {i} 用于压力验证本地索引吞吐表现")
            };
            batch.push(LocalMessage {
                id: format!("msg_{i:06}"),
                conversation_id: "conv_bench".to_string(),
                seq: Some(i + 1),
                client_msg_id: format!("cmsg_{i:06}"),
                sender_id: "user_bench".to_string(),
                sender_name: "Bench".to_string(),
                msg_type: "text".to_string(),
                delivery_origin: "server".to_string(),
                hlc_ts: format!("{now}:{i}"),
                local_status: "sent".to_string(),
                content_plain: Some(content),
                mentions_json: None,
                reactions_json: None,
                recalled_at_ms: None,
                created_at_ms: now + i,
                attachment_json: None,
                reply_to_msg_id: None,
            });
        }

        let inserted = core.store().upsert_messages_batch(&batch)?;
        assert_eq!(inserted, 100_000);

        // 1) 中文词组检索（10 万条记录中 < 50ms 精准命中）
        let t0 = Instant::now();
        let cn_hits = core.search_messages(&SearchQuery {
            q: "部署脚本".to_string(),
            ..SearchQuery::default()
        })?;
        let elapsed_cn = t0.elapsed();
        assert_eq!(cn_hits.len(), 1);
        assert_eq!(cn_hits[0].message.id, "msg_054321");
        assert!(
            elapsed_cn.as_millis() < 50,
            "10 万条中文 FTS5 搜索耗时超标: {}ms",
            elapsed_cn.as_millis()
        );

        // 2) 英文/代码标识符检索
        let t1 = Instant::now();
        let code_hits = core.search_messages(&SearchQuery {
            q: "X25519MLKEM768".to_string(),
            ..SearchQuery::default()
        })?;
        let elapsed_code = t1.elapsed();
        assert_eq!(code_hits.len(), 1);
        assert!(elapsed_code.as_millis() < 50);

        // 3) 撤回后自动从 FTS5 索引抹除，绝不残留明文可搜索
        assert!(core
            .store()
            .apply_message_recall("msg_054321", now + 200_000)?);
        let after_recall = core.search_messages(&SearchQuery {
            q: "部署脚本".to_string(),
            ..SearchQuery::default()
        })?;
        assert!(after_recall.is_empty());

        Ok(())
    }

    #[test]
    fn test_media_lru_cache_evicts_oldest_and_tls_switch_preserves_sqlite(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let mut cfg = CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Mobile,
        );
        // 设定 1 MiB 缓存上限测试精确 LRU 淘汰
        cfg.lru_cap_bytes = Some(1024 * 1024);
        let core = YusuoCore::init(cfg)?;

        let p1 = core
            .media_cache()
            .put_bytes("blob_1", &vec![1u8; 600 * 1024])?;
        assert!(p1.is_file());
        std::thread::sleep(std::time::Duration::from_millis(5));
        let p2 = core
            .media_cache()
            .put_bytes("blob_2", &vec![2u8; 600 * 1024])?;
        assert!(p2.is_file());
        // blob_1 超出 1 MiB 上限被自动淘汰
        assert!(!p1.exists());
        assert!(core.media_cache().get_path("blob_1")?.is_none());
        assert!(core.media_cache().get_path("blob_2")?.is_some());

        // 切换抗量子 TLS 传输栈：清除活动会话但 100% 保留 SQLite 数据
        core.store().upsert_conversation(&LocalConversation {
            id: "conv_keep".to_string(),
            conv_type: "self".to_string(),
            title: "文件传输助手".to_string(),
            is_pinned: true,
            muted_until_ms: None,
            marked_unread: false,
            unread_count: 0,
            has_mention: false,
            last_seq: 1,
            last_read_seq: 1,
            last_message_preview: Some("重要备忘".to_string()),
            last_message_at_ms: Some(1_700_000_000_000),
            e2ee_enabled: false,
        })?;
        core.set_active_session(
            "TEST_ONLY_SESSION".to_string(),
            "u1".to_string(),
            "alice".to_string(),
            "user".to_string(),
        );
        let sw = core.switch_tls_profile(TlsProfile::ExperimentalPolarLac)?;
        assert!(sw.relogin_required);
        assert!(sw.local_data_preserved);
        assert!(!core.system_status()?.logged_in);
        assert_eq!(
            core.system_status()?.tls_profile,
            TlsProfile::ExperimentalPolarLac
        );
        assert_eq!(core.list_conversations()?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_mark_read_clears_badge_and_attachment_roundtrip_with_recall_wipe(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let core = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;

        core.store().upsert_conversation(&LocalConversation {
            id: "conv_att".to_string(),
            conv_type: "group".to_string(),
            title: "媒体预览测试群".to_string(),
            is_pinned: false,
            muted_until_ms: None,
            marked_unread: true,
            unread_count: 3,
            has_mention: true,
            last_seq: 5,
            last_read_seq: 2,
            last_message_preview: Some("@你 查看截图".to_string()),
            last_message_at_ms: Some(1_700_000_000_000),
            e2ee_enabled: false,
        })?;

        // 1) 标记已读后立即消除未读数、@提及与手动未读标记
        let read_seq = core.mark_conversation_read("conv_att")?;
        assert_eq!(read_seq, Some(5));
        let conv = core
            .list_conversations()?
            .into_iter()
            .find(|c| c.id == "conv_att")
            .ok_or("missing conv_att")?;
        assert_eq!(conv.unread_count, 0);
        assert!(!conv.has_mention);
        assert!(!conv.marked_unread);
        assert_eq!(conv.last_read_seq, 5);

        // 2) 发送图片与视频附件：落盘本地 LRU 缓存并支持读回在线预览字节
        let png_bytes = b"\x89PNG\r\n\x1a\nFAKE_PNG_DATA";
        let img_msg =
            core.send_attachment_message("conv_att", "demo.png", "image/png", png_bytes)?;
        assert_eq!(img_msg.msg_type, "image");
        let att_json = img_msg
            .attachment_json
            .as_deref()
            .ok_or("missing attachment_json")?;
        let att_val: serde_json::Value = serde_json::from_str(att_json)?;
        assert_eq!(att_val["kind"], "image");
        let oid = att_val["object_id"].as_str().ok_or("missing object_id")?;
        assert_eq!(
            core.read_cached_media(oid)?.as_deref(),
            Some(png_bytes.as_slice())
        );

        // 3) 撤回附件消息时同步抹除本地磁盘媒体缓存与 attachment_json
        assert!(core.recall_message(&img_msg.id).await?);
        assert!(core.read_cached_media(oid)?.is_none());
        let after = core
            .store()
            .get_message_by_id(&img_msg.id)?
            .ok_or("missing msg")?;
        assert!(after.attachment_json.is_none());
        assert!(after.content_plain.is_none());
        Ok(())
    }

    #[cfg(feature = "desktop-api")]
    #[tokio::test]
    async fn test_desktop_local_api_security_origin_host_token_discovery_and_mcp(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        use crate::desktop_api::discovery::read_discovery_file;
        use crate::desktop_api::server::{build_local_api_router, start_local_api_server};

        let dir = tempdir()?;
        let core = Arc::new(YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?);
        core.store().upsert_conversation(&LocalConversation {
            id: "conv_mcp".to_string(),
            conv_type: "self".to_string(),
            title: "文件传输助手".to_string(),
            is_pinned: true,
            muted_until_ms: None,
            marked_unread: false,
            unread_count: 0,
            has_mention: false,
            last_seq: 0,
            last_read_seq: 0,
            last_message_preview: None,
            last_message_at_ms: None,
            e2ee_enabled: false,
        })?;

        // 1) 中间件安全验证：伪造浏览器 Origin 必返 403，非法 Host 必返 403，错 Token 必返 401
        let router = build_local_api_router(core.clone(), "TEST_ONLY_LOCAL_TOK", 0)?;

        let evil_origin_req = Request::builder()
            .uri("/v1/system/status")
            .header("host", "127.0.0.1")
            .header("origin", "https://evil-site.example")
            .header("x-yusuo-token", "TEST_ONLY_LOCAL_TOK")
            .body(Body::empty())?;
        let resp_origin = router.clone().oneshot(evil_origin_req).await?;
        assert_eq!(resp_origin.status(), StatusCode::FORBIDDEN);

        let evil_host_req = Request::builder()
            .uri("/v1/system/status")
            .header("host", "rebind.attacker.example")
            .header("x-yusuo-token", "TEST_ONLY_LOCAL_TOK")
            .body(Body::empty())?;
        let resp_host = router.clone().oneshot(evil_host_req).await?;
        assert_eq!(resp_host.status(), StatusCode::FORBIDDEN);

        let bad_tok_req = Request::builder()
            .uri("/v1/system/status")
            .header("host", "127.0.0.1")
            .header("x-yusuo-token", "WRONG_TOKEN")
            .body(Body::empty())?;
        let resp_tok = router.oneshot(bad_tok_req).await?;
        assert_eq!(resp_tok.status(), StatusCode::UNAUTHORIZED);

        // 2) 真实 127.0.0.1 随机端口监听 + server.json 写入 + REST & MCP 联调
        let disc_path = dir.path().join("runtime").join("server.json");
        let server = start_local_api_server(core.clone(), Some(disc_path.clone())).await?;
        let read_back = read_discovery_file(&disc_path)?;
        assert_eq!(read_back.host, "127.0.0.1");
        assert!(read_back.port > 0);

        let http = reqwest::Client::builder().no_proxy().build()?;
        let status_resp = http
            .get(format!("{}/v1/system/status", read_back.base_url()))
            .header("X-Yusuo-Token", &read_back.token)
            .send()
            .await?;
        assert_eq!(status_resp.status().as_u16(), 200);
        let status_json: serde_json::Value = status_resp.json().await?;
        assert_eq!(status_json["platform"], "desktop");

        // 通过内置 MCP Server 发消息并调用本地 FTS5 检索
        let mcp_send = http
            .post(&read_back.mcp_endpoint)
            .header("X-Yusuo-Token", &read_back.token)
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "yusuo_send_message",
                    "arguments": {
                        "conversation_id": "conv_mcp",
                        "content": "Antigravity 通过 MCP 写入测试部署脚本"
                    }
                }
            }))
            .send()
            .await?;
        assert_eq!(mcp_send.status().as_u16(), 200);

        let mcp_search = http
            .post(&read_back.mcp_endpoint)
            .header("X-Yusuo-Token", &read_back.token)
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "yusuo_search_messages",
                    "arguments": { "q": "部署脚本" }
                }
            }))
            .send()
            .await?;
        assert_eq!(mcp_search.status().as_u16(), 200);
        let search_body: serde_json::Value = mcp_search.json().await?;
        let hits = search_body["result"]["structuredContent"]["items"]
            .as_array()
            .ok_or("missing items array")?;
        assert_eq!(hits.len(), 1);

        server.shutdown();
        assert!(!disc_path.exists());
        Ok(())
    }

    #[tokio::test]
    async fn test_message_mentions_reply_and_reaction_roundtrip(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let core = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        core.store().upsert_conversation(&LocalConversation {
            id: "conv_meta".to_string(),
            conv_type: "group".to_string(),
            title: "元数据测试群".to_string(),
            is_pinned: false,
            muted_until_ms: None,
            marked_unread: false,
            unread_count: 0,
            has_mention: false,
            last_seq: 0,
            last_read_seq: 0,
            last_message_preview: None,
            last_message_at_ms: None,
            e2ee_enabled: false,
        })?;
        let original = core
            .send_text_message("conv_meta", "原始消息", None)
            .await?;
        let mentions = r#"{"user_ids":["peer-1"],"mention_all":false,"labels":["安全审计"]}"#;
        let reply = core
            .send_text_message_with_metadata(
                "conv_meta",
                "@安全审计 请查看",
                None,
                Some(mentions.to_string()),
                Some(original.id.clone()),
            )
            .await?;
        assert_eq!(reply.reply_to_msg_id.as_deref(), Some(original.id.as_str()));
        let parsed: serde_json::Value =
            serde_json::from_str(reply.mentions_json.as_deref().ok_or("missing mentions")?)?;
        assert_eq!(parsed["mention_all"], false);
        assert_eq!(parsed["labels"][0], "安全审计");
        let reloaded = core
            .list_messages("conv_meta", 100)?
            .into_iter()
            .find(|message| message.id == reply.id)
            .ok_or("missing reply message")?;
        assert_eq!(
            reloaded.reply_to_msg_id.as_deref(),
            Some(original.id.as_str())
        );

        let added = core.toggle_message_reaction(&original.id, "👍")?;
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].count, 1);
        assert!(added[0].reacted_by_me);
        let stored = core
            .list_messages("conv_meta", 100)?
            .into_iter()
            .find(|message| message.id == original.id)
            .ok_or("missing original message")?;
        let reactions: serde_json::Value = serde_json::from_str(
            stored
                .reactions_json
                .as_deref()
                .ok_or("missing reactions")?,
        )?;
        assert_eq!(reactions[0]["emoji"], "👍");
        assert_eq!(reactions[0]["reacted_by_me"], true);
        assert!(core.toggle_message_reaction(&original.id, "👍")?.is_empty());
        assert!(core.toggle_message_reaction("missing", "👍").is_err());
        assert!(core
            .send_text_message_with_metadata(
                "conv_meta",
                "回复不存在的消息",
                None,
                None,
                Some("missing".to_string()),
            )
            .await
            .is_err());

        assert!(core.recall_message(&original.id).await?);
        assert!(core
            .send_text_message_with_metadata(
                "conv_meta",
                "不能引用已撤回消息",
                None,
                None,
                Some(original.id.clone()),
            )
            .await
            .is_err());
        assert!(core.toggle_message_reaction(&original.id, "👍").is_err());
        Ok(())
    }

    #[test]
    fn test_sticker_save_dedupe_gif_send_and_remove() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let core = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        core.store().upsert_conversation(&LocalConversation {
            id: "conv_sticker".to_string(),
            conv_type: "group".to_string(),
            title: "表情包测试群".to_string(),
            is_pinned: false,
            muted_until_ms: None,
            marked_unread: false,
            unread_count: 0,
            has_mention: false,
            last_seq: 0,
            last_read_seq: 0,
            last_message_preview: None,
            last_message_at_ms: None,
            e2ee_enabled: false,
        })?;

        // 1) 普通图片保存为表情包，重复添加相同字节返回同一 ID。
        let png_bytes = b"\x89PNG\r\n\x1a\nFAKE_STICKER_PNG";
        let image =
            core.send_attachment_message("conv_sticker", "来源.png", "image/png", png_bytes)?;
        let image_meta: serde_json::Value = serde_json::from_str(
            image
                .attachment_json
                .as_deref()
                .ok_or("missing image meta")?,
        )?;
        let image_oid = image_meta["object_id"]
            .as_str()
            .ok_or("missing image oid")?;
        let saved = core.add_sticker_from_media(image_oid, "来源.png")?;
        assert_eq!(saved.mime_type, "image/png");
        assert_eq!(saved.size_bytes, png_bytes.len() as i64);
        assert_eq!(
            core.read_sticker_bytes(&saved.id)?.as_deref(),
            Some(png_bytes.as_slice())
        );
        assert_eq!(core.list_stickers()?.len(), 1);
        let duplicate = core.add_sticker_from_media(image_oid, "别名.png")?;
        assert_eq!(duplicate.id, saved.id);
        assert_eq!(core.list_stickers()?.len(), 1);

        // 2) MIME 为空时按 .gif 扩展名回退识别，动图作为 image 附件显示并可作为表情包保存。
        let gif_bytes = b"GIF89aFAKE_ANIMATED_GIF";
        let gif_message =
            core.send_attachment_message("conv_sticker", "动图.gif", "", gif_bytes)?;
        assert_eq!(gif_message.msg_type, "image");
        let gif_meta: serde_json::Value = serde_json::from_str(
            gif_message
                .attachment_json
                .as_deref()
                .ok_or("missing gif meta")?,
        )?;
        assert_eq!(gif_meta["mime_type"], "image/gif");
        let gif_oid = gif_meta["object_id"].as_str().ok_or("missing gif oid")?;
        let gif_sticker = core.add_sticker_from_media(gif_oid, "动图.gif")?;
        assert_eq!(gif_sticker.mime_type, "image/gif");
        assert_eq!(core.list_stickers()?.len(), 2);

        // 3) 发送表情包消息，支持引用并刷新最近使用排序。
        let sent =
            core.send_sticker_message("conv_sticker", &gif_sticker.id, Some(image.id.clone()))?;
        assert_eq!(sent.msg_type, "sticker");
        assert_eq!(sent.content_plain.as_deref(), Some("[表情包]"));
        assert_eq!(sent.reply_to_msg_id.as_deref(), Some(image.id.as_str()));
        let sent_meta: serde_json::Value = serde_json::from_str(
            sent.attachment_json
                .as_deref()
                .ok_or("missing sent sticker meta")?,
        )?;
        assert_eq!(sent_meta["kind"], "sticker");
        assert_eq!(sent_meta["sticker_id"], gif_sticker.id);
        assert_eq!(sent_meta["mime_type"], "image/gif");
        let listed = core.list_stickers()?;
        assert_eq!(listed[0].id, gif_sticker.id);
        assert!(listed[0].last_used_at_ms.is_some());

        // 4) 从面板移除后不可再发送，但字节与历史消息仍保留；重新添加复用原 ID。
        assert!(core.remove_sticker(&gif_sticker.id)?);
        assert_eq!(core.list_stickers()?.len(), 1);
        assert_eq!(
            core.read_sticker_bytes(&gif_sticker.id)?.as_deref(),
            Some(gif_bytes.as_slice())
        );
        assert!(core
            .send_sticker_message("conv_sticker", &gif_sticker.id, None)
            .is_err());
        let readded = core.add_sticker_from_media(gif_oid, "动图.gif")?;
        assert_eq!(readded.id, gif_sticker.id);
        assert_eq!(core.list_stickers()?.len(), 2);

        // 5) 非图片字节不能伪装成表情包。
        let bad =
            core.send_attachment_message("conv_sticker", "伪造.gif", "image/gif", b"not an image")?;
        let bad_meta: serde_json::Value =
            serde_json::from_str(bad.attachment_json.as_deref().ok_or("missing bad meta")?)?;
        let bad_oid = bad_meta["object_id"].as_str().ok_or("missing bad oid")?;
        assert!(core.add_sticker_from_media(bad_oid, "伪造.gif").is_err());
        Ok(())
    }

    fn seed_conversation(core: &YusuoCore, id: &str, title: &str, conv_type: &str) {
        let result = core.store().upsert_conversation(&LocalConversation {
            id: id.to_string(),
            conv_type: conv_type.to_string(),
            title: title.to_string(),
            is_pinned: false,
            muted_until_ms: None,
            marked_unread: false,
            unread_count: 0,
            has_mention: false,
            last_seq: 0,
            last_read_seq: 0,
            last_message_preview: None,
            last_message_at_ms: None,
            e2ee_enabled: false,
        });
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_multi_select_favorite_forward_bundle_and_delete_for_me(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let core = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        seed_conversation(&core, "conv_src", "架构讨论群", "group");
        seed_conversation(&core, "conv_t1", "文件传输助手", "self");
        seed_conversation(&core, "conv_t2", "运维值守节点", "direct");

        let m1 = core
            .send_text_message("conv_src", "第一条 需要收藏的部署脚本", None)
            .await?;
        let m2 = core
            .send_text_message("conv_src", "第二条 将被合并转发的内容", None)
            .await?;
        let m3 = core
            .send_text_message("conv_src", "第三条 仅本机删除的消息", None)
            .await?;
        let image = core.send_attachment_message(
            "conv_src",
            "配图.png",
            "image/png",
            b"\x89PNG\r\n\x1a\nFAKE_FORWARD_IMAGE",
        )?;

        // 1) 收藏快照：重复收藏幂等，保留正文与附件元数据快照。
        let favorite = core.add_favorite(&m1.id)?;
        assert_eq!(
            favorite.content_snapshot.as_deref(),
            Some("第一条 需要收藏的部署脚本")
        );
        assert_eq!(favorite.source_conversation_id, "conv_src");
        let duplicate = core.add_favorite(&m1.id)?;
        assert_eq!(duplicate.id, favorite.id);
        let image_favorite = core.add_favorite(&image.id)?;
        assert!(image_favorite.attachment_json.is_some());
        assert_eq!(core.list_favorites()?.len(), 2);

        // 2) 合并转发：按时间轴顺序生成 forward_bundle，逐个目标会话落库并刷新摘要。
        let targets = vec!["conv_t1".to_string(), "conv_t2".to_string()];
        let forwarded = core.forward_messages(
            "conv_src",
            &[m2.id.clone(), m1.id.clone(), image.id.clone()],
            &targets,
        )?;
        assert_eq!(forwarded.len(), 2);
        let first = &forwarded[0];
        assert_eq!(first.conversation_id, "conv_t1");
        assert_eq!(first.msg_type, "forward_bundle");
        let bundle: crate::ForwardBundle =
            serde_json::from_str(first.content_plain.as_deref().ok_or("missing bundle")?)?;
        assert_eq!(bundle.title, "架构讨论群的聊天记录");
        assert_eq!(bundle.records.len(), 3);
        assert_eq!(bundle.records[0].content, "第一条 需要收藏的部署脚本");
        assert_eq!(bundle.records[1].content, "第二条 将被合并转发的内容");
        assert_eq!(bundle.records[2].content, "[图片] 配图.png");
        let target_messages = core.list_messages("conv_t2", 50)?;
        assert_eq!(target_messages.len(), 1);
        assert_eq!(target_messages[0].msg_type, "forward_bundle");
        let target_conv = core
            .list_conversations()?
            .into_iter()
            .find(|conv| conv.id == "conv_t2")
            .ok_or("target conversation missing")?;
        assert_eq!(
            target_conv.last_message_preview.as_deref(),
            Some("[聊天记录] 架构讨论群")
        );
        assert_eq!(target_conv.last_seq, 1);

        // 3) 单方删除：同步抹除 FTS5 原文并重算会话预览，会话与收藏快照保留。
        let deleted =
            core.delete_messages_for_me("conv_src", vec![m1.id.clone(), m2.id.clone()])?;
        assert_eq!(deleted, 2);
        assert!(core
            .search_messages(&SearchQuery {
                q: "部署脚本".to_string(),
                conversation_id: Some("conv_src".to_string()),
                ..SearchQuery::default()
            })?
            .is_empty());
        assert_eq!(
            core.search_messages(&SearchQuery {
                q: "仅本机删除".to_string(),
                ..SearchQuery::default()
            })?
            .len(),
            1
        );
        let remaining = core.list_messages("conv_src", 50)?;
        assert!(remaining
            .iter()
            .all(|message| message.id != m1.id && message.id != m2.id));
        let source_conv = core
            .list_conversations()?
            .into_iter()
            .find(|conv| conv.id == "conv_src")
            .ok_or("source conversation missing")?;
        assert_eq!(source_conv.last_seq, 4);
        assert!(source_conv
            .last_message_preview
            .as_deref()
            .unwrap_or("")
            .starts_with("[图片] 配图.png"));
        let favorites = core.list_favorites()?;
        assert_eq!(favorites.len(), 2);
        assert!(favorites.iter().any(|fav| fav.source_message_id == m1.id
            && fav.content_snapshot.as_deref() == Some("第一条 需要收藏的部署脚本")));
        assert!(core.remove_favorite(&favorite.id)?);
        assert!(!core.remove_favorite(&favorite.id)?);
        assert_eq!(core.list_favorites()?.len(), 1);

        // 4) 已撤回消息不能收藏也不能被合并转发。
        assert!(core.recall_message(&m3.id).await?);
        assert!(core.add_favorite(&m3.id).is_err());
        assert!(core
            .forward_messages("conv_src", std::slice::from_ref(&m3.id), &targets)
            .is_err());
        assert!(core
            .forward_messages("conv_src", std::slice::from_ref(&m1.id), &[])
            .is_err());
        assert!(core
            .forward_messages(
                "conv_src",
                std::slice::from_ref(&m1.id),
                &["missing".to_string()]
            )
            .is_err());
        assert!(core.delete_messages_for_me("conv_src", Vec::new()).is_err());

        // 5) 删除目标会话全部消息后，预览与未读归零但 last_seq 不回退。
        let target_ids: Vec<String> = target_messages.iter().map(|m| m.id.clone()).collect();
        assert_eq!(core.delete_messages_for_me("conv_t2", target_ids)?, 1);
        let emptied = core
            .list_conversations()?
            .into_iter()
            .find(|conv| conv.id == "conv_t2")
            .ok_or("emptied target missing")?;
        assert!(emptied.last_message_preview.is_none());
        assert!(emptied.last_message_at_ms.is_none());
        assert_eq!(emptied.last_seq, 1);
        assert_eq!(emptied.unread_count, 0);
        Ok(())
    }

    #[tokio::test]
    async fn test_cloud_auth_gates_and_registration_validation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let core = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        // 未登录时云端能力统一返回 UNAUTHORIZED，绝不把请求发出。
        assert!(matches!(
            core.list_drive_files().await,
            Err(crate::CoreError::Unauthorized(_))
        ));
        assert!(matches!(
            core.admin_system_health().await,
            Err(crate::CoreError::Unauthorized(_))
        ));
        assert!(matches!(
            core.ai_chat_collect(serde_json::json!([{"role": "user", "content": "hi"}]))
                .await,
            Err(crate::CoreError::Unauthorized(_))
        ));
        // 注册前置校验在本地完成（不触发网络请求）。
        assert!(core
            .register_account("ab", "long-enough-pass", "昵称", None)
            .await
            .is_err());
        assert!(core
            .register_account("valid_user", "short", "昵称", None)
            .await
            .is_err());
        assert!(core
            .register_account("valid_user", "long-enough-pass", "  ", None)
            .await
            .is_err());
        assert!(core.login_with_password("", "").await.is_err());
        assert!(core
            .ai_chat_collect(serde_json::json!({"bad": true}))
            .await
            .is_err());

        // 设备身份在首次登录前生成并持久化，之后复用同一设备 ID 与公钥长度。
        let identity = core.ensure_device_identity()?;
        assert!(matches!(
            identity["platform"].as_str(),
            Some("windows" | "macos")
        ));
        let ed = identity["ed25519_pub"]
            .as_str()
            .ok_or("missing ed25519_pub")?;
        let ml = identity["mldsa65_pub"]
            .as_str()
            .ok_or("missing mldsa65_pub")?;
        assert_eq!(ed.len(), 44);
        assert_eq!(ml.len(), 2604);
        assert_eq!(core.ensure_device_identity()?, identity);

        // 普通用户角色不能调用超管接口（本地先行拒绝）。
        core.set_active_session(
            "test-token".to_string(),
            "user-1".to_string(),
            "alice".to_string(),
            "user".to_string(),
        );
        assert!(matches!(
            core.admin_system_health().await,
            Err(crate::CoreError::Forbidden(_))
        ));
        let expired = core.login_with_password("", "").await;
        assert!(expired.is_err());
        Ok(())
    }

    #[test]
    fn test_push_registration_persist_validate_and_clear() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempdir()?;
        let core = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Mobile,
        ))?;
        assert!(core.get_push_registration()?.is_none());
        assert!(core
            .save_push_registration("unknown", "token_12345678")
            .is_err());
        assert!(core.save_push_registration("tpns", "short").is_err());
        assert!(core
            .save_push_registration("tpns", "invalid token with spaces")
            .is_err());
        let record = core.save_push_registration("TPNS", "tpns_token_abcdef123456")?;
        assert_eq!(record["provider"], "tpns");
        assert_eq!(
            core.get_push_registration()?
                .and_then(|value| value["token"].as_str().map(ToString::to_string))
                .as_deref(),
            Some("tpns_token_abcdef123456")
        );
        core.clear_push_registration()?;
        assert!(core.get_push_registration()?.is_none());
        Ok(())
    }

    #[test]
    fn device_identity_is_real_persisted_in_secure_store_and_fails_closed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let core = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        let identity = core.ensure_device_identity()?;
        assert_eq!(identity["identity_version"], 2);
        assert_eq!(
            identity["device_id"]
                .as_str()
                .and_then(|value| uuid::Uuid::parse_str(value).ok())
                .map(|value| value.get_version_num()),
            Some(7)
        );
        assert_eq!(identity["ed25519_pub"].as_str().map(str::len), Some(44));
        assert_eq!(identity["mldsa65_pub"].as_str().map(str::len), Some(2604));
        assert_eq!(core.ensure_device_identity()?, identity);
        let expected_protection = if cfg!(windows) || cfg!(target_os = "android") {
            yusuo_platform::user_secret_protection_label()
        } else {
            "unix-file-mode-0600"
        };
        assert_eq!(identity["key_protection"], expected_protection);

        // 安全区真实种子存在且不进入设备注册 JSON / SQLite；Windows 文件内不得出现种子原字节。
        let secrets = SecureSecretStore::for_data_dir(core.data_dir());
        let seed = secrets
            .load(
                "device_identity_v1",
                crate::crypto::HYBRID_SIGNING_SEED_BYTES,
            )?
            .ok_or("device identity seed missing from secure store")?;
        #[cfg(windows)]
        let seed_file = std::fs::read(secrets.root().join("device_identity_v1.secret"))?;
        let identity_text = identity.to_string();
        assert!(!identity_text.contains("device_identity_v1"));
        assert!(!identity_text.contains(&hex::encode(&seed[..])));
        #[cfg(windows)]
        {
            assert!(!seed_file
                .windows(seed.len())
                .any(|window| window == &seed[..]));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(secrets.root().join("device_identity_v1.secret"))?
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
        }

        // 配置公钥被篡改：即使内存已缓存密钥，也必须拒绝。
        let original_config = core
            .store()
            .get_config("device.identity")?
            .ok_or("missing identity config")?;
        let mut tampered: serde_json::Value = serde_json::from_str(&original_config)?;
        tampered["ed25519_pub"] = serde_json::Value::String("A".repeat(44));
        core.store()
            .set_config("device.identity", &tampered.to_string())?;
        assert!(core.ensure_device_identity().is_err());
        core.store()
            .set_config("device.identity", &original_config)?;
        assert_eq!(core.ensure_device_identity()?, identity);

        // 模拟进程重启：安全区种子缺失时必须失败关闭，不得静默轮换出新的设备身份。
        let seed_path = secrets.root().join("device_identity_v1.secret");
        std::fs::remove_file(&seed_path)?;
        let restarted = YusuoCore::init(CoreConfig::new(
            dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        assert!(restarted.ensure_device_identity().is_err());
        assert!(!seed_path.exists());

        // 旧版结构占位身份被真实身份替换，旧占位 device_id 不复用（服务端禁止同 ID 静默换公钥）。
        let legacy_dir = tempdir()?;
        let legacy = YusuoCore::init(CoreConfig::new(
            legacy_dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        let legacy_id = "01900000-0000-7000-8000-000000000001";
        let legacy_identity = serde_json::json!({
            "device_id": legacy_id,
            "platform": "windows",
            "device_name": "legacy-placeholder",
            "ed25519_pub": base64_encode_bytes_for_test(&[7_u8; 32]),
            "mldsa65_pub": base64_encode_bytes_for_test(&[9_u8; 1952]),
            "allow_p2p": true,
        });
        legacy
            .store()
            .set_config("device.identity", &legacy_identity.to_string())?;
        let migrated = legacy.ensure_device_identity()?;
        assert_eq!(migrated["identity_version"], 2);
        assert_ne!(migrated["device_id"].as_str(), Some(legacy_id));
        assert_eq!(migrated["platform"], "windows");
        assert_eq!(legacy.ensure_device_identity()?, migrated);
        Ok(())
    }

    #[test]
    fn security_panel_quantum_fingerprint_and_tls_anti_downgrade_checks(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::sync::client::tls_group_matches_profile;
        use crate::vault::VaultKeyStore;
        use crate::vault_trust::{cache_signed_bundle, sign_bundle};

        assert!(tls_group_matches_profile(
            TlsProfile::StandardMlKem,
            "x25519mlkem768"
        ));
        assert!(tls_group_matches_profile(
            TlsProfile::ExperimentalPolarLac,
            "x25519-polarlac"
        ));
        assert!(!tls_group_matches_profile(
            TlsProfile::ExperimentalPolarLac,
            "x25519mlkem768"
        ));
        assert!(!tls_group_matches_profile(
            TlsProfile::ExperimentalPolarLac,
            "unknown"
        ));

        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = YusuoCore::init(CoreConfig::new(
            alice_dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        let bob = YusuoCore::init(CoreConfig::new(
            bob_dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;

        let alice_uid = "01900000-0000-7000-8000-000000001101";
        let bob_uid = "01900000-0000-7000-8000-000000001102";
        let now_ms = Utc::now().timestamp_millis();
        let alice_dev = alice.ensure_device_identity()?["device_id"]
            .as_str()
            .ok_or("missing alice device_id")?
            .to_string();
        let bob_dev = bob.ensure_device_identity()?["device_id"]
            .as_str()
            .ok_or("missing bob device_id")?
            .to_string();
        let alice_kem = VaultKeyStore::for_data_dir(alice.data_dir()).ensure_current_key()?;
        let bob_kem = VaultKeyStore::for_data_dir(bob.data_dir()).ensure_current_key()?;
        let alice_signing = alice.device_signing_key()?;
        let bob_signing = bob.device_signing_key()?;
        let alice_bundle = sign_bundle(&alice_signing, alice_uid, &alice_dev, now_ms, &alice_kem)?;
        let bob_bundle = sign_bundle(&bob_signing, bob_uid, &bob_dev, now_ms, &bob_kem)?;
        cache_signed_bundle(alice.store(), &bob_bundle, now_ms, false)?;
        cache_signed_bundle(bob.store(), &alice_bundle, now_ms, false)?;

        let fp_ab = alice.compute_quantum_fingerprint(bob_uid, &bob_bundle.device_id)?;
        let fp_ba = bob.compute_quantum_fingerprint(alice_uid, &alice_bundle.device_id)?;
        assert_eq!(fp_ab.digest_hex, fp_ba.digest_hex);
        assert_eq!(fp_ab.numeric_groups, fp_ba.numeric_groups);
        assert_eq!(fp_ab.numeric_groups.len(), 6);
        assert_eq!(fp_ab.lattice_seed, fp_ba.lattice_seed);
        assert_eq!(fp_ab.lattice_seed.len(), 8);

        let panel = alice.security_panel_status()?;
        assert_eq!(panel.ed25519_fingerprint.len(), 64);
        assert_eq!(panel.mldsa65_fingerprint.len(), 64);
        assert_eq!(panel.total_peer_count, 1);
        assert_eq!(panel.verified_peer_count, 0);
        assert!(panel.vault_kem_fingerprint.is_some());

        // 服务端入口持久化与格式校验
        assert!(alice.set_server_url("ftp://1.12.238.52").is_err());
        assert!(alice.set_server_url("https://").is_err());
        let updated = alice.set_server_url("https://1.12.238.52/")?;
        assert_eq!(updated.server_url, "https://1.12.238.52");
        let reopened = YusuoCore::init(CoreConfig::new(
            alice_dir.path().to_path_buf(),
            "https://yusuo.online",
            PlatformKind::Desktop,
        ))?;
        assert_eq!(reopened.system_status()?.server_url, "https://1.12.238.52");
        Ok(())
    }

    fn base64_encode_bytes_for_test(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }
}
