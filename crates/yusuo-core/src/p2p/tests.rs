//! 模块职责: `p2p` 模块的真实双设备 loopback QUIC 互传、双向混合签名认证、peer_cache 信任状态
//! 拒绝、文件名/路径穿越防护、不覆盖发布、哈希/大小校验与清理测试。
//!
//! 安全不变量: 测试使用真实 Ed25519 + ML-DSA-65 设备身份与真实 `peer_cache` 签名公钥包，不使用
//! 任何伪造密码原语；不访问云端、不依赖外网。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::*;
use crate::core::CoreConfig;
use crate::crypto::HybridSigningKey;
use crate::models::PlatformKind;
use crate::storage::sqlite::LocalStore;
use crate::vault::VaultKemKeyPair;
use crate::vault_trust::{
    cache_signed_bundle, mark_peer_key_physically_verified, sign_bundle, PeerVaultKeyRecord,
};

const LISTENER_USER_ID: &str = "018f4f3a-7b2c-7c3d-8a4b-000000000011";
const SENDER_USER_ID: &str = "018f4f3a-7b2c-7c3d-8a4b-000000000022";
const UNKNOWN_DEVICE_ID: &str = "018f4f3a-7b2c-7c3d-8a4b-0000000000ff";
const TEST_DEVICE_ID: &str = "018f4f3a-7b2c-7c3d-8a4b-0000000000aa";

type BoxError = Box<dyn std::error::Error>;
type ReceiveTask = JoinHandle<CoreResult<Vec<P2pReceiveOutcome>>>;

fn boxed_error(detail: impl Into<String>) -> BoxError {
    Box::new(CoreError::Validation(detail.into()))
}

fn sha256_hex_of(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| ((index.wrapping_mul(31).wrapping_add(7)) % 251) as u8)
        .collect()
}

fn write_test_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, BoxError> {
    let path = dir.join(name);
    std::fs::write(&path, bytes)?;
    Ok(path)
}

fn dir_entry_names(root: &Path) -> Result<Vec<String>, BoxError> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(root)? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

fn assert_recv_dir_empty(root: &Path) -> Result<(), BoxError> {
    let names = dir_entry_names(root)?;
    assert!(
        names.is_empty(),
        "接收目录应为空（不得有成品或临时文件残留），实际包含: {names:?}"
    );
    Ok(())
}

fn assert_no_temp_leftovers(root: &Path) -> Result<(), BoxError> {
    for name in dir_entry_names(root)? {
        assert!(
            !name.starts_with(P2P_TEMP_FILE_PREFIX),
            "接收目录残留 P2P 临时文件: {name}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 测试设备与信任预置
// ---------------------------------------------------------------------------

struct TestDevice {
    _data_dir: TempDir,
    core: Arc<YusuoCore>,
    device_id: String,
    signing_key: Arc<HybridSigningKey>,
    user_id: &'static str,
}

impl TestDevice {
    fn new(user_id: &'static str) -> Result<Self, BoxError> {
        let data_dir = tempfile::tempdir()?;
        let core = Arc::new(YusuoCore::init(CoreConfig::new(
            data_dir.path().to_path_buf(),
            "https://yusuo.invalid",
            PlatformKind::Desktop,
        ))?);
        let identity = core.ensure_device_identity()?;
        let device_id = identity
            .get("device_id")
            .and_then(Value::as_str)
            .ok_or_else(|| boxed_error("测试设备身份缺少 device_id"))?
            .to_string();
        let signing_key = core.device_signing_key()?;
        Ok(Self {
            _data_dir: data_dir,
            core,
            device_id,
            signing_key,
            user_id,
        })
    }
}

/// 以真实保险箱 KEM 公钥包 + 设备混合签名写入本地 `peer_cache`；`verified` 控制是否物理验证。
fn trust_peer(
    store: &LocalStore,
    peer_user_id: &str,
    peer_device_id: &str,
    peer_signing_key: &HybridSigningKey,
    verified: bool,
) -> Result<PeerVaultKeyRecord, BoxError> {
    let vault_keypair = VaultKemKeyPair::generate()?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let signed = sign_bundle(
        peer_signing_key,
        peer_user_id,
        peer_device_id,
        now_ms,
        vault_keypair.public_key(),
    )?;
    let outcome = cache_signed_bundle(store, &signed, now_ms, false)?;
    if verified {
        Ok(mark_peer_key_physically_verified(
            store,
            peer_user_id,
            peer_device_id,
            &outcome.record.kem_fingerprint_sha256,
            Some(&outcome.record.signer_fingerprint_sha256),
        )?)
    } else {
        Ok(outcome.record)
    }
}

/// 双方向预置已验证对端记录：监听端缓存发送方、发送端缓存监听端。
fn trust_both_ways(listener: &TestDevice, sender: &TestDevice) -> Result<(), BoxError> {
    trust_peer(
        listener.core.store(),
        sender.user_id,
        &sender.device_id,
        &sender.signing_key,
        true,
    )?;
    trust_peer(
        sender.core.store(),
        listener.user_id,
        &listener.device_id,
        &listener.signing_key,
        true,
    )?;
    Ok(())
}

/// 直接改写测试用 peer_cache 记录的本地信任标志（记录本身仍保持真实签名）。
fn set_peer_flags(
    store: &LocalStore,
    user_id: &str,
    device_id: &str,
    physically_verified: bool,
    allow_p2p: bool,
    revoked: bool,
) -> CoreResult<PeerVaultKeyRecord> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    store.transact_peer_key(user_id, device_id, now_ms, |existing| {
        let mut record = existing
            .ok_or_else(|| CoreError::NotFound("测试预置的 peer_cache 记录不存在".to_string()))?;
        record.physically_verified = physically_verified;
        record.allow_p2p = allow_p2p;
        record.revoked = revoked;
        Ok((Some(record.clone()), record))
    })
}

/// 修改本机设备身份 JSON 的 `allow_p2p` 开关（`ensure_device_identity` 不校验该字段）。
fn set_own_allow_p2p(core: &YusuoCore, allow: bool) -> CoreResult<()> {
    let raw = core
        .store()
        .get_config("device.identity")?
        .ok_or_else(|| CoreError::NotFound("测试设备的 device.identity 配置不存在".to_string()))?;
    let mut identity: Value = serde_json::from_str(&raw)?;
    identity["allow_p2p"] = Value::Bool(allow);
    core.store()
        .set_config("device.identity", &identity.to_string())?;
    Ok(())
}

fn loopback_addr(invite: &P2pInvite) -> Result<SocketAddr, BoxError> {
    let expected = format!("127.0.0.1:{}", invite.port);
    let address = invite
        .addresses
        .iter()
        .find(|candidate| candidate.as_str() == expected)
        .ok_or_else(|| boxed_error("邀请中缺少 127.0.0.1:<port> 回环地址"))?;
    Ok(address.parse::<SocketAddr>()?)
}

fn spawn_receiver_with_config(
    core: Arc<YusuoCore>,
    config: P2pReceiveConfig,
) -> (oneshot::Receiver<P2pInvite>, ReceiveTask) {
    let (ready_tx, ready_rx) = oneshot::channel();
    let mut ready_tx = Some(ready_tx);
    let task = tokio::spawn(async move {
        core.p2p_receive_files_with_config(config, move |invite| {
            // on_ready 是 FnMut 且只会在绑定成功后调用一次；取出 Sender 后发送邀请。
            if let Some(sender) = ready_tx.take() {
                let _ = sender.send(invite.clone());
            }
        })
        .await
    });
    (ready_rx, task)
}

fn spawn_receiver(
    core: Arc<YusuoCore>,
    root: PathBuf,
    max_files: usize,
    invite_host: Option<&'static str>,
) -> (oneshot::Receiver<P2pInvite>, ReceiveTask) {
    let mut config = P2pReceiveConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), root, max_files);
    config.invite_host = invite_host.map(str::to_string);
    spawn_receiver_with_config(core, config)
}

async fn await_invite(receiver: oneshot::Receiver<P2pInvite>) -> Result<P2pInvite, BoxError> {
    Ok(timeout(Duration::from_secs(10), receiver).await??)
}

async fn finish_receiver(task: ReceiveTask) -> CoreResult<Vec<P2pReceiveOutcome>> {
    match timeout(Duration::from_secs(20), task).await {
        Ok(Ok(result)) => result,
        Ok(Err(join_error)) => Err(CoreError::Validation(format!(
            "接收任务异常结束：{join_error}"
        ))),
        Err(_) => Err(timeout_error("等待接收任务结束超时")),
    }
}

async fn abort_receiver(task: ReceiveTask) {
    task.abort();
    let _ = task.await;
}

// ---------------------------------------------------------------------------
// 纯函数单元测试：邀请、文件名、不覆盖命名、签名绑定
// ---------------------------------------------------------------------------

#[test]
fn p2p_invite_address_generation_and_json_roundtrip() -> Result<(), BoxError> {
    // 1) 回环具体绑定：仅通告回环 + 实际端口。
    let loopback: SocketAddr = "127.0.0.1:41234".parse()?;
    let invite = build_invite(TEST_DEVICE_ID, loopback, None)?;
    assert_eq!(invite.version, P2P_INVITE_VERSION);
    assert_eq!(invite.version, 1);
    assert_eq!(invite.protocol, P2P_PROTOCOL);
    assert_eq!(invite.protocol, "yusuo-p2p-v1");
    assert_eq!(invite.device_id, TEST_DEVICE_ID);
    assert_eq!(invite.port, 41234);
    assert_eq!(invite.addresses, vec!["127.0.0.1:41234".to_string()]);
    invite.validate()?;

    // 2) 显式 invite_host 优先通告（主机名归一化为小写，端口始终用实际绑定端口），回环作同机兜底。
    let with_host = build_invite(TEST_DEVICE_ID, loopback, Some("Peer.Example"))?;
    assert_eq!(with_host.addresses[0], "peer.example:41234");
    assert!(with_host.addresses.contains(&"127.0.0.1:41234".to_string()));
    assert!(with_host
        .addresses
        .contains(&"peer.example:41234".to_string()));
    assert_eq!(with_host.port, 41234);

    // 3) 通配绑定 0.0.0.0：始终包含 127.0.0.1:<port> 作为同机兜底；如探测到局域网 IPv4 则排在
    //    回环之前（远端发送方默认取首个地址），因此首个地址可能是局域网 IPv4 或回环。
    let wildcard: SocketAddr = "0.0.0.0:41234".parse()?;
    let wildcard_invite = build_invite(TEST_DEVICE_ID, wildcard, None)?;
    assert!(wildcard_invite
        .addresses
        .contains(&"127.0.0.1:41234".to_string()));
    assert!(wildcard_invite.addresses.len() <= 2);
    assert!(wildcard_invite
        .addresses
        .iter()
        .all(|address| address.ends_with(":41234")));
    assert!(!wildcard_invite
        .addresses
        .iter()
        .any(|address| address.starts_with("0.0.0.0")));
    wildcard_invite.validate()?;

    // 4) IPv6 通配绑定与 IPv6 invite_host 字面量加方括号。
    let v6_wildcard: SocketAddr = "[::]:41234".parse()?;
    let v6_invite = build_invite(TEST_DEVICE_ID, v6_wildcard, Some("::1"))?;
    assert_eq!(v6_invite.addresses[0], "[::1]:41234");
    assert!(v6_invite.addresses.contains(&"[::1]:41234".to_string()));
    v6_invite.validate()?;
    assert_eq!(normalize_invite_host("192.168.1.7")?, "192.168.1.7");
    assert_eq!(normalize_invite_host("::1")?, "[::1]");
    assert_eq!(normalize_invite_host("[::1]")?, "[::1]");
    assert_eq!(normalize_invite_host("Peer.Example")?, "peer.example");

    // 5) 非法 invite_host：带端口、路径、空白、非法标签一律拒绝。
    for bad_host in [
        "peer.example:1234",
        "bad/host",
        "   ",
        "-bad.example",
        "a..b",
        "host name",
    ] {
        assert!(
            normalize_invite_host(bad_host).is_err(),
            "非法 invite_host 不应被接受: {bad_host:?}"
        );
    }

    // 6) JSON 往返与严格校验。
    let pretty = invite.to_json_pretty()?;
    assert!(pretty.contains('\n'));
    let parsed = P2pInvite::from_json(&pretty)?;
    assert_eq!(parsed, invite);
    let compact = invite.to_json()?;
    assert!(!compact.contains('\n'));
    assert_eq!(P2pInvite::from_json(&compact)?, invite);

    let original: Value = serde_json::from_str(&compact)?;
    let mut wrong_version = original.clone();
    wrong_version["version"] = Value::from(2_u64);
    assert!(P2pInvite::from_json(&wrong_version.to_string()).is_err());

    let mut wrong_protocol = original.clone();
    wrong_protocol["protocol"] = Value::from("yusuo-p2p-v2");
    assert!(P2pInvite::from_json(&wrong_protocol.to_string()).is_err());

    let mut zero_port = original.clone();
    zero_port["port"] = Value::from(0_u64);
    assert!(P2pInvite::from_json(&zero_port.to_string()).is_err());

    let mut wrong_address_port = original.clone();
    wrong_address_port["addresses"] = serde_json::json!(["127.0.0.1:9999"]);
    assert!(P2pInvite::from_json(&wrong_address_port.to_string()).is_err());

    let mut empty_addresses = original.clone();
    empty_addresses["addresses"] = serde_json::json!([]);
    assert!(P2pInvite::from_json(&empty_addresses.to_string()).is_err());

    let mut non_canonical_device = original;
    non_canonical_device["device_id"] = Value::from(TEST_DEVICE_ID.to_uppercase());
    assert!(P2pInvite::from_json(&non_canonical_device.to_string()).is_err());

    assert!(P2pInvite::from_json("not json").is_err());
    Ok(())
}

#[test]
fn p2p_file_name_sanitization_and_collision_policy() -> Result<(), BoxError> {
    // 1) 合法基础名原样接受（含 Unicode、空格、内部点、非保留近似名）。
    let accepted = [
        "报告.pdf",
        "季度报告 2026.bin",
        "a b.txt",
        "report.pdf",
        ".bashrc",
        "a..b",
        "CONSOLE.txt",
        "com10.txt",
        "lpt0.log",
        "a (1).txt",
        "x",
    ];
    for name in accepted {
        let sanitized = sanitize_file_name(name)?;
        assert_eq!(sanitized, name, "合法文件名不应被改写");
    }

    // 2) 路径穿越、分隔符、控制字符、Windows 非法字符/保留设备名、尾随点/空格、超长名一律拒绝。
    let mut rejected: Vec<String> = vec![
        String::new(),
        ".".to_string(),
        "..".to_string(),
        "../escape.txt".to_string(),
        "..\\escape.txt".to_string(),
        "sub/dir.txt".to_string(),
        "sub\\dir.txt".to_string(),
        "C:\\evil.txt".to_string(),
        "/abs.txt".to_string(),
        "a\0b".to_string(),
        "a\nb".to_string(),
        "a\tb".to_string(),
        "CON".to_string(),
        "con.txt".to_string(),
        "NUL".to_string(),
        "nul.tar.gz".to_string(),
        "PRN".to_string(),
        "AUX.log".to_string(),
        "COM1".to_string(),
        "COM9.txt".to_string(),
        "LPT1".to_string(),
        "lpt9.log".to_string(),
        "CONIN$".to_string(),
        "a:b".to_string(),
        "a*b".to_string(),
        "a?b".to_string(),
        "a\"b".to_string(),
        "a<b".to_string(),
        "a>b".to_string(),
        "a|b".to_string(),
        "trail.".to_string(),
        "trail ".to_string(),
        "a".repeat(P2P_MAX_FILE_NAME_BYTES + 1),
    ];
    // 长 Unicode 名（85 个 3 字节字符 = 255 字节）可接受；再多一个字符即超过 255 字节拒绝。
    rejected.push("报".repeat(86));
    for bad in &rejected {
        let result = sanitize_file_name(bad);
        assert!(
            matches!(&result, Err(CoreError::Validation(_))),
            "非法文件名不应被接受: {bad:?} => {result:?}"
        );
    }
    assert_eq!(sanitize_file_name(&"报".repeat(85))?.len(), 255);

    // 3) 确定性不覆盖改名策略：优先保留扩展名；无扩展名/点文件追加后缀；超长名截断且保持安全。
    assert_eq!(collision_candidate_name("report.pdf", 0), "report.pdf");
    assert_eq!(collision_candidate_name("report.pdf", 1), "report (1).pdf");
    assert_eq!(collision_candidate_name("report.pdf", 2), "report (2).pdf");
    assert_eq!(
        collision_candidate_name("archive.tar.gz", 1),
        "archive.tar (1).gz"
    );
    assert_eq!(collision_candidate_name(".bashrc", 1), ".bashrc (1)");
    assert_eq!(collision_candidate_name("noext", 1), "noext (1)");

    let long_name = format!("{}.bin", "a".repeat(P2P_MAX_FILE_NAME_BYTES - 4));
    assert_eq!(long_name.len(), P2P_MAX_FILE_NAME_BYTES);
    let long_extension = format!("a.{}", "b".repeat(P2P_MAX_FILE_NAME_BYTES - 3));
    let unicode_long = "报".repeat(85);
    for original in [&long_name, &long_extension, &unicode_long] {
        for attempt in 1..=32_usize {
            let candidate = collision_candidate_name(original, attempt);
            assert!(
                candidate.len() <= P2P_MAX_FILE_NAME_BYTES,
                "改名候选超过 255 字节: {candidate:?}"
            );
            assert_eq!(
                sanitize_file_name(&candidate)?,
                candidate,
                "改名候选必须仍是安全基础名"
            );
            assert_ne!(candidate, *original);
        }
    }
    Ok(())
}

#[test]
fn p2p_transport_auth_signatures_bind_roles_devices_and_nonces() -> CoreResult<()> {
    let listener_key = HybridSigningKey::generate()?;
    let sender_key = HybridSigningKey::generate()?;
    let listener_public = listener_key.public_key();
    let sender_public = sender_key.public_key();
    let sender_device = "018f4f3a-7b2c-7c3d-8a4b-000000000022";
    let recipient_device = "018f4f3a-7b2c-7c3d-8a4b-000000000011";
    let client_nonce = [0x11_u8; NONCE_BYTES];
    let server_nonce = [0x22_u8; NONCE_BYTES];
    // 32 字节 TLS 通道绑定材料（真实运行时由 Connection::export_keying_material 导出）。
    let channel_binding = [0x33_u8; CHANNEL_BINDING_BYTES];
    let transcript = build_transcript(
        P2P_PROTOCOL,
        P2P_PROTOCOL_VERSION,
        sender_device,
        recipient_device,
        &client_nonce,
        &server_nonce,
        &channel_binding,
    );
    // transcript 必须包含通道绑定材料的十六进制；不同的 exporter 产生不同 transcript。
    assert!(transcript.ends_with(&hex::encode(channel_binding)));
    let channel_binding_hex = hex::encode(channel_binding);
    assert_eq!(channel_binding_hex.len(), 64);

    // 服务端签名：仅监听端混合公钥可验证；角色/设备 ID/nonce/版本/通道绑定任一被替换都失败。
    let server_message = transport_auth_message(ROLE_SERVER, &transcript);
    let server_wire = WireSignature::encode(&listener_key.sign(server_message.as_bytes())?);
    assert!(hybrid_signature_valid(
        &listener_public,
        &server_message,
        &server_wire
    )?);
    assert!(!hybrid_signature_valid(
        &sender_public,
        &server_message,
        &server_wire
    )?);
    assert!(!hybrid_signature_valid(
        &listener_public,
        &transport_auth_message(ROLE_CLIENT, &transcript),
        &server_wire
    )?);
    for mutated in [
        build_transcript(
            P2P_PROTOCOL,
            2,
            sender_device,
            recipient_device,
            &client_nonce,
            &server_nonce,
            &channel_binding,
        ),
        build_transcript(
            P2P_PROTOCOL,
            P2P_PROTOCOL_VERSION,
            "018f4f3a-7b2c-7c3d-8a4b-000000000033",
            recipient_device,
            &client_nonce,
            &server_nonce,
            &channel_binding,
        ),
        build_transcript(
            P2P_PROTOCOL,
            P2P_PROTOCOL_VERSION,
            sender_device,
            "018f4f3a-7b2c-7c3d-8a4b-000000000044",
            &client_nonce,
            &server_nonce,
            &channel_binding,
        ),
        build_transcript(
            P2P_PROTOCOL,
            P2P_PROTOCOL_VERSION,
            sender_device,
            recipient_device,
            &[0x12_u8; NONCE_BYTES],
            &server_nonce,
            &channel_binding,
        ),
        build_transcript(
            P2P_PROTOCOL,
            P2P_PROTOCOL_VERSION,
            sender_device,
            recipient_device,
            &client_nonce,
            &[0x23_u8; NONCE_BYTES],
            &channel_binding,
        ),
        // 模拟主动中间人：真实接收方在另一条 TLS 连接上导出不同通道绑定材料后签出的 transcript。
        build_transcript(
            P2P_PROTOCOL,
            P2P_PROTOCOL_VERSION,
            sender_device,
            recipient_device,
            &client_nonce,
            &server_nonce,
            &[0x34_u8; CHANNEL_BINDING_BYTES],
        ),
    ] {
        assert!(!hybrid_signature_valid(
            &listener_public,
            &transport_auth_message(ROLE_SERVER, &mutated),
            &server_wire
        )?);
    }

    // 客户端签名：仅发送端混合公钥可验证；把服务端签名挪作客户端签名（跨角色）必然失败。
    let client_message = transport_auth_message(ROLE_CLIENT, &transcript);
    let client_wire = WireSignature::encode(&sender_key.sign(client_message.as_bytes())?);
    assert!(hybrid_signature_valid(
        &sender_public,
        &client_message,
        &client_wire
    )?);
    assert!(!hybrid_signature_valid(
        &listener_public,
        &client_message,
        &client_wire
    )?);
    assert!(!hybrid_signature_valid(
        &sender_public,
        &server_message,
        &client_wire
    )?);

    // 文件清单/完成确认签名绑定 transcript 与元数据；任一字段或接收方落盘名变化都失败。
    let offer_message = file_offer_message(&transcript, "报告.pdf", 42, &"ab".repeat(32));
    let offer_wire = WireSignature::encode(&sender_key.sign(offer_message.as_bytes())?);
    assert!(hybrid_signature_valid(
        &sender_public,
        &offer_message,
        &offer_wire
    )?);
    for mutated in [
        file_offer_message(&transcript, "报告-改名.pdf", 42, &"ab".repeat(32)),
        file_offer_message(&transcript, "报告.pdf", 43, &"ab".repeat(32)),
        file_offer_message(&transcript, "报告.pdf", 42, &"cd".repeat(32)),
    ] {
        assert!(!hybrid_signature_valid(
            &sender_public,
            &mutated,
            &offer_wire
        )?);
    }
    let done_message = file_done_message(&transcript, "报告 (1).pdf", 42, &"ab".repeat(32));
    let done_wire = WireSignature::encode(&listener_key.sign(done_message.as_bytes())?);
    assert!(hybrid_signature_valid(
        &listener_public,
        &done_message,
        &done_wire
    )?);
    assert!(!hybrid_signature_valid(
        &listener_public,
        &file_done_message(&transcript, "报告 (2).pdf", 42, &"ab".repeat(32)),
        &done_wire
    )?);
    assert!(!hybrid_signature_valid(
        &sender_public,
        &done_message,
        &done_wire
    )?);

    // 规范 Base64 与长度校验：非规范编码、空签名、多余字节均拒绝。
    let mut bad_wire = server_wire.clone();
    bad_wire.ed25519_sig_b64 = BASE64_STANDARD.encode([0_u8; 63]);
    assert!(bad_wire.decode().is_err());
    let mut non_canonical = server_wire.clone();
    non_canonical.mldsa65_sig_b64.push(' ');
    assert!(non_canonical.decode().is_err());
    Ok(())
}

// ---------------------------------------------------------------------------
// 正常路径：真实 QUIC loopback 互传
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_loopback_transfer_roundtrip_across_multiple_chunks() -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let recv_dir = tempfile::tempdir()?;
    let send_dir = tempfile::tempdir()?;
    // 3 个完整 256 KiB 分块 + 尾块，覆盖多块读取与尾块精确长度处理。
    let payload = deterministic_payload(3 * P2P_CHUNK_BYTES + 12_345);
    let expected_sha = sha256_hex_of(&payload);
    let source_path = write_test_file(send_dir.path(), "source.bin", &payload)?;

    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    assert_eq!(invite.version, P2P_INVITE_VERSION);
    assert_eq!(invite.protocol, P2P_PROTOCOL);
    assert_eq!(invite.device_id, listener.device_id);
    assert!(invite.port > 0);
    assert!(invite
        .addresses
        .contains(&format!("127.0.0.1:{}", invite.port)));
    // 邀请 JSON 可被 CLI 原样打印与重新解析。
    let reparsed = P2pInvite::from_json(&invite.to_json_pretty()?)?;
    assert_eq!(reparsed, invite);
    let addr = loopback_addr(&invite)?;

    let requested_name = "季度报告 2026.bin";
    let outcome = timeout(
        Duration::from_secs(30),
        sender.core.p2p_send_file(
            &listener.device_id,
            addr,
            &source_path,
            Some(requested_name),
        ),
    )
    .await??;
    assert_eq!(outcome.recipient_device_id, listener.device_id);
    assert_eq!(outcome.recipient_user_id, LISTENER_USER_ID);
    assert_eq!(outcome.file_name, requested_name);
    assert_eq!(outcome.saved_name, requested_name);
    assert_eq!(outcome.size_bytes, payload.len() as u64);
    assert_eq!(outcome.sha256_hex, expected_sha);

    let outcomes = finish_receiver(task).await?;
    assert_eq!(outcomes.len(), 1);
    let received = &outcomes[0];
    assert_eq!(received.peer_device_id, sender.device_id);
    assert_eq!(received.peer_user_id, SENDER_USER_ID);
    assert_eq!(received.file_name, requested_name);
    assert_eq!(received.saved_name, requested_name);
    assert_eq!(received.size_bytes, payload.len() as u64);
    assert_eq!(received.sha256_hex, expected_sha);
    let canonical_root = std::fs::canonicalize(recv_dir.path())?;
    assert_eq!(received.saved_path, canonical_root.join(requested_name));
    assert!(received.saved_path.starts_with(&canonical_root));
    assert_eq!(std::fs::read(&received.saved_path)?, payload);

    assert_eq!(
        dir_entry_names(recv_dir.path())?,
        vec![requested_name.to_string()]
    );
    assert_no_temp_leftovers(recv_dir.path())?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_empty_file_roundtrip_reports_empty_sha256() -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let recv_dir = tempfile::tempdir()?;
    let send_dir = tempfile::tempdir()?;
    let source_path = write_test_file(send_dir.path(), "empty.dat", &[])?;
    let expected_sha = sha256_hex_of(&[]);

    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;
    let outcome = timeout(
        Duration::from_secs(30),
        sender
            .core
            .p2p_send_file(&listener.device_id, addr, &source_path, None),
    )
    .await??;
    assert_eq!(outcome.file_name, "empty.dat");
    assert_eq!(outcome.saved_name, "empty.dat");
    assert_eq!(outcome.size_bytes, 0);
    assert_eq!(outcome.sha256_hex, expected_sha);

    let outcomes = finish_receiver(task).await?;
    assert_eq!(outcomes.len(), 1);
    let received = &outcomes[0];
    assert_eq!(received.file_name, "empty.dat");
    assert_eq!(received.size_bytes, 0);
    assert_eq!(received.sha256_hex, expected_sha);
    assert_eq!(std::fs::read(&received.saved_path)?, Vec::<u8>::new());
    assert_eq!(
        dir_entry_names(recv_dir.path())?,
        vec!["empty.dat".to_string()]
    );
    assert_no_temp_leftovers(recv_dir.path())?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_sequential_files_do_not_overwrite_and_listener_stops_after_max_files(
) -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let recv_dir = tempfile::tempdir()?;
    let send_dir = tempfile::tempdir()?;
    let first_payload = deterministic_payload(P2P_CHUNK_BYTES + 77);
    let second_payload = deterministic_payload(2 * P2P_CHUNK_BYTES + 13);
    assert_ne!(first_payload, second_payload);
    let first_source = write_test_file(send_dir.path(), "first.bin", &first_payload)?;
    let second_source = write_test_file(send_dir.path(), "second.bin", &second_payload)?;

    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        2,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;

    // 第 1 个文件：原名落盘。
    let first = timeout(
        Duration::from_secs(30),
        sender
            .core
            .p2p_send_file(&listener.device_id, addr, &first_source, None),
    )
    .await??;
    assert_eq!(first.file_name, "first.bin");
    assert_eq!(first.saved_name, "first.bin");

    // 第 2 个文件显式请求同名：接收端确定性改名为 "report (1).bin"，绝不覆盖已有文件。
    let second = timeout(
        Duration::from_secs(30),
        sender
            .core
            .p2p_send_file(&listener.device_id, addr, &second_source, Some("first.bin")),
    )
    .await??;
    assert_eq!(second.file_name, "first.bin");
    assert_eq!(second.saved_name, "first (1).bin");
    assert_eq!(second.size_bytes, second_payload.len() as u64);
    assert_eq!(second.sha256_hex, sha256_hex_of(&second_payload));

    let outcomes = finish_receiver(task).await?;
    assert_eq!(outcomes.len(), 2, "max_files=2 应只接收 2 个成功文件后退出");
    assert_eq!(outcomes[0].saved_name, "first.bin");
    assert_eq!(outcomes[1].saved_name, "first (1).bin");
    assert_eq!(outcomes[1].file_name, "first.bin");
    assert_eq!(outcomes[0].peer_device_id, sender.device_id);
    assert_eq!(outcomes[1].peer_device_id, sender.device_id);
    assert_eq!(
        dir_entry_names(recv_dir.path())?,
        vec!["first (1).bin".to_string(), "first.bin".to_string()]
    );
    assert_eq!(
        std::fs::read(recv_dir.path().join("first.bin"))?,
        first_payload
    );
    assert_eq!(
        std::fs::read(recv_dir.path().join("first (1).bin"))?,
        second_payload
    );
    assert_no_temp_leftovers(recv_dir.path())?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_listener_advertises_invite_host_and_validates_config() -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let recv_dir = tempfile::tempdir()?;

    // 1) max_files=0 在绑定前即被拒绝。
    let zero_files = listener
        .core
        .p2p_receive_files(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            recv_dir.path(),
            0,
            None,
            |_| {},
        )
        .await;
    assert!(matches!(zero_files, Err(CoreError::Validation(_))));

    // 2) 本机 allow_p2p=false：拒绝接收且不绑定端口、不回调邀请。
    set_own_allow_p2p(&listener.core, false)?;
    let callback_called = Arc::new(AtomicBool::new(false));
    let callback_flag = callback_called.clone();
    let disabled = listener
        .core
        .p2p_receive_files(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            recv_dir.path(),
            1,
            None,
            move |_| {
                callback_flag.store(true, Ordering::SeqCst);
            },
        )
        .await;
    assert!(matches!(disabled, Err(CoreError::Forbidden(_))));
    assert!(!callback_called.load(Ordering::SeqCst));
    set_own_allow_p2p(&listener.core, true)?;

    // 3) 显式 invite_host：归一化后的主机名排在首位（远端默认取首个地址），回环作为同机兜底。
    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        Some("Yusuo-Peer.Example"),
    );
    let invite = await_invite(ready_rx).await?;
    assert!(invite.port > 0);
    assert_eq!(
        invite.addresses[0],
        format!("yusuo-peer.example:{}", invite.port)
    );
    assert!(invite
        .addresses
        .contains(&format!("127.0.0.1:{}", invite.port)));
    assert!(invite
        .addresses
        .contains(&format!("yusuo-peer.example:{}", invite.port)));
    let _ = loopback_addr(&invite)?;
    abort_receiver(task).await;

    // 4) 绑定 0.0.0.0:0：邀请包含回环地址与真实端口，且通告所有地址端口一致。
    let config = P2pReceiveConfig::new(
        SocketAddr::from(([0, 0, 0, 0], 0)),
        recv_dir.path().to_path_buf(),
        1,
    );
    let (ready_rx, task) = spawn_receiver_with_config(listener.core.clone(), config);
    let wildcard_invite = await_invite(ready_rx).await?;
    assert!(wildcard_invite.port > 0);
    assert!(wildcard_invite
        .addresses
        .contains(&format!("127.0.0.1:{}", wildcard_invite.port)));
    assert!(wildcard_invite
        .addresses
        .iter()
        .all(|address| address.ends_with(&format!(":{}", wildcard_invite.port))));
    assert!(!wildcard_invite
        .addresses
        .iter()
        .any(|address| address.starts_with("0.0.0.0")));
    wildcard_invite.validate()?;
    abort_receiver(task).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// 信任边界：未物理验证 / 已吊销 / allow_p2p=false / 未知设备
// ---------------------------------------------------------------------------

/// 以公共发送 API 探测监听端拒绝；返回错误文本，并确认接收目录没有任何输出。
async fn expect_send_rejected(
    sender: &TestDevice,
    recipient_device_id: &str,
    addr: SocketAddr,
    source: &Path,
    recv_root: &Path,
    expected_variant: &str,
) -> Result<String, BoxError> {
    let result = timeout(
        Duration::from_secs(15),
        sender
            .core
            .p2p_send_file(recipient_device_id, addr, source, None),
    )
    .await
    .map_err(|_| boxed_error("发送方在拒绝场景下超时挂起"))?;
    match result {
        Err(CoreError::Forbidden(message)) if expected_variant == "forbidden" => {
            assert_recv_dir_empty(recv_root)?;
            Ok(message)
        }
        Err(CoreError::Validation(message)) if expected_variant == "validation" => {
            assert_recv_dir_empty(recv_root)?;
            Ok(message)
        }
        other => Err(boxed_error(format!(
            "预期 {expected_variant} 拒绝并保持接收目录为空，实际：{other:?}"
        ))),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_unverified_sender_is_rejected_by_listener_without_output() -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    // 发送方信任监听端；监听端仅有发送方的“未物理验证”缓存记录。
    trust_peer(
        listener.core.store(),
        SENDER_USER_ID,
        &sender.device_id,
        &sender.signing_key,
        false,
    )?;
    trust_peer(
        sender.core.store(),
        LISTENER_USER_ID,
        &listener.device_id,
        &listener.signing_key,
        true,
    )?;

    let recv_dir = tempfile::tempdir()?;
    let send_dir = tempfile::tempdir()?;
    let source = write_test_file(send_dir.path(), "secret.txt", b"must not be written")?;

    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;

    let message = expect_send_rejected(
        &sender,
        &listener.device_id,
        addr,
        &source,
        recv_dir.path(),
        "forbidden",
    )
    .await?;
    assert!(
        message.contains("物理验证") || message.contains("P2P"),
        "未验证发送方拒绝原因不明确：{message}"
    );
    // 拒绝不消耗 max_files：监听端继续等待合法发送方（仍存活），随后由测试主动中止。
    assert!(!task.is_finished(), "拒绝未验证发送方后监听端不应退出");
    assert_recv_dir_empty(recv_dir.path())?;
    assert_no_temp_leftovers(recv_dir.path())?;
    abort_receiver(task).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_listener_rejects_revoked_p2p_disallowed_and_unknown_senders() -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    let stranger = TestDevice::new("018f4f3a-7b2c-7c3d-8a4b-000000000033")?;
    trust_both_ways(&listener, &sender)?;
    // 陌生设备只信任监听端；监听端 peer_cache 中完全没有它。
    trust_peer(
        stranger.core.store(),
        LISTENER_USER_ID,
        &listener.device_id,
        &listener.signing_key,
        true,
    )?;

    let recv_dir = tempfile::tempdir()?;
    let send_dir = tempfile::tempdir()?;
    let source = write_test_file(send_dir.path(), "probe.txt", b"untrusted sender payload")?;

    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;

    // 1) 监听端缓存：发送方未物理验证。
    set_peer_flags(
        listener.core.store(),
        SENDER_USER_ID,
        &sender.device_id,
        false,
        true,
        false,
    )?;
    expect_send_rejected(
        &sender,
        &listener.device_id,
        addr,
        &source,
        recv_dir.path(),
        "forbidden",
    )
    .await?;

    // 2) 监听端缓存：发送方 allow_p2p=false。
    set_peer_flags(
        listener.core.store(),
        SENDER_USER_ID,
        &sender.device_id,
        true,
        false,
        false,
    )?;
    expect_send_rejected(
        &sender,
        &listener.device_id,
        addr,
        &source,
        recv_dir.path(),
        "forbidden",
    )
    .await?;

    // 3) 监听端缓存：发送方已吊销。
    set_peer_flags(
        listener.core.store(),
        SENDER_USER_ID,
        &sender.device_id,
        true,
        true,
        true,
    )?;
    expect_send_rejected(
        &sender,
        &listener.device_id,
        addr,
        &source,
        recv_dir.path(),
        "forbidden",
    )
    .await?;

    // 4) 监听端缓存中完全没有该发送方设备（未知设备）。
    expect_send_rejected(
        &stranger,
        &listener.device_id,
        addr,
        &source,
        recv_dir.path(),
        "forbidden",
    )
    .await?;

    // 4 次拒绝均未写入任何文件，且监听端仍存活（失败连接不计入 max_files）。
    assert_recv_dir_empty(recv_dir.path())?;
    assert!(!task.is_finished());
    abort_receiver(task).await;

    // 5) 恢复信任后同一监听端可正常接收（证明拒绝只影响对应连接，不破坏后续合法传输）。
    set_peer_flags(
        listener.core.store(),
        SENDER_USER_ID,
        &sender.device_id,
        true,
        true,
        false,
    )?;
    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;
    let outcome = timeout(
        Duration::from_secs(30),
        sender
            .core
            .p2p_send_file(&listener.device_id, addr, &source, None),
    )
    .await??;
    assert_eq!(outcome.saved_name, "probe.txt");
    let outcomes = finish_receiver(task).await?;
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].peer_device_id, sender.device_id);
    assert_eq!(
        std::fs::read(&outcomes[0].saved_path)?,
        b"untrusted sender payload"
    );
    assert_no_temp_leftovers(recv_dir.path())?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_sender_rejects_untrusted_recipient_and_disabled_local_p2p() -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let send_dir = tempfile::tempdir()?;
    let source = write_test_file(send_dir.path(), "payload.bin", b"never reaches network")?;
    // 该端口无人监听；所有拒绝都必须发生在建立连接之前，因此不会等待/超时。
    let unreachable: SocketAddr = "127.0.0.1:9".parse()?;

    async fn expect_sender_forbidden(
        sender: &TestDevice,
        recipient_id: &str,
        addr: SocketAddr,
        source: &Path,
    ) -> Result<(), BoxError> {
        let result = timeout(
            Duration::from_secs(5),
            sender.core.p2p_send_file(recipient_id, addr, source, None),
        )
        .await
        .map_err(|_| boxed_error("发送方校验应在连接前完成，不应挂起"))?;
        match result {
            Err(CoreError::Forbidden(_)) => Ok(()),
            other => Err(boxed_error(format!("预期 Forbidden，实际：{other:?}"))),
        }
    }

    // 1) 接收方未物理验证。
    set_peer_flags(
        sender.core.store(),
        LISTENER_USER_ID,
        &listener.device_id,
        false,
        true,
        false,
    )?;
    expect_sender_forbidden(&sender, &listener.device_id, unreachable, &source).await?;

    // 2) 接收方 allow_p2p=false。
    set_peer_flags(
        sender.core.store(),
        LISTENER_USER_ID,
        &listener.device_id,
        true,
        false,
        false,
    )?;
    expect_sender_forbidden(&sender, &listener.device_id, unreachable, &source).await?;

    // 3) 接收方已吊销。
    set_peer_flags(
        sender.core.store(),
        LISTENER_USER_ID,
        &listener.device_id,
        true,
        true,
        true,
    )?;
    expect_sender_forbidden(&sender, &listener.device_id, unreachable, &source).await?;

    // 4) 未知接收方设备（不在本机 peer_cache）。
    expect_sender_forbidden(&sender, UNKNOWN_DEVICE_ID, unreachable, &source).await?;

    // 5) 本机身份 allow_p2p=false：即使对端记录完全可信也拒绝发送。
    set_peer_flags(
        sender.core.store(),
        LISTENER_USER_ID,
        &listener.device_id,
        true,
        true,
        false,
    )?;
    set_own_allow_p2p(&sender.core, false)?;
    expect_sender_forbidden(&sender, &listener.device_id, unreachable, &source).await?;
    set_own_allow_p2p(&sender.core, true)?;

    // 6) 发送 API 自身在连接前拒绝不安全/超长/保留文件名（不依赖接收端）。
    for bad_name in [
        "../escape.txt",
        "sub/dir.txt",
        "sub\\dir.txt",
        "CON",
        "a\0b",
        "",
        &"a".repeat(256),
    ] {
        let result = sender
            .core
            .p2p_send_file(&listener.device_id, unreachable, &source, Some(bad_name))
            .await;
        assert!(
            matches!(result, Err(CoreError::Validation(_))),
            "发送 API 应在本地拒绝非法文件名 {bad_name:?}: {result:?}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_listener_enforces_max_file_size_limit() -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let recv_dir = tempfile::tempdir()?;
    let send_dir = tempfile::tempdir()?;
    let payload = deterministic_payload(1024);
    let source = write_test_file(send_dir.path(), "too-big.bin", &payload)?;

    let mut config = P2pReceiveConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        recv_dir.path().to_path_buf(),
        1,
    );
    config.max_file_size_bytes = 64;
    let (ready_rx, task) = spawn_receiver_with_config(listener.core.clone(), config);
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;

    let message = expect_send_rejected(
        &sender,
        &listener.device_id,
        addr,
        &source,
        recv_dir.path(),
        "validation",
    )
    .await?;
    assert!(
        message.contains("超过接收上限") || message.contains("上限"),
        "超限拒绝原因不明确：{message}"
    );
    assert!(
        !task.is_finished(),
        "超限拒绝不计入 max_files，监听端应继续等待"
    );
    abort_receiver(task).await;
    assert_no_temp_leftovers(recv_dir.path())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 恶意对端：原始控制帧客户端（真实握手签名，但故意发送非法清单/坏签名/重放）
// ---------------------------------------------------------------------------

struct RawPeer {
    endpoint: Endpoint,
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
    transcript: String,
}

impl RawPeer {
    /// 主动关闭连接并等待驱动发出关闭包，确保监听端及时从失败连接转入下一次 accept。
    async fn shutdown(self) {
        self.connection.close(0_u32.into(), b"raw test done");
        let _ = timeout(Duration::from_millis(800), self.endpoint.wait_idle()).await;
    }
}

struct RawConnect<'a> {
    sender: &'a TestDevice,
    listener: &'a TestDevice,
    addr: SocketAddr,
    client_nonce: Option<[u8; NONCE_BYTES]>,
    tamper_client_auth: bool,
    /// 为 true 时用与真实 TLS 导出值不同的通道绑定材料构造并签名 ClientAuth transcript（模拟中继）。
    wrong_channel_binding: bool,
    claimed_recipient_device_id: Option<&'a str>,
}

/// 测试专用原始客户端：使用真实发送方密钥完成 ClientHello/ServerHello/ClientAuth/AuthOk，
/// 不做 ServerHello 验签（本 helper 仅用于向监听端注入恶意后续帧）。任何阶段收到 Error 都返回
/// 含错误码的错误文本。
async fn raw_connect(connect: RawConnect<'_>) -> Result<RawPeer, BoxError> {
    let mut endpoint = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    endpoint.set_default_client_config(build_client_quic_config()?);
    let connecting = endpoint
        .connect(connect.addr, P2P_TLS_SERVER_NAME)
        .map_err(|err| boxed_error(format!("原始测试客户端连接失败：{err}")))?;
    let connection = match timeout(Duration::from_secs(10), connecting).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(err)) => return Err(boxed_error(format!("原始测试客户端握手失败：{err}"))),
        Err(_) => return Err(boxed_error("原始测试客户端连接超时")),
    };
    match raw_handshake(&connection, &connect).await {
        Ok((send, recv, transcript)) => Ok(RawPeer {
            endpoint,
            connection,
            send,
            recv,
            transcript,
        }),
        Err(err) => {
            connection.close(0_u32.into(), b"raw client error");
            let _ = timeout(Duration::from_millis(800), endpoint.wait_idle()).await;
            Err(err)
        }
    }
}

async fn raw_handshake(
    connection: &Connection,
    connect: &RawConnect<'_>,
) -> Result<(SendStream, RecvStream, String), BoxError> {
    let (mut send, mut recv) = connection.open_bi().await?;
    let nonce = match connect.client_nonce {
        Some(nonce) => nonce,
        None => random_nonce()?,
    };
    let nonce_hex = encode_nonce(&nonce);
    let recipient_device_id = connect
        .claimed_recipient_device_id
        .unwrap_or(&connect.listener.device_id);
    write_frame(
        &mut send,
        &ClientFrame::ClientHello {
            protocol: P2P_PROTOCOL.to_string(),
            version: P2P_PROTOCOL_VERSION,
            sender_device_id: connect.sender.device_id.clone(),
            recipient_device_id: recipient_device_id.to_string(),
            client_nonce: nonce_hex.clone(),
        },
        P2P_DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await?;
    let hello = read_frame::<ServerFrame>(&mut recv, P2P_DEFAULT_HANDSHAKE_TIMEOUT).await?;
    let (server_nonce_hex, _server_signature) = match hello {
        ServerFrame::ServerHello {
            protocol,
            version,
            server_device_id,
            client_nonce,
            server_nonce,
            signature,
        } => {
            if protocol != P2P_PROTOCOL
                || version != P2P_PROTOCOL_VERSION
                || server_device_id != connect.listener.device_id
                || client_nonce != nonce_hex
            {
                return Err(boxed_error("原始测试客户端收到不符合预期的 ServerHello"));
            }
            (server_nonce, signature)
        }
        ServerFrame::Error { code, message } => {
            return Err(boxed_error(format!(
                "server rejected hello: {code}: {message}"
            )));
        }
        other => {
            return Err(boxed_error(format!(
                "原始测试客户端收到意外首帧：{other:?}"
            )));
        }
    };
    let server_nonce = decode_nonce(&server_nonce_hex, "server_nonce")?;
    // 真实客户端也会导出同一 QUIC/TLS 通道的绑定材料并写入 transcript；原始测试客户端必须照做，
    // 否则监听端使用 pinned 发送方公钥验签 ClientAuth 会失败。
    let channel_binding = export_channel_binding(connection)?;
    let mut signed_channel_binding = channel_binding;
    if connect.wrong_channel_binding {
        signed_channel_binding[0] ^= 0x5a;
    }
    let transcript = build_transcript(
        P2P_PROTOCOL,
        P2P_PROTOCOL_VERSION,
        &connect.sender.device_id,
        &connect.listener.device_id,
        &nonce,
        &server_nonce,
        &signed_channel_binding,
    );
    let auth_message = if connect.tamper_client_auth {
        format!(
            "tampered|{}",
            transport_auth_message(ROLE_CLIENT, &transcript)
        )
    } else {
        transport_auth_message(ROLE_CLIENT, &transcript)
    };
    let signature = connect.sender.signing_key.sign(auth_message.as_bytes())?;
    write_frame(
        &mut send,
        &ClientFrame::ClientAuth {
            signature: WireSignature::encode(&signature),
        },
        P2P_DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await?;
    match read_frame::<ServerFrame>(&mut recv, P2P_DEFAULT_HANDSHAKE_TIMEOUT).await? {
        ServerFrame::AuthOk => {}
        ServerFrame::Error { code, message } => {
            return Err(boxed_error(format!(
                "server rejected auth: {code}: {message}"
            )));
        }
        other => {
            return Err(boxed_error(format!(
                "原始测试客户端收到意外认证响应：{other:?}"
            )));
        }
    }
    Ok((send, recv, transcript))
}

/// 发送 FileOffer 并读取下一帧；`signed_message_override` 用于构造“签名与字段不匹配”的坏签名。
async fn raw_send_offer(
    peer: &mut RawPeer,
    sender: &TestDevice,
    file_name: &str,
    size_bytes: u64,
    sha256_hex: &str,
    signed_message_override: Option<&str>,
) -> Result<ServerFrame, BoxError> {
    let message = signed_message_override
        .map(str::to_string)
        .unwrap_or_else(|| file_offer_message(&peer.transcript, file_name, size_bytes, sha256_hex));
    let signature = sender.signing_key.sign(message.as_bytes())?;
    write_frame(
        &mut peer.send,
        &ClientFrame::FileOffer {
            file_name: file_name.to_string(),
            size_bytes,
            sha256_hex: sha256_hex.to_string(),
            signature: WireSignature::encode(&signature),
        },
        P2P_DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await?;
    Ok(read_frame::<ServerFrame>(&mut peer.recv, P2P_DEFAULT_HANDSHAKE_TIMEOUT).await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_listener_rejects_malicious_filenames_bad_signatures_and_replayed_nonces(
) -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let recv_dir = tempfile::tempdir()?;
    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;

    let payload = b"malicious header probe payload";
    let payload_hash = sha256_hex_of(payload);

    // 1) 认证通过但清单文件名非法（即使发送方对非法名做了有效签名）：逐一拒绝且不落盘。
    let too_long = format!("{}.txt", "a".repeat(260));
    let bad_names: Vec<&str> = vec![
        "../escape.txt",
        "..\\escape.txt",
        "sub/dir.txt",
        "sub\\dir.txt",
        "CON",
        "con.txt",
        "a\0b",
        "trail. ",
        "a:b",
        &too_long,
    ];
    for bad_name in &bad_names {
        let mut peer = raw_connect(RawConnect {
            sender: &sender,
            listener: &listener,
            addr,
            client_nonce: None,
            tamper_client_auth: false,
            wrong_channel_binding: false,
            claimed_recipient_device_id: None,
        })
        .await?;
        let reply = raw_send_offer(
            &mut peer,
            &sender,
            bad_name,
            payload.len() as u64,
            &payload_hash,
            None,
        )
        .await?;
        match reply {
            ServerFrame::Error { code, .. } => assert_eq!(
                code, "COMMON_VALIDATION_ERROR",
                "非法文件名 {bad_name:?} 应以 Validation 拒绝"
            ),
            other => {
                return Err(boxed_error(format!(
                    "非法文件名 {bad_name:?} 未被拒绝，收到：{other:?}"
                )));
            }
        }
        peer.shutdown().await;
        assert_recv_dir_empty(recv_dir.path())?;
    }

    // 2) 文件清单签名被篡改（字段有效签名但签名消息不匹配）：AUTH_FORBIDDEN。
    let mut peer = raw_connect(RawConnect {
        sender: &sender,
        listener: &listener,
        addr,
        client_nonce: None,
        tamper_client_auth: false,
        wrong_channel_binding: false,
        claimed_recipient_device_id: None,
    })
    .await?;
    let reply = raw_send_offer(
        &mut peer,
        &sender,
        "tampered-offer.txt",
        payload.len() as u64,
        &payload_hash,
        Some("YUSUO-P2P-FILE-OFFER-V1|tampered"),
    )
    .await?;
    match reply {
        ServerFrame::Error { code, .. } => assert_eq!(code, "AUTH_FORBIDDEN"),
        other => {
            return Err(boxed_error(format!(
                "篡改文件清单签名未被拒绝，收到：{other:?}"
            )));
        }
    }
    peer.shutdown().await;
    assert_recv_dir_empty(recv_dir.path())?;

    // 3) ClientAuth 混合签名错误：监听端拒绝握手（Error AUTH_FORBIDDEN，不发送 AuthOk）。
    let err = match raw_connect(RawConnect {
        sender: &sender,
        listener: &listener,
        addr,
        client_nonce: None,
        tamper_client_auth: true,
        wrong_channel_binding: false,
        claimed_recipient_device_id: None,
    })
    .await
    {
        Err(err) => err,
        Ok(_) => return Err(boxed_error("篡改 ClientAuth 签名不应通过认证")),
    };
    assert!(
        err.to_string().contains("AUTH_FORBIDDEN"),
        "坏客户端签名应得到 AUTH_FORBIDDEN，实际：{err}"
    );

    // 3b) ClientAuth 签名所绑定的 TLS 通道材料与监听端本通道不一致：等价于把真实发送方在另一条
    //     TLS 连接上签出的 ClientAuth 中继过来，监听端必须拒绝且不得进入 AuthOk/文件阶段。
    let err = match raw_connect(RawConnect {
        sender: &sender,
        listener: &listener,
        addr,
        client_nonce: None,
        tamper_client_auth: false,
        wrong_channel_binding: true,
        claimed_recipient_device_id: None,
    })
    .await
    {
        Err(err) => err,
        Ok(_) => return Err(boxed_error("通道绑定不一致的 ClientAuth 不应通过认证")),
    };
    assert!(
        err.to_string().contains("AUTH_FORBIDDEN"),
        "ClientAuth 通道绑定不一致应得到 AUTH_FORBIDDEN，实际：{err}"
    );

    // 4) ClientHello 声称的接收方设备与本机不符：握手前即拒绝。
    let err = match raw_connect(RawConnect {
        sender: &sender,
        listener: &listener,
        addr,
        client_nonce: None,
        tamper_client_auth: false,
        wrong_channel_binding: false,
        claimed_recipient_device_id: Some(&sender.device_id),
    })
    .await
    {
        Err(err) => err,
        Ok(_) => return Err(boxed_error("接收方设备 ID 不匹配的 ClientHello 不应被接受")),
    };
    assert!(
        err.to_string().contains("AUTH_FORBIDDEN"),
        "接收方 ID 不匹配应得到 AUTH_FORBIDDEN，实际：{err}"
    );

    // 5) nonce 重放：先完成一次真实认证（随后不发清单直接断开），再用同一 client_nonce 重连。
    let replay_nonce = random_nonce()?;
    let first = raw_connect(RawConnect {
        sender: &sender,
        listener: &listener,
        addr,
        client_nonce: Some(replay_nonce),
        tamper_client_auth: false,
        wrong_channel_binding: false,
        claimed_recipient_device_id: None,
    })
    .await?;
    first.shutdown().await;
    let err = match raw_connect(RawConnect {
        sender: &sender,
        listener: &listener,
        addr,
        client_nonce: Some(replay_nonce),
        tamper_client_auth: false,
        wrong_channel_binding: false,
        claimed_recipient_device_id: None,
    })
    .await
    {
        Err(err) => err,
        Ok(_) => return Err(boxed_error("重复 client_nonce 的重放连接不应被接受")),
    };
    let replay_error = err.to_string();
    assert!(
        replay_error.contains("AUTH_FORBIDDEN") && replay_error.contains("重放"),
        "nonce 重放应得到 AUTH_FORBIDDEN/重放拒绝，实际：{replay_error}"
    );

    // 所有恶意尝试均未产生文件，且监听端仍存活（失败连接不计入 max_files）。
    assert_recv_dir_empty(recv_dir.path())?;
    assert_no_temp_leftovers(recv_dir.path())?;
    assert!(!task.is_finished(), "恶意连接不应让监听端提前退出");
    abort_receiver(task).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_listener_rejects_hash_and_size_mismatch_and_cleans_temp_files() -> Result<(), BoxError>
{
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let recv_dir = tempfile::tempdir()?;
    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;
    let payload = deterministic_payload(P2P_CHUNK_BYTES + 100);

    // 1) 清单签名有效但声明的 SHA-256 与实际发送字节不符：先接收后校验失败 → 清理临时文件。
    let wrong_hash = sha256_hex_of(b"a different file");
    let mut peer = raw_connect(RawConnect {
        sender: &sender,
        listener: &listener,
        addr,
        client_nonce: None,
        tamper_client_auth: false,
        wrong_channel_binding: false,
        claimed_recipient_device_id: None,
    })
    .await?;
    let accepted = raw_send_offer(
        &mut peer,
        &sender,
        "hash-mismatch.bin",
        payload.len() as u64,
        &wrong_hash,
        None,
    )
    .await?;
    assert_eq!(accepted, ServerFrame::FileAccepted);
    peer.send.write_all(&payload).await?;
    peer.send.finish()?;
    let reply = read_frame::<ServerFrame>(&mut peer.recv, P2P_DEFAULT_HANDSHAKE_TIMEOUT).await?;
    match reply {
        ServerFrame::Error { code, message } => {
            assert_eq!(code, "COMMON_VALIDATION_ERROR");
            assert!(message.contains("SHA-256"), "应报告哈希校验失败：{message}");
        }
        other => {
            return Err(boxed_error(format!(
                "哈希不符应返回 Error，实际：{other:?}"
            )));
        }
    }
    peer.shutdown().await;
    assert_recv_dir_empty(recv_dir.path())?;
    assert_no_temp_leftovers(recv_dir.path())?;

    // 2) 声明大小与实际发送字节数不符（发送方提前结束流）：读取失败 → 清理临时文件。
    let actual_hash = sha256_hex_of(&payload);
    let mut peer = raw_connect(RawConnect {
        sender: &sender,
        listener: &listener,
        addr,
        client_nonce: None,
        tamper_client_auth: false,
        wrong_channel_binding: false,
        claimed_recipient_device_id: None,
    })
    .await?;
    let accepted = raw_send_offer(
        &mut peer,
        &sender,
        "short-body.bin",
        payload.len() as u64,
        &actual_hash,
        None,
    )
    .await?;
    assert_eq!(accepted, ServerFrame::FileAccepted);
    peer.send.write_all(&payload[..payload.len() - 5]).await?;
    peer.send.finish()?;
    let reply = timeout(
        Duration::from_secs(15),
        read_frame::<ServerFrame>(&mut peer.recv, P2P_DEFAULT_HANDSHAKE_TIMEOUT),
    )
    .await
    .map_err(|_| boxed_error("实际字节数不足时监听端未在限定时间内拒绝"))??;
    match reply {
        ServerFrame::Error { code, .. } => assert_eq!(code, "COMMON_VALIDATION_ERROR"),
        other => {
            return Err(boxed_error(format!(
                "实际字节不足应返回 Error，实际：{other:?}"
            )));
        }
    }
    peer.shutdown().await;
    assert_recv_dir_empty(recv_dir.path())?;
    assert_no_temp_leftovers(recv_dir.path())?;
    assert!(!task.is_finished());
    abort_receiver(task).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// 符号链接不覆盖/不跟随（Unix 系平台；Android 仅编译不运行，Linux CI 可运行）
// ---------------------------------------------------------------------------

/// 测试专用伪造监听端：使用正确协议格式与正确接收方设备 ID 发送 ServerHello；`signing_key` 由
/// 测试指定（攻击者密钥或真实接收方密钥），`wrong_channel_binding` 为 true 时故意用与本次 TLS
/// 导出值不同的通道绑定材料构造并签名 transcript（模拟主动中间人在另一条 TLS 连接上中继到的
/// 签名）。返回是否错误地收到了 ClientAuth。
async fn run_rogue_server(
    endpoint: Endpoint,
    signing_key: Arc<HybridSigningKey>,
    wrong_channel_binding: bool,
) -> CoreResult<bool> {
    let incoming = match timeout(P2P_DEFAULT_HANDSHAKE_TIMEOUT, endpoint.accept()).await {
        Ok(Some(incoming)) => incoming,
        Ok(None) => return Err(CoreError::Validation("伪造监听端端点已关闭".to_string())),
        Err(_) => return Err(timeout_error("伪造监听端等待连接超时")),
    };
    let connection = match timeout(P2P_DEFAULT_HANDSHAKE_TIMEOUT, incoming).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(err)) => {
            return Err(transport_error(format!("伪造监听端 QUIC 握手失败：{err}")));
        }
        Err(_) => return Err(timeout_error("伪造监听端 QUIC 握手超时")),
    };
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .map_err(|err| transport_error(format!("伪造监听端等待发送方双向流失败：{err}")))?;
    let hello = read_frame::<ClientFrame>(&mut recv, P2P_DEFAULT_HANDSHAKE_TIMEOUT).await?;
    let ClientFrame::ClientHello {
        sender_device_id,
        recipient_device_id,
        client_nonce,
        ..
    } = hello
    else {
        return Err(protocol_error("伪造监听端预期收到 client_hello"));
    };
    let client_nonce_bytes = decode_nonce(&client_nonce, "client_nonce")?;
    let server_nonce = random_nonce()?;
    // 伪造监听端真实导出了自己这条 TLS 连接的通道绑定材料；wrong_channel_binding 则模拟它签的是
    // 另一条 TLS 通道（真实接收方那一腿）上的 transcript。
    let real_channel_binding = export_channel_binding(&connection)?;
    let mut signed_channel_binding = real_channel_binding;
    if wrong_channel_binding {
        signed_channel_binding[0] ^= 0x5a;
    }
    let transcript = build_transcript(
        P2P_PROTOCOL,
        P2P_PROTOCOL_VERSION,
        &sender_device_id,
        &recipient_device_id,
        &client_nonce_bytes,
        &server_nonce,
        &signed_channel_binding,
    );
    // 格式与设备 ID 完全正确；发送方必须用 peer_cache 中物理验证的接收方公钥对“包含本通道导出
    // 值”的 transcript 验签并失败，不得继续发送 ClientAuth 或文件数据。
    let forged_signature =
        signing_key.sign(transport_auth_message(ROLE_SERVER, &transcript).as_bytes())?;
    write_frame(
        &mut send,
        &ServerFrame::ServerHello {
            protocol: P2P_PROTOCOL.to_string(),
            version: P2P_PROTOCOL_VERSION,
            server_device_id: recipient_device_id.clone(),
            client_nonce: client_nonce.clone(),
            server_nonce: encode_nonce(&server_nonce),
            signature: WireSignature::encode(&forged_signature),
        },
        P2P_DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await?;
    let next = timeout(
        Duration::from_secs(5),
        read_frame::<ClientFrame>(&mut recv, P2P_DEFAULT_HANDSHAKE_TIMEOUT),
    )
    .await;
    let saw_client_auth = matches!(next, Ok(Ok(ClientFrame::ClientAuth { .. })));
    let _ = timeout(P2P_CLOSE_GRACE, connection.closed()).await;
    connection.close(0_u32.into(), b"rogue done");
    let _ = timeout(P2P_CLOSE_GRACE, endpoint.wait_idle()).await;
    Ok(saw_client_auth)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_sender_rejects_forged_server_signature_from_rogue_listener() -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let send_dir = tempfile::tempdir()?;
    let source = write_test_file(
        send_dir.path(),
        "payload.bin",
        b"must not be sent to a forged server",
    )?;

    let rogue_endpoint = Endpoint::server(
        build_server_quic_config()?,
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )?;
    let rogue_addr = rogue_endpoint
        .local_addr()
        .map_err(|err| transport_error(format!("伪造监听端读取本地地址失败：{err}")))?;
    let attacker_key = HybridSigningKey::generate()?;
    let rogue_task = tokio::spawn(run_rogue_server(
        rogue_endpoint,
        Arc::new(attacker_key),
        false,
    ));

    let result = timeout(
        Duration::from_secs(15),
        sender
            .core
            .p2p_send_file(&listener.device_id, rogue_addr, &source, None),
    )
    .await
    .map_err(|_| boxed_error("发送方在伪造服务端签名场景下超时"))?;
    match result {
        Err(CoreError::Forbidden(message)) => assert!(
            message.contains("接收方身份认证失败") && message.contains("ServerHello"),
            "伪造服务端签名的拒绝原因不明确：{message}"
        ),
        other => {
            return Err(boxed_error(format!(
                "伪造服务端签名应得到 Forbidden，实际：{other:?}"
            )));
        }
    }
    let joined = timeout(Duration::from_secs(10), rogue_task)
        .await
        .map_err(|_| boxed_error("伪造监听端任务未在限定时间内结束"))?;
    let saw_client_auth =
        joined.map_err(|err| boxed_error(format!("伪造监听端任务异常结束：{err}")))??;
    assert!(
        !saw_client_auth,
        "发送方必须在校验 ServerHello 失败后立即关闭连接，不得发送 ClientAuth"
    );
    Ok(())
}

/// 高价值安全回归：即使伪造监听端持有真实接收方的混合签名密钥（发送方 `peer_cache` 中 pin 的
/// 公钥），只要它签名的 transcript 使用了**另一条 TLS 连接**的通道绑定材料（即主动中间人
/// 中继真实接收方在另一腿签出的 ServerHello），发送方也必须拒绝，且不得发送 ClientAuth。
/// 这证明 TLS exporter 通道绑定实际参与了签名校验（而不仅是文档约定）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_sender_rejects_server_signature_bound_to_a_different_tls_channel(
) -> Result<(), BoxError> {
    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let send_dir = tempfile::tempdir()?;
    let source = write_test_file(
        send_dir.path(),
        "payload.bin",
        b"must not be sent when channel binding mismatches",
    )?;

    let rogue_endpoint = Endpoint::server(
        build_server_quic_config()?,
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )?;
    let rogue_addr = rogue_endpoint
        .local_addr()
        .map_err(|err| transport_error(format!("伪造监听端读取本地地址失败：{err}")))?;
    // 真实接收方密钥 + 错误通道绑定：等价于 MITM 把真实接收方在另一条 TLS 连接上签出的
    // ServerHello 原样中继给发送方。
    let rogue_task = tokio::spawn(run_rogue_server(
        rogue_endpoint,
        listener.signing_key.clone(),
        true,
    ));

    let result = timeout(
        Duration::from_secs(15),
        sender
            .core
            .p2p_send_file(&listener.device_id, rogue_addr, &source, None),
    )
    .await
    .map_err(|_| boxed_error("发送方在通道绑定不一致场景下超时"))?;
    match result {
        Err(CoreError::Forbidden(message)) => assert!(
            message.contains("接收方身份认证失败") && message.contains("ServerHello"),
            "通道绑定不一致的拒绝原因不明确：{message}"
        ),
        other => {
            return Err(boxed_error(format!(
                "通道绑定不一致应得到 Forbidden，实际：{other:?}"
            )));
        }
    }
    let joined = timeout(Duration::from_secs(10), rogue_task)
        .await
        .map_err(|_| boxed_error("伪造监听端任务未在限定时间内结束"))?;
    let saw_client_auth =
        joined.map_err(|err| boxed_error(format!("伪造监听端任务异常结束：{err}")))??;
    assert!(
        !saw_client_auth,
        "通道绑定不一致时发送方必须立即关闭连接，不得发送 ClientAuth"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_existing_symlink_is_never_overwritten_or_followed() -> Result<(), BoxError> {
    use std::os::unix::fs::symlink;

    let listener = TestDevice::new(LISTENER_USER_ID)?;
    let sender = TestDevice::new(SENDER_USER_ID)?;
    trust_both_ways(&listener, &sender)?;

    let recv_dir = tempfile::tempdir()?;
    let outside_dir = tempfile::tempdir()?;
    let send_dir = tempfile::tempdir()?;
    let outside_target = write_test_file(outside_dir.path(), "outside.txt", b"DO NOT OVERWRITE")?;
    symlink(&outside_target, recv_dir.path().join("report.txt"))?;

    let payload = deterministic_payload(P2P_CHUNK_BYTES + 5);
    let source = write_test_file(send_dir.path(), "report.txt", &payload)?;

    let (ready_rx, task) = spawn_receiver(
        listener.core.clone(),
        recv_dir.path().to_path_buf(),
        1,
        None,
    );
    let invite = await_invite(ready_rx).await?;
    let addr = loopback_addr(&invite)?;
    let outcome = timeout(
        Duration::from_secs(30),
        sender
            .core
            .p2p_send_file(&listener.device_id, addr, &source, None),
    )
    .await??;
    // 硬链接在目标已存在（含符号链接）时返回 EEXIST → 确定性改名为 "report (1).txt"。
    assert_eq!(outcome.saved_name, "report (1).txt");

    let outcomes = finish_receiver(task).await?;
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].saved_name, "report (1).txt");
    // 符号链接及其指向的外部文件均未被改写。
    assert_eq!(
        std::fs::read_link(recv_dir.path().join("report.txt"))?,
        outside_target
    );
    assert_eq!(std::fs::read(&outside_target)?, b"DO NOT OVERWRITE");
    assert_eq!(std::fs::read(&outcomes[0].saved_path)?, payload);
    assert_no_temp_leftovers(recv_dir.path())?;
    Ok(())
}
