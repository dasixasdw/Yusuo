//! V1.0 P2P CLI 真实双节点烟雾（不依赖云端或 FastAPI）：
//! 两个隔离数据目录分别写入真实设备身份与已物理核验的 peer_cache；随后真实启动
//! `yusuo p2p listen` 子进程并用 `yusuo p2p send` 发送多块文件，验证邀请/QUIC 认证/落盘。
//!
//! 运行：`cargo run -p yusuo-cli --example stage9_p2p_cli_smoke --offline -- target\stage9-p2p-cli-run`

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use yusuo_core::crypto::HybridSigningKey;
use yusuo_core::secure_store::SecureSecretStore;
use yusuo_core::vault::VaultKemKeyPair;
use yusuo_core::vault_trust::{
    cache_signed_bundle, mark_peer_key_physically_verified, sign_bundle, VaultSignedPublicKeyBundle,
};
use yusuo_core::{CoreConfig, PlatformKind, YusuoCore};

type SmokeResult<T> = Result<T, Box<dyn Error>>;

const ALICE_USER_ID: &str = "01900000-0000-7000-8000-000000001001";
const BOB_USER_ID: &str = "01900000-0000-7000-8000-000000001002";
const ISSUED_AT_MS: i64 = 1_800_000_000_000;
const FILE_NAME: &str = "p2p-cli-payload.bin";

fn text<'a>(value: &'a Value, pointer: &str, label: &str) -> SmokeResult<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{label} 缺少字段 {pointer}").into())
}

fn core_at(data_dir: &Path) -> SmokeResult<YusuoCore> {
    Ok(YusuoCore::init(CoreConfig::new(
        data_dir.to_path_buf(),
        "https://yusuo.online",
        PlatformKind::Desktop,
    ))?)
}

fn signed_bundle_for(
    core: &YusuoCore,
    user_id: &str,
) -> SmokeResult<(VaultSignedPublicKeyBundle, String, String, String)> {
    let identity = core.ensure_device_identity()?;
    let device_id = text(&identity, "/device_id", "设备身份")?.to_string();
    let seed = SecureSecretStore::for_data_dir(core.data_dir())
        .load_or_create("device_identity_v1", 64)?;
    let signer = HybridSigningKey::from_seed_bytes(&seed[..])?;
    let kem = VaultKemKeyPair::generate()?;
    let bundle = sign_bundle(&signer, user_id, &device_id, ISSUED_AT_MS, kem.public_key())?;
    let kem_fp = kem.public_key().fingerprint_sha256_hex();
    let signer_fp = signer.public_key().fingerprint_sha256_hex();
    Ok((bundle, device_id, kem_fp, signer_fp))
}

fn trust_peer(
    core: &YusuoCore,
    peer_user_id: &str,
    bundle: &VaultSignedPublicKeyBundle,
    device_id: &str,
    kem_fp: &str,
    signer_fp: &str,
) -> SmokeResult<()> {
    cache_signed_bundle(core.store(), bundle, ISSUED_AT_MS + 1_000, false)?;
    let verified = mark_peer_key_physically_verified(
        core.store(),
        peer_user_id,
        device_id,
        kem_fp,
        Some(signer_fp),
    )?;
    if !verified.physically_verified || verified.revoked {
        return Err("peer_cache 物理核验记录状态异常".into());
    }
    Ok(())
}

fn cli_binary() -> SmokeResult<PathBuf> {
    let mut path = std::env::current_exe()?;
    path.pop(); // examples
    path.pop(); // debug / release
    path.push(if cfg!(windows) { "yusuo.exe" } else { "yusuo" });
    if !path.is_file() {
        return Err(format!(
            "找不到同构建配置的 yusuo 可执行文件 {}；请先 cargo build -p yusuo-cli",
            path.display()
        )
        .into());
    }
    Ok(path)
}

fn main() -> SmokeResult<()> {
    let work_dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .ok_or("用法: stage9_p2p_cli_smoke <work_dir>")?,
    );
    if work_dir.exists() {
        fs::remove_dir_all(&work_dir)?;
    }
    fs::create_dir_all(&work_dir)?;
    let alice_dir = work_dir.join("alice");
    let bob_dir = work_dir.join("bob");
    let receive_dir = work_dir.join("received");
    let invite_path = work_dir.join("invite.json");
    let payload_path = work_dir.join(FILE_NAME);
    let payload: Vec<u8> = (0..(1_200_000 + 37))
        .map(|index| ((index * 31 + 7) % 251) as u8)
        .collect();
    fs::write(&payload_path, &payload)?;

    // 1) 两个隔离 Core 使用真实设备身份（安全存储种子由 SecureSecretStore 管理）。
    let alice = core_at(&alice_dir)?;
    let bob = core_at(&bob_dir)?;
    let (alice_bundle, alice_device_id, alice_kem_fp, alice_signer_fp) =
        signed_bundle_for(&alice, ALICE_USER_ID)?;
    let (bob_bundle, bob_device_id, bob_kem_fp, bob_signer_fp) =
        signed_bundle_for(&bob, BOB_USER_ID)?;

    // 2) 真实 peer_cache：双方都把对方签名 KEM 公钥包标记为已物理核验。
    trust_peer(
        &alice,
        BOB_USER_ID,
        &bob_bundle,
        &bob_device_id,
        &bob_kem_fp,
        &bob_signer_fp,
    )?;
    trust_peer(
        &bob,
        ALICE_USER_ID,
        &alice_bundle,
        &alice_device_id,
        &alice_kem_fp,
        &alice_signer_fp,
    )?;
    println!(
        "{}",
        json!({
            "stage": "trusted_peers_seeded",
            "alice_device_id": alice_device_id,
            "bob_device_id": bob_device_id,
            "alice_verified_bob": true,
            "bob_verified_alice": true,
        })
    );

    let cli = cli_binary()?;

    // 3) 启动真实 CLI 监听子进程（仅绑定回环地址，手动邀请）。
    let mut listener: Child = Command::new(&cli)
        .args([
            "--json",
            "p2p",
            "listen",
            "--data-dir",
            &alice_dir.to_string_lossy(),
            "--root",
            &receive_dir.to_string_lossy(),
            "--bind",
            "127.0.0.1:0",
            "--invite-out",
            &invite_path.to_string_lossy(),
            "--max-files",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("启动 p2p listen 子进程失败：{error}"))?;

    let deadline = Instant::now() + Duration::from_secs(30);
    while !invite_path.is_file() {
        if let Some(status) = listener.try_wait()? {
            let output = listener.wait_with_output()?;
            return Err(format!(
                "p2p listen 在输出邀请前退出（{status}）：{}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        if Instant::now() >= deadline {
            let _ = listener.kill();
            let _ = listener.wait();
            return Err("等待 p2p listen 输出邀请文件超时".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let invite_text = fs::read_to_string(&invite_path)?;
    let invite: Value = serde_json::from_str(&invite_text)?;
    if invite["device_id"] != alice_device_id {
        let _ = listener.kill();
        let _ = listener.wait();
        return Err("邀请中的 device_id 与 Alice 设备身份不一致".into());
    }
    println!(
        "{}",
        json!({
            "stage": "invite_ready",
            "device_id": invite["device_id"],
            "addresses": invite["addresses"],
            "port": invite["port"],
        })
    );

    // 4) 真实 CLI 发送子进程：Bob 读取邀请文件并直连 Alice，无任何云端调用。
    let send_output = Command::new(&cli)
        .args([
            "--json",
            "p2p",
            "send",
            &payload_path.to_string_lossy(),
            "--data-dir",
            &bob_dir.to_string_lossy(),
            "--invite",
            &invite_path.to_string_lossy(),
        ])
        .output()
        .map_err(|error| format!("启动 p2p send 子进程失败：{error}"))?;
    if !send_output.status.success() {
        let _ = listener.kill();
        let _ = listener.wait();
        return Err(format!(
            "p2p send 失败（{}）：stdout={} stderr={}",
            send_output.status,
            String::from_utf8_lossy(&send_output.stdout),
            String::from_utf8_lossy(&send_output.stderr)
        )
        .into());
    }
    let send_json: Value = serde_json::from_slice(&send_output.stdout)?;
    if send_json["status"] != "sent" {
        let _ = listener.kill();
        let _ = listener.wait();
        return Err(format!("p2p send 返回状态异常：{send_json}").into());
    }

    // 5) 等待监听成功接收 1 个文件并退出；校验落盘字节与结束 JSON。
    let listener_output = listener.wait_with_output()?;
    if !listener_output.status.success() {
        return Err(format!(
            "p2p listen 失败（{}）：{}",
            listener_output.status,
            String::from_utf8_lossy(&listener_output.stderr)
        )
        .into());
    }
    let listener_stdout = String::from_utf8_lossy(&listener_output.stdout);
    let complete_line = listener_stdout
        .lines()
        .rev()
        .find(|line| line.contains("\"status\":\"complete\""))
        .ok_or_else(|| {
            format!(
                "p2p listen 未输出完成 JSON：stdout={listener_stdout} stderr={}",
                String::from_utf8_lossy(&listener_output.stderr)
            )
        })?;
    let receive_json: Value = serde_json::from_str(complete_line)?;
    let received = receive_json["received"]
        .as_array()
        .and_then(|items| items.first())
        .ok_or("p2p listen 完成 JSON 缺少 received 记录")?;
    let saved_path = PathBuf::from(text(received, "/saved_path", "接收结果")?);
    let received_bytes = fs::read(&saved_path)?;
    if received_bytes != payload {
        return Err("P2P 接收文件字节与发送源不一致".into());
    }
    if send_json["size_bytes"] != payload.len() {
        return Err("p2p send 返回的 size_bytes 与源文件不一致".into());
    }
    if received["size_bytes"] != payload.len() {
        return Err("p2p listen 返回的 size_bytes 与源文件不一致".into());
    }
    println!(
        "{}",
        json!({
            "stage": "p2p_cli_transfer",
            "sender": send_json,
            "receiver": received,
            "bytes_match": true,
        })
    );
    println!(
        "{}",
        json!({
            "status": "V1.0 P2P CLI smoke PASSED",
            "protocol": "yusuo-p2p-v1",
            "transport": "QUIC + Ed25519/ML-DSA-65 pinned peer_cache auth + TLS exporter channel binding",
            "channel_binding": true,
            "cloud_calls": 0,
            "work_dir": work_dir.to_string_lossy(),
        })
    );
    Ok(())
}
