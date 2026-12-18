//! 模块职责: 实现语梭 V1.1.0 可选端到端加密（E2EE）客户端密码协议（单聊混合 KEM + 私密小群 Sender Keys）。
//! 关键依赖: aws-lc-rs (AES-256-GCM / CSPRNG), vault (X25519 + ML-KEM-768 1292B 混合信封), zeroize。
//! 安全不变量:
//!   1. 单聊消息逐条生成随机 256-bit 消息密钥，用双方 `peer_cache` 混合公钥（X25519+ML-KEM-768）封装，
//!      正文用 AES-256-GCM 加密，AAD 强绑定 `YUSUO-E2EE-DM-V1|conversation_id|client_msg_id|sender_device_id`。
//!   2. 私密小群每位成员按 `key_epoch` 生成随机 256-bit `SenderKey`，通过混合 KEM 信封分发给当前成员设备；
//!      群消息 AAD 强绑定 `YUSUO-E2EE-GROUP-V1|conversation_id|client_msg_id|sender_device_id|key_epoch`。
//!   3. 任意字段篡改、跨会话/跨消息重放、纪元不匹配或非预期接收方均失败关闭，绝不降级明文。
//!
//! 运维关联: 密文 JSON 结构与 `apps/server/src/yusuo_server/modules/chat/service.py` 中
//! `_validate_e2ee_message_envelope` 严格对齐。

use std::collections::BTreeMap;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::rand;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{CoreError, CoreResult};
use crate::vault::{wrap_raw_secret_key, VaultEnvelope, VaultKemKeyPair, VaultPublicKey};

const E2EE_VERSION: u8 = 1;
const E2EE_ALG: &str = "AES-256-GCM";

/// E2EE 规范密文信封（单聊与私密小群共用 JSON 载体，服务端仅透传校验结构）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeMessageEnvelope {
    /// 协议版本号（固定为 1）。
    pub v: u8,
    /// 加密模式：`dm` 或 `group`。
    pub mode: String,
    /// 对称认证加密算法（固定为 `AES-256-GCM`）。
    pub alg: String,
    /// 发送设备规范 UUID。
    pub sender_device_id: String,
    /// 群组 SenderKey 密钥纪元（仅 `group` 模式携带）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_epoch: Option<u32>,
    /// 96-bit 随机 Nonce（标准 Base64）。
    pub nonce_b64: String,
    /// AES-256-GCM 密文与 128-bit 认证标签（标准 Base64）。
    pub ciphertext_b64: String,
    /// 单聊模式下面向各目标设备（含发件人本机副本）的 1292B 混合 KEM 密钥信封映射。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelopes: Option<BTreeMap<String, String>>,
}

fn e2ee_error(message: &str) -> CoreError {
    CoreError::Validation(format!("E2EE 加解密失败：{message}"))
}

fn random_bytes<const N: usize>() -> CoreResult<[u8; N]> {
    let mut bytes = [0_u8; N];
    rand::fill(&mut bytes).map_err(|_| e2ee_error("CSPRNG 生成随机字节失败"))?;
    Ok(bytes)
}

fn build_dm_aad(conversation_id: &str, client_msg_id: &str, sender_device_id: &str) -> Vec<u8> {
    format!("YUSUO-E2EE-DM-V1|{conversation_id}|{client_msg_id}|{sender_device_id}").into_bytes()
}

fn build_group_aad(
    conversation_id: &str,
    client_msg_id: &str,
    sender_device_id: &str,
    key_epoch: u32,
) -> Vec<u8> {
    format!("YUSUO-E2EE-GROUP-V1|{conversation_id}|{client_msg_id}|{sender_device_id}|{key_epoch}")
        .into_bytes()
}

fn context_hash(domain: &str, parts: &[&str]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    for part in parts {
        hasher.update(b"|");
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn aes_gcm_seal(
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> CoreResult<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| e2ee_error("初始化 AES-256-GCM 密钥失败"))?;
    let aead = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce_bytes),
        Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| e2ee_error("AES-256-GCM 加密失败"))?;
    Ok(in_out)
}

fn aes_gcm_open(
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> CoreResult<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| e2ee_error("初始化 AES-256-GCM 密钥失败"))?;
    let aead = LessSafeKey::new(unbound);
    let mut in_out = ciphertext.to_vec();
    let opened = aead
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| e2ee_error("AES-256-GCM 认证标签或 AAD 校验失败"))?;
    Ok(opened.to_vec())
}

/// 生成一把新的 256-bit 随机群组 `SenderKey`。
pub fn generate_sender_key() -> CoreResult<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(random_bytes::<32>()?))
}

/// 使用接收方混合 KEM 公钥（`X25519 + ML-KEM-768`）封装群组 `SenderKey`，返回标准 Base64 信封。
pub fn seal_sender_key_for_device(
    conversation_id: &str,
    sender_device_id: &str,
    key_epoch: u32,
    sender_key: &[u8; 32],
    recipient_public: &VaultPublicKey,
) -> CoreResult<String> {
    let conv_uuid = Uuid::parse_str(conversation_id)
        .map_err(|_| e2ee_error("conversation_id 必须为合法 UUID"))?;
    let epoch_str = key_epoch.to_string();
    let hash = context_hash(
        "YUSUO-E2EE-SENDER-KEY-V1",
        &[conversation_id, sender_device_id, &epoch_str],
    );
    let envelope = wrap_raw_secret_key(recipient_public, conv_uuid, hash, sender_key)?;
    Ok(envelope.to_base64())
}

/// 使用本机混合 KEM 私钥解封群组 `SenderKey` 信封，并严格校验会话与纪元绑定。
pub fn open_sender_key_envelope(
    conversation_id: &str,
    sender_device_id: &str,
    key_epoch: u32,
    envelope_b64: &str,
    local_keypair: &VaultKemKeyPair,
) -> CoreResult<Zeroizing<[u8; 32]>> {
    let conv_uuid = Uuid::parse_str(conversation_id)
        .map_err(|_| e2ee_error("conversation_id 必须为合法 UUID"))?;
    let raw = BASE64_STANDARD
        .decode(envelope_b64)
        .map_err(|_| e2ee_error("SenderKey 信封 Base64 解码失败"))?;
    let envelope = VaultEnvelope::from_bytes(&raw)?;
    let epoch_str = key_epoch.to_string();
    let hash = context_hash(
        "YUSUO-E2EE-SENDER-KEY-V1",
        &[conversation_id, sender_device_id, &epoch_str],
    );
    local_keypair.unwrap_raw_secret_key(&envelope, conv_uuid, &hash)
}

/// 加密单聊 E2EE 消息：为接收方设备与发件人本机分别封装混合 KEM 信封，返回规范 JSON 字符串。
pub fn encrypt_dm_message(
    conversation_id: &str,
    client_msg_id: &str,
    sender_device_id: &str,
    sender_public: &VaultPublicKey,
    recipients: &[(&str, &VaultPublicKey)],
    plaintext: &str,
) -> CoreResult<String> {
    let conv_uuid = Uuid::parse_str(conversation_id)
        .map_err(|_| e2ee_error("conversation_id 必须为合法 UUID"))?;
    let _ = Uuid::parse_str(sender_device_id)
        .map_err(|_| e2ee_error("sender_device_id 必须为合法 UUID"))?;
    if recipients.is_empty() {
        return Err(e2ee_error("单聊 E2EE 至少需要一个接收方设备公钥"));
    }

    let msg_key = Zeroizing::new(random_bytes::<32>()?);
    let nonce = random_bytes::<12>()?;
    let aad = build_dm_aad(conversation_id, client_msg_id, sender_device_id);
    let ciphertext = aes_gcm_seal(&msg_key, &nonce, &aad, plaintext.as_bytes())?;

    let hash = context_hash(
        "YUSUO-E2EE-DM-KEY-V1",
        &[conversation_id, client_msg_id, sender_device_id],
    );
    let mut envelopes = BTreeMap::new();
    let self_env = wrap_raw_secret_key(sender_public, conv_uuid, hash, &msg_key)?;
    envelopes.insert(sender_device_id.to_string(), self_env.to_base64());
    for (dev_id, pub_key) in recipients {
        let env = wrap_raw_secret_key(pub_key, conv_uuid, hash, &msg_key)?;
        envelopes.insert((*dev_id).to_string(), env.to_base64());
    }

    let payload = E2eeMessageEnvelope {
        v: E2EE_VERSION,
        mode: "dm".to_string(),
        alg: E2EE_ALG.to_string(),
        sender_device_id: sender_device_id.to_string(),
        key_epoch: None,
        nonce_b64: BASE64_STANDARD.encode(nonce),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
        envelopes: Some(envelopes),
    };
    serde_json::to_string(&payload).map_err(|e| e2ee_error(&format!("序列化单聊密文信封失败：{e}")))
}

/// 解密单聊 E2EE 消息，返回明文 UTF-8 字符串（供本地展示与本机 FTS5 索引）。
pub fn decrypt_dm_message(
    conversation_id: &str,
    client_msg_id: &str,
    local_device_id: &str,
    local_keypair: &VaultKemKeyPair,
    envelope_json: &str,
) -> CoreResult<String> {
    let conv_uuid = Uuid::parse_str(conversation_id)
        .map_err(|_| e2ee_error("conversation_id 必须为合法 UUID"))?;
    let parsed: E2eeMessageEnvelope =
        serde_json::from_str(envelope_json).map_err(|_| e2ee_error("单聊密文 JSON 格式无效"))?;
    if parsed.v != E2EE_VERSION || parsed.mode != "dm" || parsed.alg != E2EE_ALG {
        return Err(e2ee_error("单聊密文版本、模式或算法不受支持"));
    }
    let envelopes = parsed
        .envelopes
        .as_ref()
        .ok_or_else(|| e2ee_error("单聊密文缺少设备密钥信封"))?;
    let my_env_b64 = envelopes
        .get(local_device_id)
        .ok_or_else(|| e2ee_error("该单聊密文未包含面向当前设备的密钥信封"))?;
    let raw_env = BASE64_STANDARD
        .decode(my_env_b64)
        .map_err(|_| e2ee_error("单聊设备密钥信封 Base64 无效"))?;
    let kem_env = VaultEnvelope::from_bytes(&raw_env)?;

    let hash = context_hash(
        "YUSUO-E2EE-DM-KEY-V1",
        &[conversation_id, client_msg_id, &parsed.sender_device_id],
    );
    let msg_key = local_keypair.unwrap_raw_secret_key(&kem_env, conv_uuid, &hash)?;

    let nonce_vec = BASE64_STANDARD
        .decode(&parsed.nonce_b64)
        .map_err(|_| e2ee_error("nonce_b64 解码失败"))?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| e2ee_error("nonce 长度必须为 12 字节"))?;
    let ciphertext = BASE64_STANDARD
        .decode(&parsed.ciphertext_b64)
        .map_err(|_| e2ee_error("ciphertext_b64 解码失败"))?;
    let aad = build_dm_aad(conversation_id, client_msg_id, &parsed.sender_device_id);
    let plaintext = aes_gcm_open(&msg_key, &nonce, &aad, &ciphertext)?;
    String::from_utf8(plaintext).map_err(|_| e2ee_error("解密后的单聊消息不是有效 UTF-8"))
}

/// 使用当前纪元的群组 `SenderKey` 加密私密小群消息，返回规范 JSON 字符串。
pub fn encrypt_group_message(
    conversation_id: &str,
    client_msg_id: &str,
    sender_device_id: &str,
    key_epoch: u32,
    sender_key: &[u8; 32],
    plaintext: &str,
) -> CoreResult<String> {
    if key_epoch == 0 {
        return Err(e2ee_error("key_epoch 必须为正整数"));
    }
    let _ = Uuid::parse_str(conversation_id)
        .map_err(|_| e2ee_error("conversation_id 必须为合法 UUID"))?;
    let _ = Uuid::parse_str(sender_device_id)
        .map_err(|_| e2ee_error("sender_device_id 必须为合法 UUID"))?;

    let nonce = random_bytes::<12>()?;
    let aad = build_group_aad(conversation_id, client_msg_id, sender_device_id, key_epoch);
    let ciphertext = aes_gcm_seal(sender_key, &nonce, &aad, plaintext.as_bytes())?;

    let payload = E2eeMessageEnvelope {
        v: E2EE_VERSION,
        mode: "group".to_string(),
        alg: E2EE_ALG.to_string(),
        sender_device_id: sender_device_id.to_string(),
        key_epoch: Some(key_epoch),
        nonce_b64: BASE64_STANDARD.encode(nonce),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
        envelopes: None,
    };
    serde_json::to_string(&payload).map_err(|e| e2ee_error(&format!("序列化群密文信封失败：{e}")))
}

/// 使用对应纪元的 `SenderKey` 解密私密小群 E2EE 消息。
pub fn decrypt_group_message(
    conversation_id: &str,
    client_msg_id: &str,
    expected_epoch: u32,
    sender_key: &[u8; 32],
    envelope_json: &str,
) -> CoreResult<String> {
    let parsed: E2eeMessageEnvelope =
        serde_json::from_str(envelope_json).map_err(|_| e2ee_error("群密文 JSON 格式无效"))?;
    if parsed.v != E2EE_VERSION || parsed.mode != "group" || parsed.alg != E2EE_ALG {
        return Err(e2ee_error("群密文版本、模式或算法不受支持"));
    }
    let key_epoch = parsed
        .key_epoch
        .ok_or_else(|| e2ee_error("群密文缺少 key_epoch"))?;
    if key_epoch != expected_epoch {
        return Err(e2ee_error("群密文 key_epoch 与本地 SenderKey 纪元不匹配"));
    }
    let nonce_vec = BASE64_STANDARD
        .decode(&parsed.nonce_b64)
        .map_err(|_| e2ee_error("nonce_b64 解码失败"))?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| e2ee_error("nonce 长度必须为 12 字节"))?;
    let ciphertext = BASE64_STANDARD
        .decode(&parsed.ciphertext_b64)
        .map_err(|_| e2ee_error("ciphertext_b64 解码失败"))?;
    let aad = build_group_aad(
        conversation_id,
        client_msg_id,
        &parsed.sender_device_id,
        key_epoch,
    );
    let plaintext = aes_gcm_open(sender_key, &nonce, &aad, &ciphertext)?;
    String::from_utf8(plaintext).map_err(|_| e2ee_error("解密后的群消息不是有效 UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dm_e2ee_roundtrip_self_copy_and_aad_tamper_rejection() -> CoreResult<()> {
        let alice = VaultKemKeyPair::generate()?;
        let bob = VaultKemKeyPair::generate()?;
        let mallory = VaultKemKeyPair::generate()?;

        let conv_id = Uuid::now_v7().to_string();
        let other_conv_id = Uuid::now_v7().to_string();
        let alice_dev = Uuid::now_v7().to_string();
        let bob_dev = Uuid::now_v7().to_string();
        let msg_id = "dm-e2ee-msg-0001";
        let secret = "机密单聊正文：抗量子 X25519+ML-KEM-768 端到端加密";

        let envelope = encrypt_dm_message(
            &conv_id,
            msg_id,
            &alice_dev,
            alice.public_key(),
            &[(&bob_dev, bob.public_key())],
            secret,
        )?;
        assert!(!envelope.contains(secret));

        // 接收方与发送方本机副本均可解密
        assert_eq!(
            decrypt_dm_message(&conv_id, msg_id, &bob_dev, &bob, &envelope)?,
            secret
        );
        assert_eq!(
            decrypt_dm_message(&conv_id, msg_id, &alice_dev, &alice, &envelope)?,
            secret
        );

        // 第三方密钥、跨会话重放、跨消息重放全部失败关闭
        assert!(decrypt_dm_message(&conv_id, msg_id, &bob_dev, &mallory, &envelope).is_err());
        assert!(decrypt_dm_message(&other_conv_id, msg_id, &bob_dev, &bob, &envelope).is_err());
        assert!(decrypt_dm_message(&conv_id, "other-msg-id", &bob_dev, &bob, &envelope).is_err());
        Ok(())
    }

    #[test]
    fn group_sender_key_distribution_and_epoch_rotation_isolate_removed_member() -> CoreResult<()> {
        let alice = VaultKemKeyPair::generate()?;
        let bob = VaultKemKeyPair::generate()?;
        let charlie = VaultKemKeyPair::generate()?;

        let conv_id = Uuid::now_v7().to_string();
        let alice_dev = Uuid::now_v7().to_string();

        // Epoch 1: Alice 分发 SenderKey 给 Bob 与 Charlie
        let key_v1 = generate_sender_key()?;
        let env_for_bob =
            seal_sender_key_for_device(&conv_id, &alice_dev, 1, &key_v1, bob.public_key())?;
        let env_for_charlie =
            seal_sender_key_for_device(&conv_id, &alice_dev, 1, &key_v1, charlie.public_key())?;

        let bob_key_v1 = open_sender_key_envelope(&conv_id, &alice_dev, 1, &env_for_bob, &bob)?;
        let charlie_key_v1 =
            open_sender_key_envelope(&conv_id, &alice_dev, 1, &env_for_charlie, &charlie)?;
        assert_eq!(*bob_key_v1, *key_v1);
        assert_eq!(*charlie_key_v1, *key_v1);
        // 纪元篡改解封失败
        assert!(open_sender_key_envelope(&conv_id, &alice_dev, 2, &env_for_bob, &bob).is_err());

        let ct_v1 =
            encrypt_group_message(&conv_id, "grp-msg-1", &alice_dev, 1, &key_v1, "纪元1消息")?;
        assert_eq!(
            decrypt_group_message(&conv_id, "grp-msg-1", 1, &bob_key_v1, &ct_v1)?,
            "纪元1消息"
        );
        assert_eq!(
            decrypt_group_message(&conv_id, "grp-msg-1", 1, &charlie_key_v1, &ct_v1)?,
            "纪元1消息"
        );

        // Charlie 被移出，群进入 Epoch 2：仅向 Bob 分发新 SenderKey
        let key_v2 = generate_sender_key()?;
        let env_v2_bob =
            seal_sender_key_for_device(&conv_id, &alice_dev, 2, &key_v2, bob.public_key())?;
        let bob_key_v2 = open_sender_key_envelope(&conv_id, &alice_dev, 2, &env_v2_bob, &bob)?;
        let ct_v2 =
            encrypt_group_message(&conv_id, "grp-msg-2", &alice_dev, 2, &key_v2, "纪元2机密")?;

        assert_eq!(
            decrypt_group_message(&conv_id, "grp-msg-2", 2, &bob_key_v2, &ct_v2)?,
            "纪元2机密"
        );
        // 离群成员 Charlie 持有旧密钥无法解密纪元 2 消息
        assert!(decrypt_group_message(&conv_id, "grp-msg-2", 2, &charlie_key_v1, &ct_v2).is_err());
        assert!(decrypt_group_message(&conv_id, "grp-msg-2", 1, &charlie_key_v1, &ct_v2).is_err());
        let _ = alice;
        Ok(())
    }
}
