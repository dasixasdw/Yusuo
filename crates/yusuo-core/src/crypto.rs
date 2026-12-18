//! 模块职责: 为共享 Rust Core 提供真实 FIPS 204 ML-DSA-65 与 Ed25519 混合签名原语。
//! 关键依赖: aws-lc-rs (AWS-LC FIPS 204 ML-DSA-65 与 Ed25519)。
//! 安全不变量:
//!   1. 混合验签必须同时通过 Ed25519 与 ML-DSA-65，任一失败即整体拒绝。
//!   2. 拒绝任意结构性非零伪造签名；长度、公钥与消息均强绑定。
//!   3. 本模块绝不实现自研密码算法，也不在错误或日志中输出私钥种子。
//!
//! 运维关联: Stage 9 的抗量子身份、离线存证与能力令牌统一复用本模块。

use aws_lc_rs::rand;
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey, ED25519, ML_DSA_65, ML_DSA_65_SIGNING,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, CoreResult};

/// Ed25519 原始公钥长度。
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
/// Ed25519 签名长度。
pub const ED25519_SIGNATURE_BYTES: usize = 64;
/// FIPS 204 ML-DSA-65 原始公钥长度。
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
/// FIPS 204 ML-DSA-65 签名长度。
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;
/// ML-DSA-65 密钥种子长度。
pub const MLDSA65_SEED_BYTES: usize = 32;
/// 持久化混合签名种子长度：`Ed25519 32B || ML-DSA-65 32B`。
pub const HYBRID_SIGNING_SEED_BYTES: usize = ED25519_PUBLIC_KEY_BYTES + MLDSA65_SEED_BYTES;

fn crypto_error(context: &str) -> CoreError {
    // SECURITY: 不透传底层错误细节，避免未来升级库时把敏感中间量写入日志。
    CoreError::Validation(format!("密码学操作失败：{context}"))
}

/// 混合验签公钥（Ed25519 32B + ML-DSA-65 1952B）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    ed25519_pub: Vec<u8>,
    mldsa65_pub: Vec<u8>,
}

/// 混合签名（Ed25519 64B + ML-DSA-65 3309B）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    /// Ed25519 原始签名。
    pub ed25519_sig: Vec<u8>,
    /// FIPS 204 ML-DSA-65 原始签名。
    pub mldsa65_sig: Vec<u8>,
}

/// 进程内混合签名密钥对。
///
/// 不实现 `Debug`/`Serialize`，避免私钥通过日志或 JSON 意外泄漏；持久化由平台安全区负责。
pub struct HybridSigningKey {
    ed25519: Ed25519KeyPair,
    mldsa65: PqdsaKeyPair,
}

impl HybridPublicKey {
    /// 从原始公钥字节构造并严格校验两个算法的长度。
    pub fn from_raw(ed25519_pub: &[u8], mldsa65_pub: &[u8]) -> CoreResult<Self> {
        if ed25519_pub.len() != ED25519_PUBLIC_KEY_BYTES {
            return Err(CoreError::Validation(format!(
                "Ed25519 公钥必须为 {ED25519_PUBLIC_KEY_BYTES} 字节"
            )));
        }
        if mldsa65_pub.len() != MLDSA65_PUBLIC_KEY_BYTES {
            return Err(CoreError::Validation(format!(
                "ML-DSA-65 公钥必须为 {MLDSA65_PUBLIC_KEY_BYTES} 字节"
            )));
        }
        Ok(Self {
            ed25519_pub: ed25519_pub.to_vec(),
            mldsa65_pub: mldsa65_pub.to_vec(),
        })
    }

    /// 返回 Ed25519 原始公钥字节。
    pub fn ed25519_bytes(&self) -> &[u8] {
        &self.ed25519_pub
    }

    /// 返回 ML-DSA-65 原始公钥字节。
    pub fn mldsa65_bytes(&self) -> &[u8] {
        &self.mldsa65_pub
    }

    /// 计算带域分离前缀的混合公钥 SHA-256 指纹（小写十六进制）。
    pub fn fingerprint_sha256_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"YUSUO-HYBRID-PUB-V1|");
        hasher.update(&self.ed25519_pub);
        hasher.update(&self.mldsa65_pub);
        hex::encode(hasher.finalize())
    }

    /// 双算法同时验签；任一算法失败（包括公开钥/签名长度异常）即返回 false。
    pub fn verify(&self, message: &[u8], signature: &HybridSignature) -> bool {
        if self.ed25519_pub.len() != ED25519_PUBLIC_KEY_BYTES
            || self.mldsa65_pub.len() != MLDSA65_PUBLIC_KEY_BYTES
            || signature.ed25519_sig.len() != ED25519_SIGNATURE_BYTES
            || signature.mldsa65_sig.len() != MLDSA65_SIGNATURE_BYTES
        {
            return false;
        }
        let ed25519_ok = UnparsedPublicKey::new(&ED25519, self.ed25519_pub.as_slice())
            .verify(message, &signature.ed25519_sig)
            .is_ok();
        if !ed25519_ok {
            return false;
        }
        // SECURITY: 经典签名通过后仍必须通过真实 ML-DSA-65 验签，绝不短路为结构检查。
        UnparsedPublicKey::new(&ML_DSA_65, self.mldsa65_pub.as_slice())
            .verify(message, &signature.mldsa65_sig)
            .is_ok()
    }
}

impl HybridSigningKey {
    /// 使用操作系统 CSPRNG 生成 Ed25519 与 ML-DSA-65 两对密钥。
    pub fn generate() -> CoreResult<Self> {
        Ok(Self::generate_with_seed()?.0)
    }

    /// 生成可由操作系统安全区持久化的 64B 种子与对应混合签名密钥。
    ///
    /// 种子按 `Ed25519 seed(32B) || ML-DSA-65 seed(32B)` 排列；调用方必须用平台安全区封装后
    /// 落盘并在使用后擦除内存，绝不能写入普通配置/SQLite/日志。
    pub fn generate_with_seed() -> CoreResult<(Self, Zeroizing<[u8; HYBRID_SIGNING_SEED_BYTES]>)> {
        let mut seed = Zeroizing::new([0_u8; HYBRID_SIGNING_SEED_BYTES]);
        rand::fill(&mut seed[..]).map_err(|_| crypto_error("混合签名种子生成"))?;
        let key = Self::from_seed_bytes(&seed[..])?;
        Ok((key, seed))
    }

    /// 从 64B 持久化种子重建混合签名密钥。
    pub fn from_seed_bytes(seed: &[u8]) -> CoreResult<Self> {
        if seed.len() != HYBRID_SIGNING_SEED_BYTES {
            return Err(CoreError::Validation(format!(
                "混合签名种子必须为 {HYBRID_SIGNING_SEED_BYTES} 字节"
            )));
        }
        let ed25519_seed: [u8; 32] = seed[..32]
            .try_into()
            .map_err(|_| crypto_error("Ed25519 种子长度异常"))?;
        let mldsa65_seed: [u8; 32] = seed[32..]
            .try_into()
            .map_err(|_| crypto_error("ML-DSA-65 种子长度异常"))?;
        Self::from_seeds(&ed25519_seed, &mldsa65_seed)
    }

    /// 从固定 32B 种子构造密钥对（仅供确定性跨语言互操作测试与向量复现）。
    pub fn from_seeds(ed25519_seed: &[u8; 32], mldsa65_seed: &[u8; 32]) -> CoreResult<Self> {
        let ed25519 = Ed25519KeyPair::from_seed_unchecked(ed25519_seed.as_slice())
            .map_err(|_| crypto_error("Ed25519 测试种子无效"))?;
        let mldsa65 = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, mldsa65_seed.as_slice())
            .map_err(|_| crypto_error("ML-DSA-65 测试种子无效"))?;
        Ok(Self { ed25519, mldsa65 })
    }

    /// 导出可公开注册的混合公钥。
    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            ed25519_pub: self.ed25519.public_key().as_ref().to_vec(),
            mldsa65_pub: self.mldsa65.public_key().as_ref().to_vec(),
        }
    }

    /// 对同一消息生成 Ed25519 + ML-DSA-65 混合签名。
    pub fn sign(&self, message: &[u8]) -> CoreResult<HybridSignature> {
        let ed25519_sig = self.ed25519.sign(message).as_ref().to_vec();
        let mut mldsa65_sig = vec![0u8; MLDSA65_SIGNATURE_BYTES];
        let written = self
            .mldsa65
            .sign(message, &mut mldsa65_sig)
            .map_err(|_| crypto_error("ML-DSA-65 签名"))?;
        if written != MLDSA65_SIGNATURE_BYTES {
            return Err(crypto_error("ML-DSA-65 签名长度异常"));
        }
        if ed25519_sig.len() != ED25519_SIGNATURE_BYTES {
            return Err(crypto_error("Ed25519 签名长度异常"));
        }
        Ok(HybridSignature {
            ed25519_sig,
            mldsa65_sig,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_signature_roundtrip_and_every_component_is_required() -> CoreResult<()> {
        let key = HybridSigningKey::generate()?;
        let message = b"YUSUO-AUTH-V1|stage9-real-hybrid";
        let signature = key.sign(message)?;
        let public_key = key.public_key();

        assert_eq!(public_key.ed25519_bytes().len(), ED25519_PUBLIC_KEY_BYTES);
        assert_eq!(public_key.mldsa65_bytes().len(), MLDSA65_PUBLIC_KEY_BYTES);
        assert_eq!(signature.ed25519_sig.len(), ED25519_SIGNATURE_BYTES);
        assert_eq!(signature.mldsa65_sig.len(), MLDSA65_SIGNATURE_BYTES);
        assert!(public_key.verify(message, &signature));
        assert!(!public_key.verify(b"different-message", &signature));

        let mut tampered_ed = signature.clone();
        tampered_ed.ed25519_sig[0] ^= 1;
        assert!(!public_key.verify(message, &tampered_ed));

        let mut tampered_ml = signature.clone();
        tampered_ml.mldsa65_sig[0] ^= 1;
        assert!(!public_key.verify(message, &tampered_ml));

        let filler = HybridSignature {
            ed25519_sig: signature.ed25519_sig.clone(),
            mldsa65_sig: vec![1u8; MLDSA65_SIGNATURE_BYTES],
        };
        assert!(!public_key.verify(message, &filler));

        let other = HybridSigningKey::generate()?.public_key();
        assert!(!other.verify(message, &signature));
        assert_ne!(
            public_key.fingerprint_sha256_hex(),
            other.fingerprint_sha256_hex()
        );
        Ok(())
    }

    #[test]
    fn seed_derived_signing_keys_are_deterministic_and_persistable() -> CoreResult<()> {
        let (original, seed) = HybridSigningKey::generate_with_seed()?;
        let restored = HybridSigningKey::from_seed_bytes(&seed[..])?;
        assert_eq!(
            original.public_key().fingerprint_sha256_hex(),
            restored.public_key().fingerprint_sha256_hex()
        );
        let message = b"YUSUO-CAPABILITY-V1|persistent-seed-roundtrip";
        let signature = original.sign(message)?;
        assert!(restored.public_key().verify(message, &signature));
        assert!(HybridSigningKey::from_seed_bytes(&seed[..63]).is_err());
        let mut other_seed = seed.to_vec();
        other_seed[0] ^= 1;
        let other = HybridSigningKey::from_seed_bytes(&other_seed)?;
        assert_ne!(
            original.public_key().fingerprint_sha256_hex(),
            other.public_key().fingerprint_sha256_hex()
        );
        Ok(())
    }
}
