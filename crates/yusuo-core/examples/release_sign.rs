//! 语梭发行清单（`SHA256SUMS`）抗量子混合签名工具（Ed25519 + FIPS 204 ML-DSA-65）。
//!
//! 用法：
//!   cargo run -p yusuo-core --no-default-features --example release_sign -- keygen <seed.b64> <pub.json>
//!   cargo run -p yusuo-core --no-default-features --example release_sign -- sign <SHA256SUMS> <SHA256SUMS.yusuo-sig.json>
//!   cargo run -p yusuo-core --no-default-features --example release_sign -- verify <SHA256SUMS> <SHA256SUMS.yusuo-sig.json> <pub.json>
//!
//! 签名私钥种子通过环境变量 `YUSUO_RELEASE_SIGNING_SEED_B64` 传入（64 字节标准 Base64），绝不入库或回显。

use std::env;
use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use yusuo_core::crypto::{HybridPublicKey, HybridSignature, HybridSigningKey};

const RELEASE_SIG_DOMAIN: &[u8] = b"YUSUO-RELEASE-SUMS-V1|\n";
const RELEASE_SIG_FORMAT: &str = "yusuo-release-sums-sig";
const RELEASE_SIG_VERSION: u8 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct ReleasePublicKeyFile {
    format: String,
    version: u8,
    algorithm: String,
    fingerprint_sha256: String,
    ed25519_pub_b64: String,
    mldsa65_pub_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ReleaseSignatureFile {
    format: String,
    version: u8,
    algorithm: String,
    signer_fingerprint_sha256: String,
    ed25519_sig_b64: String,
    mldsa65_sig_b64: String,
}

fn domain_message(payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(RELEASE_SIG_DOMAIN.len() + payload.len());
    message.extend_from_slice(RELEASE_SIG_DOMAIN);
    message.extend_from_slice(payload);
    message
}

fn cmd_keygen(seed_out: &Path, pub_out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if seed_out.exists() {
        return Err(format!("拒绝覆盖已存在的私钥种子文件：{}", seed_out.display()).into());
    }
    let (key, seed) = HybridSigningKey::generate_with_seed()?;
    let public = key.public_key();
    let seed_b64 = Zeroizing::new(BASE64_STANDARD.encode(&seed[..]));
    fs::write(seed_out, seed_b64.as_bytes())?;

    let pub_file = ReleasePublicKeyFile {
        format: "yusuo-release-pub".to_string(),
        version: RELEASE_SIG_VERSION,
        algorithm: "Ed25519+ML-DSA-65".to_string(),
        fingerprint_sha256: public.fingerprint_sha256_hex(),
        ed25519_pub_b64: BASE64_STANDARD.encode(public.ed25519_bytes()),
        mldsa65_pub_b64: BASE64_STANDARD.encode(public.mldsa65_bytes()),
    };
    fs::write(
        pub_out,
        format!("{}\n", serde_json::to_string_pretty(&pub_file)?),
    )?;
    println!(
        "{{\"status\":\"ok\",\"fingerprint_sha256\":\"{}\",\"seed_out\":\"{}\",\"pub_out\":\"{}\"}}",
        pub_file.fingerprint_sha256,
        seed_out.display(),
        pub_out.display()
    );
    Ok(())
}

fn cmd_sign(sums_path: &Path, sig_out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let seed_b64 = Zeroizing::new(
        env::var("YUSUO_RELEASE_SIGNING_SEED_B64")
            .map_err(|_| "缺少环境变量 YUSUO_RELEASE_SIGNING_SEED_B64")?
            .trim()
            .to_string(),
    );
    let seed_bytes = Zeroizing::new(BASE64_STANDARD.decode(seed_b64.as_bytes())?);
    let key = HybridSigningKey::from_seed_bytes(&seed_bytes)?;
    let public = key.public_key();

    let payload = fs::read(sums_path)?;
    let msg = domain_message(&payload);
    let sig = key.sign(&msg)?;
    if !public.verify(&msg, &sig) {
        return Err("签发后自检验签失败".into());
    }

    let sig_file = ReleaseSignatureFile {
        format: RELEASE_SIG_FORMAT.to_string(),
        version: RELEASE_SIG_VERSION,
        algorithm: "Ed25519+ML-DSA-65".to_string(),
        signer_fingerprint_sha256: public.fingerprint_sha256_hex(),
        ed25519_sig_b64: BASE64_STANDARD.encode(&sig.ed25519_sig),
        mldsa65_sig_b64: BASE64_STANDARD.encode(&sig.mldsa65_sig),
    };
    fs::write(
        sig_out,
        format!("{}\n", serde_json::to_string_pretty(&sig_file)?),
    )?;
    println!(
        "{{\"status\":\"signed\",\"algorithm\":\"Ed25519+ML-DSA-65\",\"fingerprint_sha256\":\"{}\",\"sig_out\":\"{}\"}}",
        sig_file.signer_fingerprint_sha256,
        sig_out.display()
    );
    Ok(())
}

fn cmd_verify(
    sums_path: &Path,
    sig_path: &Path,
    pub_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let pub_file: ReleasePublicKeyFile = serde_json::from_slice(&fs::read(pub_path)?)?;
    let sig_file: ReleaseSignatureFile = serde_json::from_slice(&fs::read(sig_path)?)?;
    if sig_file.format != RELEASE_SIG_FORMAT
        || sig_file.version != RELEASE_SIG_VERSION
        || sig_file.algorithm != "Ed25519+ML-DSA-65"
    {
        return Err("签名文件格式、版本或算法不受支持".into());
    }
    let ed_pub = BASE64_STANDARD.decode(&pub_file.ed25519_pub_b64)?;
    let ml_pub = BASE64_STANDARD.decode(&pub_file.mldsa65_pub_b64)?;
    let public = HybridPublicKey::from_raw(&ed_pub, &ml_pub)?;
    if public.fingerprint_sha256_hex() != pub_file.fingerprint_sha256 {
        return Err("公钥文件指纹不一致".into());
    }
    if sig_file.signer_fingerprint_sha256 != pub_file.fingerprint_sha256 {
        return Err("签名者指纹与受信公钥不匹配".into());
    }

    let sig = HybridSignature {
        ed25519_sig: BASE64_STANDARD.decode(&sig_file.ed25519_sig_b64)?,
        mldsa65_sig: BASE64_STANDARD.decode(&sig_file.mldsa65_sig_b64)?,
    };
    let payload = fs::read(sums_path)?;
    let msg = domain_message(&payload);
    if !public.verify(&msg, &sig) {
        return Err("Ed25519 + ML-DSA-65 混合验签失败（清单或签名已被篡改）".into());
    }
    println!(
        "{{\"status\":\"valid\",\"algorithm\":\"Ed25519+ML-DSA-65\",\"fingerprint_sha256\":\"{}\"}}",
        pub_file.fingerprint_sha256
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("keygen") if args.len() == 4 => {
            cmd_keygen(Path::new(&args[2]), Path::new(&args[3]))
        }
        Some("sign") if args.len() == 4 => cmd_sign(Path::new(&args[2]), Path::new(&args[3])),
        Some("verify") if args.len() == 5 => {
            cmd_verify(Path::new(&args[2]), Path::new(&args[3]), Path::new(&args[4]))
        }
        _ => Err(
            "用法: release_sign <keygen seed.b64 pub.json | sign SHA256SUMS sig.json | verify SHA256SUMS sig.json pub.json>"
                .into(),
        ),
    }
}
