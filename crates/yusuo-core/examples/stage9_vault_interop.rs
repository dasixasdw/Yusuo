//! 模块职责: 用 Rust Core 公开 API 对一个 Python 测试向量执行真实加密，供 Python 独立反向验证。
//! 关键依赖: yusuo-core::vault、base64、serde_json。
//! 安全不变量: 仅使用公开测试向量中的非生产收件人公钥，绝不写日志或文件泄露任何私钥。
//!
//! 用法: `cargo run -p yusuo-core --example stage9_vault_interop -- <fixture.json> <out-dir>`

use std::env;
use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde_json::Value;
use yusuo_core::vault::{
    encrypt_file, VaultEnvelopeDocument, VaultPublicKey, VaultPublicKeyBundle,
};

type ExampleResult = Result<(), Box<dyn std::error::Error>>;

fn main() -> ExampleResult {
    let mut arguments = env::args().skip(1);
    let fixture_path = PathBuf::from(arguments.next().ok_or("missing fixture path")?);
    let output_dir = PathBuf::from(arguments.next().ok_or("missing output directory")?);
    fs::create_dir_all(&output_dir)?;
    let fixture: Value = serde_json::from_slice(&fs::read(&fixture_path)?)?;
    let bundle: VaultPublicKeyBundle =
        serde_json::from_value(fixture["recipient"]["public_bundle"].clone())?;
    let recipient = VaultPublicKey::from_bundle(&bundle)?;
    let plaintext = BASE64_STANDARD.decode(
        fixture["plaintext_b64"]
            .as_str()
            .ok_or("fixture missing plaintext_b64")?,
    )?;
    let plaintext_path = output_dir.join("rust-to-python.plain");
    let ciphertext_path = output_dir.join("rust-to-python.ciphertext");
    let envelope_path = output_dir.join("rust-to-python.envelope.json");
    fs::write(&plaintext_path, &plaintext)?;
    let outcome = encrypt_file(&plaintext_path, &ciphertext_path, &recipient)?;
    let envelope_document = VaultEnvelopeDocument::from_envelope(&outcome.envelope);
    fs::write(
        &envelope_path,
        serde_json::to_vec_pretty(&envelope_document)?,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "rust_encrypted",
            "recipient_fingerprint_sha256": recipient.fingerprint_sha256_hex(),
            "ciphertext_path": ciphertext_path.to_string_lossy(),
            "envelope_path": envelope_path.to_string_lossy(),
            "report": outcome.report,
        }))?
    );
    Ok(())
}
