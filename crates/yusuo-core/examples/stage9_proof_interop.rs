//! 模块职责: 生成仅用于 Stage 9 跨语言互操作验收的固定向量（全部种子均为公开测试常量）。
//! 关键依赖: yusuo-core 的真实 FIPS 204 混合签名与 `.yusuo-proof` 构造器。
//! 运维关联: 输出标准输出 JSON，交给另一套独立实现（cryptography 51 / OpenSSL）离线验签。

use yusuo_core::crypto::HybridSigningKey;
use yusuo_core::proof::{build_proof_claim, sign_proof_document, ProofAuthority, ProofRole};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let timestamp = "2026-12-18T16:40:00.000Z";
    let claim = build_proof_claim(
        "01900000-0000-7000-8000-000000000101",
        "01900000-0000-7000-8000-000000000102",
        "联署的合同正文：验收通过".as_bytes(),
        Some(b"attachment-payload"),
        timestamp,
    )?;
    // 与 scripts/generate_stage9_proof_fixture.py 使用同一组公开、无效用的测试种子。
    let initiator = HybridSigningKey::from_seeds(&[0x11; 32], &[0x21; 32])?;
    let counterparty = HybridSigningKey::from_seeds(&[0x31; 32], &[0x41; 32])?;
    let server = HybridSigningKey::from_seeds(&[0x51; 32], &[0x61; 32])?;
    let authorities = [
        ProofAuthority {
            role: ProofRole::Initiator,
            user_id: "01900000-0000-7000-8000-000000000201",
            device_id: "01900000-0000-7000-8000-000000000301",
            signing_key: &initiator,
        },
        ProofAuthority {
            role: ProofRole::Counterparty,
            user_id: "01900000-0000-7000-8000-000000000202",
            device_id: "01900000-0000-7000-8000-000000000302",
            signing_key: &counterparty,
        },
        ProofAuthority {
            role: ProofRole::ServerTimestamp,
            user_id: "yusuo-server",
            device_id: "01900000-0000-7000-8000-000000000303",
            signing_key: &server,
        },
    ];
    let document = sign_proof_document(claim, &authorities)?;
    let rendered = serde_json::to_string_pretty(&document)?;
    if let Some(output_path) = std::env::args().nth(1) {
        std::fs::write(output_path, rendered)?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}
