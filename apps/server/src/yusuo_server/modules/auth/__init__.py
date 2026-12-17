"""
模块职责: 设备身份认证、15 分钟抗量子对称会话令牌、扫码跨设备背书与高危二次签名审计模块。
关键依赖: PostgreSQL 17 (user_devices/device_sessions/auth_challenges/qr_login_sessions/security_audit_logs), cryptography, openHiTLS(预留)。
安全不变量:
  1. 日常高频 API 仅携带 15 分钟短效 256-bit 对称令牌（存库仅存 SHA-256 哈希）。
  2. 所有登录挑战 nonce 强制原子消费，绝不允许并发重放。
  3. 高危操作强制校验 Ed25519 + ML-DSA-65 混合签名并持久化至 security_audit_logs。
运维关联: 详见 docs/02-security-and-pqc/02-identity-auth-and-mldsa.md。
"""
