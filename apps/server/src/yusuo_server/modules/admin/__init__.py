"""
模块职责: 超级管理员治理模块（系统全局加密配置、空库默认超管安全初始化及后续 /v1/admin/* 接口）。
关键依赖: PostgreSQL 17 (system_settings/users), yusuo_server.core.crypto。
安全不变量: 绝不在代码中硬编码弱默认密码；所有高敏配置密文均由 AES-256-GCM 保护。
运维关联: 首次空库启动自动执行 ensure_bootstrap_super_admin，详细排障见 03-operations-and-maintenance-runbook.md。
"""
