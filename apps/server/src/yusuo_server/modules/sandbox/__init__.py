"""
模块职责: 群组 5 GB 远程办公沙箱子系统（三维预检、Docker 隔离 Runner、生命周期与执行审计）。
关键依赖: SQLAlchemy 2.0、FastAPI、Docker Engine CLI、腾讯云私有 COS 网关。
安全不变量: 容器只允许公网出网；禁止挂载 Docker Socket 或注入任何云端凭据。
运维关联: 对应 docs/05-sandbox-ai-and-admin/01-group-remote-sandbox.md 与迁移 0006。
"""
