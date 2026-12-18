"""
模块职责: 语梭 Yusuo 云端模块化单体主包入口。
关键依赖: FastAPI, SQLAlchemy 2.0 (asyncpg), PostgreSQL 17, structlog。
安全不变量: 所有子模块必须遵循 docs/00-linear-dev-guide/01-engineering-standards.md。
运维关联: 包版本号随发布 Tag 同步，供 /healthz 探针与结构化日志输出。
"""

__version__ = "1.1.6"
