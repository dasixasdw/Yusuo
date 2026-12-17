# Yusuo Server (`apps/server`)

语梭 Yusuo 云端模块化单体服务（FastAPI + PostgreSQL 17 + SQLAlchemy 2.0 `asyncpg` + Alembic + `structlog`）。

完整技术栈、接口、命名与注释规范见 [`docs/00-linear-dev-guide/01-engineering-standards.md`](../../docs/00-linear-dev-guide/01-engineering-standards.md)。

## 本地开发与质量门禁

```powershell
# 同步锁定依赖（Python 3.12+）
uv sync --python 3.13

# 运行全部 Stage 0 质量门禁
uv run ruff check .
uv run ruff format --check .
uv run basedpyright
uv run pytest -v
```

## 单机 Docker 编排

```bash
cp .env.example .env
# 编辑 .env 填入 YUSUO_PG_PASSWORD 与 32 字节 Base64 的 YUSUO_MASTER_KEY
docker compose up -d
```
