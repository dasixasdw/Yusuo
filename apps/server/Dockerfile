# 语梭 Yusuo 云端模块化单体镜像（多阶段构建 + 非 root 运行 + 轻量健康检查）
FROM ghcr.io/astral-sh/uv:0.6.14-python3.12-bookworm-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0

WORKDIR /app

# 先拷贝依赖清单以充分利用 Docker 层缓存
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY README.md ./
COPY src ./src
COPY alembic ./alembic
COPY alembic.ini ./
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

# SECURITY: 以非特权专用账号运行服务，最小化容器逃逸风险
RUN groupadd --system --gid 10001 yusuo \
    && useradd --system --uid 10001 --gid yusuo --home-dir /app --shell /usr/sbin/nologin yusuo \
    && mkdir -p /app/cache \
    && chown -R yusuo:yusuo /app

COPY --from=builder --chown=yusuo:yusuo /app /app

USER yusuo
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]

CMD ["uvicorn", "yusuo_server.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
