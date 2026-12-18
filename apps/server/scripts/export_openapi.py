"""
模块职责: 从云端 FastAPI 应用导出首版稳定 OpenAPI 3.1 契约 (apps/server/openapi.json)。
关键依赖: yusuo_server.main.create_app, 标准库 json/pathlib。
安全不变量: 导出过程仅在内存构造测试配置应用，绝不连接生产库或读取真实密钥。
运维关联: 供 Stage 6 Rust Core、TS/Python SDK 与 CI 契约一致性校验作为单一真相源。
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from pydantic import SecretStr

from yusuo_server.core.config import Settings
from yusuo_server.main import create_app


def export_openapi(output_path: Path) -> Path:
    """生成并格式化写入稳定的 OpenAPI JSON 契约文件。"""
    dummy_key = base64.b64encode(b"0" * 32).decode("ascii")
    settings = Settings(
        env="development",
        app_version="1.1.7",
        database_url="sqlite+aiosqlite:///:memory:",
        master_key=SecretStr(dummy_key),
        storage_enable_scheduler=False,
    )
    app = create_app(settings, run_bootstrap=False)
    schema = app.openapi()
    output_path.write_text(
        json.dumps(schema, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return output_path


if __name__ == "__main__":
    server_root = Path(__file__).resolve().parents[1]
    export_openapi(server_root / "openapi.json")
