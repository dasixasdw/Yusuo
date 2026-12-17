"""
模块职责: 全系统唯一云端 OpenAI 兼容 AI 网关（AES-256-GCM 密文配置、热更新缓存、日配额、内容安全与 SSE 流式转发）。
关键依赖: httpx.AsyncClient, PostgreSQL 17 (system_settings/ai_usage_daily), yusuo_server.core.crypto。
安全不变量:
  1. 全系统仅保存一套 OpenAI 兼容配置，API Key 必须以 AAD='ai.openai_config' 经 AES-256-GCM 加密存库。
  2. 任何异常、日志、审计摘要与 HTTP 响应均严禁泄露解密后的明文 API Key。
运维关联: 超管通过 PUT /v1/admin/ai-config 修改后实时刷新进程内存快照，无需重启 FastAPI。
"""
