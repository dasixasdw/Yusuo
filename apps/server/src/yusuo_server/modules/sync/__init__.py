"""
模块职责: 用户级 O(1) 统一增量同步 (sync_events) 业务包入口。
关键依赖: SQLAlchemy 2.0, FastAPI。
安全不变量: 每个用户的增量拉取严格按当前鉴权 user_id 隔离，严禁跨用户读取事件流。
运维关联: 超过 30 天的旧同步事件由 APScheduler 每日 03:05 自动清理，并推进 full_resync 水位线。
"""
