"""
模块职责: 对象存储、5 GB 个人云盘、聊天附件流式代理与双层定时清理业务包入口。
关键依赖: cos-python-sdk-v5, APScheduler, SQLAlchemy 2.0, FastAPI。
安全不变量: 私有读写对象存储默认仅由服务端经同地域内网调用（server_proxy），客户端零直连暴露。
运维关联: 对应线性开发手册 Stage 4 与 docs/04-storage-and-media/01-storage-drive-and-cleanup.md。
"""
