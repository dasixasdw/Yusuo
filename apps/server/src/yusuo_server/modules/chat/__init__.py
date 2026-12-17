"""
模块职责: 即时通信核心（好友/黑名单、单聊/群组/自聊备忘、严格 60s 撤回、表情回应、置顶、邀请审批与收藏）包入口。
关键依赖: SQLAlchemy 2.0, SyncService, RealtimeHub, SafeLinkPreviewFetcher, AuthService。
安全不变量:
  1. 会话序号 seq 由事务行锁单调分配；client_msg_id 保证弱网重试绝对幂等。
  2. 60 秒撤回严格以权威服务端 UTC 时钟校验，撤回后立即彻底擦除原文/附件/预览并联动取消置顶。
运维关联: 对应线性开发手册 Stage 5 与 docs/03-messaging-and-sync/01-chat-core-and-sync.md。
"""
