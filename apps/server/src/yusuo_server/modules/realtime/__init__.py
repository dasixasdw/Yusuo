"""
模块职责: 实时 WebSocket 推送引擎、30 秒一次性短期票据与纯内存 typing/presence 广播包入口。
关键依赖: FastAPI WebSocket, asyncio.Queue。
安全不变量: 严禁通过 URL Query 直接传 15min 会话令牌；仅允许 30 秒一次性短票据建连。
运维关联: 有界发送队列 (128 帧) + 5 秒单帧发送超时保障 2C4G 服务器抗慢消费者背压。
"""
