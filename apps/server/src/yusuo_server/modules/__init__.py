"""
模块职责: 业务域模块根目录（按业务边界拆分，模块间仅允许通过 service 层调用）。
关键依赖: yusuo_server.core。
安全不变量: 禁止跨模块直接操作他模块的私有仓储表，所有写操作须经对应 service 校验权限与不变量。
运维关联: 每个模块均按 models/schemas/repo/service/router 统一分层，便于按路径定位日志。
"""
