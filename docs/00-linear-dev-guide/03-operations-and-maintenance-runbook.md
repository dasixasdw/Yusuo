# 00-03 部署、监控与故障应急运维手册（Runbook）

> [!NOTE]
> 本手册面向日常维护与紧急故障处置，覆盖 **全量环境变量清单、健康探针与告警阈值、标准化发版与回滚 SOP、以及 7 类高频线上故障排障手册**。

---

## 一、生产环境变量总表（`/opt/yusuo/.env`，权限强制 `0600`）

| 环境变量 | 必填 | 示例 / 默认值 | 敏感 | 运维说明 |
| :--- | :---: | :--- | :---: | :--- |
| `YUSUO_ENV` | 是 | `production` | 否 | 控制日志格式（JSON）与错误堆栈隐藏 |
| `YUSUO_DATABASE_URL` | 是 | `postgresql+asyncpg://yusuo:***@127.0.0.1:5432/yusuo` | **是** | 仅允许本机回环连接 |
| `YUSUO_MASTER_KEY` | 是 | 32 字节 Base64（`openssl rand -base64 32`） | **极高** | 用于 `AES-256-GCM` 加密唯一 OpenAI API Key；**务必离线加密备份，丢失则无法解密已存密钥** |
| `YUSUO_BOOTSTRAP_ADMIN_ACCOUNT` | 否 | `admin` | 否 | 仅空库首次启动生效 |
| `YUSUO_BOOTSTRAP_ADMIN_PASSWORD` | 否 | 留空则自动生成 24 位强随机密码 | **是** | 留空时仅首次启动打印一次，登录即强制改密 |
| `YUSUO_COS_SECRET_ID` / `KEY` | 是 | 腾讯云子账号最小权限密钥 | **是** | 仅授予目标 100 GB 桶读写删权限 |
| `YUSUO_COS_BUCKET` / `REGION` | 是 | `yusuo-prod-125xxx` / `ap-guangzhou` | 否 | 必须与轻量服务器同地域以享受免费内网 |
| `YUSUO_COS_USE_INTERNAL` | 否 | `true` | 否 | 强制服务端走同地域内网端点（0 流量费） |
| `YUSUO_STORAGE_ACCESS_MODE` | 否 | `server_proxy` | 否 | 默认仅服务端持密钥读写私有桶（客户端不直连 COS）；可选扩容模式 `presigned_direct` |
| `YUSUO_COS_BUCKET_CAPACITY_GB` | 否 | `100` | 否 | 用于 70% / 75% / 85% / 95% 水位计算 |
| `YUSUO_SANDBOX_MAX_ACTIVE` | 否 | `3` | 否 | 2C4G 宿主机同时活跃群组沙箱上限（超管可热调） |
| `YUSUO_SANDBOX_IDLE_MINUTES` | 否 | `15` | 否 | 沙箱无交互自动休眠回传时间 |
| `YUSUO_SANDBOX_NETWORK` | 否 | `yusuo-sandbox-net` | 否 | 隔离网桥名（须配合 `DOCKER-USER` 防火墙规则） |
| `YUSUO_TPNS_ACCESS_ID` / `SECRET` | P2 | 腾讯云 TPNS 移动推送凭据 | **是** | 聚合华为/小米/OPPO/VIVO/荣耀等 Android 厂商通道（iOS/APNs 支持计划已取消） |
| `YUSUO_TMS_ENABLED` | 否 | `true` | 否 | 腾讯云内容安全（TMS/IMS）开关 |
| `YUSUO_LOG_LEVEL` | 否 | `INFO` | 否 | 排障可临时调 `DEBUG`，排查完立刻切回 `INFO` |

---

## 二、健康探针与监控告警阈值

### 1. 标准健康接口（严禁暴露敏感配置）
- **`GET /healthz`（存活探针）**：不查外部依赖，进程活着即秒返 `200 {"status":"ok","version":"<git_sha>"}`（供 Docker `HEALTHCHECK` 与 Caddy 探测）。
- **`GET /readyz`（就绪探针，仅内网/超管可查）**：探测 PostgreSQL `SELECT 1`、COS 内网连通、Docker Daemon 可达性与 `APScheduler` 运行状态，任一异常返回 `503` 并标明故障组件。

### 2. 2C4G 轻量服务器核心告警阈值
| 监控指标 | Warning（黄色提醒） | Critical（红色告警） | 自动/人工处置动作 |
| :--- | :--- | :--- | :--- |
| **100 GB 对象存储桶水位** | `>= 70%`（`>= 75%` 新开沙箱预警） | `>= 85%`（拒绝新开沙箱）/ `>= 95%`（停非关键上传） | 自动紧急清理 `cache/` 与过期 `chat-media/`；通知超管核查大户或升级标准 COS |
| **宿主机系统盘剩余** | `< 12 GB` | `< 8 GB` | 自动回收超时休眠沙箱 ext4 镜像与旧 Docker 镜像；检查 `/var/log` 膨胀 |
| **宿主机可用内存** | `< 1.0 GB` | `< 512 MB` | 禁止新唤醒沙箱，优先休眠最久空闲沙箱 |
| **活跃沙箱槽位** | `2 / 3` | `3 / 3` 持续 > 30 分钟 | 评估上调 `YUSUO_SANDBOX_MAX_ACTIVE` 或按扩容文档迁出独立沙箱 Worker |
| **TLS 证书剩余有效期** | `< 20 天` | `< 7 天` | 检查 Caddy ACME 日志与 `:8443` `openHiTLS` 证书热重载时间戳 |
| **每日 `pg_dump` 备份** | 超过 26 小时无新备份 | 连续 2 天备份失败 | 立即检查对象存储空间与 `APScheduler` 错误日志并手动补备 |

---

## 三、标准发版与一键回滚 SOP

### 1. 服务端标准滚更步骤
```bash
# 1. 发版前保护性快照备份（写入同地域免费内网对象存储）
docker exec yusuo-pg pg_dump -U yusuo yusuo | zstd -q -o /tmp/pre-deploy-$(date +%F-%H%M).sql.zst

# 2. 拉取腾讯云 TCR 最新版本镜像（固定版本号 Tag，禁止生产只用 latest 无法回滚）
docker compose pull yusuo-api

# 3. 执行数据库向前迁移（要求所有 Alembic 迁移遵循向后兼容 Expand-Contract 原则）
docker compose run --rm yusuo-api alembic upgrade head

# 4. 滚动重启应用并校验健康探针
docker compose up -d yusuo-api
curl -fsS http://127.0.0.1:8000/healthz

# 5. 清理悬空旧镜像防止撑爆系统盘
docker image prune -f
```

### 2. 故障紧急回滚预案
1. 若新版本启动崩溃或核心接口报错：将 `docker-compose.yml` 中的镜像 Tag 切回上一稳定版本并执行 `docker compose up -d yusuo-api`（因迁移向后兼容，通常无需立刻回退表结构）。
2. 若发生严重脏写需要回退数据库：先停写 `docker compose stop yusuo-api`，再从 `/tmp/pre-deploy-*.sql.zst` 或对象存储 `backups/postgres/` 还原后重启。

---

## 四、高频线上故障排障手册（7 大 SOP）

### SOP 1 · 客户端报 `502 Bad Gateway` 或请求卡顿
1. 检查 FastAPI 状态与近 100 行结构化错误日志：`docker logs --tail 100 yusuo-api`。
2. 探测本机直连耗时：`curl -w "time=%{time_total}s\n" -sS http://127.0.0.1:8000/healthz`；若直连快而公网慢，查 Caddy 日志 `sudo journalctl -u caddy -n 50 --no-pager`。
3. 排查是否存在误引入同步阻塞 IO 或 PostgreSQL 慢查询/锁等待（查 `pg_stat_activity` 中 `state = 'active'` 且耗时 > 2s 的 SQL）。

### SOP 2 · 100 GB 对象存储逼近 85% 拒绝新开群组沙箱
1. 登录桌面端超级管理员控制台查看 `/v1/admin/system/health` 各前缀占比。
2. 一键调用 `POST /v1/admin/system/cleanup-now` 立即清理 `cache/`、过期 `chat-media/` 与到期回收站。
3. 排查 `sandboxes/` 与 `users/` Top 占用群组/账号；若均为正常有效业务数据，按 [02-growth-evolution.md](../01-architecture/02-growth-evolution.md) 迁至标准腾讯云 COS。

### SOP 3 · 群组沙箱容器卡死、异常占 CPU 或孤儿镜像泄漏
1. 查看宿主机所有运行中沙箱：`docker ps --filter "name=yusuo-sbx-" --format "table {{.Names}}\t{{.Status}}\t{{.RunningFor}}"` 与 `docker stats --no-stream`。
2. 优先通过超管控制台 `PATCH /v1/admin/sandboxes/{group_id}` 触发优雅快照休眠或强制销毁（并可切换 `egress_policy=blocked` 断外网止损）。
3. 核查环回挂载残留：`mount | grep yusuo-sbx`，确认宿主机未遗留孤儿 loop 设备与 `.ext4` 文件。

### SOP 4 · 宿主机重启后核验沙箱防火墙 6 条红线
1. 宿主机每次重启必须确认 `DOCKER-USER` / `nftables` 规则已自动恢复（建议通过 `systemd` unit 持久化）。
2. 快速回归探测：起一个临时测试沙箱容器执行 `curl -m 3 http://169.254.169.254/`（必须超时失败）与 `curl -m 3 http://172.17.0.1:8000/healthz`（必须超时失败），再测试 `curl -I -m 5 https://github.com`（必须成功）。

### SOP 5 · `openHiTLS :8443` 网关无法握手或证书过期
1. 核对端口监听与防火墙安全组：`sudo ss -tlnp | grep ':8443'`。
2. 核对共享只读证书修改时间与 `pqc-gateway` 热加载日志（应看到 `tls_cert_reloaded` INFO 日志）；若 `inotify` 未触发，手动发送 `SIGHUP` 或重启 `yusuo-pqc-gateway`。
3. 客户端遇网络拦截 `:8443` 时，引导用户在登录界面一键切回标准 `:443`（`X25519MLKEM768`）通道。

### SOP 6 · PostgreSQL 定期备份还原演练（建议每月 1 次）
1. 从对象存储 `backups/postgres/` 拉取最新 `.sql.zst` 文件到本地临时测试库：
   `zstd -dc backup.sql.zst | docker exec -i yusuo-pg-restore-test psql -U yusuo yusuo_test`
2. 抽检 `users`、`messages`、`group_sandboxes`、`security_audit_logs` 行数与最新时间，确保备份文件未损坏且完整可恢复。

### SOP 7 · 静态官网 `yusuo.online` 同步与缓存问题
1. 在服务器手动执行 `sudo bash ~/Yusuo/scripts/server_sync_site.sh` 观察输出是否打印最新短 Commit SHA 与同步成功。
2. 检查 `/var/www/yusuo-site/index.html` 中 CSS/JS 是否已自动带上 `?v=<git_sha>` 防止 Caddy 24h 强缓存错位；检查 `cron` 日志 `/var/log/yusuo-site-sync.log`。
