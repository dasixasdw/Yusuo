# Stage 8 远程真实环境验收记录（2026-12-18）

- **结论**：在远程 Linux 主机、真实 PostgreSQL 17、真实 Docker Engine、真实沙箱容器上，对修复后的 `1c58596` 运行了 32 项验收，**32/32 通过**。
- **原始证据**：[2026-12-18-stage8-real-acceptance.json](evidence/2026-12-18-stage8-real-acceptance.json)
- **验收范围说明**：本轮存储网关使用本地磁盘回退（`LocalDiskStorageGateway`），**没有配置或连接真实腾讯云 COS**，因此不能把本轮结论等同于“真实 COS + 生产公网网关全链路验收通过”。

## 一、验收环境

| 项目 | 实测值 |
| :--- | :--- |
| 主机 / 内核 | 远程腾讯云 Linux 主机 / `6.8.0-151-generic x86_64`，内存总量 3723.2 MiB |
| 验收代码 | `1c58596f43a0a7590e81729b6da019479d4d0828`（远程 worktree clean） |
| 数据库 | Docker 内真实 PostgreSQL `17.12`，全新数据库执行 7 个 Alembic 迁移 |
| 沙箱运行时 | Docker Engine `29.1.3`，真实 `yusuo-sandbox:base`（按更新后的 Dockerfile 重建，镜像短 ID `4d747295a0af`） |
| API | 以 `YUSUO_ENV=production` 启动在 `127.0.0.1:18000`，独立 staging 数据库/容器，避开服务器既有 Robochat 容器 |
| 对象存储 | `LocalDiskStorageGateway`（未配置真实 COS 桶/Secret） |
| 宿主机隔离 | `DOCKER-USER` 规则生效；`yusuo-sandbox-firewall.service` 为 enabled + active |
| 最终运行时间 | 2026-12-18 14:48:52 至 14:50:08（Asia/Shanghai） |

## 二、验收结果摘要

| 类别 | 覆盖检查 | 关键实测结果 |
| :--- | :--- | :--- |
| 运行时与鉴权 | 6 项 | `/healthz`、`/readyz` 全绿，数据库真实就绪；生产模式关闭 `/openapi.json`；默认超管首次强制改密；普通用户注册/登录；普通成员调用超管接口返回 403 |
| 容量预检与生命周期 | 5 项 | 真实 `MemAvailable` 读取为 2444.8 MiB（与宿主 `/proc/meminfo` 一致）；将 1 GiB 桶水位模拟为 86.0% 时 `preflight` 返回 `allowed=false / BUCKET_USAGE_CRITICAL`、`enable` 返回 409 `SANDBOX_CAPACITY_REJECTED`；清理后恢复 allowed；真实 Docker 冷启动成功 |
| 容器硬隔离与资源红线 | 8 项 | 只读根文件系统、`--cap-drop=ALL`、`no-new-privileges`、非 root 1000:1000、`--init`、0.5 vCPU、512 MiB 内存、pids=128、无端口映射、无 Docker Socket、无服务端凭据注入 |
| 工作区硬封顶与回收 | 4 项 | 后台 `workspace.img` 为 5 GiB，ext4 可用总量 4.84 GiB；真实 `dd` 到 5 GiB 边界返回 `No space left on device`；对持久容器执行 fork bomb 在 errno 11 被拦截，tini 在 0.08 s 内回收后可用进程数恢复到 5；停止后宿主机回收 4.63 GiB 实际磁盘空间 |
| 出网与网络隔离 | 5 项 | 公网 HTTPS 200；真实 `git clone`（HTTP/1.1）成功；AWS 元数据 `169.254.169.254`、腾讯云实际元数据 `169.254.0.23`、`metadata.tencentyun.com` 全部超时（curl exit 28）；Docker 网关的宿主机端口 8000/8443/5432/2019/18000 均不可达 |
| 终端与协同 | 4 项 | `/terminal` 生成 `terminal_exec` 真实卡片且幂等；真实 WebSocket 收到 `sandbox.exec_chunk` 与 `sandbox.exec_done`；两个真实 WebSocket PTY 客户端接入同一个容器内 tmux 会话，互相看到对方输出（`tmux list-clients` = 2） |
| 工作区文件与附件 | 5 项 | 单文件上传后容器 ext4 可见真实字节；普通下载与短效签名下载字节一致，篡改签名 403；`..` 路径穿越被 400 拒绝；8,400,953 字节 multipart 分两片上传/续传/合并，下载 SHA-256 一致；聊天附件转存工作区成功 |
| 超管出网治理 | 3 项 | 运行中容器切换 `blocked` 后网络列表为空、公网 DNS 解析失败但 `docker exec` 仍成功；恢复 `public` 后重新接入 `yusuo-sandbox-net` 且 HTTPS 200；强停后状态 `suspended`、容器被移除、原群主再次执行返回 403 |
| 快照与冷恢复 | 2 项 | 手动 stop 将 8,401,512 字节 `snapshot.tar.zst` 写入存储后删除容器、卸载并删除本地镜像；本地工作区不存在后再次访问从快照冷启动新容器，`hello.txt`、`brief.pdf` 与 8,400,953 字节 `multipart.bin` 均恢复且内容一致 |

32 个检查项的逐条证据（含 curl exit code、实际响应字段、容器 inspect 结果、快照 SHA-256、耗时）均保存在原始证据 JSON 中。

## 三、真实环境发现并修复的问题

首轮真实环境运行不是全绿；以下均为只有在真实主机/容器链路中才暴露的问题，已修复并固化为自动化断言。

### 1. 腾讯云实际元数据地址可绕过防火墙（高危）

- **发现**：旧 `DOCKER-USER` 仅封 `169.254.169.254/32`。真实容器访问腾讯云元数据 `metadata.tencentyun.com`（解析到 `169.254.0.23`）时实测返回 **HTTP 200**，AWS 地址超时并不代表云元数据已封死。
- **修复**：封禁整段链路本地 `169.254.0.0/16`，同步更新宿主机脚本、红队脚本和规范；远程重新应用防火墙规则。
- **复验**：AWS 地址、腾讯云 IP 与域名三条探测全部 curl exit 28 超时。提交 `c60f3fd`。

### 2. 超管“禁止出网”只改数据库，不真正断网（高危）

- **发现**：`admin_set_egress_policy` 只更新 `egress_policy` 字段，运行中容器仍连在公网网络；新冷启动也会用默认网络重新接入公网。
- **修复**：运行中通过 Docker 断开/恢复 `yusuo-sandbox-net` 并回读网络状态确认；`blocked` 状态冷启动使用 `--network none`；切换失败时不改写数据库策略。
- **复验**：`blocked` 后容器 `Networks` 为空、公网 DNS 失败，但本地 `docker exec` 仍成功；恢复 `public` 后 HTTPS 200。提交 `c60f3fd`。

### 3. 预检内存是固定 4096 MiB 常量，且大于宿主总内存

- **发现**：`preflight` 始终返回 `available_memory_mb=4096.0`，而真实主机总内存仅 3723.2 MiB，所谓三维容量评估的内存维度不真实。
- **修复**：Linux 上读取 `/proc/meminfo` 的 `MemAvailable`；不可读时保留明确标注的回退值。补充纯函数测试。
- **复验**：API 返回 2444.8 MiB，与同一时刻宿主内核读数完全一致。提交 `c60f3fd`。

### 4. Fork Bomb 虽被 pids-limit 截停，但僵尸进程永久占满容器

- **发现**：容器 PID 1 是 `sleep infinity`，不回收孤儿。Fork Bomb 触发 errno 11 后留下 100+ 僵尸进程，随后所有文件落盘返回 `sh: Cannot fork`，PTY 会话也立即关闭；安全上限虽有效，但容器被单次攻击永久打坏。
- **修复**：真实运行参数增加 Docker `--init`（tini），自动收养回收僵尸；验收新增“pids 恢复到正常范围”的断言。
- **复验**：Fork Bomb 后 0.08 s 可用进程数恢复到 5，API/容器保持运行，后续文件与 PTY 用例全部通过。提交 `67a6130`。

### 5. 停止沙箱后只卸载，不删除 5 GiB 本地 workspace.img

- **发现**：`dd` 写入后，即使容器内删除大文件，`workspace.img` 已分配的 4.6 GiB 真实块仍占宿主机；旧 `teardown` 只 `umount`。休眠/停止无法按文档释放磁盘，长期会积累泄漏。
- **修复**：在快照成功后执行的 `teardown` 中卸载并删除环回镜像及空目录；更新容器停止处注释。
- **复验**：真实 stop 前宿主磁盘余量 13.30 GiB，stop 后 17.93 GiB，回收 4.63 GiB；删除本地工作区后仍能从快照冷恢复。提交 `67a6130`。

### 6. 真实 PTY/tmux 在 API 进程内必然失败

- **发现**：服务端通过 `asyncio.create_subprocess_exec` 管道调用 `docker exec -i -t`，而 uvicorn 进程 stdin 不是 TTY。真实 docker CLI 返回 `the input device is not a TTY` 并退出 1，WebSocket 被 1000 关闭；此前从未在真实 Docker 环境验证过 PTY 路径。
- **修复**：改用 `docker exec -i -e TERM=xterm-256color`，由容器内 util-linux `script -qefc <command> /dev/null` 分配真实 PTY；tmux 会话名严格白名单校验并抽取纯函数测试；Dockerfile 显式声明 `util-linux`。
- **复验**：两个真实 WebSocket `--pair` 客户端都执行了命令并收到彼此输出，tmux 显示 2 个 attached clients。远程已用更新后的 Dockerfile 重建镜像。提交 `1c58596`。

### 测试口径修正（非产品缺陷）

- ext4 元数据本身占用块，5 GiB 镜像的 `statvfs` 可用总量为 4.84 GiB；断言改为“镜像文件严格 5,368,709,120 字节 + ext4 可用总量 4.75–5 GiB”，不再要求 statvfs 恰等于 5 GiB。
- 首次 `git clone` 遇到一次 HTTP/2 framing 瞬时错误；验收脚本改为 HTTP/1.1 并有限重试，随后首次尝试即成功，不能归因于沙箱出网阻断。
- loop 设备在 `umount+unlink` 后异步释放最后一个内核引用；回收断言最多轮询 15 秒，最终实测回收 4.63 GiB。

## 四、本地质量门禁

- `ruff check`：All checks passed。
- `ruff format --check`：77 files already formatted。
- `basedpyright` strict：0 errors, 0 warnings。
- `pytest`：**43 passed**（原 40 项 + 新增内存读取/出网治理/PTY 参数回归 3 项；均有单元/集成覆盖，真实验收另由远程脚本覆盖）。
- 远程 Docker 镜像重建成功：`yusuo-sandbox:base` 短 ID `4d747295a0af`，镜像内 `/usr/bin/script`、`/usr/bin/tmux` 可用。

## 五、仍未被本轮覆盖的范围

1. **真实腾讯云 COS 未验证**：远程验收环境没有 `YUSUO_COS_BUCKET` 及密钥，实际走本地磁盘对象网关。快照上传/下载、15 分钟签名 URL、分片断点续传、附件内网转存只验证了同一业务协议与本地网关实现；上线前必须在真实私有桶上复跑这些项，并核对内网端点、IAM 最小权限与幂等性。
2. **15 分钟自动空闲休眠循环未等满一个周期**：`readyz` 确认 APScheduler 运行，手动快照/冷启已真实通过；自动扫描时间触发仍需在真实部署中观察一次或使用可配置缩短阈值验证。
3. **未走公网 Caddy/抗量子 TLS 入口**：验收调用 `127.0.0.1:18000` 的 production API，没有验证公网网关转发、证书、限流或真实 TLS 协商组。
4. **Rust `yusuo` CLI 二进制/桌面 UI 未在远程编译运行**：PTY/tmux 协同由真实 WebSocket 协议 + 真实容器内 tmux 验证，但完整 CLI 体验仍应另做跨机验收。
5. **Stage 9 边界仍在**：`yusuo sandbox proxy` 的独立 SSH 隧道/真实 sshd 握手、PTY 动态 resize、真实 `openHiTLS` ML-DSA-65 验签均未在本轮实现或宣称通过。
