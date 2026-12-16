# 05-02 唯一云端 OpenAI 兼容网关与默认超级管理员设计

## 一、定位与核心边界

本模块收敛全系统的 AI 模型管理与平台级治理能力，包含两个强耦合核心：
1. **全系统唯一云端 OpenAI 格式 AI 网关（`modules/ai/`）**：只保留**一套**由云端统一管理的 OpenAI 兼容 Endpoint + API Key + 默认模型，密钥加密落库、支持超管热切换与连通性测试，客户端全程不可见明文 API Key。
2. **默认超级管理员账号与控制台（`modules/admin/`）**：服务端首次启动安全初始化默认 `super_admin` 账号（零硬编码弱密码），统筹管理 AI 提供商与唯一 API Key、全部用户/设备/配额、群组沙箱资源治理及全站安全审计日志。

---

## 二、技术栈选型

| 组件 | 选型 | 说明 |
| :--- | :--- | :--- |
| **上游模型调用** | `httpx.AsyncClient`（共享连接池 + SSE 流式迭代） | 原生异步对接任意 OpenAI `/v1/chat/completions` 兼容接口（OpenAI / DeepSeek / 腾讯混元 / 通义千问 / 硅基流动 / 自定义网关） |
| **密钥静态加密** | `cryptography`（**`AES-256-GCM`**）+ 环境变量主密钥 `YUSUO_MASTER_KEY` | 唯一 OpenAI API Key 加密存入 PostgreSQL `system_settings`，数据库泄露也无法还原明文 |
| **合规内容审核** | **腾讯云内容安全（TMS / IMS）** | AI 输入/输出与公共图片上传前置风控，可由超管开关配置 |
| **高危管理审计** | 复用 [02-identity-auth-and-mldsa.md](../02-security-and-pqc/02-identity-auth-and-mldsa.md) 的 `Ed25519 + ML-DSA-65` 二次签名 | 所有 `/v1/admin/*` 写操作强校验管理设备抗量子签名并写入 `security_audit_logs` |

---

## 三、唯一云端 OpenAI 格式 AI 网关实现细节

### 1. 配置数据结构（`system_settings` 表 `key = 'ai.openai_config'`）
```json
{
  "enabled": true,
  "provider_preset": "deepseek",
  "base_url": "https://api.deepseek.com/v1",
  "default_model": "deepseek-chat",
  "temperature": 0.7,
  "max_tokens": 4096,
  "timeout_seconds": 60,
  "daily_user_request_limit": 200,
  "daily_user_token_limit": 200000,
  "content_moderation_enabled": true
}
```
- 真实 API Key 单独以 **`AES-256-GCM(key=YUSUO_MASTER_KEY, nonce=12B随机, aad="ai.openai_config")`** 存在 `system_settings.encrypted_secret` 列；
- 读取接口 `GET /v1/admin/ai-config` 仅返回脱敏掩码（如 `sk-****9f2a`）与 `has_api_key: true`，**后端任何接口、日志、异常堆栈均严禁打印明文 Key**。

### 2. 热更新与连通性测试机制
1. **进程内存快照缓存**：FastAPI 启动时加载 `ai.openai_config` 到内存原子对象；超管提交 `PUT /v1/admin/ai-config` 落库后**立即刷新内存配置并重建上游连接参数**，无需重启容器即可切换提供商或轮换 Key。
2. **保存前/后一键测试（`POST /v1/admin/ai-config/test`）**：使用待测或当前配置向 `{base_url}/chat/completions` 发送极小 1-token 探测请求（10 秒超时），返回实际连通状态、模型回应与首字延迟（TTFT ms）。

### 3. AI 流式对话请求链路（`POST /v1/ai/chat`）
1. 客户端（桌面/移动端）经抗量子 TLS 1.3 + 15 分钟对称令牌提交请求；
2. 校验全局 `enabled == true` 且当前用户当日用量未超 `daily_user_request_limit` / `daily_user_token_limit`；
3. 若开启内容安全，异步送腾讯云文本审核；
4. `httpx.AsyncClient` 带唯一解密后的 `Authorization: Bearer <api_key>` 向 `{base_url}/chat/completions`（`stream=true`）发起请求；
5. FastAPI 以 `text/event-stream`（SSE，关闭 Caddy / openHiTLS 响应缓冲）逐 token 透传客户端，流结束后异步记录该用户当日消耗 Token 数（`ai_usage_daily` 表）。
6. **隐私边界**：E2EE 私密会话与「量子保险箱」密文默认不经服务端 AI；仅当用户主动选取本地明文发给 AI 对话接口时才参与推理。

---

## 四、默认超级管理员账号设计与全站治理能力

### 1. 零硬编码安全初始化流程
- **角色分级**：`users.role ∈ ('super_admin', 'admin', 'user')`；系统强制约束数据库内**至少保留 1 个 `status = 'active'` 的 `super_admin`**（禁止删除或自我降权最后一个超管）。
- **首次启动 Bootstrap 流程（`main.py` lifespan）**：
  1. 查询是否存在 `role = 'super_admin'` 记录；若已存在则跳过。
  2. 读取环境变量 `YUSUO_BOOTSTRAP_ADMIN_ACCOUNT`（默认 `admin`）与 `YUSUO_BOOTSTRAP_ADMIN_PASSWORD`；
  3. 若未注入环境变量密码，使用 `secrets.token_urlsafe(18)` 生成 **24 位高强度随机密码**，经 Argon2id 哈希写入数据库，并**仅单次打印到服务端启动日志**（或写入仅 `0600` 权限可读的 `/run/yusuo/bootstrap-admin.txt`），**公开代码库中绝不出现默认密码**。
  4. 自动设置 `must_change_password = true`：首次登录仅允许调用修改密码接口并完成本机 **`Ed25519 + ML-DSA-65`** 管理设备注册，完成后解锁全部 `/v1/admin/*` 接口。

### 2. 超级管理员控制台功能清单（桌面端内嵌管理视图）
| 模块 | 能力明细 |
| :--- | :--- |
| **1. AI 配置中心** | 选择 AI 提供商预设（OpenAI / DeepSeek / 腾讯混元 / 通义千问 / 硅基流动 / 自定义）或填写任意 OpenAI 兼容 `base_url`、配置/轮换唯一 API Key、指定默认模型与单用户日限额、开关内容安全审核、一键连通性测试并热生效 |
| **2. 全站用户管理** | 按用户名/邮箱/状态/角色分页检索全部用户；手动创建账号；一键冻结/解封账号（冻结即时吊销全部会话与 WS）；强制吊销指定用户全部设备公钥；重置用户密码（标记下次强制改密）；按用户调整个人云盘配额（默认 5 GB） |
| **3. 群组与沙箱治理** | 浏览全站群组与 5 GB 沙箱空间占用；实时查看 2C4G 宿主机活跃沙箱清单与 CPU/内存；对任意群组一键强制休眠、重启或销毁沙箱；单群出网策略切换（`public` 允许公网 / `blocked` 禁止出网）；热调整 `MAX_ACTIVE_SANDBOXES` 与空闲休眠分钟数 |
| **4. 系统水位与审计** | 实时监控 100 GB 对象存储各前缀占比、宿主机系统盘剩余 GB 与内存水位；手动触发 `APScheduler` 紧急缓存清理或 PostgreSQL 立即备份；分页检索与导出全站 `security_audit_logs` |

---

## 五、核心 DDL、接口与验收标准

```sql
CREATE TABLE system_settings (
    key                VARCHAR(64) PRIMARY KEY,
    value_json         JSONB NOT NULL,
    encrypted_secret   BYTEA,                                  -- AES-256-GCM 密文 (nonce || ciphertext || tag)
    updated_by         UUID REFERENCES users(id),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE ai_usage_daily (
    user_id            UUID NOT NULL REFERENCES users(id),
    usage_date         DATE NOT NULL,
    request_count      INT NOT NULL DEFAULT 0,
    total_tokens       BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, usage_date)
);
```

### 接口清单
```text
# 用户侧 AI 对话
POST   /v1/ai/chat                          # SSE 流式对话（走唯一云端 OpenAI 配置 + 日限额 + 内容安全）
GET    /v1/ai/quota                         # 查询本人当日剩余 AI 额度与当前启用模型名

# 超级管理员控制台（强制 role == 'super_admin'；写操作强制 ML-DSA-65 二次签名审计）
GET    /v1/admin/system/health              # 100 GB 桶水位、宿主机磁盘/内存、活跃沙箱概览
POST   /v1/admin/system/cleanup-now         # 手动触发紧急缓存清理
GET    /v1/admin/ai-config                  # 读取 AI 配置（API Key 仅返回脱敏掩码）
PUT    /v1/admin/ai-config                  # 热更新 AI 提供商、base_url、唯一 API Key 与限额
POST   /v1/admin/ai-config/test             # 一键连通性测试
GET    /v1/admin/users                      # 分页检索全部用户
POST   /v1/admin/users                      # 管理员手动创建用户
PATCH  /v1/admin/users/{uid}                # 冻结/解封、调整个人云盘配额、角色设置
POST   /v1/admin/users/{uid}/revoke-devices # 强制踢下线并吊销该用户全部设备公钥
POST   /v1/admin/users/{uid}/reset-password # 生成临时重置密码并置 must_change_password=true
GET    /v1/admin/sandboxes                  # 查看全部群组沙箱状态、用量与活跃资源
PATCH  /v1/admin/sandboxes/{group_id}       # 强制休眠/销毁、切换单群出网策略 (public/blocked)
GET    /v1/admin/audit-logs                 # 查询与筛选全站安全审计日志
```

**测试验收标准**：
1. 首次空库启动不配置 `YUSUO_BOOTSTRAP_ADMIN_PASSWORD` 时，验证自动生成 24 位强随机密码；首次登录未改密前调用 `/v1/admin/ai-config` 必须返回 `403 PASSWORD_CHANGE_REQUIRED`。
2. 普通 `user` 角色请求任意 `/v1/admin/*` 接口必须返回 `403 FORBIDDEN`；`super_admin` 发起写操作缺少有效 `ML-DSA-65` 签名返回 `403 SIGNATURE_REQUIRED`。
3. 更换 AI 提供商与 API Key 保存后，下一次 `/v1/ai/chat` 无需重启服务即刻命中新提供商；直接查询数据库 `system_settings` 验证 `encrypted_secret` 不可见明文 `sk-`。
