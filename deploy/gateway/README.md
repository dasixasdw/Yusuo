# 语梭 Yusuo 双抗量子 TLS 1.3 网关部署说明

本目录包含服务端双通道 TLS 1.3 网关配置模板，对应规范 [01-pqc-tls-and-switching.md](../../docs/02-security-and-pqc/01-pqc-tls-and-switching.md)：

1. **标准默认通道（`:443`）**：[Caddyfile](./Caddyfile)
   - 使用 Caddy >= 2.9（Go 1.24+），开启 TLS 1.3 `X25519MLKEM768`（平滑回退 `X25519`）。
   - 强制剥离外部伪造的 `X-Yusuo-TLS-Group` 与 `X-Yusuo-TLS-Cipher`，仅允许网关向本机 `127.0.0.1:8000` FastAPI 注入可信头。
2. **实验 Polar-LAC 通道（`:8443`）**：[openhitls-pqcp-gateway.toml](./openhitls-pqcp-gateway.toml)
   - 仅当编译并部署了带 `X25519 + Polar-LAC` TLS 1.3 混合组补丁的 `openHiTLS + PQCP` 终结器时启用。
   - **安全红线**：客户端在 `polarlac_experimental` 模式下会强核验服务端回传的 `X-Yusuo-TLS-Group == x25519-polarlac`；若 `:8443` 不可达返回 `TLS_PORT_BLOCKED`，若协商组不匹配则立即以 `TLS_GROUP_MISMATCH` 阻断建连，绝不静默降级，也绝不用普通 TLS 代理冒充。
