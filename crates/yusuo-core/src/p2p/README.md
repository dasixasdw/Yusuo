# Yusuo V1.0 P2P 直接文件传输（`yusuo-core::p2p`）

本目录随 `p2p.rs` 一起编译/打包，仅包含：

| 文件 | 用途 |
| --- | --- |
| `transport_cert.der` | 共享的静态自签 TLS 传输证书（DER，ECDSA P-256，CN/SAN `yusuo-p2p.invalid`，有效期 10 年） |
| `transport_key.der` | 上述证书对应的 PKCS#8 DER 私钥（**共享、公开、非秘密**，仅用于 TLS 传输加密） |
| `README.md` | 本说明 |

> **安全声明（必读）**：`transport_cert.der` / `transport_key.der` 是仓库内公开的共享传输材料，
> **不是设备身份锚点，也不提供任何身份证明**。客户端通过自定义 `ServerCertVerifier`
> **跳过 CA/证书链/主机名校验**；服务端只出示这张共享证书。任何设备身份认证都发生在应用层：
> 双方用 `peer_cache` 中经物理验证的 Ed25519 + ML-DSA-65 混合公钥校验绑定双方 `device_id`、
> 双方新鲜 32 字节 nonce，以及**从各自 QUIC/TLS 连接导出的 32 字节通道绑定材料**的域分离
> transcript 签名，并用同一对密钥校验发送方的文件清单签名与接收方的 `Done` 确认签名。
> 通道绑定使主动中间人无法把一条 TLS 连接上签出的握手签名中继到另一条 TLS 连接（见下文）。
> 测试与代码注释同样明确了这一点。

## 证书重新生成方式

仅在需要轮换共享传输证书时执行（OpenSSL 3.x；本仓库开发机使用 `C:\Users\22126\Desktop\MG\ucrt64\bin\openssl.exe`）：

```powershell
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes `
  -keyout key.pem -out cert.pem -days 3650 `
  -subj "/CN=yusuo-p2p.invalid" -addext "subjectAltName=DNS:yusuo-p2p.invalid"
openssl x509 -in cert.pem -outform DER -out transport_cert.der
openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out transport_key.der
```

`p2p.rs` 通过 `include_bytes!("p2p/transport_cert.der")` / `include_bytes!("p2p/transport_key.der")`
内嵌这两个文件（不读取磁盘、不依赖 `rcgen`）。私钥与证书对所有 Yusuo 客户端相同，**不得**将其
视为秘密或用于任何身份/授权判断。轮换证书不需要更改设备身份或 `peer_cache`。

## 安全边界与已知局限（V1.0）

已实现：

- 方向 ALPN `yusuo-p2p-v1`；客户端跳过 TLS 证书校验，服务端使用共享静态证书。
- **TLS 通道绑定（阻止主动中间人中继）**：QUIC 连接建立后，双方各自调用
  `quinn::Connection::export_keying_material(&mut [0u8; 32], b"YUSUO-P2P-CHANNEL-BINDING-V1", b"")`
  导出 32 字节 exporter（同一连接两端相同、不同 TLS 连接不同），以 64 位小写十六进制写入
  transcript 末段。导出失败/全零时失败关闭，绝不退化为不带绑定的握手。由于 ServerHello /
  ClientAuth / FileOffer / Done 的混合签名全部绑定该 transcript，终止并重新发起两条 TLS 连接
  的主动中间人得到两个不同 exporter，真实接收方在它那条 TLS 腿上签出的 ServerHello 无法通过
  发送方对期望通道 transcript 的验签，握手在发送任何 ClientAuth/文件数据之前失败。
- 双向应用层身份认证：双方都要求本机设备身份 `allow_p2p == true`，对端 `peer_cache` 记录
  同时满足 `physically_verified == true`、`revoked == false`、`allow_p2p == true`；监听端按
  ClientHello 声称的 `sender_device_id` 查自己的 `peer_cache`，发送端按邀请中的 `device_id`
  查自己的 `peer_cache`。
- Transcript：`yusuo-p2p-v1|1|sender_device_id|recipient_device_id|client_nonce_hex|server_nonce_hex|channel_binding_hex`；
  服务端签 `YUSUO-P2P-TRANSPORT-AUTH-V1|server|<transcript>`，客户端验；客户端签
  `YUSUO-P2P-TRANSPORT-AUTH-V1|client|<transcript>`，服务端验。任一 device_id、nonce、版本、
  角色或 TLS 通道绑定材料变化都会使签名失效。双方 nonce 为 OS CSPRNG 生成的 32 字节值；同一
  监听会话内重复的客户端 nonce 在完成签名验证后被登记到重放集合，再次出现即拒绝
  （`AUTH_FORBIDDEN`）。
- 发送方还用同一混合公钥签署文件清单（`YUSUO-P2P-FILE-OFFER-V1|<transcript>|file_name|size_bytes|sha256_hex`），
  接收方用接收方混合密钥签署完成确认（`YUSUO-P2P-FILE-DONE-V1|<transcript>|saved_name|size_bytes|sha256_hex`）。
  因此文件名/大小/哈希与实际落盘名也受身份密钥保护，并绑定到本次连接。
- 文件落盘安全：只用单一安全基础名；接收目录规范化；独占随机临时文件（`create_new`）；
  256 KiB 有界分块流式写入并计算 SHA-256；大小与摘要校验通过后以硬链接原子发布（同名冲突
  确定性改名为 `stem (n).ext`，绝不覆盖已有文件/符号链接/目录）；失败清理临时文件。
- 有界超时：QUIC 建连、认证/清单协商、控制帧、分块 IO 与单文件总传输时间均可配置，默认
  20s / 30s / 1h。

必须知悉的局限：

1. **共享静态证书 + 跳过 CA 校验本身不认证对端；主动中间人中继已被通道绑定阻止**：共享
   静态证书私钥是公开的，任何能主动介入网络路径的攻击者都可以用它终止客户端一侧的 TLS。
   但应用层混合签名把每条 TLS 连接独有的 exporter 写入 transcript：中继者必须把客户端一侧
   的 ServerHello 签名替换为真实接收方在另一条 TLS 连接上签出的签名，而该签名的 transcript
   使用不同的 exporter，发送方验签必然失败；因此中继无法完成握手，也无法读取文件、伪造身份
   或篡改内容/文件名/哈希（文件清单与 `Done` 同样绑定该 transcript 并由双方混合密钥签名）。
   剩余能力：攻击者仍可丢弃/阻断/延迟流量（DoS）、重放旧握手包（因新鲜 nonce 与通道绑定而
   无法通过验签）以及做流量分析；共享传输证书本身仍只是传输层加密材料，身份始终来自 `peer_cache`
   中物理验证的混合公钥。若某台已信任设备的混合私钥泄露，则攻击者可冒充该设备，这是所有
   设备身份方案的共同边界。后续版本可升级为每设备 TLS 证书或应用层端到端加密以进一步减少
   对共享传输证书的依赖。
2. **被动窃听**：QUIC/TLS 1.3 使用临时密钥交换，普通被动窃听者无法解密流量。
3. **不是匿名/抗流量分析协议**，不隐藏文件大小、传输时间、IP 地址等元数据。
4. 本版本不包含 mDNS、STUN、WAN 打洞、云端信令、聊天消息、HLC、撤回、多文件流复用或 UI；
   邀请只包含 `device_id`、`host:port` 列表与端口，不携带任何信任结论，须经可信渠道传递。
   邀请 `addresses` 的顺序为：显式 `invite_host` → 绑定 `0.0.0.0` 时探测到的局域网 IPv4 →
   回环 `127.0.0.1:<port>`（同机兜底）；远端发送方/CLI 可优先尝试靠前地址。
5. 发布使用同目录硬链接（依赖文件系统支持硬链接；如 exFAT 等不支持则报错而不退化为覆盖式
   重命名）。未调用 `fsync`，不承诺掉电后的持久化顺序。
6. 若发送端文件在哈希后、发送前被并发修改，发送端会检测哈希/大小不一致并中止（接收端也
   会哈希校验），不会报告成功；接收端同名冲突的自动改名结果通过签名 `Done` 帧回传。

## 协议速览（单条双向 QUIC 流）

所有控制帧为 `u32 大端长度 + JSON`（≤ 16 KiB），文件字节为裸流；一次连接一个文件。
QUIC 建连后双方立即导出 32 字节通道绑定材料 `channel_binding_hex`，写入下列所有 transcript。

1. 客户端 `client_hello{protocol,version,sender_device_id,recipient_device_id,client_nonce}`
2. 服务端校验（协议/版本、接收方 ID 等于本机、发送方信任状态、nonce）→
   `server_hello{...,server_device_id,client_nonce 回显,server_nonce,混合签名}`；
   失败则 `error{code,message}` 并关闭。
3. 客户端校验 ServerHello（设备 ID、nonce 回显、用本通道 exporter 计算的 transcript 与混合
   签名；不一致即拒绝且不发送 ClientAuth）→ `client_auth{混合签名}`。
4. 服务端验签并登记 nonce → `auth_ok`。
5. 客户端 `file_offer{file_name,size_bytes,sha256_hex,混合签名}`；服务端验签并校验文件名/
   大小上限/摘要格式 → `file_accepted`，或 `error`。
6. 客户端发送恰好 `size_bytes` 字节并 `FIN`；服务端写入临时文件、校验大小与哈希、硬链接发布。
7. 服务端 `done{saved_name,size_bytes,sha256_hex,混合签名}`；客户端验签并核对字段；之后双方
   关闭连接。任何阶段失败时服务端发送 `error{code=CoreError::error_code(),message}` 并清理。

监听端 `max_files` 只统计成功落盘的文件；被拒绝/失败的连接记录 warning 后继续等待下一个连接，
直到成功数量达到 `max_files` 才关闭端点返回 outcomes。
