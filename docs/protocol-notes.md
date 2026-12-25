# 华为 SVN NEM 协议技术参考

> 本文档是协议技术参考笔记，**不是开发日志**。开发过程、踩坑与验证记录统一记录在根目录 [dev-log.md](../dev-log.md)。

来源：对华为 `SecoClientCS`（7.0.2.26 macOS）的静态解包、字符串/常量与反汇编核对，以及公开逆向研究交叉验证。仅整理与协议实现相关的技术事实。

## 传输层 TLS 基线

官方 `SecoClientCS` 7.0.2.26 静态链接 **OpenSSL 1.1.0d**（二进制内仅有该版本字符串，无 TLS 1.3 密码套件名），最高支持 **TLS 1.2**。SSL VPN 登录与隧道外层走 TCP TLS；`User-Agent` 使用 `Mozilla/4.0 (compatible; MSIE 6.0; NT 5.1; SV1; .NET CLR 2.0.50727)`，请求头序列末尾带 `OS=<OS标识>`（macOS 版官方 OS 标识为 `Mac64`，Windows 版为 `Windows32`/`Windows64`）。

## 代际识别与 FirstConnect

客户端先建立 TLS（默认端口 10443，常见自定义端口如 5443），随后发送 **340 字节 `FirstConnect`** 探测代际。帧布局：

- 偏移 `0..4`：Legacy 魔数 `FE FC EF BE`（BE）。
- 偏移 `4..8`：魔数 `C1 92 A4 D6`（BE）。
- 偏移 `8..12`：会话号/预留字段 `FF FF FF FF`（未分配会话）。
- 偏移 `12..14`：命令字 `0x001D`（u16 BE）。
- 偏移 `14..16`：载荷长度 `0x0144`（324，u16 BE），加 16 字节头总长 340。
- 偏移 `16..80`：64 字节 OS 信息区，写入 OS 标识字符串（如 `Mac64`）后以 NUL 补齐。
- 偏移 `80..336`：256 字节认证域（字符串后补零）。
- 偏移 `336..340`：尾 4 字节 `00 01 00 00`。

网关回包前 4 字节魔数决定代际：
- `C1 92 A4 D6` → **V1**（8 字节帧头：4B 魔数 + 1B 版本/标志 `01` + 1B 命令字 + 2B 载荷长度 BE）。
- `FE FC EF BE` → **Legacy**（16 字节帧头：+0 `FEFCEFBE`、+4 再重复 `C192A4D6`、+8 会话号 SID/UserID BE、+12 命令字 u16 BE、+14 载荷长度 u16 BE）。

注意：Legacy ACL 响应的长度字段观察到小端编码（如 4 字节表示为 `04 00`），读取端需对 ACL 兼容小端识别。

## Legacy 会话

- 登录：新建一条 TLS 连接，发送 HTTP 形式请求：
  `GET /netextension/netextensionlogin.html?SelectLanguage=0&UserName=<esc>&Password=<esc>&MacAddress=<12hex>&SVN_Seco_AaA=1 HTTP/1.1`
  转义规则：`% -> %25`、`& -> %26`、`+ -> %2B`；`MacAddress` 参数为去掉短横线的 12 位大写十六进制（V1 TLV 中的 MAC 字符串则为 `XXXX-XXXX-XXXX` 带短横线格式）。
- 认证响应：非 HTTP，而是二进制包：魔数 `F0 F0 F0 F0`，+4 为 i32 BE 返回码（负数表示认证被拒绝），+44 为 UserID（u32 BE）。
  - 二进制返回码处理逻辑中，`-11` 与 `-12` 走单独特殊分支，其余常见负码（如 `-5`）归通用认证失败类。
- 控制与数据共用一条 TLS 连接：先发 `ACL`（cmd `6`，4 字节零载荷）→ 再发 `REQVIP`（cmd `3`，空载荷）。
- Legacy `REQVIP` 响应布局：`+0` VIP(4)、`+4` 掩码(4)、`+8` ip_alloc、`+20` route_type、`+160` 起 3 个 DNS、`+184` 路由条数、`+188` 起每条 12 字节（IP4 + 掩码4 + 下一跳4）。
- 数据帧 cmd `0x02` 载荷为裸 IPv4 包（下行可能带 2 字节通道前缀需剥离）。保活 cmd `0x07`（约 10 秒一次，空载荷）。踢下线 cmd `0x08`。
- 另一接口 `POST /login.html`（表单 `UserName=...&aaa=1`）在官方二进制中属于网页插件登录（`plugin auth`），不属于上述 netextension 主登录流程。

## V1 会话

- 认证域表示：256 字节域字段，末尾 4 字节为 `00 00 00 00`（认证类型 0：用户名+口令）。
- 控制 TLS 上发 `AUTH`（cmd `0x01`）：载荷 = 256B 域 + 4B 零 + TLV(1 用户名，值以 NUL 结尾) + TLV(2 密码，值以 NUL 结尾) + TLV(3 MAC 字符串 `XXXX-XXXX-XXXX`)。TLV 编码为 `u16 type + u16 length + value`（大端）。
- `AUTH` 响应：前 4 字节状态码，+8 起 TLV。TLV 3 为 32 字节 session token；状态码为 1 且 TLV 2 值为 `01` 表示要求二次验证码（MFA）。
- 二次认证（MFA）：发 cmd `0x02`（`SECOND_AUTH`），载荷 33 字节：`01` 子类型 + 32 字节 NUL 填充的验证码；完成后网关仍回 cmd `0x01` 响应。
- `REQVIP`（cmd `0x03`）携带 32 字节 token。响应首字节为 0 表示成功，+4 起 TLV：类型 1（长度 5）前 4 字节为 VIP；类型 5/6（每 5 字节）为 `IP+前缀` 路由；类型 7 隧道模式；类型 8（32 字节）为 GCM 密钥；类型 9 为 UDP 端口。
- 数据通道：另建第二条 TLS 连接发 `DATA_CONNECT`（cmd `0x64`）携带 token 绑定；数据帧 cmd `0x66` 载荷为 8 个零字节 + 裸 IPv4。控制保活 cmd `0x06`（token + 运行毫秒 u32）每 10 秒，数据保活 cmd `0x65`（空载荷）每 15 秒。踢下线 cmd `0x32`。

## 数据面与网关特性

- UDP 外层快速数据面：通过控制通道请求 UDP 端口（cmd `0x1A`）与密钥（cmd `0x0D`，请求载荷 `00 00 00 04` → 响应 `u32 mode + 16B key`）。
  - 模式 3（Legacy CBC）：28 字节头（8 字节 `FEFCEFBEC192A4D6` + 4 字节标志 + 16 字节 IV，IV 前 4 字节为会话号）+ 20 字节明文 IP 头 + 其余载荷 AES-128-CBC 零填充。
  - 模式 4（V1 GCM）：52 字节头 + AES-256-GCM 密文（nonce 取 IV 前 12 字节），加密对象为 `[V1头 + IP包]`，切换前需发 `0x09`（隧道切换，载荷 token + `02`）。
- 部分网关丢弃总长 ≤ 40 字节的 IP 报文：纯 TCP ACK 若无选项需补 4 个 NOP TCP 选项（总长 44），其他短包可补 IP NOP 选项到 41 字节以上，补齐后需重算 IP/TCP 校验和。
- 断线重连优先复用已认证的 UserID / token 新建 TLS 并重发 `REQVIP`，不重新提交密码登录；若重新分配到的 VIP 与之前不同则判定会话失效，应重新认证。收到踢下线不自动重连。
- CEPS 终端合规检查：若网关强制要求主机合规上报，本实现明确报错终止，不伪造合规检查数据。协议仅覆盖 IPv4（IPv6 未实现）。国密 GMSSL、L2TP/IPSec 不在实现范围内。
