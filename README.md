# SecoNext — 多协议原生 SSL VPN 客户端（Rust + GPUI）

<p align="center">
  <img src="docs/icon-preview.png" width="128" alt="SecoNext Logo">
</p>

SecoNext 是一款使用 **Rust + GPUI** 编写的原生多协议 SSL VPN 客户端，目标是替代基于老旧架构与内核扩展（kext）的传统商业客户端。它提供 **macOS 原生毛玻璃（NSVisualEffectView 背景模糊）界面**、克制的仪表盘主界面、动画连接状态与实时速率曲线，并通过可插拔协议驱动架构支持不同的 SSL VPN 协议族。

> **声明**：本项目为独立的非官方开源实现，与华为、联软（UniVPN）、思科（Cisco）、Fortinet 等厂商无任何隶属或授权关系。请仅用于你自己拥有或已获授权接入的网络。协议常量与状态机来源于对华为 SecoClient 7.0.2.26 客户端的静态逆向，并参考了 MIT 开源社区的公开协议研究（详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。

## 界面预览

| 主仪表盘（原生毛玻璃 + 动画连接环 + 实时速率曲线） | 二级设置页（通过「设置」按钮进入） |
| --- | --- |
| ![SecoNext 主仪表盘](docs/screenshots/dashboard.png) | ![SecoNext 设置页](docs/screenshots/settings.png) |

## 协议支持矩阵

客户端核心通过统一的 `ProtocolDriver` 驱动接口与 `VpnProtocolKind` 协议枚举扩展，新增协议适配器无需改动网络栈、本地代理或 `utun` 转发层。

| 协议族 | 标识 | 默认端口 | 状态 | 说明 |
| --- | --- | --- | --- | --- |
| 华为 SVN / USG SSL VPN（SecoClient / UniVPN NEM） | `huawei` | 10443 | ✅ 已实现 | Legacy 与 V1 双代际（自动识别/手动指定）、TCP 与 UDP（CBC / GCM）数据面、V1 短信/邮箱 MFA |
| Cisco AnyConnect / OpenConnect（CSTP / DTLS） | `openconnect` | 443 | 🚧 接口预留 | 驱动接口与配置模型已就绪，协议适配器开发规划中（当前版本不可连接） |
| Fortinet FortiGate SSL VPN | `fortinet` | 443 | 🚧 接口预留 | 驱动接口与配置模型已就绪，协议适配器开发规划中（当前版本不可连接） |

## 界面与交互设计

参考 Tailscale、Clash Verge、Raycast 等现代网络工具的界面哲学：**主界面只做一件事——把状态看清楚、把连接点开**。

- **真毛玻璃质感**：窗口底层直接调用 GPUI 的 `WindowBackgroundAppearance::Blurred`（macOS `NSVisualEffectView`，BehindWindow 材质），叠加半透明深色渐变与细描边玻璃卡片，透出桌面背景色彩。
- **极简主界面**：
  - 大号渐变动画连接环：未连接为静态弧光、连接中旋转拖尾圆弧、已连接显示呼吸外光环与环绕光点，点击圆环即可一键连接/断开。
  - 只展示关键网络信息：**分配到的虚拟 IP（前缀长度）**、**本地代理入口 / utun 接口**（一键复制）、**路由与 DNS**。
  - **实时速率面板**：真实隧道上下行字节统计（代理模式进程内采集；全局 VPN 模式由 `seco-core` 每秒写入状态文件），绘制平滑双速率曲线与渐变面积填充，附累计流量、峰值速率与连接时长。
  - 左上角下拉选择器快速切换配置（连接中锁定防误切）；MFA 二次验证以模态毛玻璃弹卡居中显示并自动聚焦；设置与日志收进右上角按钮触发的二级页面。
- **极简矢量图标**：Swift + CoreGraphics 纯矢量绘制圆角方砖与拱形隧道符号，无第三方图标资源依赖。

## 凭据安全与无账号密码导入导出

- **配置文件不含密码**：密码只保存在 macOS 系统钥匙串（Keychain），`profiles.json` 文件权限为 `0600`。
- **导入导出绝不带账号密码**：
  - 导出格式为版本化 JSON（`format: "seconext.profiles"`，`version: 1`），导出结构体在类型层面就**没有 `username`、`password` 和内部钥匙串 ID 字段**。
  - 导入时显式丢弃外部文件里可能夹带的任何 `username` / `password` 字段，重新生成本地 ID、绝不写入钥匙串，导入完成后提示用户填写本机凭据。
  - 支持通过 macOS 原生文件对话框导入/导出单文件（兼容单对象、裸数组或标准 bundle JSON）。

## 客户端指纹与网关兼容性

针对部分网关对客户端来源的识别策略，客户端在协议与请求特征上向官方 macOS 客户端对齐（仅做正常协议互操作）：

- **真实网卡 MAC**：默认通过 `getifaddrs` 读取本机真实物理网卡（优先 `en0`，跳过 `utun` / `awdl` / `bridge` 等虚拟接口）的硬件 MAC，格式化为官方同款大写 `XXXX-XXXX-XXXX`（与官方二进制 `sysctl` 路由取网卡行为一致，系统开启 Wi-Fi 私有地址时读到的也是同一地址）；读不到时才回退到哈希派生 MAC。界面与 CLI（`--mac`）均可手动覆盖。
- **OS 请求头与 HTTP 模板**：Legacy 登录使用与官方 macOS 客户端一致的 `GET` 路径、`User-Agent`、请求头顺序和 `OS=Mac64` 请求头（`OS=` 值可在界面或 `--client-os` 中改为 `Windows64` 等，内容经严格字符白名单过滤防止请求头注入）。`plugin auth` 用的 `POST /login.html` 分支属于网页插件登录，不用于 SSL VPN 主流程。
- **`FirstConnect` 帧内系统指纹**：逆向官方构造函数（`0x1000d8570`）确认，偏移 `+8` 会话号字段为 `FF FF FF FF`，64 字节系统信息区（偏移 `16..80`）写入 OS 标识字符串（默认 `Mac64`）后补零，尾部为 `00 01 00 00`；本客户端已全部逐字节对齐。
- **TLS 协议版本伪装（默认最高 TLS 1.2）**：官方 `SecoClientCS` 静态链接的是 **OpenSSL 1.1.0d**，不含 TLS 1.3 能力；因此本客户端默认只发送 **TLS 1.2** ClientHello（`FirstConnect` 系统标识与 `OS=` 头联动一致），避免握手第一步就暴露比官方更高的 TLS 代际。需要 TLS 1.3 时可在设置页关闭「TLS 1.2 伪装」开关或传 CLI `--tls13`。
- **TLS / 帧特征**：不发送浏览器风格 ALPN（`alpn_protocols` 清空）；`FirstConnect` 与 `AUTH` TLV1/2/3 布局对齐成熟实现。

> **能力边界**：以上仅对齐协议兼容性特征，**不会伪造 CEPS 终端合规检查的安全上报**（主机补丁、杀毒状态等）。若网关强制要求终端合规检查，客户端会明确报错终止，需由网管侧调整策略或放行。TLS 栈为 `rustls`（与官方 OpenSSL 的 JA3 握手指纹不同），目前企业 SVN 网关鉴权主要依赖上述 HTTP/TLV 参数而非 JA3 白名单。

## 两种工作模式

1. **本地代理（免 root，默认）**：进程内运行 `smoltcp` 用户态 IPv4 协议栈，监听本地混合 **SOCKS5（TCP CONNECT / UDP ASSOCIATE）+ HTTP（CONNECT / 绝对 URI）** 代理（默认 `127.0.0.1:1080`），支持内网 DNS 解析与目标网段白名单（设置页「网段路由」留空则不限制）。适合浏览器、终端和开发工具按应用走内网。
2. **全局 VPN（utun）**：原生 macOS `utun` 接口（无需任何第三方 kext），网关 IP 直连防环路、网关下发分流路由或自定义分流网段或全隧道（`0.0.0.0/1` + `128.0.0.0/1`）、自动下发并还原 DNS。普通权限 GUI 通过单次 macOS 管理员授权弹窗运行内嵌 `seco-core vpn`，断开时写停止文件优雅退出，**无需二次输入管理员密码**。

## 已实现的核心能力（华为 SVN）

- Legacy：HTTP 登录二进制回包、ACL 小端长度兼容、REQVIP 固定布局、cmd `0x02` 裸 IP 数据与心跳、UDP 模式 3（AES-128-CBC）。
- V1：FirstConnect 探测、`AUTH` TLV、MFA 二次认证、`REQVIP`、双 TLS `DATA_CONNECT` 绑定、cmd `0x66` 数据面与心跳、UDP 模式 4（AES-256-GCM）。
- 可靠性：断线重连复用已认证 UserID/token（不重复登录），VIP 变化立即终止并报错，踢下线不盲目重连；纯 40 字节 ACK / 短包自动补齐 NOP 选项防网关丢弃。
- 证书安全：默认系统 CA 校验；支持企业私有 CA PEM 路径或 `pin-sha256` 叶子证书指纹固定（恒定时间比对）；证书 pin 不匹配时在发送账号密码之前就拒绝握手，界面提供「探测网关 → 一键填入指纹并应用协议」。

## 构建与安装（macOS Apple Silicon）

### 环境要求

- Command Line Tools（含 `clang`、`swift`、`iconutil`、`codesign`），**不需要完整 Xcode.app**（GPUI 以 `runtime_shaders` 运行时编译 Metal 着色器）。
- 用户级 Rust 工具链（`rustup` 安装于 `~/.cargo`）：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```

### 一键构建并安装到 `/Applications`

```bash
./scripts/build-app.sh
# 产出 build/SecoNext.app（内嵌 seco-core 与矢量生成的 AppIcon.icns，已 ad-hoc 签名）

rm -rf /Applications/SecoNext.app
cp -R build/SecoNext.app /Applications/
xattr -cr /Applications/SecoNext.app
open /Applications/SecoNext.app
```

> 提示：App 采用本机 ad-hoc 签名（未做 Apple 开发者公证）。本机编译直接 `open` 可运行；若钥匙串弹出授权询问，点「始终允许」。自用重新编译替换 App 后，macOS 钥匙串 ACL 可能要求重新输入一次密码保存。

## 命令行工具 `seco-core`

编译产物位于 `core/target/release/seco-core`：

```bash
# 1. 探测网关证书 SHA-256 指纹与协议代际（不发送任何账号密码）
./core/target/release/seco-core probe -g vpn.example.com:10443

# 2. 免 root 本地 SOCKS5 / HTTP 混合代理模式
# 密码可交互式输入（不回显）、--password-stdin 或 SECO_PASSWORD 环境变量传入
./core/target/release/seco-core proxy -g vpn.example.com:10443 -u 用户名 \
  --pin <证书SHA256指纹> --listen 127.0.0.1:1080 --allow 10.20.0.0/16

# 验证代理访问内网
curl --socks5-hostname 127.0.0.1:1080 http://10.20.1.5/

# 3. 系统全局 utun VPN 模式（需要 root）
sudo ./core/target/release/seco-core vpn -g vpn.example.com:10443 -u 用户名 \
  --pin <证书SHA256指纹> --route 10.20.0.0/16
```

`ConnArgs` 支持 `--vpn-protocol huawei|openconnect|fortinet`、`--mac`、`--client-os`、`--tls13`（后两者当前会明确返回「规划中」错误），监督模式支持 `--status-file`（含实时 `tx_bytes` / `rx_bytes` / `uptime_secs`）、`--stop-file` 与 `--mfa-file`。

## 测试与本地模拟网关

项目自带纯 Rust 模拟华为 SVN 网关（支持 Legacy/V1、UDP 模式 3/4、MFA、内网 HTTP/TCP 回显、DNS 与 ICMP 模拟），不依赖真实公司网络即可做全链路回归：

```bash
cd core && cargo test      # 11 个单元测试 + 6 个模拟网关集成测试
cd ../gui && cargo test    # 导入导出凭据脱敏单元测试

# 单独启动带 MFA 的 V1 模拟网关（输出随机监听端口与指纹 JSON）
cargo run --example mock_gw --release -- --kind v1 --mfa --user alice --password demo123
# MFA 固定验证码：246810
```

## 验证状态与能力边界（请如实阅读）

- **已通过验证**：上述单元/集成测试全绿；本地模拟网关下通过真实 GUI 点击完整走通「探测网关 → 指纹固定 → MFA → 连接 → 实时速率统计 → 断开端口释放」，并通过原生对话框实测了不含凭据的导出/导入闭环。
- **尚未验证**：作者尚未在真实企业华为网关上实测（欢迎有网关条件的用户在 Issues 反馈 Legacy/V1、MFA 与证书兼容情况）；全局 `utun` 模式的 root 提权路由与 DNS 清理需在你的机器上授权实测。
- **明确不包含**：
  - L2TP / L2TP over IPSec（不同协议栈）。
  - CEPS 终端合规检查：若网关强制要求主机合规上报，客户端**明确报错拒绝，绝不伪造合规上报**。
  - 国密 GMSSL、PKI / USB-Key 证书登录、IPv6 隧道、Legacy 网关网页式短信接口（当前 MFA 仅接入 V1 代际）。
  - TLS 最低版本为 **TLS 1.2**（rustls 安全基线），默认最高也为 **TLS 1.2**（伪装官方 OpenSSL 1.1.0d 特征）；若老旧网关只开放 TLS 1.0/1.1 握手会失败。另外 `rustls` ring 加密提供器仅实现 AEAD 套件（6 个 TLS 1.2 ECDHE-AEAD 套件），不含官方 OpenSSL 列表中的 CBC 套件，密码套件列表长度与顺序与原生 OpenSSL 仍有差异，但协议版本、FirstConnect 系统区与 HTTP/TLV 参数均已对齐。
- 外层 HTTP `CONNECT` 代理（`outer_proxy`）已支持，但其下 UDP 隧道会回退到 TCP。

## 许可证

MIT License，见 [LICENSE](LICENSE)。
