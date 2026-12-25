# SecoNext 开发日志

本文档记录项目开发与验证过程，遵循日志规范：每个小节记录当次开发实际使用的 `Model` 与 `Harness`。早期小节为历史记录（例如早期阶段仓库曾设为私有、提交邮箱当时使用隐藏地址），现状以 README 与最新小节为准。


## 2026-12-25 项目启动与安装包静态解包

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 目标样本：`~/Downloads/secoclient-macosx-7.0.2.26.tar`
  - SHA-256：`0eaf1db401e2d4b0f05baea6739cf17df7c3dd63a015a6ab2c3fb6860dde87eb`
  - 大小：18,472,960 字节，内层 `SecoClientInstaller.pkg`（2019-08-21 构建）。
- 全程静态分析，未执行任何目标二进制、安装脚本或驱动。
- 用 `pkgutil --expand-full` 展开 pkg 到 `pkg-expanded/`（不执行 pre/postinstall）。
- 应用包 `secoclient.app` 结构：
  - GUI：`Contents/MacOS/SecoClient`（Qt 5.5.1，Mach-O x86_64，2.8MB）。
  - 协议引擎：`Contents/MacOS/serviceclient/SecoClientCS`（Mach-O x86_64，4.98MB，SHA-256 `ebbe8adfa810276eb7dbb0100405442dc756e03406af248f837b9955f50508aa`，静态链接 OpenSSL 1.1，C++ 局部符号已 strip，日志字符串完整）。
  - 提权守护：`promote/SecoClientPromoteService`（x86_64），LaunchDaemon `com.huawei.SecoClientPromoteService`。
  - 驱动：安装脚本 `install_PromoteService.sh` 引用 `net.sf.tuntaposx.tun`（tuntaposx 内核扩展，`/dev/tun*`），但安装包内 `Contents/MacOS/driver/` 仅有 `.gitignore`。该 kext 在 Apple Silicon 现代 macOS 上不可用，是老客户端失效的核心原因。
- 协议指纹交叉验证（本地 `SecoClientCS` 字节扫描）：
  - V1 帧魔数 `0xC192A4D6`（14 处）与 Legacy 帧魔数 `0xFEFCEFBE`（14 处）均存在。
  - 认证响应魔数 `0xF0F0F0F0`（1 处）存在。
  - CEPS 魔数 `0xEEEE1111` / `0xEEEE2222` 各 1 处存在。
  - HTTP 认证登录参数模板：`UserName=%s&Password=%s&MacAddress=%s&%s&SelectLanguage=%d&VerificationCode=&VerificationCodeId=&aaa=1`，路径 `/netextension/netextensionlogin.html?SelectLanguage=0&` 与 `/login.html`；会话 Cookie：`SVN_SessionID`；短信校验接口 `/checkrdsverificationcode.html`；注销接口 `/logout.html`。
  - 隧道模式：可靠（SSL/TLS TCP）、快速（UDPS UDP，Legacy 模式 3 为 AES-128-CBC）、自适应（UDP 探测超时回退 SSL）。分流路由支持 full / split / manual 三种模式。

## 2026-12-25 公开生态与许可证核查

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 华为 2022 年停更 SecoClient，后继产品为联软 UniVPN（底层同为华为 SVN NEM 协议）。
- 公开协议逆向资料：吾爱破解 `thread-2134524`（2026-10-27，含 V1/Legacy 帧格式、命令字、REQVIP 布局、UDP 模式 2/3/4、心跳重连、CEPS 魔数与纯 ACK 丢包问题说明）。
- 参考开源实现（均已核对为 **MIT License** 并下载源码到临时参考目录）：
  1. `NixaVulpi/UniSpoke`：支持 Legacy + V1、UDP/TLS 数据面、SOCKS5/HTTP、TUN（macOS 支持尚不完整：不支持 default 路由与自动 DNS，重连/代际完整）。
  2. `howtomakeaname/univpn-cli`：V1 IPv4-over-TLS，支持密码 + 短信/邮箱 MFA，gVisor 用户态栈代理模式（无 Legacy 支持）。
  3. `Bruce-lhq/univpn-connect`：OpenConnect 补丁核心 + Python GUI/CLI，支持 macOS arm64 utun 真机验证（V1 密码认证）。

## 2026-12-25 工具链准备

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 用户批准安装用户级 Rust 工具链（无需 sudo，不修改 shell rc 全局配置）。
- 从 `https://mirrors.ustc.edu.cn/rust-static` 下载 `rustup-init`（sha256 校验通过），安装 stable `rustc 1.101.0` / `cargo 1.101.0`（minimal profile）到 `~/.cargo` 与 `~/.rustup`。
- 配置 `~/.cargo/config.toml` 使用字节 rsproxy sparse crates 镜像（安装前确认该文件不存在，未覆盖用户配置）。

## 2026-12-25 初始技术方案选型

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 用户已选定：联网同时支持免 root 代理模式与全局 utun 模式；认证支持账号密码并预留短信/邮箱 MFA 输入；密码稍后由用户在 App 内自行填写实测。
- 核心引擎用 Rust 实现（独立于 UI，既能作为库/CLI 独立运行，又能被 SwiftUI 或 GPUI 界面通过 JSON Lines IPC 调用）。

## 2026-12-25 新版实现与自动化验证结果（Rust + GPUI）

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 用户选定：Rust 协议引擎 + GPUI 纯 Rust 跨平台界面；支持免 root 代理模式与全局 utun 模式、账号密码 + MFA 预留。
- Rust 工具链：用户批准后经中科大 USTC 镜像安装 rustup + rustc 1.101.0（sha256 校验通过），crates 使用 rsproxy sparse 镜像；环境要点已记入全局 `~/.kimi-code/AGENTS.md` 简易记忆空间。
- 实现模块（`core/`）：
  - `frame`（V1/Legacy 帧，分片粘包、错包重同步、ACL 小端长度兼容）、`crypto`（AES-128-CBC 零填充与 AES-256-GCM）、`packet`（网关 <=40 字节丢包规避补齐）、`tls`（系统根证书 + 自定义 CA PEM + `pin-sha256` 指纹验证及证书/代际探测）。
  - `session`（Legacy 二进制认证、V1 TLV 认证与 MFA 回调、UDP 模式 3/4、心跳、保会话重连且校验 VIP 不变、CEPS 明确拒绝不伪造）。
  - `netstack`（smoltcp 用户态 IPv4 TCP/UDP/DNS 栈 + Tokio 流适配）、`proxy`（SOCKS5 TCP/UDP ASSOCIATE 与 HTTP 混合代理、白名单策略、DNS 失败显式回错）、`utun`（原生 utun socket、路由与防环路、scutil DNS 配置与 RAII 清理守卫）、`engine`（统一会话启停与事件广播）。
  - `main.rs`（CLI：`probe` / `proxy` / `vpn`，支持 `--password-stdin`、`--status-file`、`--stop-file`、`--mfa-file` 监督参数）。
- GUI（`gui/`）：
  - GPUI 0.3.0 + `gpui_platform` 0.3.0；本机无完整 Xcode，开启 `runtime_shaders` 使用 Metal 运行时着色器编译，绕开缺失 `metal` CLI 问题；`text_input.rs` 基于官方 Apache-2.0 `input.rs` 改造（IME、选择、剪贴板、密码掩码）。
  - `bridge.rs`：钥匙串存密码（`keyring`）、JSON 配置持久化（0600）、代理模式进程内运行、全局 VPN 模式通过 `osascript` 单次管理员授权运行内嵌 `seco-core`，通过停止文件实现无二次密码断开清理；连接代际令牌防止“连接中取消”竞态。
- 修复过的实测 bug：
  - `rustls` 的 WebPki 签名验证器构建器不接受空根库（即使只用签名验证），改为传入系统根库，链信任仍由指纹校验独立完成。
  - 代理分发器预读 `0x05` 后 SOCKS5 函数重复读版本字节导致偏移错位；已修复并测试通过。
  - 域名解析失败时改为回复 SOCKS5 `host unreachable` 而非静默断连。
  - Legacy ACL 长度 `[04 00]` 小端识别规则修正。
  - Clap `bool` 参数加 `default_value_t` 后默认变成带值参数导致裸开关报错，统一改为 `ArgAction::SetTrue`（该问题若不实测子进程会影响 GUI 全局模式传参）。
- 验证结果：
  - `cargo test`：8 个单元测试 + 5 个模拟网关集成测试全部通过（13/13），零警告。覆盖 Legacy TCP/UDP 模式 3、V1 MFA + GCM UDP、密码错误/指纹错误拒绝（确认指纹错误时 0 次发送认证请求）、SOCKS5 域名解析与内网 TCP 全链路、HTTP 200 代理响应。
  - 真实子进程监督测试：`mock_gw`（开 MFA）+ 真实 `seco-core` 二进制，通过 `.prompt`/`.code` 文件交换完成 MFA，真实 `curl --socks5-hostname` 获得 `HTTP 200` 与 `SECO_MOCK_VPN_OK`，写停止文件后 0 退出码退出并写 `stopped`（全流程约 1.27 秒）。
  - `SecoNext.app` 打包成功，含原创盾牌图标与内嵌 `seco-core`，清理 iCloud 扩展属性后 `codesign --verify` 通过；无完整 Xcode 下运行时着色器方案成功启动进程（pid 曾持续运行数分钟无崩溃报告）。
- 未完成/受环境限制的验证项：
  - 测试过程中主人的 Mac 屏幕处于锁定状态（`screen_locked`），未执行界面截图/点击巡检与钥匙串弹窗确认。
  - 未连接主人的真实单位网关（主人选择在 App 内自行填写实测）；全局 utun 真实 root 路由接管需主人在界面点连接并在系统弹窗授权实测。

## GitHub 私有同步（2026-12-25）

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 隐私复查：仅跟踪源码、测试、构建脚本与文档（31+ 文件）；移除源码中的本机 iCloud 目录名路径；未跟踪解包出的华为安装包/二进制 strings 转储/PDF 原文。
- 提交者身份使用 GitHub 用户名 `CoolingRabbit` 与 `users.noreply.github.com` 隐藏邮箱，不包含真实姓名与真实邮箱。
- 同步到 GitHub 私有仓库 `CoolingRabbit/seco-next`（私有权限，仅所有者可访问）。按用户隐私要求，未将开机密码写入全局 AGENTS 记忆空间。

## GPUI 字体修复与界面实测（2026-12-25）

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 修复无文字渲染：定位到 `gpui_platform_macos` 要求开启 `font-kit` feature（缺失时只渲染方框不绘制文字），在 `gui/Cargo.toml` 的 `gpui_platform` features 中同时启用 `font-kit` 和 `runtime_shaders` 后重新编译打包。
- 界面实测（屏幕解锁后通过 CU 坐标点击 + 纯键盘 `typeText` 输入，未触碰用户剪贴板）：
  1. 截图确认全部中英文标签与分段按钮文字正常渲染、密码掩码 `•` 生效。
  2. 启动本地模拟网关（V1 + MFA）并填入表单，点击「探测网关」，界面正确显示 TLS 1.3 · V1 及匹配的 SHA-256 指纹；点击「填入指纹并应用协议」自动填入 Pin 并切换协议按钮到 V1。
  3. 点击「连接」后弹出黄色 MFA 验证码卡并自动聚焦；输入 `246810` 提交后状态变为绿色「已连接」，显示代理监听与分配 VIP。
  4. 终端 `curl --socks5-hostname 127.0.0.1:18992 http://10.77.9.9/from-live-gui` 实测返回 `SECO_MOCK_VPN_OK` 与 HTTP 200。
  5. 点击「断开」后界面恢复「未连接」，端口 18992 监听完全释放。
- 已清理测试模拟进程与测试配置，重新启动干净的 `/Applications/SecoNext.app`；修复已同步到私有 GitHub 仓库。

## 多协议架构与毛玻璃界面重构、GitHub 公开（2026-12-25）

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 定位调整：从单一华为 SecoClient 重构工具改为多协议 SSL VPN 客户端。版本号按语义化规范升至 `0.2.0`（`core/Cargo.toml`、`gui/Cargo.toml`、`scripts/build-app.sh` 同步）。
- 多协议核心层：
  - 新增 `core/src/protocol.rs`：`VpnProtocolKind`（`huawei` 默认、`openconnect`、`fortinet`）与 `ProtocolDriver` trait 驱动抽象；`HuaweiDriver` 复用原有 NEM 隧道；OpenConnect / FortiGate 为 `PlannedDriver`（明确返回「规划中」错误，绝不伪装可用）。`builtin_protocols()` 向 UI 暴露协议目录与默认端口。
  - 引擎新增真实上下行字节统计（在隧道 `tx`/`rx` 通道两端做计数转发，`RunningSession::traffic()` 返回累计字节与在线秒数）；CLI `--status-file` 每秒原子刷新 `tx_bytes` / `rx_bytes` / `uptime_secs`；CLI 增加 `--vpn-protocol` 参数。
- 无凭据导入导出与桥接：
  - `Profile` 新增 `vendor` 字段（serde 默认值兼容旧 JSON）；导出使用独立的 `ExportProfile` 结构（无 `username`、无密码、无内部钥匙串 ID），导入显式清空 `username` 并重新生成 `id`，不写钥匙串。单元测试覆盖外部 JSON 注入 `username`/`password` 被丢弃的场景。
  - 使用 GPUI `prompt_for_new_path` / `prompt_for_paths` 原生对话框；导出自动兜底补 `.json` 后缀；系统 VPN 监督循环把 `ready` 幂等处理，统计变化单独发 `SessionStats`，避免每秒重复触发「已连接」。
- 毛玻璃界面重写（`gui/src/main.rs`）：
  - 窗口设置 `WindowBackgroundAppearance::Blurred` 并在启动时调用 `window.set_background_appearance`（GPUI 0.3 macOS 创建窗口时默认写 Opaque，需手动设 Blurred 才挂载 `NSVisualEffectView`），配合 `WindowAppearance::Dark` 深色外观与半透明玻璃卡片。
  - 主仪表盘仅保留配置下拉切换、状态徽章、动画连接圆环（自绘 canvas：静态弧 / 旋转拖尾 / 呼吸外环与轨道光点）、虚拟 IP / 代理入口 / 路由 DNS 卡片（一键复制）、实时双速率平滑曲线（`curve_to` + 渐变面积填充）与计时；设置与日志为按钮触发的二级页面；MFA 改为居中毛玻璃模态弹窗（自动聚焦、回车提交、可取消断开）；底部胶囊 toast 反馈校验与保存结果。
- Logo 重绘：删除旧 Python 像素 `make-icon.py`，改为 `scripts/make-icon.swift`（纯 CoreGraphics `CGPath` / `CGGradient` 绘制圆角方砖、拱形隧道门与青绿光束，原生渲染 10 个尺寸）。预览图在 `docs/icon-preview.png`。
- 实测踩坑修复：
  - GPUI `cubic_bezier_to(to, ctrl_a, ctrl_b)` 与 `curve_to(to, ctrl)` 的第一个参数是终点（不是控制点），首版参数顺序写反导致圆环填充圆呈多边形、曲线变形，已修正。
  - 长证书指纹文本超出输入框右边界，`text_input.rs` 外层与文本行加 `overflow_hidden` 裁剪并聚焦时亮青色边框。
  - CU 联调注意事项：本机开启「台前调度（Stage Manager）」，原生保存/打开面板弹出或外部命令运行后主窗口可能被收进左侧缩略图或切到另一 Space；需在同一 CU 会话内用 `listWindows` + `activateWindow({ window_id })` 激活目标窗口并立刻操作（`activateWindow` 参数为对象，非数字；`pressKey` 不接受 `window_id`）。macOS 录屏隐私胶囊在截图左上角是系统绘制，不影响未录屏时的真实交通灯。
- 界面实测结果（CU 真实点击与键盘输入，未动用户剪贴板）：
  - 主界面/设置页/日志页渲染、分段按钮、OpenConnect「规划中」提示卡正常。
  - 探测网关识别 TLS 1.3 + V1 → 一键填入指纹并自动保存 → 返回主界面点圆环 → MFA 模态输入 `246810` → 已连接（VIP `10.77.0.50/24`、代理 `127.0.0.1:1080`）。
  - SOCKS5 并发回显压测产生约 40~43 MB/s 真实上下行速率，曲线与累计字节实时更新，`curl` 验证返回 `SECO_MOCK_VPN_OK`；断开后恢复「未连接」且 1080 端口监听释放。
  - 原生保存面板导出 `seconext-profiles.json` 实测不含 `username`/`alice`/密码；原生打开面板导入后新增第二条配置且用户名与密码为空，原配置不受影响。测试结束后已清理测试导出文件、模拟进程并重置本地 `profiles.json` 为单一空白默认配置。
- Git 与仓库公开调整：提交者按主人要求改为公开 GitHub 身份 `CoolingRabbit`（关联账号头像的 noreply 邮箱 `290027085+CoolingRabbit@users.noreply.github.com`）；由于旧历史首个提交曾含本机 iCloud 目录路径，公开前将历史压缩清理为单一干净初始提交并强推 `main`；仓库转为 `PUBLIC`，项目描述更新为多协议 SSL VPN 客户端，README 加入协议矩阵与实拍截图。开机密码仍未写入任何文件或记忆空间。

## 客户端指纹兼容对齐（0.2.1，2026-12-25）

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 起因：主人问能否避免被网关识别出非官方客户端。已明确边界：只做协议兼容性对齐，不伪造 CEPS 终端合规安全上报。
- 逆向核实（REA 自带 Ghidra/Hopper 未安装，未额外安装大型软件，改用系统自带 `objdump`/`otool` + Python RIP 相对 `lea` 交叉引用扫描）：
  - `SecoClientCS` 存在两套登录包构造函数：FuncA（`0x10001d9e0`）为 `Master auth` netextension 登录（`ctx+0x20 != 0` 分支），FuncB（`0x10001e5b0`，`POST /login.html` 表单）日志标明为 `plugin auth`（网页插件登录），不用于 SSL VPN 主流程。
  - `OS=%s\r\n` 模板引用的系统名函数 `0x1002e9770` 在 macOS 版固定写入 `Mac64`，而当前代码沿用 UniSpoke 写死了 `OS=Windows64`，已改为 macOS 默认 `Mac64`（支持 `client_os` 覆盖并过滤 CR/LF 等非法字符）。
  - MAC 函数（`0x100349850` 附近，含 `get bestRoute` / `macName` / `sysctl`）表明官方获取去网关路由接口的真实硬件 MAC 并按 `%02X%02X-%02X%02X-%02X%02X` 格式化；我们原先默认 `SHA256(user|gw)` 派生带 `0x02` 本地管理位的随机 MAC，属于明显客户端指纹差异。
- 实现改动：
  - 新增 `core/src/mac.rs`：`getifaddrs` 读取 `AF_LINK`/`sockaddr_dl`（`sdl_alen == 6`）真实网卡 MAC，优先 `en0`/`en1`/`en*`，跳过 `utun`/`awdl`/`llw`/`bridge`/`vmnet`/`lo` 与全零/广播 MAC，输出 `XXXX-XXXX-XXXX`。
  - `ClientConfig` 新增 `client_os`；`mac_string()` 优先级：手动 `mac` > 真实网卡 MAC > 哈希派生兜底。`legacy_auth` 请求构造拆为纯函数 `build_legacy_login_request` 并加单元测试。
  - CLI 新增 `--mac`、`--client-os`；GUI `Profile` 新增 `mac`/`client_os` 及设置页两个可选输入框；utun 子进程参数透传。版本升至 `0.2.1`。
  - 隐私强化：`ExportProfile` 不含 `mac` 字段，导入同样清空 `mac`（分享配置不泄露本机 MAC，各端自动用本机真实 MAC）；单元测试验证非空自定义 MAC 也不会被导出或注入导入。
- 验证：`core` 11 单元 + 5 模拟网关集成测试全绿零警告（Legacy TCP/UDP 集成测试经新 `OS=Mac64` 请求头与真实 MAC 完成真实 TLS 登录）；`gui` 脱敏测试通过；release 重打包签名并安装到 `/Applications/SecoNext.app`。

## 官方客户端握手与帧级伪装（0.3.0，2026-12-25）

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 主人要求进一步做「客户端伪装」。以协议互操作与客户端身份特征对齐为范围，不伪造 CEPS 安全上报。
- 逆向核实新发现（系统 `objdump` + Python RIP 相对寻址/立即数扫描）：
  - 官方 `FirstConnect` 构造函数位于 `0x1000d8570`（通过 `0x144` 立即数与 `get_os_name` 调用 `0x1000d8657` 定位）：`+8` 字段写入 `0xFFFFFFFF`（字节 `FF FF FF FF`），`+16` 起 64 字节区拷贝上下文 OS 字符串（macOS 为 `Mac64`）后补零，域在 `+80`，尾 4 字节写出 `00 01 00 00`。此前本实现 `+8` 写 0、OS 信息区全零。
  - 二进制字符串 `OpenSSL 1.1.0d` 且无 `TLS_AES_*` 套件名：官方静态 OpenSSL 版本为 **1.1.0d**（无 TLS 1.3 支持），而本实现 rustls 原先默认提供 TLS 1.3，ClientHello 在版本代际上即暴露非官方客户端。
- 实现改动（版本升至 `0.3.0`）：
  - `build_first_connect(domain, os_tag)` 按官方字节对齐：`b[8..12]=FF FF FF FF`、`b[16..80]` 写 `os_tag` 补零（与 `client_os_tag()` 联动，例如 `client_os` 设 `Windows64` 时 `FirstConnect` 系统区同步为 `Windows64`）。`tls.rs` 的 `probe_gateway` 改为复用同一构造函数，删除旧重复手工拼包。
  - `ClientConfig` 新增 `tls1_2_only`（serde 默认与 Default 均为 `true`）；`build_client_config` 与 `build_capture_config` 在开启时只提供 `TLS12`，关闭（GUI「TLS 1.2 伪装」开关或 CLI `--tls13`）时开放 TLS 1.3。`Profile` 同步持久化该字段，utun 子进程透传 `--tls13`。
  - 如实记录剩余差异：rustls ring 仅提供 AEAD 套件（无 CBC），密码套件列表长度与 OpenSSL 1.1.0d 仍有差异。
- 验证：新增单元测试断言 `FirstConnect` 关键字节；新增集成测试 `tls12_default_matches_official_and_tls13_optional` 实测握手协商默认 TLS 1.2、关闭开关后 TLS 1.3。`core` 11 单元 + 6 集成全绿零警告，`gui` 测试通过；release 打包签名并安装到 `/Applications/SecoNext.app`。同步更新 README 与 `docs/protocol-notes.md`（修正原笔记 `SID 0` 旧描述）。

## 2026-12-25 真实网关无账户连接实测

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 主人在原版客户端截图中提供了真实网关（地址与证书指纹不写入公开仓库）：端口 `5443`，「自适应模式」，未勾选「国密算法」，勾选「路由覆盖」。
- 直连 TCP 与 TLS 1.2 握手成功（套件 `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`），证书为华为自签证书（系统 CA 默认不信任，符合预期）；用探测到的叶子证书 SHA-256 指纹做 Pin 后握手验证通过。
- 发送改进后的 `FirstConnect` 探测后网关响应被识别为 `Legacy` 代际。
- 以测试占位账号通过 `--password-stdin` 发起 Legacy 登录请求：网关毫秒级返回官方二进制认证响应头 `0xF0F0F0F0` 与负状态码 `-5`（未返回 HTML 页面、未发生协议断开）。
- 结合官方二进制返回码分支核对：`-11`/`-12` 为单独特殊分支，`-5` 归通用认证失败类（与账号密码无效被拒一致），说明请求格式与客户端特征已被网关解析接受。
- 未验证项：因无有效账号，虚拟 IP 分配、路由下发、数据隧道及真实登录后的 CEPS 检查均未覆盖。测试结束后清理了临时状态文件，未遗留后台进程，网关 IP 与指纹未写入 Git。

## 2026-12-25 仓库文档规范化整理

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 区分文档职责：`docs/protocol-notes.md` 明确标注为「协议技术参考笔记（非开发日志）」，重写 FirstConnect/传输层 TLS 基线等段落，去掉夹杂其中的改动说明口吻，只保留协议事实；开发过程统一记入根目录 `dev-log.md`。
- 整理 `dev-log.md` 结构：去掉文件顶部游离的 Model/Harness 行，统一在每个 `##` 小节标题下放置 `Model` 与 `Harness`；早期五个缺字段的小节经核对本会话 `wire.jsonl` 中模型标识（`kimi-code/k3.2-flash`）与当前 Harness 版本（`1.8.0`）后补齐，并将早期三个非日期标题统一为日期标题。
- 按主人要求大幅精简 `README.md`：只保留「软件是做什么的」「怎么用」「仓库结构」三个部分（去掉冗长的设计说明、矩阵长表与边界论述，保留必要构建/安装/CLI/测试命令与目录树）。

## 2026-12-26 输入框中文/emoji 退格闪退修复（0.3.1）

Model：Kimi K3.2 Flash · High
Harness：Kimi Code Desktop 1.8.0

- 故障现象：主人在使用中（00:05 左右）程序报错闪退，进程消失。
- 诊断证据：解析 `~/Library/Logs/DiagnosticReports/SecoNext-2026-12-26-000515.ips`（pid 39038，v0.3.0）。异常为 `EXC_CRASH (SIGABRT)`，崩溃线程 0 调用栈为 `abort` ← Rust panic ← `core::str::slice_error_fail` ← `seco_gui::text_input::TextInput::replace_text_in_range` ← `Backspace` action 监听器。即按退格键删除文本时字符串切片不在 UTF-8 字符边界或越界触发 panic；panic 穿过 macOS `NSTextInputContext` ObjC FFI 回调导致直接 abort 闪退（未走普通窗口报错提示）。
- 根因：`gui/src/text_input.rs` 沿自 GPUI 示例，直接以 `selected_range`/`marked_range` 下标切字符串（`replace_text_in_range`、`copy`/`cut`）未做 UTF-8 边界与长度校验；鼠标定位 `index_for_mouse_position` 未校验 `last_layout.text == self.content`（内容刚变短、下一帧布局未刷新时点击可返回旧布局超范围偏移）；`backspace` 在 IME marked text 存在时先用 `select_to` 改动选区而替换又优先用 `marked_range`，逻辑不自洽。
- 修复（全部收口在纯辅助函数，确保所有切片点前已归一化）：
  - 新增 `clamp_char_boundary` / `sanitize_range` / `normalize_ranges_for` / `replace_range_safely`：所有偏移夹在 `0..=len` 内并回退到 UTF-8 字符边界，保证 `start <= end`；`replace_text_in_range` 与 `replace_and_mark_text_in_range` 统一经 `replace_range_safely` 替换；`copy`/`cut` 先 `normalize_ranges` 再用 `get` 安全切片；`set_selected_text_range`/`move_to`/`select_to`/`previous_boundary`/`next_boundary`/`mask_index` 均做边界归一化。
  - `index_for_mouse_position` 增加 `line.text != self.content` 布局过期守卫，过期或缺失布局回退到当前光标偏移并夹紧边界。
  - 重写 `backspace`/`delete`：marked text 存在时不预改 `selected_range` 直接替换 marked 区间；无选区且非组合态时显式构造合法删除区间再调用 `replace_text_in_range`。
- 版本与测试：包版本升至 `0.3.1`（注意修改 `gui/Cargo.toml` 时只改 `[package] version`，曾误把依赖 `gpui_platform` 版本也替换导致解析失败，已纠正回 `0.3.0`）。新增 3 个单元测试（任意极端字节偏移替换压力测试、grapheme 整字删除、LCG 确定性 5000 步 IME marked/随机选区/退格/删除状态机模糊测试），`gui` 4 测试、`core` 11 单元 + 6 集成全绿零警告。
- 验证与发布：`./scripts/build-app.sh` 重打包签名并安装至 `/Applications/SecoNext.app` 启动（pid 40688）；CU 真实界面在配置名称框输入「中文+emoji」文本、多次点击中段汉字/emoji 位置并连按 20 余次退格/方向键，文字逐字干净删除、emoji 整字符删除、进程全程存活。测试未点保存，主人本地已保存的配置未受影响。仓库中不记录任何真实账号、密码、网关 IP。
