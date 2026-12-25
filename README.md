# SecoNext

## 软件是做什么的

SecoNext 是一个用 **Rust + GPUI** 编写的原生多协议 SSL VPN 客户端，界面采用 macOS 原生毛玻璃效果。它不依赖第三方内核扩展（kext）和常驻后台守护进程，用来替代在现代 macOS（Apple Silicon）上无法运行的老旧 VPN 客户端。

支持的协议：

- **华为 SVN / USG SSL VPN（SecoClient / UniVPN NEM）**：已实现 Legacy 与 V1 两代协议、TCP 与 UDP 隧道，以及 V1 短信/邮箱验证码二次认证。
- **OpenConnect（AnyConnect）与 Fortinet**：协议驱动接口和配置模型已预留，适配器尚在开发规划中，当前版本不可连接。

提供两种工作模式：
- **本地代理（默认，免 root）**：在本机启动一个混合 SOCKS5 / HTTP 代理（默认 `127.0.0.1:1080`），应用配置代理后即可访问内网，不改系统全局路由和 DNS。
- **全局 VPN（需管理员授权）**：创建 macOS 原生 `utun` 虚拟网卡，接管分流路由或全隧道并设置内网 DNS，断开时自动清理还原。

其他特点：密码只存 macOS 钥匙串不写入配置文件；配置支持导入/导出（不包含账号、密码和设备 MAC 地址）；支持自签证书指纹固定（Pin）或自定义企业 CA。本软件为非官方独立实现，请仅用于已获授权的网络。

![主界面预览](docs/screenshots/dashboard.png)

## 怎么用

### 1. 构建与安装（macOS Apple Silicon）

环境只需 Command Line Tools 和 Rust 工具链（无需完整 Xcode，界面着色器在运行时编译）：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
./scripts/build-app.sh

# 安装到应用程序目录（ad-hoc 本地签名，本机编译可直接打开）
rm -rf /Applications/SecoNext.app
cp -R build/SecoNext.app /Applications/
xattr -cr /Applications/SecoNext.app
open /Applications/SecoNext.app
```

### 2. 桌面界面用法

1. 点击右上角「**设置**」进入二级配置页，填远程网关（支持 `host:port`）、用户名和密码（可顺带选工作模式、协议代际或自定义网段），点「保存配置」。
2. 如果网关是自签证书导致连不上，在设置页点「**探测网关**」→「**填入指纹并应用**」，然后保存。
3. 返回主界面，点击中央的**圆环**连接或断开；连接后主界面会显示虚拟 IP、代理入口和实时上下行速率。需要二次验证码时会弹出输入框。配置之间的切换用左上角下拉框；「导入 / 导出」按钮在设置页右上角。
4. 注：App 采用本机 ad-hoc 签名，重新编译替换后若钥匙串要求重新授权或输入一次密码，属正常现象。

### 3. 命令行用法（可选）

打包脚本也会在 `core/target/release/seco-core` 生成命令行引擎（密码也可通过 `--password-stdin` 传入）：

```bash
BIN=./core/target/release/seco-core

# 探测网关证书指纹与协议代际（不发送账号密码）
$BIN probe -g vpn.example.com:10443

# 免 root 本地代理模式（--pin 传探测到的指纹；证书被系统 CA 信任时可省略）
$BIN proxy -g vpn.example.com:10443 -u 用户名 --pin <指纹hex> --listen 127.0.0.1:1080
# 通过代理访问内网：
curl --socks5-hostname 127.0.0.1:1080 http://10.20.1.5/

# 全局 utun 模式（需 sudo；可用 --route 指定分流网段，或加 --full-tunnel）
sudo $BIN vpn -g vpn.example.com:10443 -u 用户名 --pin <指纹hex> --route 10.20.0.0/16
```

常用参数：`--protocol auto|legacy|v1`（协议代际）、`--transport auto|tcp|udp`、`--mac`（指定客户端 MAC，默认读真实网卡）、`--client-os`（默认 `Mac64`）、`--tls13`（默认限制 TLS 1.2 以贴近官方老客户端，加上此参数可开放 TLS 1.3）。

### 4. 运行测试

```bash
cd core && cargo test      # 协议单元测试与本地模拟网关集成测试
cd ../gui && cargo test    # 导入导出脱敏测试
```

## 仓库结构

```text
├── core/                        # Rust 协议引擎库与 CLI（crate 名 seco-core）
│   ├── src/                     # 帧/加密/TLS/会话/协议驱动/用户态协议栈/代理/utun 等模块
│   ├── tests/                   # 模拟网关端到端集成测试
│   └── examples/mock_gw.rs      # 本地模拟华为 SVN 网关（测试与联调用）
├── gui/                         # GPUI 桌面客户端（crate 名 seco-gui）
│   └── src/                     # main.rs 界面、bridge.rs 引擎与钥匙串桥接、text_input.rs 输入框
├── scripts/
│   ├── build-app.sh             # 一键编译 release、生成图标、组装并 ad-hoc 签名 .app
│   └── make-icon.swift          # CoreGraphics 矢量绘制 App 图标
├── docs/                        # 协议技术参考笔记与 README 预览图
├── dev-log.md                   # 开发日志（遵循 Model / Harness 记录规范）
├── THIRD_PARTY_NOTICES.md       # 第三方参考与开源许可说明
└── LICENSE                      # MIT 许可证
```
