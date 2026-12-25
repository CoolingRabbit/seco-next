# 第三方声明与许可

本项目 `SecoNext`（核心引擎 `seco-core` 与 GPUI 界面 `seco-gui`）为原创 Rust 代码（MIT 许可证），协议常量与状态机行为来源于对华为 SecoClient 7.0.2.26 macOS 客户端（SecoClientCS 二进制 SHA-256 `ebbe8adf...`）的静态逆向，并参考了以下 MIT 开源项目的公开协议文档与实现思路：

1. **UniSpoke** — https://github.com/NixaVulpi/UniSpoke
   - 参考内容：Legacy 与 V1 帧命令、UDP 端口/密钥协商、模式 3 报文布局、重连流程说明、纯 ACK 丢包补齐策略。
   - 许可证：MIT License（Copyright © 2026 NixaVulpi）。

2. **univpn-cli** — https://github.com/howtomakeaname/univpn-cli
   - 参考内容：V1 密码认证 TLV 头偏移、短信/邮箱二次认证（SecondAuth）流程、证书 SHA-256 指纹固定（pin-sha256）设计。
   - 许可证：MIT License（Copyright © 2026 howtomakeaname）。

3. **REA (rea-agents)** — https://github.com/morluto/rea
   - 用于安装包归档结构、Mach-O 元数据等静态分析。MIT License。

此外，以下第三方 Rust crates 通过 Cargo 依赖引入并遵循各自的开源许可证：`tokio`（MIT）、`rustls`（Apache-2.0 OR ISC OR MIT）、`smoltcp`（MIT/0BSD 许可按其仓库声明）、`aes`/`aes-gcm`（Apache-2.0 OR MIT）、`gpui`（遵循其仓库许可证声明）等。

4. **GPUI 与 GPUI 文本输入示例** — Zed Industries（https://github.com/zed-industries/zed，GPUI 框架）
   - `gui` 使用 `gpui` / `gpui_platform` crate；`gui/src/text_input.rs` 改编自其官方 `examples/input.rs` 并加入了密码掩码与紧凑样式修改。
   - 许可证：**Apache License, Version 2.0**（`gui/src/text_input.rs` 文件头已保留许可来源说明）。原始版权声明：Copyright 2022-2025 Zed Industries, Inc.（Apache-2.0）。
