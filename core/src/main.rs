use std::io::Read;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use seco_core::config::{ClientConfig, ProtocolMode, TransportMode};
use seco_core::engine::{start_session, WorkMode};
use seco_core::protocol::VpnProtocolKind;
use seco_core::session::MfaCallback;
use seco_core::tls::{dial_tls, probe_gateway};
use seco_core::utun::is_root;

#[derive(Parser, Debug)]
#[command(name = "seco-core", version, about = "原生 Rust 华为 SVN SSL VPN 引擎（支持 Legacy/V1、免 root 代理与 utun 全局模式）")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum ProtocolArg {
    Auto,
    Legacy,
    V1,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum TransportArg {
    Auto,
    Tcp,
    Udp,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum VendorArg {
    Huawei,
    #[value(name = "openconnect", alias = "anyconnect")]
    OpenConnect,
    #[value(name = "fortinet", alias = "fortigate")]
    Fortinet,
}

impl From<VendorArg> for VpnProtocolKind {
    fn from(v: VendorArg) -> Self {
        match v {
            VendorArg::Huawei => Self::Huawei,
            VendorArg::OpenConnect => Self::OpenConnect,
            VendorArg::Fortinet => Self::Fortinet,
        }
    }
}

#[derive(Parser, Debug, Clone)]
struct ConnArgs {
    /// SSL VPN 协议族（当前已实现 huawei，openconnect/fortinet 为预留接口）
    #[arg(long = "vpn-protocol", value_enum, default_value = "huawei")]
    vpn_protocol: VendorArg,
    /// 远程网关地址（host 或 host:port，默认端口按协议族决定）
    #[arg(long, short = 'g')]
    gateway: String,
    /// VPN 用户名
    #[arg(long, short = 'u')]
    user: String,
    /// 认证域（默认取网关主机名）
    #[arg(long)]
    domain: Option<String>,
    /// 自定义客户端网卡 MAC（默认自动读取本机真实物理网卡 MAC）
    #[arg(long)]
    mac: Option<String>,
    /// Legacy 请求头 OS 标识（默认 macOS 为 Mac64，也可传 Windows64）
    #[arg(long)]
    client_os: Option<String>,
    /// 开放 TLS 1.3（默认限制 TLS 1.2 以匹配官方 SecoClient 7.0.2.26 的 OpenSSL 1.1.0d）
    #[arg(long, action = clap::ArgAction::SetTrue)]
    tls13: bool,
    /// 协议代际模式
    #[arg(long, value_enum, default_value = "auto")]
    protocol: ProtocolArg,
    /// 外层传输模式
    #[arg(long, value_enum, default_value = "auto")]
    transport: TransportArg,
    /// 自定义企业 CA PEM 文件
    #[arg(long)]
    ca: Option<String>,
    /// 叶子证书 SHA-256 指纹（pin-sha256）
    #[arg(long)]
    pin: Option<String>,
    /// 外层 HTTP CONNECT 代理（如 127.0.0.1:7890）
    #[arg(long)]
    outer_proxy: Option<String>,
    /// 从标准输入读取密码（不暴露在命令行参数和进程列表中）
    #[arg(long, action = clap::ArgAction::SetTrue)]
    password_stdin: bool,
    /// 状态事件 JSON 输出文件（用于被上层 App 监督）
    #[arg(long)]
    pub status_file: Option<String>,
    /// 检测到该文件出现时优雅停止并清理退出
    #[arg(long)]
    pub stop_file: Option<String>,
    /// MFA 验证码文件交换前缀（写 .prompt，读 .code）
    #[arg(long)]
    pub mfa_file: Option<String>,
}

impl ConnArgs {
    fn base_cfg(&self) -> ClientConfig {
        ClientConfig {
            vpn_protocol: self.vpn_protocol.into(),
            gateway: self.gateway.clone(),
            username: self.user.clone(),
            domain: self.domain.clone(),
            mac: self.mac.clone(),
            client_os: self.client_os.clone(),
            tls1_2_only: !self.tls13,
            protocol_mode: match self.protocol {
                ProtocolArg::Auto => ProtocolMode::Auto,
                ProtocolArg::Legacy => ProtocolMode::Legacy,
                ProtocolArg::V1 => ProtocolMode::V1,
            },
            transport: match self.transport {
                TransportArg::Auto => TransportMode::Auto,
                TransportArg::Tcp => TransportMode::Tcp,
                TransportArg::Udp => TransportMode::Udp,
            },
            ca_file: self.ca.clone(),
            pin_sha256: self.pin.clone(),
            outer_proxy: self.outer_proxy.clone(),
            ..Default::default()
        }
    }

    fn read_password(&self) -> seco_core::Result<String> {
        if self.password_stdin {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            Ok(s.trim_end_matches(['\r', '\n']).to_string())
        } else if let Ok(p) = std::env::var("SECO_PASSWORD") {
            Ok(p)
        } else {
            rpassword::prompt_password("VPN 密码: ").map_err(|e| seco_core::SecoError::Config(format!("读取密码失败: {e}")))
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 探测网关 TLS 证书指纹、协议代际（不发送任何账号密码）
    Probe {
        #[arg(long, short = 'g')]
        gateway: String,
        #[arg(long)]
        ca: Option<String>,
        #[arg(long)]
        pin: Option<String>,
    },
    /// 免 root 本地 SOCKS5 / HTTP 混合代理模式
    Proxy {
        #[command(flatten)]
        conn: ConnArgs,
        /// 本地代理监听地址
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: String,
        /// 允许通过代理访问的目标网段（可重复；空表示不限制）
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// 自定义 DNS（优先于网关下发）
        #[arg(long = "dns")]
        dns: Vec<std::net::Ipv4Addr>,
    },
    /// 系统级 utun 全局 VPN 模式（需要 root 权限）
    Vpn {
        #[command(flatten)]
        conn: ConnArgs,
        /// 启用全隧道（0.0.0.0/1 + 128.0.0.0/1 接管流量）
        #[arg(long, action = clap::ArgAction::SetTrue)]
        full_tunnel: bool,
        /// 自定义内网分流网段（可重复；默认使用网关下发路由）
        #[arg(long = "route")]
        routes: Vec<String>,
        #[arg(long = "dns")]
        dns: Vec<std::net::Ipv4Addr>,
    },
}

fn make_mfa_cb(interactive: bool, mfa_file: Option<String>) -> Option<MfaCallback> {
    if let Some(base) = mfa_file {
        return Some(Arc::new(move |prompt: String| {
            let base = base.clone();
            Box::pin(async move {
                let prompt_path = format!("{base}.prompt");
                let code_path = format!("{base}.code");
                let _ = std::fs::remove_file(&code_path);
                if std::fs::write(format!("{prompt_path}.tmp"), &prompt).and_then(|_| std::fs::rename(format!("{prompt_path}.tmp"), &prompt_path)).is_err() {
                    return None;
                }
                let start = std::time::Instant::now();
                while start.elapsed() < std::time::Duration::from_secs(115) {
                    if let Ok(code) = std::fs::read_to_string(&code_path) {
                        let c = code.trim().to_string();
                        let _ = std::fs::remove_file(&code_path);
                        let _ = std::fs::remove_file(&prompt_path);
                        if !c.is_empty() {
                            return Some(c);
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                None
            })
        }));
    }
    if !interactive {
        return None;
    }
    Some(Arc::new(|prompt: String| {
        Box::pin(async move {
            eprintln!("[MFA] {prompt}");
            match rpassword::prompt_password("请输入验证码: ") {
                Ok(code) if !code.trim().is_empty() => Some(code.trim().to_string()),
                _ => None,
            }
        })
    }))
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match run(cli).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("[seco-core] 错误: {e}");
            1
        }
    };
    std::process::exit(code);
}

async fn run(cli: Cli) -> seco_core::Result<()> {
    match cli.command {
        Commands::Probe { gateway, ca, pin } => {
            let info = probe_gateway(&gateway).await?;
            println!("{}", serde_json::to_string_pretty(&info).unwrap());
            if ca.is_some() || pin.is_some() {
                let mut cfg = ClientConfig::default();
                cfg.gateway = gateway;
                cfg.ca_file = ca;
                cfg.pin_sha256 = pin;
                match dial_tls(&cfg).await {
                    Ok(tls) => {
                        drop(tls);
                        eprintln!("✅ 自定义 CA/指纹验证通过");
                    }
                    Err(e) => {
                        eprintln!("❌ 自定义 CA/指纹验证失败: {e}");
                        std::process::exit(2);
                    }
                }
            }
        }
        Commands::Proxy { conn, listen, allow, dns } => {
            let mut cfg = conn.base_cfg();
            cfg.custom_dns = dns;
            let password = conn.read_password()?;
            let mfa_cb = make_mfa_cb(true, conn.mfa_file.clone());
            let mode = WorkMode::Proxy { listen, allow_cidrs: allow };
            let session = start_session(cfg, password, mode, mfa_cb).await?;
            let ready = serde_json::json!({
                "event": "ready",
                "mode": "proxy",
                "listen": session.listen_addr,
                "vip": session.network.vip.to_string(),
                "dns": session.network.dns,
                "tx_bytes": 0,
                "rx_bytes": 0,
                "uptime_secs": 0,
            });
            emit_status(&conn.status_file, &ready);
            println!("{ready}");
            supervise_until_done(&conn.stop_file, &session, &conn.status_file, ready).await;
            emit_status(&conn.status_file, &serde_json::json!({"event": "stopped"}));
            session.stop().await;
            cleanup_mfa_files(&conn.mfa_file);
            eprintln!("[seco-core] 已断开");
        }
        Commands::Vpn { conn, full_tunnel, routes, dns } => {
            if !is_root() {
                return Err(seco_core::SecoError::Config("vpn 子命令需要 root 权限，请加 sudo 运行（或改用 proxy 子命令）".into()));
            }
            let mut cfg = conn.base_cfg();
            cfg.full_tunnel = full_tunnel;
            cfg.custom_routes = routes.clone();
            cfg.custom_dns = dns;
            let password = conn.read_password()?;
            let mfa_cb = make_mfa_cb(true, conn.mfa_file.clone());
            let session = start_session(
                cfg,
                password,
                WorkMode::SystemVpn { allow_cidrs: routes },
                mfa_cb,
            ).await?;
            let ready = serde_json::json!({
                "event": "ready",
                "mode": "vpn",
                "ifname": session.ifname,
                "vip": session.network.vip.to_string(),
                "full_tunnel": full_tunnel,
                "routes": session.network.routes,
                "tx_bytes": 0,
                "rx_bytes": 0,
                "uptime_secs": 0,
            });
            emit_status(&conn.status_file, &ready);
            println!("{ready}");
            eprintln!("[seco-core] 全局 utun 已启动，按 Ctrl+C 停止并清理路由/DNS");
            supervise_until_done(&conn.stop_file, &session, &conn.status_file, ready).await;
            emit_status(&conn.status_file, &serde_json::json!({"event": "stopped"}));
            session.stop().await;
            cleanup_mfa_files(&conn.mfa_file);
            eprintln!("[seco-core] 路由/DNS 已清理并断开");
        }
    }
    Ok(())
}

async fn wait_signals() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("sigterm");
        let mut hup = signal(SignalKind::hangup()).expect("sighup");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
            _ = hup.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn emit_status(file: &Option<String>, value: &serde_json::Value) {
    if let Some(path) = file {
        if let Ok(s) = serde_json::to_string(value) {
            let tmp = format!("{path}.tmp");
            if std::fs::write(&tmp, format!("{s}\n")).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }
}

fn cleanup_mfa_files(base: &Option<String>) {
    if let Some(b) = base {
        let _ = std::fs::remove_file(format!("{b}.prompt"));
        let _ = std::fs::remove_file(format!("{b}.code"));
    }
}

async fn supervise_until_done(
    stop_file: &Option<String>,
    session: &seco_core::RunningSession,
    status_file: &Option<String>,
    mut ready_base: serde_json::Value,
) {
    let mut ev_rx = session.subscribe();
    let stop_path = stop_file.clone();
    let file_stop = async move {
        if let Some(p) = stop_path {
            loop {
                if std::path::Path::new(&p).exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            }
        } else {
            std::future::pending::<()>().await;
        }
    };
    let engine_closed = async move {
        loop {
            match ev_rx.recv().await {
                Ok(seco_core::EngineEvent::Stopped { .. }) | Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            }
        }
    };
    let stats_loop = async {
        if status_file.is_some() {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let s = session.traffic();
                if let Some(obj) = ready_base.as_object_mut() {
                    obj.insert("tx_bytes".into(), serde_json::json!(s.tx_bytes));
                    obj.insert("rx_bytes".into(), serde_json::json!(s.rx_bytes));
                    obj.insert("uptime_secs".into(), serde_json::json!(s.uptime_secs));
                }
                emit_status(status_file, &ready_base);
            }
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = wait_signals() => {}
        _ = file_stop => {}
        _ = engine_closed => {}
        _ = stats_loop => {}
    }
}
