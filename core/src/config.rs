use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::protocol::VpnProtocolKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolMode {
    #[default]
    Auto,
    Legacy,
    V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    #[default]
    Auto,
    Tcp,
    Udp,
}

fn default_tls12_only() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    /// SSL VPN 协议族（当前已实现 Huawei；OpenConnect/Fortinet 为预留接口）
    #[serde(default)]
    pub vpn_protocol: VpnProtocolKind,
    /// 网关地址，支持 host 或 host:port（默认端口按协议族决定）
    pub gateway: String,
    /// 认证域（默认为网关主机名）
    pub domain: Option<String>,
    pub username: String,
    /// 可选指定 MAC（支持 XX:XX:XX:XX:XX:XX 或 XXXX-XXXX-XXXX）；留空默认取本机真实物理网卡 MAC，取不到再派生
    #[serde(default)]
    pub mac: Option<String>,
    /// Legacy 请求头 OS 标识（如 Mac64 / Windows64）；留空 macOS 默认 Mac64
    #[serde(default)]
    pub client_os: Option<String>,
    #[serde(default)]
    pub protocol_mode: ProtocolMode,
    #[serde(default)]
    pub transport: TransportMode,
    /// 自定义企业 CA PEM 文件路径（与系统根证书合并）
    pub ca_file: Option<String>,
    /// 叶子证书 DER 的 SHA-256 指纹（64 位 hex，支持带 pin-sha256: 前缀或冒号分隔）
    pub pin_sha256: Option<String>,
    pub server_name: Option<String>,
    /// 外层 TCP 代理（可选，形如 127.0.0.1:7890 的 HTTP CONNECT 代理地址）
    pub outer_proxy: Option<String>,
    /// 手动指定的分流网段（CIDR 列表）；为空时使用网关下发的路由
    #[serde(default)]
    pub custom_routes: Vec<String>,
    #[serde(default)]
    pub custom_dns: Vec<Ipv4Addr>,
    /// 是否启用全隧道模式（覆盖网关默认分流，仍保留网关地址直连防环路）
    #[serde(default)]
    pub full_tunnel: bool,
    /// 默认限制最高 TLS 1.2（官方 SecoClient 7.0.2.26 内嵌 OpenSSL 1.1.0d 仅支持到 TLS 1.2）；设 false 开放 TLS 1.3
    #[serde(default = "default_tls12_only")]
    pub tls1_2_only: bool,
    pub mtu: Option<u16>,
    pub connect_timeout_secs: Option<u64>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            vpn_protocol: VpnProtocolKind::default(),
            gateway: String::new(),
            domain: None,
            username: String::new(),
            mac: None,
            client_os: None,
            protocol_mode: ProtocolMode::Auto,
            transport: TransportMode::Auto,
            ca_file: None,
            pin_sha256: None,
            server_name: None,
            outer_proxy: None,
            custom_routes: Vec::new(),
            custom_dns: Vec::new(),
            full_tunnel: false,
            tls1_2_only: true,
            mtu: None,
            connect_timeout_secs: Some(15),
        }
    }
}

impl ClientConfig {
    pub fn host(&self) -> String {
        let s = self.gateway.trim();
        if s.starts_with('[') {
            if let Some(end) = s.find(']') {
                return s[1..end].to_string();
            }
        }
        if s.matches(':').count() == 1 {
            if let Some((h, _)) = s.rsplit_once(':') {
                return h.to_string();
            }
        }
        s.to_string()
    }

    pub fn port(&self) -> u16 {
        let s = self.gateway.trim();
        if s.starts_with('[') {
            if let Some(end) = s.find(']') {
                if let Some(p) = s.get(end + 1..).and_then(|r| r.strip_prefix(':')) {
                    if let Ok(p) = p.parse() {
                        return p;
                    }
                }
            }
            return self.vpn_protocol.default_port();
        }
        if s.matches(':').count() == 1 {
            if let Some((_, p)) = s.rsplit_once(':') {
                if let Ok(p) = p.parse() {
                    return p;
                }
            }
        }
        self.vpn_protocol.default_port()
    }

    pub fn authority(&self) -> String {
        format!("{}:{}", self.host(), self.port())
    }

    pub fn server_name(&self) -> String {
        self.server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.host())
    }

    pub fn domain(&self) -> String {
        self.domain
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.host())
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs.unwrap_or(15).max(3))
    }

    pub fn pin_hex(&self) -> Result<Option<String>, String> {
        match self.pin_sha256.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            None => Ok(None),
            Some(raw) => {
                let clean: String = raw
                    .strip_prefix("pin-sha256:")
                    .unwrap_or(raw)
                    .chars()
                    .filter(|c| *c != ':')
                    .collect();
                if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("pin_sha256 必须是 64 位十六进制字符".into());
                }
                Ok(Some(clean.to_lowercase()))
            }
        }
    }

    pub fn mac_string(&self) -> String {
        if let Some(raw) = self.mac.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let hex: String = raw
                .chars()
                .filter(|c| *c != ':' && *c != '-' && *c != '.')
                .collect();
            if hex.len() == 12 {
                let u = hex.to_uppercase();
                return format!("{}-{}-{}", &u[0..4], &u[4..8], &u[8..12]);
            }
            return raw.to_string();
        }
        if let Some(hw) = crate::mac::hardware_mac_string() {
            return hw;
        }
        use sha2::{Digest, Sha256};
        let mut sum = Sha256::digest(format!("{}|{}", self.username, self.gateway).as_bytes()).to_vec();
        sum[0] = (sum[0] | 0x02) & 0xFE;
        crate::mac::format_mac_dashed(&[sum[0], sum[1], sum[2], sum[3], sum[4], sum[5]])
    }

    pub fn client_os_tag(&self) -> String {
        if let Some(raw) = self.client_os.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let clean: String = raw
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if !clean.is_empty() {
                return clean;
            }
        }
        if cfg!(target_os = "macos") {
            "Mac64".into()
        } else {
            "Windows64".into()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub vip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub prefix_len: u8,
    pub dns: Vec<Ipv4Addr>,
    pub routes: Vec<RouteEntry>,
    pub ip_alloc: u32,
    pub route_type: u32,
    pub tunnel_mode: u8,
    pub udp_port: Option<u16>,
    #[serde(skip)]
    pub gcm_key: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl RouteEntry {
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.addr, self.prefix_len)
    }
}
