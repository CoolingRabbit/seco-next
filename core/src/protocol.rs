use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::config::ClientConfig;
use crate::error::{Result, SecoError};
use crate::session::{connect_tunnel, MfaCallback, TunnelHandle};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum VpnProtocolKind {
    #[default]
    #[serde(alias = "seco", alias = "secoclient", alias = "nem")]
    Huawei,
    #[serde(alias = "anyconnect", alias = "cisco")]
    OpenConnect,
    #[serde(alias = "fortigate", alias = "fortinet")]
    Fortinet,
}

impl VpnProtocolKind {
    pub const ALL: [Self; 3] = [Self::Huawei, Self::OpenConnect, Self::Fortinet];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Huawei => "华为 SVN SSL VPN（SecoClient / UniVPN）",
            Self::OpenConnect => "Cisco AnyConnect / OpenConnect",
            Self::Fortinet => "Fortinet FortiGate SSL VPN",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Huawei => "华为 SVN",
            Self::OpenConnect => "OpenConnect",
            Self::Fortinet => "FortiGate",
        }
    }

    pub fn cli_id(&self) -> &'static str {
        match self {
            Self::Huawei => "huawei",
            Self::OpenConnect => "openconnect",
            Self::Fortinet => "fortinet",
        }
    }

    pub fn default_port(&self) -> u16 {
        match self {
            Self::Huawei => 10443,
            Self::OpenConnect | Self::Fortinet => 443,
        }
    }

    pub fn is_implemented(&self) -> bool {
        matches!(self, Self::Huawei)
    }
}

impl fmt::Display for VpnProtocolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.cli_id())
    }
}

pub type ConnectFuture<'a> = Pin<Box<dyn Future<Output = Result<TunnelHandle>> + Send + 'a>>;

pub trait ProtocolDriver: Send + Sync {
    fn kind(&self) -> VpnProtocolKind;
    fn connect<'a>(&'a self, cfg: ClientConfig, password: String, mfa_cb: Option<MfaCallback>) -> ConnectFuture<'a>;
}

#[derive(Default)]
pub struct HuaweiDriver;

impl ProtocolDriver for HuaweiDriver {
    fn kind(&self) -> VpnProtocolKind {
        VpnProtocolKind::Huawei
    }

    fn connect<'a>(&'a self, cfg: ClientConfig, password: String, mfa_cb: Option<MfaCallback>) -> ConnectFuture<'a> {
        Box::pin(async move { connect_tunnel(cfg, password, mfa_cb).await })
    }
}

struct PlannedDriver {
    kind: VpnProtocolKind,
}

impl ProtocolDriver for PlannedDriver {
    fn kind(&self) -> VpnProtocolKind {
        self.kind
    }

    fn connect<'a>(&'a self, _cfg: ClientConfig, _password: String, _mfa_cb: Option<MfaCallback>) -> ConnectFuture<'a> {
        Box::pin(async move {
            Err(SecoError::Config(format!(
                "{} 协议适配器正在规划中（多协议接口已预留），当前版本已支持华为 SVN（Legacy / V1 NEM）",
                self.kind.short_label()
            )))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolInfo {
    pub kind: VpnProtocolKind,
    pub short_name: &'static str,
    pub full_name: &'static str,
    pub default_port: u16,
    pub implemented: bool,
    pub summary: &'static str,
}

pub fn builtin_protocols() -> Vec<ProtocolInfo> {
    vec![
        ProtocolInfo {
            kind: VpnProtocolKind::Huawei,
            short_name: "华为 SVN",
            full_name: "Huawei SVN / USG (SecoClient · UniVPN NEM)",
            default_port: 10443,
            implemented: true,
            summary: "Legacy 与 V1 双代际、TCP/UDP 双数据面、V1 MFA 二次认证",
        },
        ProtocolInfo {
            kind: VpnProtocolKind::OpenConnect,
            short_name: "OpenConnect",
            full_name: "Cisco AnyConnect / OpenConnect (CSTP / DTLS)",
            default_port: 443,
            implemented: false,
            summary: "协议驱动接口已预留，CSTP/DTLS 适配器开发规划中",
        },
        ProtocolInfo {
            kind: VpnProtocolKind::Fortinet,
            short_name: "FortiGate",
            full_name: "Fortinet FortiGate SSL VPN",
            default_port: 443,
            implemented: false,
            summary: "协议驱动接口已预留，FortiSSL 适配器开发规划中",
        },
    ]
}

pub fn driver_for(kind: VpnProtocolKind) -> Arc<dyn ProtocolDriver> {
    match kind {
        VpnProtocolKind::Huawei => Arc::new(HuaweiDriver),
        other => Arc::new(PlannedDriver { kind: other }),
    }
}

pub async fn connect_protocol(cfg: ClientConfig, password: String, mfa_cb: Option<MfaCallback>) -> Result<TunnelHandle> {
    driver_for(cfg.vpn_protocol).connect(cfg, password, mfa_cb).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_serde_and_default_ports() {
        let kind: VpnProtocolKind = serde_json::from_str("\"huawei\"").unwrap();
        assert_eq!(kind, VpnProtocolKind::Huawei);
        assert_eq!(kind.default_port(), 10443);
        assert!(kind.is_implemented());
        assert!(!VpnProtocolKind::OpenConnect.is_implemented());
        assert_eq!(VpnProtocolKind::OpenConnect.default_port(), 443);

        let cfg = ClientConfig::default();
        assert_eq!(cfg.vpn_protocol, VpnProtocolKind::Huawei);
        assert_eq!(cfg.port(), 10443);

        let planned = PlannedDriver { kind: VpnProtocolKind::OpenConnect };
        let err = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(planned.connect(ClientConfig::default(), String::new(), None))
            .err()
            .expect("planned protocol must reject connection");
        assert!(err.to_string().contains("OpenConnect"));
        assert!(err.to_string().contains("规划中"));
    }
}
