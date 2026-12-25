use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::net::lookup_host;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{ClientConfig, NetworkConfig};
use crate::error::{Result, SecoError};
use crate::netstack::{spawn_netstack, NetStackHandle};
use crate::protocol::connect_protocol;
use crate::proxy::{policy_from_cfg, start_proxy, ProxyHandle};
use crate::session::{MfaCallback, TunnelEvent, TunnelHandle};
use crate::utun::{create_utun, is_root, run_utun_bridge, TunSystemGuard};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkMode {
    Proxy {
        listen: String,
        #[serde(default)]
        allow_cidrs: Vec<String>,
    },
    SystemVpn {
        #[serde(default)]
        allow_cidrs: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EngineEvent {
    State { state: String, detail: Option<String> },
    Log { message: String },
    Network { config: NetworkConfig },
    Ready { listen: Option<String>, vip: String, ifname: Option<String> },
    Stopped { error: Option<String> },
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TrafficSample {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub uptime_secs: u64,
}

pub struct TrafficCounters {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    started_at: Instant,
}

impl TrafficCounters {
    pub fn sample(&self) -> TrafficSample {
        TrafficSample {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            uptime_secs: self.started_at.elapsed().as_secs(),
        }
    }
}

pub struct RunningSession {
    pub mode: WorkMode,
    pub network: NetworkConfig,
    pub listen_addr: Option<String>,
    pub ifname: Option<String>,
    events_tx: broadcast::Sender<EngineEvent>,
    event_task: Option<JoinHandle<()>>,
    bridge_task: Option<JoinHandle<()>>,
    tunnel_task: Option<JoinHandle<()>>,
    io_tasks: Vec<JoinHandle<()>>,
    counters: Arc<TrafficCounters>,
    tunnel_stop: watch::Sender<bool>,
    runner_stop: watch::Sender<bool>,
    proxy: Option<ProxyHandle>,
    _netstack: Option<Arc<NetStackHandle>>,
    guard: Option<TunSystemGuard>,
    stopped: bool,
}

impl RunningSession {
    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.events_tx.subscribe()
    }

    pub fn traffic(&self) -> TrafficSample {
        self.counters.sample()
    }

    pub async fn stop(mut self) {
        self.do_stop().await;
    }

    async fn do_stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let _ = self.runner_stop.send(true);
        let _ = self.tunnel_stop.send(true);
        if let Some(p) = self.proxy.take() {
            p.stop();
            drop(p);
        }
        if let Some(b) = self.bridge_task.take() {
            b.abort();
        }
        if let Some(mut g) = self.guard.take() {
            g.cleanup();
        }
        if let Some(t) = self.tunnel_task.take() {
            let mut t = t;
            if tokio::time::timeout(std::time::Duration::from_secs(5), &mut t).await.is_err() {
                t.abort();
            }
        }
        for t in self.io_tasks.drain(..) {
            t.abort();
        }
        if let Some(t) = self.event_task.take() {
            t.abort();
        }
        let _ = self.events_tx.send(EngineEvent::Stopped { error: None });
    }
}

impl Drop for RunningSession {
    fn drop(&mut self) {
        let _ = self.runner_stop.send(true);
        let _ = self.tunnel_stop.send(true);
        if let Some(g) = self.guard.as_mut() {
            g.cleanup();
        }
        if let Some(t) = self.tunnel_task.take() {
            t.abort();
        }
        if let Some(b) = self.bridge_task.take() {
            b.abort();
        }
        for t in self.io_tasks.drain(..) {
            t.abort();
        }
        if let Some(t) = self.event_task.take() {
            t.abort();
        }
    }
}

pub async fn start_session(
    cfg: ClientConfig,
    password: String,
    mode: WorkMode,
    mfa_cb: Option<MfaCallback>,
) -> Result<RunningSession> {
    if matches!(mode, WorkMode::SystemVpn { .. }) && !is_root() {
        return Err(SecoError::Config("全局 VPN 模式需要管理员权限（root），请通过授权启动或使用本地代理模式".into()));
    }

    let (events_tx, _) = broadcast::channel(512);
    let session: TunnelHandle = connect_protocol(cfg.clone(), password, mfa_cb).await?;
    let network = session.network.clone();
    let mtu = cfg.mtu.unwrap_or(if network.udp_port.is_some() { 1240 } else { 1300 }) as usize;

    let TunnelHandle { network: _, tx, mut rx, events, stop_tx, task: tunnel_task } = session;

    let counters = Arc::new(TrafficCounters {
        tx_bytes: AtomicU64::new(0),
        rx_bytes: AtomicU64::new(0),
        started_at: Instant::now(),
    });
    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (down_tx, down_rx) = mpsc::channel::<Vec<u8>>(1024);
    let uplink_dst = tx;

    let up_counter = counters.clone();
    let uplink_task = tokio::spawn(async move {
        while let Some(pkt) = up_rx.recv().await {
            up_counter.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
            if uplink_dst.send(pkt).await.is_err() {
                break;
            }
        }
    });

    let down_counter = counters.clone();
    let downlink_task = tokio::spawn(async move {
        while let Some(pkt) = rx.recv().await {
            down_counter.rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
            if down_tx.send(pkt).await.is_err() {
                break;
            }
        }
    });

    let (runner_stop_tx, runner_stop_rx) = watch::channel(false);
    let events_tx_fwd = events_tx.clone();
    let event_fwd = tokio::spawn(async move {
        let mut events = events;
        while let Some(ev) = events.recv().await {
            match ev {
                TunnelEvent::Log { message } => {
                    let _ = events_tx_fwd.send(EngineEvent::Log { message });
                }
                TunnelEvent::State { state, detail } => {
                    let _ = events_tx_fwd.send(EngineEvent::State { state, detail });
                }
                TunnelEvent::Network { config } => {
                    let _ = events_tx_fwd.send(EngineEvent::Network { config });
                }
                TunnelEvent::Closed { error } => {
                    let _ = events_tx_fwd.send(EngineEvent::Stopped { error });
                    break;
                }
            }
        }
    });

    match mode {
        WorkMode::Proxy { listen, allow_cidrs } => {
            let dns_servers = if !network.dns.is_empty() {
                network.dns.clone()
            } else if !cfg.custom_dns.is_empty() {
                cfg.custom_dns.clone()
            } else {
                vec![std::net::Ipv4Addr::new(8, 8, 8, 8)]
            };
            let stack = Arc::new(spawn_netstack(network.vip, mtu, dns_servers, down_rx, up_tx.clone()));
            let log_arc: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|m: String| eprintln!("[seco-proxy] {m}"));
            let policy = policy_from_cfg(&allow_cidrs, log_arc);
            let proxy = start_proxy(&listen, stack.clone(), policy).await?;
            let listen_actual = proxy.listen_addr.to_string();

            // runner_stop 触发时同步停止底层隧道
            let link_events_tx = events_tx.clone();
            let mut link_rx = runner_stop_tx.subscribe();
            let link_tunnel_stop = stop_tx.clone();
            let bridge = tokio::spawn(async move {
                if link_rx.changed().await.is_ok() {
                    let _ = link_tunnel_stop.send(true);
                    let _ = link_events_tx.send(EngineEvent::Stopped { error: None });
                }
            });

            let _ = events_tx.send(EngineEvent::Ready {
                listen: Some(listen_actual.clone()),
                vip: network.vip.to_string(),
                ifname: None,
            });

            Ok(RunningSession {
                mode: WorkMode::Proxy { listen: listen_actual.clone(), allow_cidrs },
                network,
                listen_addr: Some(listen_actual),
                ifname: None,
                events_tx,
                event_task: Some(event_fwd),
                bridge_task: Some(bridge),
                tunnel_task: Some(tunnel_task),
                io_tasks: vec![uplink_task, downlink_task],
                counters: counters.clone(),
                tunnel_stop: stop_tx,
                runner_stop: runner_stop_tx,
                proxy: Some(proxy),
                _netstack: Some(stack),
                guard: None,
                stopped: false,
            })
        }
        WorkMode::SystemVpn { .. } => {
            let (afd, ifname) = create_utun()?;
            let afd = Arc::new(afd);
            let gw_ip = {
                let gw_host = cfg.host();
                let mut addrs = lookup_host((gw_host.as_str(), cfg.port())).await?;
                addrs.next().map(|sa| match sa.ip() {
                    std::net::IpAddr::V4(v4) => Ok(v4),
                    std::net::IpAddr::V6(_) => Err(SecoError::Config("网关解析到了 IPv6 地址，仅支持 IPv4 网关".into())),
                }).ok_or_else(|| SecoError::Config("无法解析网关 IP".into()))??
            };

            let custom_routes = match &mode {
                WorkMode::SystemVpn { allow_cidrs } => allow_cidrs.clone(),
                _ => Vec::new(),
            };

            let guard = TunSystemGuard::apply(&ifname, &network, gw_ip, &custom_routes, cfg.full_tunnel, mtu as u16)?;

            let bridge_tunnel_stop = stop_tx.clone();
            let mut b_stop = runner_stop_rx;
            let bridge = tokio::spawn(async move {
                tokio::select! {
                    _ = run_utun_bridge(afd, down_rx, up_tx, b_stop.clone()) => {}
                    _ = b_stop.changed() => {}
                }
                let _ = bridge_tunnel_stop.send(true);
            });

            let _ = events_tx.send(EngineEvent::Ready {
                listen: None,
                vip: network.vip.to_string(),
                ifname: Some(ifname.clone()),
            });

            Ok(RunningSession {
                mode: WorkMode::SystemVpn { allow_cidrs: custom_routes },
                network,
                listen_addr: None,
                ifname: Some(ifname),
                events_tx,
                event_task: Some(event_fwd),
                bridge_task: Some(bridge),
                tunnel_task: Some(tunnel_task),
                io_tasks: vec![uplink_task, downlink_task],
                counters: counters.clone(),
                tunnel_stop: stop_tx,
                runner_stop: runner_stop_tx,
                proxy: None,
                _netstack: None,
                guard: Some(guard),
                stopped: false,
            })
        }
    }
}

