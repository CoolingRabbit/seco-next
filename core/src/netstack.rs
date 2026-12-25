use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::mpsc as std_mpsc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant as StdInstant};

use rand::Rng;
use smoltcp::iface::{Config as IfaceConfig, Interface};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dns, tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use crate::error::{Result, SecoError};

const NIC_MTU: usize = 1300;
const MAX_TCP_CONNS: usize = 512;
const MAX_UDP_RELAYS: usize = 256;

struct TxTokenImpl {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}

impl TxToken for TxTokenImpl {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        let _ = self.tx.blocking_send(buf);
        r
    }
}

struct RxTokenImpl(Vec<u8>);

impl RxToken for RxTokenImpl {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ChannelDevice {
    inbound: VecDeque<Vec<u8>>,
    to_tunnel: tokio::sync::mpsc::Sender<Vec<u8>>,
    mtu: usize,
}

impl Device for ChannelDevice {
    type RxToken<'a> = RxTokenImpl where Self: 'a;
    type TxToken<'a> = TxTokenImpl where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.inbound.pop_front().map(|pkt| {
            (RxTokenImpl(pkt), TxTokenImpl { tx: self.to_tunnel.clone() })
        })
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxTokenImpl { tx: self.to_tunnel.clone() })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        { let mut c = DeviceCapabilities::default(); c.medium = Medium::Ip; c.max_transmission_unit = self.mtu; c.max_burst_size = Some(32); c }
    }
}

pub struct NetStream {
    in_rx: mpsc::Receiver<Vec<u8>>,
    in_buf: VecDeque<u8>,
    out_tx: mpsc::UnboundedSender<Vec<u8>>,
    id: u64,
    cmd_tx: std_mpsc::Sender<NetCmd>,
    wake: std_mpsc::SyncSender<()>,
    closed: bool,
}

impl Drop for NetStream {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(NetCmd::CloseTcp(self.id));
        let _ = self.wake.try_send(());
    }
}

impl AsyncRead for NetStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if !self.in_buf.is_empty() {
                let n = self.in_buf.len().min(buf.remaining());
                let tmp: Vec<u8> = self.in_buf.drain(..n).collect();
                buf.put_slice(&tmp);
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.in_rx).poll_recv(cx) {
                Poll::Ready(Some(v)) => {
                    self.in_buf.extend(v);
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for NetStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.closed || data.is_empty() {
            return Poll::Ready(if self.closed {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "tunnel stream closed"))
            } else {
                Ok(0)
            });
        }
        if self.out_tx.send(data.to_vec()).is_err() {
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "netstack closed")));
        }
        let _ = self.wake.try_send(());
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        self.closed = true;
        let _ = self.cmd_tx.send(NetCmd::CloseTcp(self.id));
        let _ = self.wake.try_send(());
        Poll::Ready(Ok(()))
    }
}

pub struct NetUdpPacket {
    pub data: Vec<u8>,
    pub from: SocketAddr,
}

pub struct NetUdpSocket {
    pub id: u64,
    cmd_tx: std_mpsc::Sender<NetCmd>,
    wake: std_mpsc::SyncSender<()>,
    pub rx: mpsc::UnboundedReceiver<NetUdpPacket>,
}

impl NetUdpSocket {
    pub fn send_to(&self, data: &[u8], target: SocketAddr) -> Result<()> {
        self.cmd_tx
            .send(NetCmd::UdpSend { id: self.id, data: data.to_vec(), target })
            .map_err(|_| SecoError::NotRunning)?;
        let _ = self.wake.try_send(());
        Ok(())
    }

    pub fn close(&self) {
        let _ = self.cmd_tx.send(NetCmd::CloseUdp(self.id));
        let _ = self.wake.try_send(());
    }
}

enum NetCmd {
    ConnectTcp {
        id: u64,
        addr: SocketAddr,
        to_app_tx: mpsc::Sender<Vec<u8>>,
        from_app_rx: mpsc::UnboundedReceiver<Vec<u8>>,
        reply: oneshot::Sender<Result<()>>,
    },
    CloseTcp(u64),
    OpenUdp {
        id: u64,
        reply: oneshot::Sender<Result<NetUdpSocketInner>>,
    },
    UdpSend { id: u64, data: Vec<u8>, target: SocketAddr },
    CloseUdp(u64),
    Resolve {
        name: String,
        reply: oneshot::Sender<Result<Ipv4Addr>>,
    },
    Inbound(Vec<u8>),
    Shutdown,
}

pub struct NetUdpSocketInner {
    pub id: u64,
    pub rx: mpsc::UnboundedReceiver<NetUdpPacket>,
}

pub struct NetStackHandle {
    cmd_tx: std_mpsc::Sender<NetCmd>,
    wake_tx: std_mpsc::SyncSender<()>,
    next_id: std::sync::atomic::AtomicU64,
    pub vip: Ipv4Addr,
}

impl NetStackHandle {
    pub async fn connect_tcp(&self, addr: SocketAddr) -> Result<NetStream> {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (to_app_tx, to_app_rx) = mpsc::channel(128);
        let (out_tx, from_app_rx) = mpsc::unbounded_channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(NetCmd::ConnectTcp { id, addr, to_app_tx, from_app_rx, reply: reply_tx })
            .map_err(|_| SecoError::NotRunning)?;
        let _ = self.wake_tx.try_send(());
        tokio::time::timeout(Duration::from_secs(30), reply_rx)
            .await
            .map_err(|_| SecoError::Timeout(format!("内网 TCP 连接 {addr} 超时")))?
            .map_err(|_| SecoError::NotRunning)??;
        Ok(NetStream {
            in_rx: to_app_rx,
            in_buf: VecDeque::new(),
            out_tx,
            id,
            cmd_tx: self.cmd_tx.clone(),
            wake: self.wake_tx.clone(),
            closed: false,
        })
    }

    pub async fn open_udp(&self) -> Result<NetUdpSocket> {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(NetCmd::OpenUdp { id, reply: reply_tx })
            .map_err(|_| SecoError::NotRunning)?;
        let _ = self.wake_tx.try_send(());
        let inner = tokio::time::timeout(Duration::from_secs(10), reply_rx)
            .await
            .map_err(|_| SecoError::Timeout("打开 UDP 套接字超时".into()))?
            .map_err(|_| SecoError::NotRunning)??;
        Ok(NetUdpSocket {
            id: inner.id,
            cmd_tx: self.cmd_tx.clone(),
            wake: self.wake_tx.clone(),
            rx: inner.rx,
        })
    }

    pub async fn resolve_ipv4(&self, name: &str) -> Result<Ipv4Addr> {
        if let Ok(ip) = name.parse::<Ipv4Addr>() {
            return Ok(ip);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(NetCmd::Resolve { name: name.to_string(), reply: reply_tx })
            .map_err(|_| SecoError::NotRunning)?;
        let _ = self.wake_tx.try_send(());
        tokio::time::timeout(Duration::from_secs(15), reply_rx)
            .await
            .map_err(|_| SecoError::Timeout(format!("通过隧道解析域名 {name} 超时")))?
            .map_err(|_| SecoError::NotRunning)?
    }
}

impl Drop for NetStackHandle {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(NetCmd::Shutdown);
        let _ = self.wake_tx.try_send(());
    }
}

struct TcpEntry {
    handle: smoltcp::iface::SocketHandle,
    to_app_tx: Option<mpsc::Sender<Vec<u8>>>,
    from_app_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending_app: VecDeque<u8>,
    connect_reply: Option<oneshot::Sender<Result<()>>>,
    established: bool,
    closing: bool,
    close_notified: bool,
    created: StdInstant,
}

struct UdpEntry {
    handle: smoltcp::iface::SocketHandle,
    tx: mpsc::UnboundedSender<NetUdpPacket>,
}

struct PendingDns {
    handle: dns::QueryHandle,
    reply: oneshot::Sender<Result<Ipv4Addr>>,
    deadline: StdInstant,
}

fn to_smol_addr(sa: SocketAddr) -> IpEndpoint {
    let v4 = match sa.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(v4.octets()[0], v4.octets()[1], v4.octets()[2], v4.octets()[3])), sa.port())
}

fn v4_octets(a: IpAddress) -> [u8; 4] {
    let s = a.to_string();
    s.parse::<Ipv4Addr>().map(|v| v.octets()).unwrap_or([0, 0, 0, 0])
}

fn from_smol_endpoint(ep: IpEndpoint) -> Option<SocketAddr> {
    match ep.addr {
        IpAddress::Ipv4(a) => Some(SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::from(a.octets())), ep.port)),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_netstack(
    vip: Ipv4Addr,
    mtu: usize,
    dns_servers: Vec<Ipv4Addr>,
    mut from_tunnel: mpsc::Receiver<Vec<u8>>,
    to_tunnel: mpsc::Sender<Vec<u8>>,
) -> NetStackHandle {
    let (cmd_tx, cmd_rx) = std_mpsc::channel::<NetCmd>();
    let (wake_tx, wake_rx) = std_mpsc::sync_channel::<()>(1);

    let dns_for_stack = dns_servers.clone();
    std::thread::Builder::new()
        .name("seco-netstack".into())
        .spawn(move || {
            run_stack_thread(vip, mtu, dns_for_stack, cmd_rx, wake_rx, to_tunnel);
        })
        .expect("spawn netstack thread");

    let pump_tx = cmd_tx.clone();
    let pump_wake = wake_tx.clone();
    tokio::spawn(async move {
        while let Some(pkt) = from_tunnel.recv().await {
            if pump_tx.send(NetCmd::Inbound(pkt)).is_err() {
                break;
            }
            let _ = pump_wake.try_send(());
        }
    });

    NetStackHandle {
        cmd_tx,
        wake_tx,
        next_id: std::sync::atomic::AtomicU64::new(1),
        vip,
    }
}

fn run_stack_thread(
    vip: Ipv4Addr,
    mtu: usize,
    dns_servers: Vec<Ipv4Addr>,
    cmd_rx: std_mpsc::Receiver<NetCmd>,
    wake_rx: std_mpsc::Receiver<()>,
    to_tunnel: mpsc::Sender<Vec<u8>>,
) {
    let mtu = if mtu == 0 { NIC_MTU } else { mtu };
    let mut device = ChannelDevice { inbound: VecDeque::new(), to_tunnel, mtu };
    let start = StdInstant::now();
    let now = || SmolInstant::from_micros(start.elapsed().as_micros() as i64);

    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand::rngs::OsRng.gen::<u64>();
    let mut iface = Interface::new(iface_cfg, &mut device, now());
    let vip_bytes = vip.octets();
    let smol_vip = Ipv4Address::new(vip_bytes[0], vip_bytes[1], vip_bytes[2], vip_bytes[3]);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(smol_vip), 32));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(smol_vip);

    let mut sockets: smoltcp::iface::SocketSet<'static> = smoltcp::iface::SocketSet::new(Vec::new());
    let mut tcp_map: HashMap<u64, TcpEntry> = HashMap::new();
    let mut udp_map: HashMap<u64, UdpEntry> = HashMap::new();
    let mut pending_dns: Vec<PendingDns> = Vec::new();
    let mut next_port = rand::rngs::OsRng.gen_range(49152u16..60000u16);
    let next_local_port = |next_port: &mut u16| -> u16 {
        *next_port = if *next_port >= 65500 { 49152 } else { *next_port + 1 };
        *next_port
    };

    let dns_addrs: Vec<IpAddress> = dns_servers
        .iter()
        .map(|ip| IpAddress::Ipv4(Ipv4Address::new(ip.octets()[0], ip.octets()[1], ip.octets()[2], ip.octets()[3])))
        .collect();
    let leaked: &'static mut [Option<smoltcp::socket::dns::DnsQuery>; 16] = Box::leak(Box::new(std::array::from_fn(|_| None)));
    let queries: &'static mut [Option<smoltcp::socket::dns::DnsQuery>] = &mut leaked[..];
    let dns_sock = dns::Socket::new(&dns_addrs, queries);
    let dns_handle = sockets.add(dns_sock);

    loop {
        // 处理来自 Tokio 侧的所有命令（非阻塞）。
        loop {
            match cmd_rx.try_recv() {
                Ok(NetCmd::Inbound(pkt)) => {
                    device.inbound.push_back(pkt);
                }
                Ok(NetCmd::Shutdown) => {
                    for (_, entry) in &tcp_map {
                        if let Some(r) = &entry.connect_reply {
                            let _ = r;
                        }
                    }
                    return;
                }
                Ok(NetCmd::ConnectTcp { id, addr, to_app_tx, from_app_rx, reply }) => {
                    if tcp_map.len() >= MAX_TCP_CONNS {
                        let _ = reply.send(Err(SecoError::Config("内网并发连接数已达上限".into())));
                        continue;
                    }
                    let rxb: &'static mut [u8] = Box::leak(vec![0u8; 65536].into_boxed_slice());
                    let txb: &'static mut [u8] = Box::leak(vec![0u8; 65536].into_boxed_slice());
                    let mut sock = tcp::Socket::new(tcp::SocketBuffer::new(rxb), tcp::SocketBuffer::new(txb));
                    sock.set_timeout(Some(Duration::from_secs(60).into()));
                    let handle = sockets.add(sock);
                    let port = next_local_port(&mut next_port);
                    let conn_res = {
                        let s = sockets.get_mut::<tcp::Socket>(handle);
                        s.connect(iface.context(), to_smol_addr(addr), port)
                    };
                    match conn_res {
                        Ok(()) => {
                            tcp_map.insert(id, TcpEntry {
                                handle,
                                to_app_tx: Some(to_app_tx),
                                from_app_rx,
                                pending_app: VecDeque::new(),
                                connect_reply: Some(reply),
                                established: false,
                                closing: false,
                                close_notified: false,
                                created: StdInstant::now(),
                            });
                        }
                        Err(e) => {
                            sockets.remove(handle);
                            let _ = reply.send(Err(SecoError::Io(std::io::Error::new(std::io::ErrorKind::Other, format!("TCP connect failed: {e:?}")))));
                        }
                    }
                }
                Ok(NetCmd::CloseTcp(id)) => {
                    if let Some(entry) = tcp_map.get_mut(&id) {
                        entry.closing = true;
                        entry.connect_reply.take();
                        sockets.get_mut::<tcp::Socket>(entry.handle).close();
                    }
                }
                Ok(NetCmd::OpenUdp { id, reply }) => {
                    if udp_map.len() >= MAX_UDP_RELAYS {
                        let _ = reply.send(Err(SecoError::Config("内网 UDP 套接字数量已达上限".into())));
                        continue;
                    }
                    let mut sock = udp::Socket::new(
                        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 65536]),
                        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 65536]),
                    );
                    let mut bound = false;
                    for _ in 0..16 {
                        let p = next_local_port(&mut next_port);
                        if sock.bind(p).is_ok() {
                            bound = true;
                            break;
                        }
                    }
                    if !bound {
                        let _ = reply.send(Err(SecoError::Io(std::io::Error::new(std::io::ErrorKind::AddrInUse, "UDP 端口绑定失败"))));
                        continue;
                    }
                    let handle = sockets.add(sock);
                    let (utx, urx) = mpsc::unbounded_channel();
                    udp_map.insert(id, UdpEntry { handle, tx: utx });
                    let _ = reply.send(Ok(NetUdpSocketInner { id, rx: urx }));
                }
                Ok(NetCmd::UdpSend { id, data, target }) => {
                    if let Some(entry) = udp_map.get(&id) {
                        let sock = sockets.get_mut::<udp::Socket>(entry.handle);
                        let _ = sock.send_slice(&data, to_smol_addr(target));
                    }
                }
                Ok(NetCmd::CloseUdp(id)) => {
                    if let Some(entry) = udp_map.remove(&id) {
                        sockets.remove(entry.handle);
                    }
                }
                Ok(NetCmd::Resolve { name, reply }) => {
                    if pending_dns.len() >= 8 {
                        let _ = reply.send(Err(SecoError::Timeout("DNS 并发查询已满".into())));
                        continue;
                    }
                    let start_res = {
                        let ds = sockets.get_mut::<dns::Socket>(dns_handle);
                        ds.start_query(iface.context(), &name, DnsQueryType::A)
                    };
                    match start_res {
                        Ok(qh) => pending_dns.push(PendingDns {
                            handle: qh,
                            reply,
                            deadline: StdInstant::now() + Duration::from_secs(12),
                        }),
                        Err(e) => {
                            let _ = reply.send(Err(SecoError::Protocol(format!("DNS 查询启动失败: {e:?}"))));
                        }
                    }
                }
                Err(std_mpsc::TryRecvError::Empty) => break,
                Err(std_mpsc::TryRecvError::Disconnected) => return,
            }
        }

        iface.poll(now(), &mut device, &mut sockets);

        let tcp_ids: Vec<u64> = tcp_map.keys().copied().collect();
        for id in tcp_ids {
            let mut to_remove = false;
            if let Some(entry) = tcp_map.get_mut(&id) {
                while entry.pending_app.len() < 262_144 {
                    match entry.from_app_rx.try_recv() {
                        Ok(chunk) => entry.pending_app.extend(chunk),
                        Err(_) => break,
                    }
                }
                {
                    let s = sockets.get_mut::<tcp::Socket>(entry.handle);
                    if !entry.established {
                        if s.may_send() {
                            entry.established = true;
                            if let Some(r) = entry.connect_reply.take() {
                                let _ = r.send(Ok(()));
                            }
                        } else if !s.is_open() || entry.created.elapsed() > Duration::from_secs(45) {
                            if let Some(r) = entry.connect_reply.take() {
                                let _ = r.send(Err(SecoError::Timeout(format!("内网 TCP 连接失败/拒绝"))));
                            }
                            s.abort();
                            to_remove = true;
                        }
                    }

                    if !to_remove {
                        let pending = &mut entry.pending_app;
                        while s.can_send() && !pending.is_empty() {
                            let r: std::result::Result<usize, smoltcp::socket::tcp::SendError> =
                                s.send(|buf| {
                                    let n = buf.len().min(pending.len());
                                    for i in 0..n {
                                        buf[i] = pending[i];
                                    }
                                    (n, n)
                                });
                            match r {
                                Ok(n) if n > 0 => {
                                    pending.drain(..n);
                                }
                                _ => break,
                            }
                        }

                        while s.can_recv() {
                            let tx_opt = entry.to_app_tx.as_ref();
                            let r: std::result::Result<usize, smoltcp::socket::tcp::RecvError> = s.recv(|data| {
                                if data.is_empty() {
                                    return (0, 0usize);
                                }
                                match tx_opt {
                                    Some(tx) => match tx.try_send(data.to_vec()) {
                                        Ok(()) => (data.len(), data.len()),
                                        Err(mpsc::error::TrySendError::Full(_)) => (0, 0),
                                        Err(mpsc::error::TrySendError::Closed(_)) => (data.len(), usize::MAX),
                                    },
                                    None => (data.len(), usize::MAX),
                                }
                            });
                            match r {
                                Ok(usize::MAX) => {
                                    entry.to_app_tx = None;
                                    entry.closing = true;
                                    break;
                                }
                                Ok(n) if n > 0 => continue,
                                _ => break,
                            }
                        }

                        if entry.established && !s.may_recv() && !s.can_recv() && !entry.close_notified {
                            entry.to_app_tx = None;
                            entry.close_notified = true;
                        }
                        if !s.is_open() && (entry.close_notified || !entry.established) {
                            to_remove = true;
                        }
                        if entry.created.elapsed() > Duration::from_secs(600) {
                            to_remove = true;
                        }
                    }
                }
            }
            if to_remove {
                if let Some(entry) = tcp_map.remove(&id) {
                    sockets.remove(entry.handle);
                }
            }
        }

        let udp_ids: Vec<u64> = udp_map.keys().copied().collect();
        for id in udp_ids {
            if let Some(entry) = udp_map.get(&id) {
                let tx = entry.tx.clone();
                let sock = sockets.get_mut::<udp::Socket>(entry.handle);
                while sock.can_recv() {
                    let mut tmp = vec![0u8; 8192];
                    match sock.recv_slice(&mut tmp) {
                        Ok((n, meta)) => {
                            tmp.truncate(n);
                            if let Some(from) = from_smol_endpoint(meta.endpoint) {
                                if tx.send(NetUdpPacket { data: tmp, from }).is_err() {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        if !pending_dns.is_empty() {
            let mut still = Vec::new();
            for p in pending_dns.drain(..) {
                let outcome: Option<Result<Ipv4Addr>> = {
                    let ds = sockets.get_mut::<dns::Socket>(dns_handle);
                    match ds.get_query_result(p.handle) {
                        Ok(addrs) => {
                            let mut ip_out = None;
                            for a in addrs {
                                let o = v4_octets(a);
                                ip_out = Some(Ipv4Addr::new(o[0], o[1], o[2], o[3]));
                                break;
                            }
                            Some(ip_out.ok_or_else(|| SecoError::Protocol("DNS 响应无 IPv4 记录".into())))
                        }
                        Err(dns::GetQueryResultError::Pending) => {
                            if StdInstant::now() > p.deadline {
                                ds.cancel_query(p.handle);
                                Some(Err(SecoError::Timeout("隧道内 DNS 查询超时".into())))
                            } else {
                                None
                            }
                        }
                        Err(_) => Some(Err(SecoError::Protocol("隧道内 DNS 解析失败".into()))),
                    }
                };
                match outcome {
                    Some(res) => { let _ = p.reply.send(res); }
                    None => still.push(p),
                }
            }
            pending_dns = still;
        }

        iface.poll(now(), &mut device, &mut sockets);
        let delay = iface.poll_delay(now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros() as u64))
            .unwrap_or(Duration::from_millis(10))
            .min(Duration::from_millis(10));
        match wake_rx.recv_timeout(delay.max(Duration::from_millis(1))) {
            Ok(()) => {
                while wake_rx.try_recv().is_ok() {}
            }
            Err(std_mpsc::RecvTimeoutError::Timeout) => {}
            Err(std_mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}
