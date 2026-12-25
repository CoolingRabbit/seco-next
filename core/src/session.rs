use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{split, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{lookup_host, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio::task::JoinHandle;

use crate::config::{ClientConfig, NetworkConfig, ProtocolMode, RouteEntry, TransportMode};
use crate::crypto::{
    decode_legacy_udp, decode_v1_gcm, encode_legacy_udp, encode_v1_gcm,
};
use crate::error::{Result, SecoError};
use crate::frame::{
    build_legacy, build_v1, escape_cred, parse_tlvs, tlv, Frame, FrameReader,
    CMD_LEGACY_ACL, CMD_LEGACY_DATA, CMD_LEGACY_KEEPALIVE, CMD_LEGACY_KICKOUT,
    CMD_LEGACY_REQVIP, CMD_LEGACY_UDP_KEY, CMD_LEGACY_UDP_PORT,
    CMD_V1_AUTH, CMD_V1_DATA, CMD_V1_DATA_CONNECT, CMD_V1_DATA_KEEPALIVE,
    CMD_V1_KEEPALIVE, CMD_V1_KICKOUT, CMD_V1_REQVIP, CMD_V1_SECOND_AUTH,
    CMD_V1_TUNNEL_SWITCH, CMD_V1_UDP_PROBE, MAGIC_V1,
};
use crate::packet::{pad_for_gateway, strip_vnic_prefix};
use crate::tls::{dial_tls, RawTlsStream};

pub type TlsReader = FrameReader<ReadHalf<RawTlsStream>>;
pub type SharedTlsWriter = Arc<Mutex<WriteHalf<RawTlsStream>>>;

pub type MfaFuture = Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>;
pub type MfaCallback = Arc<dyn Fn(String) -> MfaFuture + Send + Sync>;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TunnelEvent {
    Log { message: String },
    State { state: String, detail: Option<String> },
    Network { config: NetworkConfig },
    Closed { error: Option<String> },
}

pub struct TunnelHandle {
    pub network: NetworkConfig,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub events: mpsc::UnboundedReceiver<TunnelEvent>,
    pub stop_tx: watch::Sender<bool>,
    pub task: JoinHandle<()>,
}

impl TunnelHandle {
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}


fn split_tls(stream: RawTlsStream) -> (TlsReader, SharedTlsWriter) {
    let (r, w) = split(stream);
    (FrameReader::new(r), Arc::new(Mutex::new(w)))
}

async fn write_bytes(w: &SharedTlsWriter, bytes: &[u8]) -> Result<()> {
    let mut guard = w.lock().await;
    tokio::time::timeout(Duration::from_secs(15), guard.write_all(bytes))
        .await
        .map_err(|_| SecoError::Timeout("TLS 写入超时".into()))??;
    Ok(())
}

async fn next_frame_timeout(r: &mut TlsReader, dur: Duration) -> Result<Frame> {
    tokio::time::timeout(dur, r.next())
        .await
        .map_err(|_| SecoError::Timeout("读取隧道帧超时".into()))?
}

async fn expect_cmd(r: &mut TlsReader, cmd: u16, timeout_dur: Duration, legacy: bool) -> Result<Frame> {
    let deadline = Instant::now() + timeout_dur;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(SecoError::Timeout(format!("等待命令 0x{cmd:x} 响应超时")));
        }
        let f = next_frame_timeout(r, left).await?;
        if f.cmd == cmd {
            return Ok(f);
        }
        let kick = if legacy {
            f.cmd == CMD_LEGACY_KICKOUT
        } else {
            f.cmd == CMD_V1_KICKOUT || f.cmd == CMD_LEGACY_KICKOUT
        };
        if kick {
            return Err(SecoError::Kicked);
        }
    }
}

fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let p = prefix.min(32);
    if p == 0 {
        return Ipv4Addr::new(0, 0, 0, 0);
    }
    Ipv4Addr::from((u32::MAX << (32 - p)) as u32)
}

fn mask_to_prefix(mask: [u8; 4]) -> u8 {
    let m = u32::from_be_bytes(mask);
    m.count_ones() as u8
}

pub fn parse_cidr(s: &str) -> Result<RouteEntry> {
    let s = s.trim();
    if let Some((ip, p)) = s.split_once('/') {
        let addr: Ipv4Addr = ip.parse().map_err(|_| SecoError::Config(format!("无效网段地址: {s}")))?;
        let prefix: u8 = p.parse().map_err(|_| SecoError::Config(format!("无效掩码前缀: {s}")))?;
        if prefix > 32 {
            return Err(SecoError::Config(format!("掩码前缀超出 32: {s}")));
        }
        return Ok(RouteEntry { addr, prefix_len: prefix });
    }
    let addr: Ipv4Addr = s.parse().map_err(|_| SecoError::Config(format!("无效 IPv4 地址: {s}")))?;
    Ok(RouteEntry { addr, prefix_len: 32 })
}

fn normalize_routes(vpn: &ClientConfig, mut ncfg: NetworkConfig) -> NetworkConfig {
    if !vpn.custom_routes.is_empty() {
        let parsed: Vec<RouteEntry> = vpn.custom_routes.iter().filter_map(|s| parse_cidr(s).ok()).collect();
        if !parsed.is_empty() {
            ncfg.routes = parsed;
        }
    }
    if !vpn.custom_dns.is_empty() {
        ncfg.dns = vpn.custom_dns.clone();
    }
    ncfg
}

pub fn build_first_connect(domain: &str, os_tag: &str) -> Result<Vec<u8>> {
    if domain.is_empty() || domain.len() > 255 || domain.contains('\0') {
        return Err(SecoError::Config("认证域长度需为 1..=255 且不含 NUL".into()));
    }
    if os_tag.is_empty() || os_tag.len() > 63 || os_tag.contains('\0') || os_tag.contains(['\r', '\n']) {
        return Err(SecoError::Config("FirstConnect OS 标识需为 1..=63 字节且不含控制字符".into()));
    }
    let mut b = vec![0u8; 340];
    b[0..4].copy_from_slice(&0xFEFC_EFBEu32.to_be_bytes());
    b[4..8].copy_from_slice(&MAGIC_V1.to_be_bytes());
    b[8..12].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    b[12..14].copy_from_slice(&0x001Du16.to_be_bytes());
    b[14..16].copy_from_slice(&0x0144u16.to_be_bytes());
    b[16..16 + os_tag.len()].copy_from_slice(os_tag.as_bytes());
    b[80..80 + domain.len()].copy_from_slice(domain.as_bytes());
    b[337] = 1;
    Ok(b)
}

fn build_auth_with_password(vpn: &ClientConfig, password: &str) -> Result<Vec<u8>> {
    let domain = vpn.domain();
    if domain.is_empty() || domain.len() > 255 || domain.contains('\0') {
        return Err(SecoError::Config("认证域长度需为 1..=255 且不含 NUL".into()));
    }
    let mut p = vec![0u8; 260];
    p[..domain.len()].copy_from_slice(domain.as_bytes());
    let mut u = zeroize::Zeroizing::new(escape_cred(&vpn.username).into_bytes());
    u.push(0);
    let mut pw = zeroize::Zeroizing::new(escape_cred(password).into_bytes());
    pw.push(0);
    p.extend_from_slice(&tlv(1, &u));
    p.extend_from_slice(&tlv(2, &pw));
    p.extend_from_slice(&tlv(3, vpn.mac_string().as_bytes()));
    Ok(p)
}

fn build_second_auth(code: &str) -> Result<Vec<u8>> {
    let code = code.trim();
    if code.is_empty() || code.len() > 31 || code.contains('\0') {
        return Err(SecoError::Config("验证码长度需为 1..=31 字节且不含 NUL".into()));
    }
    let mut b = vec![0u8; 33];
    b[0] = 1;
    b[1..1 + code.len()].copy_from_slice(code.as_bytes());
    Ok(b)
}

struct V1AuthReply {
    status: u32,
    token: Option<[u8; 32]>,
    need_otp: bool,
    warnings: Vec<String>,
}

fn parse_v1_auth(p: &[u8]) -> Result<V1AuthReply> {
    if p.len() < 8 {
        return Err(SecoError::Protocol(format!("认证响应长度过短（{} 字节）", p.len())));
    }
    let status = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
    if p[5] != 0 {
        return Err(SecoError::EndpointCheckRequired {
            check: p[5] & 0x0F,
            mode: p[5] >> 4,
        });
    }
    let tlvs = parse_tlvs(&p[8..])?;
    let mut token = None;
    let mut need_otp = false;
    let mut warnings = Vec::new();
    if p[4] != 0 {
        warnings.push(format!("认证响应带有附加标志 0x{:02x}", p[4]));
    }
    for t in tlvs {
        match t.kind {
            1 if t.value.len() == 12 => {
                let flags = t.value[0];
                let reason = t.value[1];
                if status == 0 && (reason == 2 || (reason == 1 && (flags & 6) == 6)) {
                    return Err(SecoError::PasswordChangeRequired(
                        "网关策略要求强制改密，请先用厂商客户端或网页改密".into(),
                    ));
                }
                warnings.push("网关提示密码即将到期".into());
            }
            2 if t.value.len() == 1 && t.value[0] == 1 => need_otp = true,
            3 if t.value.len() >= 32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&t.value[..32]);
                token = Some(k);
            }
            _ => {}
        }
    }
    Ok(V1AuthReply { status, token, need_otp, warnings })
}

pub fn parse_v1_config(p: &[u8]) -> Result<NetworkConfig> {
    if p.len() < 4 {
        return Err(SecoError::Protocol(format!("REQVIP 响应过短（{}）", p.len())));
    }
    if p[0] != 0 {
        return Err(SecoError::Protocol(format!("REQVIP 被拒绝，结果码 {}", p[0])));
    }
    let tlvs = parse_tlvs(&p[4..])?;
    let mut vip = None;
    let mut prefix_len = 32u8;
    let mut routes = Vec::new();
    let mut tunnel_mode = 0u8;
    let mut udp_port = None;
    let mut gcm_key = None;
    for t in tlvs {
        match t.kind {
            1 if t.value.len() >= 4 => {
                vip = Some(Ipv4Addr::new(t.value[0], t.value[1], t.value[2], t.value[3]));
                if t.value.len() >= 5 && (1..=32).contains(&t.value[4]) {
                    prefix_len = t.value[4];
                }
            }
            5 | 6 => {
                for chunk in t.value.chunks_exact(5) {
                    routes.push(RouteEntry {
                        addr: Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]),
                        prefix_len: chunk[4].min(32),
                    });
                }
            }
            7 if !t.value.is_empty() => tunnel_mode = t.value[0],
            8 if t.value.len() >= 32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&t.value[..32]);
                gcm_key = Some(k);
            }
            9 if t.value.len() >= 2 => {
                udp_port = Some(u16::from_be_bytes([t.value[0], t.value[1]]))
            }
            _ => {}
        }
    }
    let vip = vip.filter(|v| !v.is_unspecified() && !v.is_multicast())
        .ok_or_else(|| SecoError::Protocol("REQVIP 响应中缺少有效 VIP".into()))?;
    Ok(NetworkConfig {
        vip,
        netmask: prefix_to_mask(prefix_len),
        prefix_len,
        dns: Vec::new(),
        routes,
        ip_alloc: 0,
        route_type: 0,
        tunnel_mode,
        udp_port,
        gcm_key,
    })
}

pub fn parse_legacy_config(p: &[u8]) -> Result<NetworkConfig> {
    if p.len() < 8 {
        return Err(SecoError::Protocol(format!("Legacy REQVIP 配置过短（{}）", p.len())));
    }
    let vip = Ipv4Addr::new(p[0], p[1], p[2], p[3]);
    let mask = [p[4], p[5], p[6], p[7]];
    let prefix_len = mask_to_prefix(mask);
    let ip_alloc = if p.len() >= 12 { u32::from_be_bytes([p[8], p[9], p[10], p[11]]) } else { 0 };
    let route_type = if p.len() >= 24 { u32::from_be_bytes([p[20], p[21], p[22], p[23]]) } else { 0 };
    let mut dns = Vec::new();
    if p.len() >= 172 {
        for i in 0..3 {
            let a = &p[160 + 4 * i..164 + 4 * i];
            if a.iter().any(|&b| b != 0) {
                dns.push(Ipv4Addr::new(a[0], a[1], a[2], a[3]));
            }
        }
    }
    let mut routes = Vec::new();
    if p.len() >= 188 {
        let n = u32::from_be_bytes([p[184], p[185], p[186], p[187]]) as usize;
        if n > 0 && n <= 1024 && p.len() >= 188 + 12 * n {
            for i in 0..n {
                let e = &p[188 + 12 * i..200 + 12 * i];
                routes.push(RouteEntry {
                    addr: Ipv4Addr::new(e[0], e[1], e[2], e[3]),
                    prefix_len: mask_to_prefix([e[4], e[5], e[6], e[7]]),
                });
            }
        }
    }
    Ok(NetworkConfig {
        vip,
        netmask: Ipv4Addr::from(mask),
        prefix_len,
        dns,
        routes,
        ip_alloc,
        route_type,
        tunnel_mode: 0,
        udp_port: None,
        gcm_key: None,
    })
}

pub fn build_legacy_login_request(cfg: &ClientConfig, password: &str) -> String {
    let mac_no_dash = cfg.mac_string().replace('-', "");
    let path = format!(
        "/netextension/netextensionlogin.html?SelectLanguage=0&UserName={}&Password={}&MacAddress={}&SVN_Seco_AaA=1",
        escape_cred(&cfg.username),
        escape_cred(password),
        mac_no_dash
    );
    format!(
        "GET {path} HTTP/1.1\r\n\
Accept: image/gif, image/x-xbitmap, image/jpeg, image/pjpeg, application/msword, application/vnd.ms-excel, application/vnd.ms-powerpoint, */*\r\n\
Accept-Language: zh-cn\r\n\
Accept-Encoding: gzip, deflate\r\n\
User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; NT 5.1; SV1; .NET CLR 2.0.50727)\r\n\
OS={}\r\n\
Host: {}\r\n\r\n",
        cfg.client_os_tag(),
        cfg.authority()
    )
}

async fn legacy_auth(cfg: &ClientConfig, password: &str) -> Result<u32> {
    let mut tls = dial_tls(cfg).await?;
    let req = build_legacy_login_request(cfg, password);
    let req_buf = zeroize::Zeroizing::new(req.into_bytes());
    tokio::time::timeout(cfg.timeout(), tls.write_all(&req_buf))
        .await
        .map_err(|_| SecoError::Timeout("发送 Legacy 登录请求超时".into()))??;

    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 8192];
    let read_all = async {
        while buf.len() < 65536 {
            match tls.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() >= 16 && u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) == 0xF0F0_F0F0 && buf.len() >= 48 {
                        // 认证成功响应一般固定 150 字节，留余量收包后立即解析。
                        if buf.len() >= 160 {
                            break;
                        }
                    }
                    if buf.len() == 10 && u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) == 0xF0F0_F0F0 {
                        // 短失败响应可能带 4 字节错误码 + 2 字节尾，继续等 EOF 或短超时。
                    }
                }
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        continue;
                    }
                    break;
                }
            }
        }
    };
    // 网关返回后主动关闭 TLS；给整体读取 12 秒上限，超时但已收到足够数据也按已收到解析。
    let _ = tokio::time::timeout(Duration::from_secs(12), read_all).await;
    if buf.len() < 8 {
        return Err(SecoError::Protocol(format!("认证响应为空或过短（{} 字节），请确认网关地址与端口", buf.len())));
    }
    if buf.starts_with(b"HTTP/") {
        return Err(SecoError::Protocol("网关返回了 HTTP 页面而非二进制认证响应，请检查端口/认证域或尝试 V1 模式".into()));
    }
    let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != 0xF0F0_F0F0 {
        return Err(SecoError::Protocol(format!("认证响应魔数不符: {magic:08x}（前 8 字节 {:02x?}）", &buf[..buf.len().min(8)])));
    }
    let code = i32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if code < 0 {
        return Err(SecoError::AuthRejected { code: code as i64, message: "用户名或密码错误或认证被网关拒绝".into() });
    }
    if buf.len() < 48 {
        return Err(SecoError::Protocol(format!("认证成功响应长度不足（{} 字节）", buf.len())));
    }
    Ok(u32::from_be_bytes([buf[44], buf[45], buf[46], buf[47]]))
}

async fn req_legacy(r: &mut TlsReader, w: &SharedTlsWriter, cmd: u16, payload: &[u8], uid: u32, dur: Duration) -> Result<Frame> {
    write_bytes(w, &build_legacy(cmd, payload, uid)).await?;
    expect_cmd(r, cmd, dur, true).await
}

async fn req_v1(r: &mut TlsReader, w: &SharedTlsWriter, cmd: u8, payload: &[u8], timeout_dur: Duration) -> Result<Frame> {
    write_bytes(w, &build_v1(cmd, payload)).await?;
    expect_cmd(r, cmd as u16, timeout_dur, false).await
}

struct LegacyLive {
    uid: u32,
    reader: TlsReader,
    writer: SharedTlsWriter,
    ncfg: NetworkConfig,
    udp: Option<Arc<UdpSocket>>,
    udp_key: [u8; 16],
}

async fn connect_legacy_once(cfg: &ClientConfig, password: &str, include_password_auth: bool, saved_uid: u32) -> Result<LegacyLive> {
    let uid = if include_password_auth { legacy_auth(cfg, password).await? } else { saved_uid };
    let tls = dial_tls(cfg).await?;
    let (mut reader, writer) = split_tls(tls);
    let dur = cfg.timeout();
    req_legacy(&mut reader, &writer, CMD_LEGACY_ACL, &[0, 0, 0, 0], uid, dur).await?;
    let fr = req_legacy(&mut reader, &writer, CMD_LEGACY_REQVIP, &[], uid, dur).await?;
    let ncfg = normalize_routes(cfg, parse_legacy_config(&fr.payload)?);
    Ok(LegacyLive { uid, reader, writer, ncfg, udp: None, udp_key: [0u8; 16] })
}

async fn bind_outer_udp(cfg: &ClientConfig, port: u16) -> Result<Arc<UdpSocket>> {
    let host = cfg.host();
    let mut addrs = lookup_host((host.as_str(), port)).await?;
    let target: SocketAddr = addrs.find(|a| a.is_ipv4()).ok_or_else(|| SecoError::Config(format!("网关 {host} 无 IPv4 地址")))?;
    let bind_addr = "0.0.0.0:0";
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(target).await?;
    Ok(Arc::new(sock))
}

use crate::crypto::encode_v1_gcm_cmd;

fn want_udp(cfg: &ClientConfig) -> bool {
    matches!(cfg.transport, TransportMode::Auto | TransportMode::Udp)
}

async fn setup_legacy_udp(cfg: &ClientConfig, live: &mut LegacyLive, log: &(dyn Fn(&str) + Send + Sync)) -> bool {
    if cfg.outer_proxy.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
        log("外层 HTTP 代理模式下不支持 UDP 隧道，保持 TLS/TCP");
        return false;
    }
    let dur = cfg.timeout();
    let mut port = 443u16;
    if let Ok(fr) = req_legacy(&mut live.reader, &live.writer, CMD_LEGACY_UDP_PORT, &[0u8; 4], live.uid, dur).await {
        if fr.payload.len() >= 2 {
            port = u16::from_be_bytes([fr.payload[0], fr.payload[1]]);
        }
    }
    let fr = match req_legacy(&mut live.reader, &live.writer, CMD_LEGACY_UDP_KEY, &[0, 0, 0, 4], live.uid, dur).await {
        Ok(f) => f,
        Err(e) => {
            log(&format!("Legacy UDP 密钥请求失败，回退 TLS/TCP: {e}"));
            return false;
        }
    };
    if fr.payload.len() < 20 {
        log("Legacy UDP 密钥响应长度不足，回退 TLS/TCP");
        return false;
    }
    let mode = u32::from_be_bytes([fr.payload[0], fr.payload[1], fr.payload[2], fr.payload[3]]);
    if mode != 3 {
        log(&format!("Legacy 网关返回未支持的 UDP 模式 {mode}，回退 TLS/TCP"));
        return false;
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(&fr.payload[4..20]);
    let sock = match bind_outer_udp(cfg, port).await {
        Ok(s) => s,
        Err(e) => {
            log(&format!("连接网关 UDP 端口失败，回退 TLS/TCP: {e}"));
            return false;
        }
    };
    live.udp = Some(sock);
    live.udp_key = key;
    live.ncfg.udp_port = Some(port);
    log(&format!("Legacy UDP 数据面已启用（模式 3 CHIV，远端端口 {port}）"));
    true
}

async fn udp_send_legacy(udp: &Arc<UdpSocket>, uid: u32, key: &[u8; 16], pkt: &[u8]) -> Result<()> {
    let framed = pad_for_gateway(pkt);
    let buf = encode_legacy_udp(uid, key, &framed)?;
    tokio::time::timeout(Duration::from_secs(5), udp.send(&buf))
        .await
        .map_err(|_| SecoError::Timeout("UDP 数据包发送超时".into()))??;
    Ok(())
}

enum PumpOutcome {
    UserStop,
    Reconnect(SecoError),
    Fatal(SecoError),
}

async fn pump_legacy(
    live: &mut LegacyLive,
    up_rx: &mut mpsc::Receiver<Vec<u8>>,
    net_tx: &mpsc::Sender<Vec<u8>>,
    stop_rx: &mut watch::Receiver<bool>,
) -> PumpOutcome {
    let mut ka = tokio::time::interval(Duration::from_secs(10));
    ka.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ubuf = vec![0u8; 8192];

    loop {
        if *stop_rx.borrow() {
            return PumpOutcome::UserStop;
        }
        let lr = &mut live.reader;
        let lw = live.writer.clone();
        let uid = live.uid;
        let udp = live.udp.clone();

        tokio::select! {
            biased;
            _ = stop_rx.changed() => return PumpOutcome::UserStop,
            res = next_frame_timeout(lr, Duration::from_secs(60)) => {
                match res {
                    Ok(f) => match f.cmd {
                        CMD_LEGACY_DATA => {
                            let p = strip_vnic_prefix(&f.payload).to_vec();
                            if !p.is_empty() && net_tx.send(p).await.is_err() {
                                return PumpOutcome::UserStop;
                            }
                        }
                        CMD_LEGACY_KEEPALIVE => {}
                        CMD_LEGACY_KICKOUT => return PumpOutcome::Fatal(SecoError::Kicked),
                        _ => {}
                    },
                    Err(e) => {
                        return if e.is_auth_or_policy_failure() { PumpOutcome::Fatal(e) } else { PumpOutcome::Reconnect(e) };
                    }
                }
            }
            pkt = up_rx.recv() => {
                match pkt {
                    None => return PumpOutcome::UserStop,
                    Some(first) => {
                        if let Some(u) = &udp {
                            if let Err(e) = udp_send_legacy(u, uid, &live.udp_key, &first).await {
                                return PumpOutcome::Reconnect(e);
                            }
                            continue;
                        }
                        let mut batch = Vec::with_capacity(4096);
                        let f1 = pad_for_gateway(&first);
                        batch.extend_from_slice(&build_legacy(CMD_LEGACY_DATA, &f1, uid));
                        while batch.len() < 32 * 1024 {
                            match up_rx.try_recv() {
                                Ok(extra) => {
                                    let fe = pad_for_gateway(&extra);
                                    batch.extend_from_slice(&build_legacy(CMD_LEGACY_DATA, &fe, uid));
                                }
                                Err(_) => break,
                            }
                        }
                        if let Err(e) = write_bytes(&lw, &batch).await {
                            return PumpOutcome::Reconnect(e);
                        }
                    }
                }
            }
            ur = async {
                match &udp {
                    Some(u) => u.recv(&mut ubuf).await.map(|n| &ubuf[..n]),
                    None => std::future::pending::<std::io::Result<&[u8]>>().await,
                }
            } => {
                match ur {
                    Ok(bytes) => {
                        if let Some(ip) = decode_legacy_udp(&live.udp_key, bytes) {
                            if net_tx.send(ip).await.is_err() {
                                return PumpOutcome::UserStop;
                            }
                        }
                    }
                    Err(e) => return PumpOutcome::Reconnect(SecoError::Io(e)),
                }
            }
            _ = ka.tick() => {
                if let Err(e) = write_bytes(&lw, &build_legacy(CMD_LEGACY_KEEPALIVE, &[], uid)).await {
                    return PumpOutcome::Reconnect(e);
                }
            }
        }
    }
}

struct V1Live {
    token: [u8; 32],
    started: Instant,
    ctrl_reader: Option<TlsReader>,
    ctrl_writer: SharedTlsWriter,
    data_reader: TlsReader,
    data_writer: SharedTlsWriter,
    ncfg: NetworkConfig,
    udp: Option<Arc<UdpSocket>>,
    udp_mode: u8,
    udp_key: [u8; 16],
    ctrl_task: Option<JoinHandle<()>>,
    ctrl_err_rx: Option<mpsc::Receiver<SecoError>>,
}

fn spawn_v1_ctrl(
    mut reader: TlsReader,
    writer: SharedTlsWriter,
    token: [u8; 32],
    started: Instant,
    err_tx: mpsc::Sender<SecoError>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ka = tokio::time::interval(Duration::from_secs(10));
        ka.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                res = next_frame_timeout(&mut reader, Duration::from_secs(60)) => {
                    match res {
                        Ok(f) => {
                            if f.cmd == CMD_V1_KICKOUT || f.cmd == CMD_LEGACY_KICKOUT {
                                let _ = err_tx.try_send(SecoError::Kicked);
                                return;
                            }
                            if f.cmd == CMD_V1_SECOND_AUTH {
                                let _ = err_tx.try_send(SecoError::MfaRejected);
                                return;
                            }
                        }
                        Err(e) => {
                            let _ = err_tx.send(e).await;
                            return;
                        }
                    }
                }
                _ = ka.tick() => {
                    let mut p = vec![0u8; 36];
                    p[..32].copy_from_slice(&token);
                    let ms = started.elapsed().as_millis() as u32;
                    p[32..36].copy_from_slice(&ms.to_be_bytes());
                    if let Err(e) = write_bytes(&writer, &build_v1(CMD_V1_KEEPALIVE as u8, &p)).await {
                        let _ = err_tx.send(e).await;
                        return;
                    }
                }
            }
        }
    })
}

fn start_v1_ctrl(live: &mut V1Live) {
    if let Some(r) = live.ctrl_reader.take() {
        let (err_tx, err_rx) = mpsc::channel(4);
        let handle = spawn_v1_ctrl(r, live.ctrl_writer.clone(), live.token, live.started, err_tx);
        live.ctrl_task = Some(handle);
        live.ctrl_err_rx = Some(err_rx);
    }
}

fn stop_v1_ctrl(live: &mut V1Live) {
    if let Some(h) = live.ctrl_task.take() {
        h.abort();
    }
    live.ctrl_err_rx = None;
}

async fn connect_v1_once(
    cfg: &ClientConfig,
    password: &str,
    mfa_cb: &Option<MfaCallback>,
    log: &(dyn Fn(&str) + Send + Sync),
) -> Result<V1Live> {
    let tls = dial_tls(cfg).await?;
    let (mut ctrl_reader, ctrl_writer) = split_tls(tls);

    // FirstConnect 仅做探测/握手，部分网关响应 cmd 0x00 或 Legacy 帧，失败不阻塞认证。
    let fc = build_first_connect(&cfg.domain(), &cfg.client_os_tag())?;
    write_bytes(&ctrl_writer, &fc).await?;
    match tokio::time::timeout(Duration::from_secs(3), ctrl_reader.next()).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => log(&format!("FirstConnect 读取异常（继续认证）: {e}")),
        Err(_) => log("FirstConnect 响应超时（继续认证）"),
    }

    let auth_bytes = build_auth_with_password(cfg, password)?;
    let fr = req_v1(&mut ctrl_reader, &ctrl_writer, CMD_V1_AUTH as u8, &auth_bytes, cfg.timeout()).await?;
    let mut reply = parse_v1_auth(&fr.payload)?;
    for w in &reply.warnings {
        log(w);
    }
    if reply.status != 0 && !(reply.status == 1 && reply.need_otp) {
        return Err(SecoError::AuthRejected { code: reply.status as i64, message: "VPN 认证被拒绝".into() });
    }
    if reply.need_otp {
        log("网关要求短信/邮箱二次验证，等待输入验证码...");
        let cb = mfa_cb.clone().ok_or(SecoError::MfaCallbackMissing)?;
        let fut = cb("网关需要短信/邮箱验证码，请在 2 分钟内输入".to_string());
        let code_opt = tokio::time::timeout(Duration::from_secs(120), fut)
            .await
            .map_err(|_| SecoError::Timeout("验证码输入超时".into()))?;
        let code = code_opt.ok_or(SecoError::Cancelled)?;
        let otp_payload = build_second_auth(&code)?;
        write_bytes(&ctrl_writer, &build_v1(CMD_V1_SECOND_AUTH as u8, &otp_payload)).await?;
        let fr2 = expect_cmd(&mut ctrl_reader, CMD_V1_AUTH, cfg.timeout(), false).await?;
        reply = parse_v1_auth(&fr2.payload)?;
        if reply.status != 0 {
            return Err(SecoError::MfaRejected);
        }
    }
    let token = reply.token.ok_or_else(|| SecoError::Protocol("认证成功但未返回会话 token".into()))?;

    let fr_req = req_v1(&mut ctrl_reader, &ctrl_writer, CMD_V1_REQVIP as u8, &token, cfg.timeout()).await?;
    let ncfg = normalize_routes(cfg, parse_v1_config(&fr_req.payload)?);

    let data_tls = dial_tls(cfg).await?;
    let (mut data_reader, data_writer) = split_tls(data_tls);
    req_v1(&mut data_reader, &data_writer, CMD_V1_DATA_CONNECT as u8, &token, cfg.timeout()).await?;
    Ok(V1Live {
        token,
        started: Instant::now(),
        ctrl_reader: Some(ctrl_reader),
        ctrl_writer,
        data_reader,
        data_writer,
        ncfg,
        udp: None,
        udp_mode: 0,
        udp_key: [0u8; 16],
        ctrl_task: None,
        ctrl_err_rx: None,
    })
}

async fn reconnect_v1_once(
    cfg: &ClientConfig,
    token: &[u8; 32],
    started: Instant,
    old_ncfg: &NetworkConfig,
) -> Result<V1Live> {
    let ctrl_tls = dial_tls(cfg).await?;
    let (mut ctrl_reader, ctrl_writer) = split_tls(ctrl_tls);
    let fc = build_first_connect(&cfg.domain(), &cfg.client_os_tag())?;
    write_bytes(&ctrl_writer, &fc).await?;
    let _ = tokio::time::timeout(Duration::from_secs(2), ctrl_reader.next()).await;

    let fr = req_v1(&mut ctrl_reader, &ctrl_writer, CMD_V1_REQVIP as u8, token, cfg.timeout()).await?;
    let ncfg = normalize_routes(cfg, parse_v1_config(&fr.payload)?);
    if ncfg.vip != old_ncfg.vip {
        return Err(SecoError::VipChanged { old: old_ncfg.vip.to_string(), new: ncfg.vip.to_string() });
    }

    let data_tls = dial_tls(cfg).await?;
    let (mut data_reader, data_writer) = split_tls(data_tls);
    req_v1(&mut data_reader, &data_writer, CMD_V1_DATA_CONNECT as u8, token, cfg.timeout()).await?;
    Ok(V1Live {
        token: *token,
        started,
        ctrl_reader: Some(ctrl_reader),
        ctrl_writer,
        data_reader,
        data_writer,
        ncfg,
        udp: None,
        udp_mode: 0,
        udp_key: [0u8; 16],
        ctrl_task: None,
        ctrl_err_rx: None,
    })
}

async fn setup_v1_udp(cfg: &ClientConfig, live: &mut V1Live, log: &(dyn Fn(&str) + Send + Sync)) -> bool {
    if cfg.outer_proxy.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
        log("外层 HTTP 代理模式下不支持 UDP 隧道，保持 TLS/TCP");
        return false;
    }
    let mut mode = live.ncfg.tunnel_mode;
    if mode != 3 && mode != 4 {
        mode = if live.ncfg.gcm_key.is_some() { 4 } else { 3 };
    }
    let dur = cfg.timeout();
    let sid = u32::from_be_bytes([live.token[0], live.token[1], live.token[2], live.token[3]]);

    let mut key16 = [0u8; 16];
    if mode == 3 {
        let kp = [0, 0, 0, 4];
        let r = match live.ctrl_reader.as_mut() {
            Some(r) => r,
            None => return false,
        };
        match req_legacy(r, &live.ctrl_writer, CMD_LEGACY_UDP_KEY, &kp, sid, dur).await {
            Ok(fr) if fr.payload.len() >= 20 => {
                key16.copy_from_slice(&fr.payload[4..20]);
                let m = u32::from_be_bytes([fr.payload[0], fr.payload[1], fr.payload[2], fr.payload[3]]);
                if m == 3 || m == 4 {
                    mode = m as u8;
                }
            }
            Ok(_) => {
                log("V1 UDP 密钥响应过短，回退 TLS/TCP");
                return false;
            }
            Err(e) => {
                log(&format!("V1 UDP 密钥请求失败，回退 TLS/TCP: {e}"));
                return false;
            }
        }
    }
    if mode == 4 && live.ncfg.gcm_key.is_none() {
        log("V1 UDP 模式 4 缺少 32 字节 GCM 密钥，回退 TLS/TCP");
        return false;
    }

    let mut port = live.ncfg.udp_port.unwrap_or(443);
    if let Some(r) = live.ctrl_reader.as_mut() {
        if let Ok(fr) = req_legacy(r, &live.ctrl_writer, CMD_LEGACY_UDP_PORT, &[0u8; 4], sid, dur).await {
            if fr.payload.len() >= 2 {
                port = u16::from_be_bytes([fr.payload[0], fr.payload[1]]);
            }
        }
    }

    let udp = match bind_outer_udp(cfg, port).await {
        Ok(s) => s,
        Err(e) => {
            log(&format!("绑定/连接外层 UDP 失败，回退 TLS/TCP: {e}"));
            return false;
        }
    };

    if mode == 4 {
        if let Some(gk) = &live.ncfg.gcm_key {
            let vip = live.ncfg.vip.octets();
            let probe = match encode_v1_gcm_cmd(vip, gk, CMD_V1_UDP_PROBE as u8, &[]) {
                Ok(p) => p,
                Err(_) => return false,
            };
            if tokio::time::timeout(Duration::from_secs(5), udp.send(&probe)).await.is_err() {
                return false;
            }
        }
    }

    let mut sw = Vec::with_capacity(33);
    sw.extend_from_slice(&live.token);
    sw.push(2);
    if let Err(e) = write_bytes(&live.ctrl_writer, &build_v1(CMD_V1_TUNNEL_SWITCH as u8, &sw)).await {
        log(&format!("切换 V1 UDP 隧道失败，回退 TLS/TCP: {e}"));
        return false;
    }
    live.udp = Some(udp);
    live.udp_mode = mode;
    live.udp_key = key16;
    log(&format!("V1 UDP 数据面已启用（模式 {mode}，远端端口 {port}）"));
    true
}

async fn pump_v1(
    live: &mut V1Live,
    up_rx: &mut mpsc::Receiver<Vec<u8>>,
    net_tx: &mpsc::Sender<Vec<u8>>,
    stop_rx: &mut watch::Receiver<bool>,
) -> PumpOutcome {
    let mut ka = tokio::time::interval(Duration::from_secs(15));
    ka.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ubuf = vec![0u8; 8192];

    loop {
        if *stop_rx.borrow() {
            return PumpOutcome::UserStop;
        }
        let dr = &mut live.data_reader;
        let dw = live.data_writer.clone();
        let udp = live.udp.clone();
        let udp_mode = live.udp_mode;
        let udp_key = live.udp_key;
        let gcm_key = live.ncfg.gcm_key;
        let vip = live.ncfg.vip.octets();
        let cerr = &mut live.ctrl_err_rx;

        tokio::select! {
            biased;
            _ = stop_rx.changed() => return PumpOutcome::UserStop,
            e = async {
                match cerr {
                    Some(rx) => rx.recv().await.unwrap_or(SecoError::NotRunning),
                    None => std::future::pending::<SecoError>().await,
                }
            } => {
                if matches!(e, SecoError::Kicked) {
                    return PumpOutcome::Fatal(SecoError::Kicked);
                }
                return PumpOutcome::Reconnect(e);
            }
            res = next_frame_timeout(dr, Duration::from_secs(90)) => {
                match res {
                    Ok(f) => match f.cmd {
                        CMD_V1_DATA => {
                            if f.payload.len() >= 8 && net_tx.send(f.payload[8..].to_vec()).await.is_err() {
                                return PumpOutcome::UserStop;
                            }
                        }
                        CMD_V1_DATA_KEEPALIVE => {}
                        CMD_V1_KICKOUT => return PumpOutcome::Fatal(SecoError::Kicked),
                        _ => {}
                    },
                    Err(e) => {
                        return if e.is_auth_or_policy_failure() { PumpOutcome::Fatal(e) } else { PumpOutcome::Reconnect(e) };
                    }
                }
            }
            pkt = up_rx.recv() => {
                match pkt {
                    None => return PumpOutcome::UserStop,
                    Some(first) => {
                        if let Some(u) = &udp {
                            let r = if udp_mode == 3 {
                                udp_send_legacy(u, u32::from_be_bytes([live.token[0], live.token[1], live.token[2], live.token[3]]), &udp_key, &first).await
                            } else if let Some(gk) = &gcm_key {
                                let framed = pad_for_gateway(&first);
                                match encode_v1_gcm(vip, gk, &framed) {
                                    Ok(buf) => match tokio::time::timeout(Duration::from_secs(5), u.send(&buf)).await {
                                        Ok(Ok(_)) => Ok(()),
                                        Ok(Err(ioe)) => Err(SecoError::Io(ioe)),
                                        Err(_) => Err(SecoError::Timeout("UDP 发送超时".into())),
                                    },
                                    Err(e) => Err(e),
                                }
                            } else {
                                Ok(())
                            };
                            if let Err(e) = r {
                                return PumpOutcome::Reconnect(e);
                            }
                            continue;
                        }
                        let mut batch = Vec::with_capacity(8192);
                        let add_pkt = |dst: &mut Vec<u8>, p: &[u8]| {
                            let fp = pad_for_gateway(p);
                            let mut payload = Vec::with_capacity(8 + fp.len());
                            payload.extend_from_slice(&[0u8; 8]);
                            payload.extend_from_slice(&fp);
                            dst.extend_from_slice(&build_v1(CMD_V1_DATA as u8, &payload));
                        };
                        add_pkt(&mut batch, &first);
                        while batch.len() < 48 * 1024 {
                            match up_rx.try_recv() {
                                Ok(extra) => add_pkt(&mut batch, &extra),
                                Err(_) => break,
                            }
                        }
                        if let Err(e) = write_bytes(&dw, &batch).await {
                            return PumpOutcome::Reconnect(e);
                        }
                    }
                }
            }
            ur = async {
                match &udp {
                    Some(u) => u.recv(&mut ubuf).await.map(|n| &ubuf[..n]),
                    None => std::future::pending::<std::io::Result<&[u8]>>().await,
                }
            } => {
                match ur {
                    Ok(bytes) => {
                        let decoded = if udp_mode == 3 {
                            decode_legacy_udp(&udp_key, bytes)
                        } else {
                            gcm_key.as_ref().and_then(|gk| decode_v1_gcm(gk, bytes))
                        };
                        if let Some(ip) = decoded {
                            if net_tx.send(ip).await.is_err() {
                                return PumpOutcome::UserStop;
                            }
                        }
                    }
                    Err(e) => return PumpOutcome::Reconnect(SecoError::Io(e)),
                }
            }
            _ = ka.tick() => {
                if let Err(e) = write_bytes(&dw, &build_v1(CMD_V1_DATA_KEEPALIVE as u8, &[])).await {
                    return PumpOutcome::Reconnect(e);
                }
            }
        }
    }
}

pub async fn probe_is_v1(cfg: &ClientConfig) -> Result<bool> {
    let mut tls = dial_tls(cfg).await?;
    let fc = build_first_connect(&cfg.domain(), &cfg.client_os_tag())?;
    tls.write_all(&fc).await?;
    let mut hdr = [0u8; 4];
    let res = tokio::time::timeout(Duration::from_secs(4), tls.read_exact(&mut hdr)).await;
    match res {
        Ok(Ok(_)) => Ok(u32::from_be_bytes(hdr) == MAGIC_V1),
        Ok(Err(e)) => Err(SecoError::Io(e)),
        Err(_) => Ok(false),
    }
}

fn log_to(ev_tx: &mpsc::UnboundedSender<TunnelEvent>, msg: impl Into<String>) {
    let _ = ev_tx.send(TunnelEvent::Log { message: msg.into() });
}

fn state_to(ev_tx: &mpsc::UnboundedSender<TunnelEvent>, state: &str, detail: Option<String>) {
    let _ = ev_tx.send(TunnelEvent::State { state: state.into(), detail });
}

async fn run_legacy_lifecycle(
    cfg: &ClientConfig,
    password: &str,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    net_tx: mpsc::Sender<Vec<u8>>,
    mut stop_rx: watch::Receiver<bool>,
    ev_tx: mpsc::UnboundedSender<TunnelEvent>,
    init_tx: oneshot::Sender<Result<NetworkConfig>>,
) {
    let mut live: Option<LegacyLive> = None;
    let mut last_err = None;
    for attempt in 1..=3 {
        if *stop_rx.borrow() {
            let _ = init_tx.send(Err(SecoError::Cancelled));
            return;
        }
        match connect_legacy_once(cfg, password, true, 0).await {
            Ok(l) => { live = Some(l); break; }
            Err(e) => {
                if e.is_auth_or_policy_failure() || attempt == 3 {
                    state_to(&ev_tx, "error", Some(e.to_string()));
                    let msg = e.to_string();
                    let _ = init_tx.send(Err(e));
                    let _ = ev_tx.send(TunnelEvent::Closed { error: Some(msg) });
                    return;
                }
                log_to(&ev_tx, format!("连接尝试 {attempt}/3 失败，2 秒后重试: {e}"));
                last_err = Some(e);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    let mut live = match live {
        Some(l) => l,
        None => {
            let e = last_err.unwrap_or(SecoError::NotRunning);
            let _ = init_tx.send(Err(SecoError::Protocol(e.to_string())));
            return;
        }
    };

    let mut udp_enabled = false;
    if want_udp(cfg) {
        let logf = |m: &str| log_to(&ev_tx, m.to_string());
        udp_enabled = setup_legacy_udp(cfg, &mut live, &logf).await;
    }
    log_to(&ev_tx, format!("Legacy 连接建立，虚拟 IP {}", live.ncfg.vip));
    let _ = ev_tx.send(TunnelEvent::Network { config: live.ncfg.clone() });
    state_to(&ev_tx, "connected", None);
    let initial_net = live.ncfg.clone();
    if init_tx.send(Ok(initial_net)).is_err() {
        return;
    }

    loop {
        match pump_legacy(&mut live, &mut up_rx, &net_tx, &mut stop_rx).await {
            PumpOutcome::UserStop => {
                state_to(&ev_tx, "stopped", None);
                let _ = ev_tx.send(TunnelEvent::Closed { error: None });
                return;
            }
            PumpOutcome::Fatal(e) => {
                let msg = e.to_string();
                state_to(&ev_tx, "error", Some(msg.clone()));
                let _ = ev_tx.send(TunnelEvent::Closed { error: Some(msg) });
                return;
            }
            PumpOutcome::Reconnect(reason) => {
                log_to(&ev_tx, format!("隧道连接中断，尝试保留会话重连: {reason}"));
                state_to(&ev_tx, "reconnecting", Some(reason.to_string()));
                let old_vip = live.ncfg.vip;
                let mut recovered: Option<LegacyLive> = None;
                for attempt in 1..=15 {
                    if *stop_rx.borrow() {
                        state_to(&ev_tx, "stopped", None);
                        let _ = ev_tx.send(TunnelEvent::Closed { error: None });
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(if attempt == 1 { 1 } else { 5 })).await;
                    match connect_legacy_once(cfg, "", false, live.uid).await {
                        Ok(new_live) => {
                            if new_live.ncfg.vip != old_vip {
                                let e = SecoError::VipChanged { old: old_vip.to_string(), new: new_live.ncfg.vip.to_string() };
                                let msg = e.to_string();
                                state_to(&ev_tx, "error", Some(msg.clone()));
                                let _ = ev_tx.send(TunnelEvent::Closed { error: Some(msg) });
                                return;
                            }
                            recovered = Some(new_live);
                            break;
                        }
                        Err(e) => log_to(&ev_tx, format!("重连尝试 {attempt} 失败: {e}")),
                    }
                }
                match recovered {
                    Some(nl) => {
                        live = nl;
                        if udp_enabled && want_udp(cfg) {
                            let logf = |m: &str| log_to(&ev_tx, m.to_string());
                            if !setup_legacy_udp(cfg, &mut live, &logf).await {
                                log_to(&ev_tx, "重连后 UDP 协商未成功，退回 TLS/TCP");
                            }
                        }
                        state_to(&ev_tx, "connected", Some("断线重连成功".into()));
                    }
                    None => {
                        let msg = "断线重连超时未恢复，请手动重新连接".to_string();
                        state_to(&ev_tx, "error", Some(msg.clone()));
                        let _ = ev_tx.send(TunnelEvent::Closed { error: Some(msg) });
                        return;
                    }
                }
            }
        }
    }
}

async fn run_v1_lifecycle(
    cfg: &ClientConfig,
    password: &str,
    mfa_cb: Option<MfaCallback>,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    net_tx: mpsc::Sender<Vec<u8>>,
    mut stop_rx: watch::Receiver<bool>,
    ev_tx: mpsc::UnboundedSender<TunnelEvent>,
    init_tx: oneshot::Sender<Result<NetworkConfig>>,
) {
    let mut live = match connect_v1_once(cfg, password, &mfa_cb, &|m| log_to(&ev_tx, m.to_string())).await {
        Ok(l) => l,
        Err(e) => {
            let msg = e.to_string();
            state_to(&ev_tx, "error", Some(msg.clone()));
            let _ = init_tx.send(Err(e));
            let _ = ev_tx.send(TunnelEvent::Closed { error: Some(msg) });
            return;
        }
    };
    let mut udp_enabled = false;
    if want_udp(cfg) {
        let logf = |m: &str| log_to(&ev_tx, m.to_string());
        udp_enabled = setup_v1_udp(cfg, &mut live, &logf).await;
    }
    start_v1_ctrl(&mut live);
    log_to(&ev_tx, format!("V1 连接建立，虚拟 IP {}", live.ncfg.vip));
    let _ = ev_tx.send(TunnelEvent::Network { config: live.ncfg.clone() });
    state_to(&ev_tx, "connected", None);
    let initial_net = live.ncfg.clone();
    if init_tx.send(Ok(initial_net)).is_err() {
        stop_v1_ctrl(&mut live);
        return;
    }

    loop {
        match pump_v1(&mut live, &mut up_rx, &net_tx, &mut stop_rx).await {
            PumpOutcome::UserStop => {
                stop_v1_ctrl(&mut live);
                state_to(&ev_tx, "stopped", None);
                let _ = ev_tx.send(TunnelEvent::Closed { error: None });
                return;
            }
            PumpOutcome::Fatal(e) => {
                stop_v1_ctrl(&mut live);
                let msg = e.to_string();
                state_to(&ev_tx, "error", Some(msg.clone()));
                let _ = ev_tx.send(TunnelEvent::Closed { error: Some(msg) });
                return;
            }
            PumpOutcome::Reconnect(reason) => {
                stop_v1_ctrl(&mut live);
                log_to(&ev_tx, format!("V1 通道异常，保留 token 尝试重连: {reason}"));
                state_to(&ev_tx, "reconnecting", Some(reason.to_string()));
                let old_ncfg = live.ncfg.clone();
                let token = live.token;
                let started = live.started;
                let mut recovered: Option<V1Live> = None;
                for attempt in 1..=15 {
                    if *stop_rx.borrow() {
                        state_to(&ev_tx, "stopped", None);
                        let _ = ev_tx.send(TunnelEvent::Closed { error: None });
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(if attempt == 1 { 1 } else { 5 })).await;
                    match reconnect_v1_once(cfg, &token, started, &old_ncfg).await {
                        Ok(nl) => { recovered = Some(nl); break; }
                        Err(e) => {
                            if matches!(e, SecoError::VipChanged { .. } | SecoError::AuthRejected { .. }) {
                                let msg = e.to_string();
                                state_to(&ev_tx, "error", Some(msg.clone()));
                                let _ = ev_tx.send(TunnelEvent::Closed { error: Some(msg) });
                                return;
                            }
                            log_to(&ev_tx, format!("V1 重连尝试 {attempt} 失败: {e}"));
                        }
                    }
                }
                match recovered {
                    Some(nl) => {
                        live = nl;
                        if udp_enabled && want_udp(cfg) {
                            let logf = |m: &str| log_to(&ev_tx, m.to_string());
                            let _ = setup_v1_udp(cfg, &mut live, &logf).await;
                        }
                        start_v1_ctrl(&mut live);
                        state_to(&ev_tx, "connected", Some("断线重连成功".into()));
                    }
                    None => {
                        let msg = "断线重连超时未恢复，请手动重新连接".to_string();
                        state_to(&ev_tx, "error", Some(msg.clone()));
                        let _ = ev_tx.send(TunnelEvent::Closed { error: Some(msg) });
                        return;
                    }
                }
            }
        }
    }
}

pub async fn connect_tunnel(
    cfg: ClientConfig,
    password: String,
    mfa_cb: Option<MfaCallback>,
) -> Result<TunnelHandle> {
    if cfg.gateway.trim().is_empty() {
        return Err(SecoError::Config("请填写远程网关地址".into()));
    }
    if cfg.username.trim().is_empty() {
        return Err(SecoError::Config("请填写用户名".into()));
    }
    if password.is_empty() {
        return Err(SecoError::Config("密码不能为空".into()));
    }

    let use_v1 = match cfg.protocol_mode {
        ProtocolMode::V1 => true,
        ProtocolMode::Legacy => false,
        ProtocolMode::Auto => probe_is_v1(&cfg).await?,
    };

    let (up_tx, up_rx) = mpsc::channel(512);
    let (net_tx, net_rx) = mpsc::channel(512);
    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = watch::channel(false);
    let (init_tx, init_rx) = oneshot::channel();

    let task_cfg = cfg.clone();
    let handle = tokio::spawn(async move {
        if use_v1 {
            run_v1_lifecycle(&task_cfg, &password, mfa_cb, up_rx, net_tx, stop_rx, ev_tx, init_tx).await;
        } else {
            run_legacy_lifecycle(&task_cfg, &password, up_rx, net_tx, stop_rx, ev_tx, init_tx).await;
        }
    });

    match tokio::time::timeout(Duration::from_secs(200), init_rx).await {
        Ok(Ok(Ok(ncfg))) => Ok(TunnelHandle {
            network: ncfg,
            tx: up_tx,
            rx: net_rx,
            events: ev_rx,
            stop_tx,
            task: handle,
        }),
        Ok(Ok(Err(e))) => {
            let _ = stop_tx.send(true);
            handle.abort();
            Err(e)
        }
        Ok(Err(_)) => {
            let _ = stop_tx.send(true);
            handle.abort();
            Err(SecoError::Cancelled)
        }
        Err(_) => {
            let _ = stop_tx.send(true);
            handle.abort();
            Err(SecoError::Timeout("连接与登录流程超时".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_login_request_matches_official_macos_fingerprint() {
        let mut cfg = ClientConfig::default();
        cfg.gateway = "vpn.example.com:10443".into();
        cfg.username = "user+name".into();
        cfg.mac = Some("3C:22:FB:01:02:AB".into());
        let req = build_legacy_login_request(&cfg, "p&w");

        assert!(req.starts_with("GET /netextension/netextensionlogin.html?SelectLanguage=0&UserName=user%2Bname&Password=p%26w&MacAddress=3C22FB0102AB&SVN_Seco_AaA=1 HTTP/1.1\r\n"));
        assert!(req.contains("User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; NT 5.1; SV1; .NET CLR 2.0.50727)\r\n"));
        let expected_os = if cfg!(target_os = "macos") { "OS=Mac64\r\n" } else { "OS=Windows64\r\n" };
        assert!(req.contains(expected_os), "expected OS header {expected_os:?} in request");
        assert!(req.ends_with("Host: vpn.example.com:10443\r\n\r\n"));

        let fc = build_first_connect("default", "Mac64").unwrap();
        assert_eq!(fc.len(), 340);
        assert_eq!(&fc[8..12], &[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(&fc[16..21], b"Mac64");
        assert!(fc[21..80].iter().all(|&b| b == 0));
        assert_eq!(&fc[80..87], b"default");
        assert_eq!(&fc[336..340], &[0x00, 0x01, 0x00, 0x00]);

        let fc_win = build_first_connect("default", "Windows64").unwrap();
        assert_eq!(&fc_win[16..25], b"Windows64");
        assert!(fc_win[25..80].iter().all(|&b| b == 0));

        cfg.client_os = Some("Windows64\r\nX-Inject: 1".into());
        let req2 = build_legacy_login_request(&cfg, "pw");
        assert!(req2.contains("OS=Windows64X-Inject1\r\n"));
        assert!(!req2.contains("X-Inject:"));
    }
}
