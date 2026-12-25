use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

use crate::error::{Result, SecoError};
use crate::netstack::NetStackHandle;
use crate::session::parse_cidr;

pub struct ProxyHandle {
    pub listen_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

#[derive(Clone)]
pub struct AccessPolicy {
    pub allow_cidrs: Vec<crate::config::RouteEntry>,
    pub log: Arc<dyn Fn(String) + Send + Sync>,
}

impl AccessPolicy {
    pub fn allows(&self, ip: Ipv4Addr) -> bool {
        if self.allow_cidrs.is_empty() {
            return true;
        }
        let ip_u = u32::from(ip);
        self.allow_cidrs.iter().any(|r| {
            let mask = if r.prefix_len == 0 { 0 } else { u32::MAX << (32 - r.prefix_len.min(32)) };
            (ip_u & mask) == (u32::from(r.addr) & mask)
        })
    }
}

pub async fn start_proxy(listen: &str, stack: Arc<NetStackHandle>, policy: AccessPolicy) -> Result<ProxyHandle> {
    let listener = TcpListener::bind(listen).await.map_err(|e| SecoError::Config(format!("监听本地代理地址 {listen} 失败: {e}")))?;
    let local_addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accept = listener.accept() => {
                    match accept {
                        Ok((stream, _)) => {
                            let st = stack.clone();
                            let pol = policy.clone();
                            let mut sr = stop_rx.clone();
                            let pol_log = policy.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_client(stream, st, pol, &mut sr).await {
                                    (pol_log.log)(format!("代理客户端处理结束: {e}"));
                                }
                            });
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });
    Ok(ProxyHandle { listen_addr: local_addr, stop_tx, task })
}

async fn handle_client(
    mut client: TcpStream,
    stack: Arc<NetStackHandle>,
    policy: AccessPolicy,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    client.set_nodelay(true).ok();
    let mut b0 = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(15), client.read_exact(&mut b0))
        .await
        .map_err(|_| SecoError::Timeout("读取代理首字节超时".into()))??;
    if b0[0] == 0x05 {
        handle_socks5(client, stack, policy, stop_rx).await
    } else {
        handle_http(client, b0[0], stack, policy, stop_rx).await
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    stack: Arc<NetStackHandle>,
    policy: AccessPolicy,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut ver_rest = [0u8; 1];
    client.read_exact(&mut ver_rest).await?;
    let nmethods = ver_rest[0] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xFF]).await?;
        return Err(SecoError::Config("SOCKS5 不支持客户端要求的认证方式".into()));
    }
    client.write_all(&[5, 0]).await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    let cmd = req[1];
    let (host, port) = read_target(&mut client, req[3]).await?;

    match cmd {
        1 => {
            let ip = match resolve_target(&stack, &host).await {
                Ok(ip) => ip,
                Err(e) => {
                    (policy.log)(format!("域名 {host} 经隧道解析失败: {e}"));
                    client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return Ok(());
                }
            };
            if !policy.allows(ip) {
                (policy.log)(format!("SOCKS5 目标 {ip}:{port} 不在允许网段内，已拦截"));
                client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(());
            }
            let target = SocketAddr::new(IpAddr::V4(ip), port);
            match stack.connect_tcp(target).await {
                Ok(mut inner) => {
                    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut client, &mut inner) => {}
                        _ = stop_rx.changed() => {}
                    }
                }
                Err(e) => {
                    (policy.log)(format!("内网连接 {target} 失败: {e}"));
                    client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                }
            }
        }
        3 => {
            // UDP ASSOCIATE
            let mut inner_udp = stack.open_udp().await?;
            let local_udp = UdpSocket::bind("127.0.0.1:0").await?;
            let lport = local_udp.local_addr()?.port();
            client
                .write_all(&[
                    5, 0, 0, 1, 127, 0, 0, 1,
                    (lport >> 8) as u8, (lport & 0xFF) as u8,
                ])
                .await?;
            let mut client_addr: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65536];
            let mut one = [0u8; 1];
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = local_udp.recv_from(&mut buf) => {
                        if let Ok((n, src)) = res {
                            if src.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
                                continue;
                            }
                            if client_addr.is_none() {
                                client_addr = Some(src);
                            }
                            if client_addr != Some(src) || n < 10 || buf[3] != 0 {
                                continue;
                            }
                            if let Ok((dest_host, dest_port, head)) = parse_socks_udp_target(&buf[..n]) {
                                if let Ok(dest_ip) = resolve_target(&stack, &dest_host).await {
                                    if policy.allows(dest_ip) {
                                        let _ = inner_udp.send_to(&buf[head..], SocketAddr::new(IpAddr::V4(dest_ip), dest_port));
                                    }
                                }
                            }
                        }
                    }
                    pkt = inner_udp.rx.recv() => {
                        if let Some(pkt) = pkt {
                            if let Some(ca) = client_addr {
                                let mut out = vec![0, 0, 0, 1];
                                if let IpAddr::V4(v4) = pkt.from.ip() {
                                    out.extend_from_slice(&v4.octets());
                                    out.extend_from_slice(&pkt.from.port().to_be_bytes());
                                    out.extend_from_slice(&pkt.data);
                                    let _ = local_udp.send_to(&out, ca).await;
                                }
                            }
                        }
                    }
                    r = client.read(&mut one) => {
                        match r {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                }
            }
            inner_udp.close();
        }
        _ => {
            client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        }
    }
    Ok(())
}

async fn read_target(client: &mut TcpStream, atyp: u8) -> Result<(String, u16)> {
    match atyp {
        1 => {
            let mut b = [0u8; 6];
            client.read_exact(&mut b).await?;
            Ok((format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]), u16::from_be_bytes([b[4], b[5]])))
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize + 2];
            client.read_exact(&mut dom).await?;
            let host = String::from_utf8(dom[..len[0] as usize].to_vec())
                .map_err(|_| SecoError::Protocol("域名非 UTF-8".into()))?;
            let port = u16::from_be_bytes([dom[len[0] as usize], dom[len[0] as usize + 1]]);
            Ok((host, port))
        }
        _ => Err(SecoError::Protocol("暂不支持 IPv6 地址类型（协议仅 IPv4）".into())),
    }
}

fn parse_socks_udp_target(b: &[u8]) -> Result<(String, u16, usize)> {
    if b.len() < 4 || b[3] != 1 && b[3] != 3 {
        return Err(SecoError::Protocol("不支持的 SOCKS UDP 地址类型".into()));
    }
    match b[3] {
        1 if b.len() >= 10 => Ok((
            format!("{}.{}.{}.{}", b[4], b[5], b[6], b[7]),
            u16::from_be_bytes([b[8], b[9]]),
            10,
        )),
        3 => {
            let dl = b[4] as usize;
            if b.len() < 5 + dl + 2 {
                return Err(SecoError::Protocol("SOCKS UDP 域名包过短".into()));
            }
            Ok((
                String::from_utf8(b[5..5 + dl].to_vec()).map_err(|_| SecoError::Protocol("域名非 UTF-8".into()))?,
                u16::from_be_bytes([b[5 + dl], b[6 + dl]]),
                7 + dl,
            ))
        }
        _ => Err(SecoError::Protocol("SOCKS UDP 包过短".into())),
    }
}

async fn resolve_target(stack: &Arc<NetStackHandle>, host: &str) -> Result<Ipv4Addr> {
    stack.resolve_ipv4(host).await
}

async fn handle_http(
    mut client: TcpStream,
    first_byte: u8,
    stack: Arc<NetStackHandle>,
    policy: AccessPolicy,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut raw = vec![first_byte];
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
            header_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            break;
        }
        if raw.len() > 32768 {
            client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n").await?;
            return Ok(());
        }
        let n = tokio::time::timeout(Duration::from_secs(15), client.read(&mut tmp)).await
            .map_err(|_| SecoError::Timeout("读取 HTTP 代理头超时".into()))??;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&tmp[..n]);
    }

    let head_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let rest_body = raw[header_end..].to_vec();
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await?;
        return Ok(());
    }
    let method = parts[0];
    let uri = parts[1];
    let http_ver = parts[2];

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = if let Some((h, p)) = uri.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(443))
        } else {
            (uri.to_string(), 443)
        };
        let ip = resolve_target(&stack, &host).await?;
        if !policy.allows(ip) {
            client.write_all(b"HTTP/1.1 403 Forbidden (VPN policy)\r\n\r\n").await?;
            return Ok(());
        }
        match stack.connect_tcp(SocketAddr::new(IpAddr::V4(ip), port)).await {
            Ok(mut inner) => {
                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                if !rest_body.is_empty() {
                    inner.write_all(&rest_body).await?;
                }
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut inner) => {}
                    _ = stop_rx.changed() => {}
                }
            }
            Err(_) => {
                client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await?;
            }
        }
        return Ok(());
    }

    // 普通 HTTP 绝对地址（http://host[:port]/path）
    let stripped = uri.strip_prefix("http://").unwrap_or(uri);
    let (authority, path_part) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().unwrap_or(80))
    } else {
        (authority.to_string(), 80)
    };
    let ip = resolve_target(&stack, &host).await?;
    if !policy.allows(ip) {
        client.write_all(b"HTTP/1.1 403 Forbidden (VPN policy)\r\n\r\n").await?;
        return Ok(());
    }
    match stack.connect_tcp(SocketAddr::new(IpAddr::V4(ip), port)).await {
        Ok(mut inner) => {
            let mut out = format!("{method} {path_part} {http_ver}\r\n").into_bytes();
            out.extend_from_slice(&raw[first_line.len() + 2..header_end]);
            inner.write_all(&out).await?;
            if !rest_body.is_empty() {
                inner.write_all(&rest_body).await?;
            }
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut client, &mut inner) => {}
                _ = stop_rx.changed() => {}
            }
        }
        Err(_) => {
            client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await?;
        }
    }
    Ok(())
}

pub fn policy_from_cfg(custom_allow: &[String], log: Arc<dyn Fn(String) + Send + Sync>) -> AccessPolicy {
    let mut allow = Vec::new();
    for c in custom_allow {
        if let Ok(r) = parse_cidr(c) {
            allow.push(r);
        }
    }
    AccessPolicy { allow_cidrs: allow, log }
}
