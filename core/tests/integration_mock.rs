use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use seco_core::config::{ClientConfig, ProtocolMode, TransportMode};
use seco_core::crypto::{decode_legacy_udp, decode_v1_gcm, encode_legacy_udp, encode_v1_gcm, sha256_hex};
use seco_core::engine::{start_session, WorkMode};
use seco_core::error::SecoError;
use seco_core::frame::{
    build_legacy, build_v1, parse_tlvs, tlv, Frame, FrameBuffer,
    CMD_LEGACY_ACL, CMD_LEGACY_DATA, CMD_LEGACY_KEEPALIVE, CMD_LEGACY_REQVIP, CMD_LEGACY_UDP_KEY,
    CMD_LEGACY_UDP_PORT, CMD_V1_AUTH, CMD_V1_DATA, CMD_V1_DATA_CONNECT, CMD_V1_DATA_KEEPALIVE,
    CMD_V1_REQVIP, CMD_V1_SECOND_AUTH, CMD_V1_TUNNEL_SWITCH, MAGIC_V1,
};
use seco_core::packet::checksum;
use seco_core::session::{connect_tunnel, MfaCallback};
use tokio::io::{split, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use seco_core::test_support::{escape, InnerSim, MockSpec, SimHandle, SimJob, GCM_KEY, INNER_IP, TEST_TOKEN, TEST_UID, TEST_VIP, UDP_KEY};

struct MockHandle {
    port: u16,
    pin_sha256: String,
    auth_hits: Arc<AtomicUsize>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for MockHandle {
    fn drop(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}


type ServerTls = tokio_rustls::server::TlsStream<TcpStream>;

struct SrvStream {
    r: ReadHalf<ServerTls>,
    w: WriteHalf<ServerTls>,
    fb: FrameBuffer,
}

impl SrvStream {
    fn new(r: ReadHalf<ServerTls>, w: WriteHalf<ServerTls>) -> Self {
        Self { r, w, fb: FrameBuffer::default() }
    }

    async fn read_first4(&mut self) -> Option<[u8; 4]> {
        let mut h = [0u8; 4];
        let r = tokio::time::timeout(Duration::from_secs(8), self.r.read_exact(&mut h)).await;
        match r {
            Ok(Ok(_)) => Some(h),
            _ => None,
        }
    }

    async fn next_frame(&mut self) -> Option<Frame> {
        let fut = async {
            loop {
                match self.fb.next_frame() {
                    Ok(Some(f)) => return Some(f),
                    Err(_) => return None,
                    Ok(None) => {
                        let mut tmp = [0u8; 32768];
                        match self.r.read(&mut tmp).await {
                            Ok(0) | Err(_) => return None,
                            Ok(n) => {
                                if self.fb.push(&tmp[..n]).is_err() {
                                    return None;
                                }
                            }
                        }
                    }
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), fut).await.ok().flatten()
    }

    async fn send(&mut self, b: &[u8]) -> bool {
        tokio::time::timeout(Duration::from_secs(10), self.w.write_all(b)).await.map(|r| r.is_ok()).unwrap_or(false)
    }
}

fn le_acl_reply() -> Vec<u8> {
    let mut b = vec![0u8; 20];
    b[0..4].copy_from_slice(&0xFEFC_EFBEu32.to_be_bytes());
    b[4..8].copy_from_slice(&MAGIC_V1.to_be_bytes());
    b[8..12].copy_from_slice(&TEST_UID.to_be_bytes());
    b[12..14].copy_from_slice(&6u16.to_be_bytes());
    b[14] = 4; // 小端长度 4
    b[15] = 0;
    b
}

fn auth_ok_payload() -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b.extend_from_slice(&tlv(3, &TEST_TOKEN));
    b
}

fn legacy_cfg_payload() -> Vec<u8> {
    let mut p = vec![0u8; 212];
    p[0..4].copy_from_slice(&TEST_VIP);
    p[4..8].copy_from_slice(&[255, 255, 255, 0]);
    p[8..12].copy_from_slice(&2u32.to_be_bytes());
    p[20..24].copy_from_slice(&1u32.to_be_bytes());
    p[160..164].copy_from_slice(&[10, 77, 0, 1]);
    p[164..168].copy_from_slice(&[10, 77, 0, 2]);
    p[184..188].copy_from_slice(&2u32.to_be_bytes());
    p[188..192].copy_from_slice(&[10, 20, 0, 0]);
    p[192..196].copy_from_slice(&[255, 255, 0, 0]);
    p[200..204].copy_from_slice(&[192, 168, 50, 0]);
    p[204..208].copy_from_slice(&[255, 255, 255, 0]);
    p
}

fn v1_cfg_payload(udp_port: Option<u16>) -> Vec<u8> {
    let mut body = vec![0u8; 4];
    let mut vip5 = TEST_VIP.to_vec();
    vip5.push(24);
    body.extend_from_slice(&tlv(1, &vip5));
    body.extend_from_slice(&tlv(5, &[10, 20, 0, 0, 16]));
    body.extend_from_slice(&tlv(7, &[4]));
    body.extend_from_slice(&tlv(8, &GCM_KEY));
    body.extend_from_slice(&tlv(9, &udp_port.unwrap_or(443).to_be_bytes()));
    body
}

async fn read_http_head_raw(s: &mut SrvStream, first4: &[u8]) -> Option<Vec<u8>> {
    let mut buf = first4.to_vec();
    let fut = async {
        loop {
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Some(buf);
            }
            let mut tmp = [0u8; 2048];
            match s.r.read(&mut tmp).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), fut).await.ok().flatten()
}

async fn handle_conn(
    spec: MockSpec,
    tls: ServerTls,
    sim: SimHandle,
    auth_hits: Arc<AtomicUsize>,
    udp_port: Option<u16>,
) {
    let (r, w) = split(tls);
    let mut s = SrvStream::new(r, w);
    let Some(h4) = s.read_first4().await else { return; };

    if &h4 == b"GET " {
        let Some(head) = read_http_head_raw(&mut s, &h4).await else { return; };
        auth_hits.fetch_add(1, Ordering::SeqCst);
        let text = String::from_utf8_lossy(&head).into_owned();
        let u_need = format!("UserName={}", escape(spec.username));
        let p_need = format!("Password={}", escape(spec.password));
        let ok = text.contains(&u_need) && text.contains(&p_need);
        let reply = if ok {
            let mut b = vec![0u8; 64];
            b[0..4].copy_from_slice(&0xF0F0_F0F0u32.to_be_bytes());
            b[44..48].copy_from_slice(&TEST_UID.to_be_bytes());
            b
        } else {
            let mut b = vec![0u8; 12];
            b[0..4].copy_from_slice(&0xF0F0_F0F0u32.to_be_bytes());
            b[4..8].copy_from_slice(&(-5i32).to_be_bytes());
            b
        };
        let _ = s.send(&reply).await;
        let _ = s.w.shutdown().await;
        return;
    }

    s.fb.push(&h4).ok();
    let mut mfa_requested = false;
    let mut mfa_done = false;

    while let Some(fr) = s.next_frame().await {
        if !fr.is_v1 {
            match fr.cmd {
                0x1D => {
                    let b = if spec.kind == "v1" {
                        build_v1(0x00, &[0, 0, 0, 0])
                    } else {
                        build_legacy(0x1D, &[0u8; 8], 0)
                    };
                    if !s.send(&b).await { return; }
                }
                c if c == CMD_LEGACY_ACL && spec.kind == "legacy" => {
                    if !s.send(&le_acl_reply()).await { return; }
                }
                c if c == CMD_LEGACY_REQVIP && spec.kind == "legacy" => {
                    let b = build_legacy(CMD_LEGACY_REQVIP, &legacy_cfg_payload(), TEST_UID);
                    if !s.send(&b).await { return; }
                }
                c if c == CMD_LEGACY_UDP_PORT => {
                    let p = udp_port.unwrap_or(443).to_be_bytes();
                    let b = build_legacy(CMD_LEGACY_UDP_PORT, &p, if fr.sid != 0 { fr.sid } else { TEST_UID });
                    if !s.send(&b).await { return; }
                }
                c if c == CMD_LEGACY_UDP_KEY => {
                    let mut p = vec![0, 0, 0, 3];
                    p.extend_from_slice(&UDP_KEY);
                    let b = build_legacy(CMD_LEGACY_UDP_KEY, &p, if fr.sid != 0 { fr.sid } else { TEST_UID });
                    if !s.send(&b).await { return; }
                }
                c if c == CMD_LEGACY_DATA && spec.kind == "legacy" => {
                    let ip = if fr.payload.len() >= 20 && fr.payload[0] >> 4 == 4 { &fr.payload[..] } else if fr.payload.len() >= 22 { &fr.payload[2..] } else { &fr.payload[..] };
                    let reps = sim.process(ip).await;
                    for r in reps {
                        if !s.send(&build_legacy(CMD_LEGACY_DATA, &r, TEST_UID)).await { return; }
                    }
                }
                c if c == CMD_LEGACY_KEEPALIVE => {}
                _ => {}
            }
            continue;
        }

        match fr.cmd {
            x if x == CMD_V1_AUTH => {
                auth_hits.fetch_add(1, Ordering::SeqCst);
                let tlvs = parse_tlvs(&fr.payload[260..]).unwrap_or_default();
                let want_u = escape(spec.username);
                let want_p = escape(spec.password);
                let mut u_ok = false;
                let mut p_ok = false;
                for t in tlvs {
                    if t.kind == 1 && t.value.last() == Some(&0) {
                        u_ok = &t.value[..t.value.len() - 1] == want_u.as_bytes();
                    }
                    if t.kind == 2 && t.value.last() == Some(&0) {
                        p_ok = &t.value[..t.value.len() - 1] == want_p.as_bytes();
                    }
                }
                if !u_ok || !p_ok {
                    let mut b = 5u32.to_be_bytes().to_vec();
                    b.extend_from_slice(&[0u8; 4]);
                    if !s.send(&build_v1(1, &b)).await { return; }
                    continue;
                }
                if spec.mfa && !mfa_done {
                    if !mfa_requested {
                        mfa_requested = true;
                        let mut b = 1u32.to_be_bytes().to_vec();
                        b.extend_from_slice(&[0u8; 4]);
                        b.extend_from_slice(&tlv(2, &[1]));
                        if !s.send(&build_v1(1, &b)).await { return; }
                    } else {
                        let b = auth_ok_payload();
                        if !s.send(&build_v1(1, &b)).await { return; }
                    }
                } else {
                    let b = auth_ok_payload();
                    if !s.send(&build_v1(1, &b)).await { return; }
                }
            }
            x if x == CMD_V1_SECOND_AUTH => {
                let ok = fr.payload.len() == 33 && fr.payload[0] == 1
                    && &fr.payload[1..7] == b"246810";
                if ok {
                    mfa_done = true;
                    if !s.send(&build_v1(1, &auth_ok_payload())).await { return; }
                } else {
                    let mut b = 5u32.to_be_bytes().to_vec();
                    b.extend_from_slice(&[0u8; 4]);
                    if !s.send(&build_v1(1, &b)).await { return; }
                }
            }
            x if x == CMD_V1_REQVIP => {
                if !s.send(&build_v1(3, &v1_cfg_payload(udp_port))).await { return; }
            }
            x if x == CMD_V1_TUNNEL_SWITCH => {
                if !s.send(&build_v1(0x0F, &[0])).await { return; }
            }
            x if x == CMD_V1_DATA_CONNECT => {
                if !s.send(&build_v1(CMD_V1_DATA_CONNECT as u8, &[0])).await { return; }
                loop {
                    let Some(df) = s.next_frame().await else { return; };
                    if df.cmd == CMD_V1_DATA {
                        if df.payload.len() >= 8 {
                            let reps = sim.process(&df.payload[8..]).await;
                            for r in reps {
                                let mut p = vec![0u8; 8];
                                p.extend_from_slice(&r);
                                if !s.send(&build_v1(CMD_V1_DATA as u8, &p)).await { return; }
                            }
                        }
                    } else if df.cmd == CMD_V1_DATA_KEEPALIVE {
                        continue;
                    }
                }
            }
            _ => {}
        }
    }
}


async fn start_mock(spec: MockSpec) -> MockHandle {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_der: CertificateDer<'static> = ck.cert.der().clone();
    let pin_sha256 = sha256_hex(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    #[allow(deprecated)]
    let prov = Arc::new(rustls::crypto::ring::default_provider());
    let srv_cfg = ServerConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (sim_tx, mut sim_rx) = mpsc::channel::<SimJob>(256);
    let sim_task = tokio::spawn(async move {
        let mut inner = InnerSim::default();
        while let Some(job) = sim_rx.recv().await {
            let r = inner.handle_ip(&job.ip);
            if job.reply.send(r).is_err() {
                // 对端已断开，继续处理下一包
            }
        }
    });
    let sim = SimHandle { tx: sim_tx };

    let mut tasks = vec![sim_task];
    let auth_hits = Arc::new(AtomicUsize::new(0));
    let mut udp_port = None;

    if spec.udp {
        let us = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        udp_port = Some(us.local_addr().unwrap().port());
        let us2 = us.clone();
        let sim_u = sim.clone();
        let kind = spec.kind;
        let u_task = tokio::spawn(async move {
            let mut b = vec![0u8; 8192];
            while let Ok((n, peer)) = us2.recv_from(&mut b).await {
                let ip = if kind == "legacy" {
                    decode_legacy_udp(&UDP_KEY, &b[..n])
                } else {
                    decode_v1_gcm(&GCM_KEY, &b[..n])
                };
                if let Some(ip) = ip {
                    let reps = sim_u.process(&ip).await;
                    for r in reps {
                        let enc = if kind == "legacy" {
                            encode_legacy_udp(TEST_UID, &UDP_KEY, &r).unwrap()
                        } else {
                            encode_v1_gcm(TEST_VIP, &GCM_KEY, &r).unwrap()
                        };
                        if us2.send_to(&enc, peer).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        tasks.push(u_task);
    }

    let auth_hits_l = auth_hits.clone();
    let listener_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let s2 = sim.clone();
            let hits = auth_hits_l.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(tcp).await {
                    handle_conn(spec, tls, s2, hits, udp_port).await;
                }
            });
        }
    });
    tasks.push(listener_task);

    MockHandle { port, pin_sha256, auth_hits, tasks }
}

fn make_cfg(mock: &MockHandle, mode: ProtocolMode, transport: TransportMode) -> ClientConfig {
    ClientConfig {
        gateway: format!("127.0.0.1:{}", mock.port),
        username: "alice".into(),
        protocol_mode: mode,
        transport,
        pin_sha256: Some(mock.pin_sha256.clone()),
        connect_timeout_secs: Some(10),
        ..Default::default()
    }
}

fn icmp_echo(seq: u16) -> Vec<u8> {
    let mut p = vec![0u8; 32];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&32u16.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&TEST_VIP);
    p[16..20].copy_from_slice(&INNER_IP);
    p[20] = 8;
    p[22..24].copy_from_slice(&0x1234u16.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(b"ping");
    let ic = checksum(&p[20..]);
    p[22..24].copy_from_slice(&ic.to_be_bytes());
    let hc = checksum(&p[..20]);
    p[10..12].copy_from_slice(&hc.to_be_bytes());
    p
}

async fn expect_icmp_reply(rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>, seq: u16) {
    let pkt = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await.expect("timeout waiting icmp reply")
        .expect("channel closed");
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    assert_eq!(&pkt[12..16], &INNER_IP, "pkt={:02x?}", pkt);
    assert_eq!(&pkt[16..20], &TEST_VIP, "pkt={:02x?}", pkt);
    assert_eq!(pkt[ihl], 0, "icmp not echo-reply: pkt={:02x?}", pkt);
    assert_eq!(u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]), seq);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_tcp_tunnel_roundtrip() {
    let mock = start_mock(MockSpec { kind: "legacy", username: "alice", password: "s&c+ret%", mfa: false, udp: false }).await;
    let cfg = make_cfg(&mock, ProtocolMode::Legacy, TransportMode::Tcp);
    let mut t = connect_tunnel(cfg, "s&c+ret%".into(), None).await.expect("legacy connect failed");
    assert_eq!(t.network.vip, Ipv4Addr::new(10, 77, 0, 50));
    assert_eq!(t.network.routes.len(), 2);
    t.tx.send(icmp_echo(11)).await.unwrap();
    expect_icmp_reply(&mut t.rx, 11).await;
    t.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_udp_mode3_tunnel_roundtrip() {
    let mock = start_mock(MockSpec { kind: "legacy", username: "alice", password: "pass123", mfa: false, udp: true }).await;
    let cfg = make_cfg(&mock, ProtocolMode::Legacy, TransportMode::Udp);
    let mut t = connect_tunnel(cfg, "pass123".into(), None).await.expect("legacy udp connect failed");
    assert!(t.network.udp_port.is_some(), "UDP tunnel should be negotiated");
    for s in [21u16, 22, 23] {
        t.tx.send(icmp_echo(s)).await.unwrap();
        expect_icmp_reply(&mut t.rx, s).await;
    }
    t.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v1_mfa_gcm_udp_tunnel_roundtrip() {
    let mock = start_mock(MockSpec { kind: "v1", username: "alice", password: "vpnpass", mfa: true, udp: true }).await;
    let cfg = make_cfg(&mock, ProtocolMode::V1, TransportMode::Udp);
    let called = Arc::new(AtomicUsize::new(0));
    let c2 = called.clone();
    let cb: MfaCallback = Arc::new(move |_prompt: String| {
        c2.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Some("246810".to_string()) })
    });
    let mut t = connect_tunnel(cfg, "vpnpass".into(), Some(cb)).await.expect("v1 mfa connect failed");
    assert_eq!(called.load(Ordering::SeqCst), 1, "MFA callback must be called once");
    t.tx.send(icmp_echo(77)).await.unwrap();
    expect_icmp_reply(&mut t.rx, 77).await;
    t.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_password_and_pin_mismatch_are_rejected() {
    let mock = start_mock(MockSpec { kind: "v1", username: "alice", password: "right-pass", mfa: false, udp: false }).await;
    let cfg = make_cfg(&mock, ProtocolMode::V1, TransportMode::Tcp);
    let err = connect_tunnel(cfg, "wrong-pass".into(), None).await.err().expect("should reject wrong password");
    assert!(matches!(err, SecoError::AuthRejected { .. }), "unexpected error: {err}");

    let mut cfg_bad_pin = make_cfg(&mock, ProtocolMode::V1, TransportMode::Tcp);
    cfg_bad_pin.pin_sha256 = Some("00".repeat(32));
    let hits_before = mock.auth_hits.load(Ordering::SeqCst);
    let err2 = connect_tunnel(cfg_bad_pin, "right-pass".into(), None).await.err().expect("bad pin must fail");
    assert!(matches!(err2, SecoError::Tls(_)), "expected Tls error, got {err2}");
    assert_eq!(mock.auth_hits.load(Ordering::SeqCst), hits_before, "no credentials may be sent when pin mismatches");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_socks5_domain_and_http_end_to_end() {
    let mock = start_mock(MockSpec { kind: "v1", username: "alice", password: "pw12345", mfa: false, udp: false }).await;
    let cfg = make_cfg(&mock, ProtocolMode::V1, TransportMode::Tcp);
    let mode = WorkMode::Proxy {
        listen: "127.0.0.1:0".into(),
        allow_cidrs: vec!["10.77.0.0/16".into()],
    };
    let session = start_session(cfg, "pw12345".into(), mode, None).await.expect("proxy session failed");
    let proxy_addr = session.listen_addr.clone().unwrap();
    let mut events = session.subscribe();

    // 1) SOCKS5 CONNECT 通过域名（触发隧道内 DNS 解析）
    let mut c = TcpStream::connect(&proxy_addr).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut g = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), c.read_exact(&mut g)).await.unwrap().unwrap();
    assert_eq!(g, [5, 0]);
    let dom = b"svc.internal";
    let mut req = vec![5, 1, 0, 3, dom.len() as u8];
    req.extend_from_slice(dom);
    req.extend_from_slice(&80u16.to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(15), c.read_exact(&mut rep)).await.expect("socks reply timeout").unwrap();
    assert_eq!(rep[1], 0, "SOCKS5 CONNECT failed with reply code {}", rep[1]);
    c.write_all(b"hello-through-vpn").await.unwrap();
    let mut echoed = vec![0u8; b"hello-through-vpn".len()];
    tokio::time::timeout(Duration::from_secs(15), c.read_exact(&mut echoed)).await.expect("echo timeout").unwrap();
    assert_eq!(&echoed, b"hello-through-vpn");
    drop(c);

    // 2) HTTP 普通绝对 URI 代理转发（改写为源站形式）
    let mut h = TcpStream::connect(&proxy_addr).await.unwrap();
    h.write_all(b"GET http://10.77.9.9/hello HTTP/1.1\r\nHost: 10.77.9.9\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(15), h.read(&mut buf)).await.expect("http echo timeout").unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(text.contains("HTTP/1.1 200 OK") && text.contains("SECO_MOCK_VPN_OK"), "unexpected proxy response: {text}");

    let traffic = session.traffic();
    assert!(traffic.tx_bytes > 0 && traffic.rx_bytes > 0, "traffic counters must grow: {traffic:?}");

    while let Ok(ev) = events.try_recv() {
        let _ = ev;
    }
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls12_default_matches_official_and_tls13_optional() {
    let mock = start_mock(MockSpec { kind: "v1", username: "alice", password: "pw12345", mfa: false, udp: false }).await;
    let mut cfg = make_cfg(&mock, ProtocolMode::V1, TransportMode::Tcp);
    assert!(cfg.tls1_2_only);

    let stream12 = seco_core::tls::dial_tls(&cfg).await.expect("TLS1.2 dial failed");
    assert_eq!(stream12.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
    drop(stream12);

    cfg.tls1_2_only = false;
    let stream13 = seco_core::tls::dial_tls(&cfg).await.expect("TLS1.3 dial failed");
    assert_eq!(stream13.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    drop(stream13);
}
