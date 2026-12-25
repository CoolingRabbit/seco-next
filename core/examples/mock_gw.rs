use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use seco_core::frame::{build_legacy, build_v1, parse_tlvs, tlv, Frame, FrameBuffer, CMD_LEGACY_ACL, CMD_LEGACY_DATA, CMD_LEGACY_KEEPALIVE, CMD_LEGACY_REQVIP, CMD_LEGACY_UDP_KEY, CMD_LEGACY_UDP_PORT, CMD_V1_AUTH, CMD_V1_DATA, CMD_V1_DATA_CONNECT, CMD_V1_DATA_KEEPALIVE, CMD_V1_REQVIP, CMD_V1_SECOND_AUTH, CMD_V1_TUNNEL_SWITCH, MAGIC_V1};
use seco_core::crypto::{decode_legacy_udp, decode_v1_gcm, encode_legacy_udp, encode_v1_gcm, sha256_hex};
use seco_core::test_support::{escape, InnerSim, MockSpec, SimHandle, SimJob, TEST_UID, TEST_TOKEN, TEST_VIP, GCM_KEY, UDP_KEY};
use tokio::io::{split, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "v1")]
    kind: String,
    #[arg(long, default_value_t = 0)]
    port: u16,
    #[arg(long, default_value = "alice")]
    user: String,
    #[arg(long, default_value = "demo123")]
    password: String,
    #[arg(long, action = clap::ArgAction::SetTrue)]
    mfa: bool,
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




#[tokio::main]
async fn main() {
    let args = Args::parse();
    let kind_static: &'static str = if args.kind == "legacy" { "legacy" } else { "v1" };
    let spec = MockSpec {
        kind: kind_static,
        username: Box::leak(args.user.into_boxed_str()),
        password: Box::leak(args.password.into_boxed_str()),
        mfa: args.mfa,
        udp: true,
    };
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_der: CertificateDer<'static> = ck.cert.der().clone();
    let pin_sha256 = sha256_hex(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    #[allow(deprecated)]
    let prov = Arc::new(rustls::crypto::ring::default_provider());
    let srv_cfg = ServerConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13]).unwrap()
        .with_no_client_auth().with_single_cert(vec![cert_der], key_der).unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = TcpListener::bind(("0.0.0.0", args.port)).await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (sim_tx, mut sim_rx) = mpsc::channel::<SimJob>(512);
    tokio::spawn(async move {
        let mut inner = InnerSim::default();
        while let Some(job) = sim_rx.recv().await {
            let r = inner.handle_ip(&job.ip);
            let _ = job.reply.send(r);
        }
    });
    let sim = SimHandle { tx: sim_tx };

    let us = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
    let udp_port = Some(us.local_addr().unwrap().port());
    {
        let us2 = us.clone();
        let sim_u = sim.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 8192];
            while let Ok((n, peer)) = us2.recv_from(&mut b).await {
                let ip = if kind_static == "legacy" { decode_legacy_udp(&UDP_KEY, &b[..n]) } else { decode_v1_gcm(&GCM_KEY, &b[..n]) };
                if let Some(ip) = ip {
                    for r in sim_u.process(&ip).await {
                        let enc = if kind_static == "legacy" {
                            encode_legacy_udp(TEST_UID, &UDP_KEY, &r).unwrap()
                        } else {
                            encode_v1_gcm(TEST_VIP, &GCM_KEY, &r).unwrap()
                        };
                        if us2.send_to(&enc, peer).await.is_err() { return; }
                    }
                }
            }
        });
    }

    let hits = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let s2 = sim.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(tcp).await {
                    handle_conn(spec, tls, s2, Arc::new(AtomicUsize::new(0)), udp_port).await;
                }
            });
        }
    });
    let _ = hits;

    let ready = serde_json::json!({"event": "listening", "port": port, "pin": pin_sha256, "kind": kind_static});
    println!("{ready}");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    eprintln!("[mock-gw] 模拟网关已启动 port={port} kind={kind_static} udp_port={udp_port:?}，Ctrl+C 退出");
    let _ = tokio::signal::ctrl_c().await;
}
