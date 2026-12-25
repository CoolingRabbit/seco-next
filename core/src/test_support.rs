#[doc(hidden)]
// 本地模拟网关内网应答器（供集成测试与 mock_gw 示例共用）
use std::collections::HashMap;
use tokio::sync::{mpsc, oneshot};
use crate::packet::{checksum, tcp_checksum};

pub const TEST_UID: u32 = 0x1234_5678;
pub const TEST_TOKEN: [u8; 32] = [0x5Au8; 32];
pub const TEST_VIP: [u8; 4] = [10, 77, 0, 50];
pub const INNER_IP: [u8; 4] = [10, 77, 9, 9];
pub const GCM_KEY: [u8; 32] = [0x33u8; 32];
pub const UDP_KEY: [u8; 16] = [0x77u8; 16];

#[derive(Clone, Copy)]
pub struct MockSpec {
    pub kind: &'static str,
    pub username: &'static str,
    pub password: &'static str,
    pub mfa: bool,
    pub udp: bool,
}

pub struct SimJob {
    pub ip: Vec<u8>,
    pub reply: oneshot::Sender<Vec<Vec<u8>>>,
}

#[derive(Clone)]
pub struct SimHandle {
    pub tx: mpsc::Sender<SimJob>,
}

impl SimHandle {
    pub async fn process(&self, ip: &[u8]) -> Vec<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(SimJob { ip: ip.to_vec(), reply: tx }).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }
}

pub struct TcpPeerState {
    peer_next_seq: u32,
    my_next_seq: u32,
}

#[derive(Default)]
pub struct InnerSim {
    tcp: HashMap<u16, TcpPeerState>,
}

impl InnerSim {
    pub fn handle_ip(&mut self, pkt: &[u8]) -> Vec<Vec<u8>> {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return Vec::new();
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        let end = total.min(pkt.len());
        if ihl < 20 || end < ihl {
            return Vec::new();
        }
        let proto = pkt[9];
        let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
        let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];

        if proto == 1 {
            if end < ihl + 8 || pkt[ihl] != 8 {
                return Vec::new();
            }
            let mut out = pkt[..end].to_vec();
            out[12..16].copy_from_slice(&dst);
            out[16..20].copy_from_slice(&src);
            out[ihl] = 0;
            out[ihl + 2] = 0;
            out[ihl + 3] = 0;
            let c = checksum(&out[ihl..end]);
            out[ihl + 2..ihl + 4].copy_from_slice(&c.to_be_bytes());
            out[10..12].fill(0);
            let hc = checksum(&out[..ihl]);
            out[10..12].copy_from_slice(&hc.to_be_bytes());
            return vec![out];
        }

        if proto == 17 {
            if end < ihl + 20 {
                return Vec::new();
            }
            let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            if dport != 53 {
                return Vec::new();
            }
            let dns_req = &pkt[ihl + 8..end];
            if dns_req.len() < 12 {
                return Vec::new();
            }
            let mut i = 12usize;
            loop {
                if i >= dns_req.len() || dns_req[i] == 0 {
                    i += 1;
                    break;
                }
                i += dns_req[i] as usize + 1;
            }
            if i + 4 > dns_req.len() {
                return Vec::new();
            }
            let q_end = i + 4;
            let mut dns = Vec::with_capacity(64);
            dns.extend_from_slice(&dns_req[..2]);
            dns.extend_from_slice(&[0x81, 0x80]);
            dns.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
            dns.extend_from_slice(&dns_req[12..q_end]);
            dns.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            dns.extend_from_slice(&INNER_IP);
            return vec![build_ipv4_udp(dst, 53, src, sport, &dns)];
        }

        if proto == 6 {
            if end < ihl + 20 {
                return Vec::new();
            }
            let seg = &pkt[ihl..end];
            let sport = u16::from_be_bytes([seg[0], seg[1]]);
            let dport = u16::from_be_bytes([seg[2], seg[3]]);
            let seq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
            let flags = seg[13];
            let doff = ((seg[12] >> 4) as usize) * 4;
            if doff < 20 || doff > seg.len() {
                return Vec::new();
            }
            let payload = &seg[doff..];

            if flags & 4 != 0 {
                return Vec::new();
            }
            if flags & 2 != 0 {
                let seg_out = build_tcp_segment(dport, sport, 100_000, seq.wrapping_add(1), 0x12, true, &[]);
                self.tcp.insert(sport, TcpPeerState {
                    peer_next_seq: seq.wrapping_add(1),
                    my_next_seq: 100_001,
                });
                return vec![wrap_ipv4_tcp(dst, src, &seg_out)];
            }
            let mut replies = Vec::new();
            if let Some(st) = self.tcp.get_mut(&sport) {
                if seq != st.peer_next_seq {
                    return vec![wrap_ipv4_tcp(dst, src, &build_tcp_segment(dport, sport, st.my_next_seq, st.peer_next_seq, 0x10, false, &[]))];
                }
                if payload.is_empty() && flags & 1 == 0 {
                    return Vec::new();
                }
                if !payload.is_empty() {
                    st.peer_next_seq = st.peer_next_seq.wrapping_add(payload.len() as u32);
                    let body_bytes: &[u8] = if payload.starts_with(b"GET ") {
                        b"SECO_MOCK_VPN_OK"
                    } else {
                        payload
                    };
                    let seg_body: Vec<u8> = if payload.starts_with(b"GET ") {
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body_bytes.len()).into_bytes().into_iter().chain(body_bytes.iter().copied()).collect()
                    } else {
                        body_bytes.to_vec()
                    };
                    let echo = build_tcp_segment(dport, sport, st.my_next_seq, st.peer_next_seq, 0x18, false, &seg_body);
                    st.my_next_seq = st.my_next_seq.wrapping_add(seg_body.len() as u32);
                    replies.push(wrap_ipv4_tcp(dst, src, &echo));
                } else {
                    let ack = build_tcp_segment(dport, sport, st.my_next_seq, st.peer_next_seq, 0x10, false, &[]);
                    replies.push(wrap_ipv4_tcp(dst, src, &ack));
                }
                if flags & 1 != 0 {
                    st.peer_next_seq = st.peer_next_seq.wrapping_add(1);
                    let fin = build_tcp_segment(dport, sport, st.my_next_seq, st.peer_next_seq, 0x11, false, &[]);
                    st.my_next_seq = st.my_next_seq.wrapping_add(1);
                    replies.push(wrap_ipv4_tcp(dst, src, &fin));
                }
            }
            return replies;
        }

        Vec::new()
    }
}

pub fn build_tcp_segment(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, mss: bool, payload: &[u8]) -> Vec<u8> {
    let opt = if mss { 4 } else { 0 };
    let doff = 20 + opt;
    let mut seg = vec![0u8; doff + payload.len()];
    seg[0..2].copy_from_slice(&sport.to_be_bytes());
    seg[2..4].copy_from_slice(&dport.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = ((doff / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&32768u16.to_be_bytes());
    if mss {
        seg[20..24].copy_from_slice(&[2, 4, 0x04, 0xB0]);
    }
    seg[doff..].copy_from_slice(payload);
    seg
}

pub fn wrap_ipv4_tcp(src_ip: [u8; 4], dst_ip: [u8; 4], seg: &[u8]) -> Vec<u8> {
    let mut s = seg.to_vec();
    s[16] = 0;
    s[17] = 0;
    let cs = tcp_checksum(&src_ip, &dst_ip, &s);
    s[16..18].copy_from_slice(&cs.to_be_bytes());
    let total = 20 + s.len();
    let mut out = vec![0u8; total];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[8] = 64;
    out[9] = 6;
    out[12..16].copy_from_slice(&src_ip);
    out[16..20].copy_from_slice(&dst_ip);
    out[20..].copy_from_slice(&s);
    let hc = checksum(&out[..20]);
    out[10..12].copy_from_slice(&hc.to_be_bytes());
    out
}

pub fn build_ipv4_udp(src_ip: [u8; 4], sport: u16, dst_ip: [u8; 4], dport: u16, dns: &[u8]) -> Vec<u8> {
    let ulen = 8 + dns.len();
    let mut udp = vec![0u8; ulen];
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
    udp[8..].copy_from_slice(dns);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(ulen as u16).to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let mut ucs = checksum(&pseudo);
    if ucs == 0 {
        ucs = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&ucs.to_be_bytes());

    let total = 20 + udp.len();
    let mut out = vec![0u8; total];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[8] = 64;
    out[9] = 17;
    out[12..16].copy_from_slice(&src_ip);
    out[16..20].copy_from_slice(&dst_ip);
    out[20..].copy_from_slice(&udp);
    let hc = checksum(&out[..20]);
    out[10..12].copy_from_slice(&hc.to_be_bytes());
    out
}


pub fn escape(s: &str) -> String {
    s.replace('%', "%25").replace('&', "%26").replace('+', "%2B")
}
