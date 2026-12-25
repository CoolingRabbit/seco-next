const GATEWAY_MIN_LEN: usize = 40;
const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !sum as u16
}

pub fn tcp_checksum(src: &[u8], dst: &[u8], seg: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + seg.len() + 1);
    pseudo.extend_from_slice(&src[..4]);
    pseudo.extend_from_slice(&dst[..4]);
    pseudo.push(0);
    pseudo.push(PROTO_TCP);
    pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(seg);
    checksum(&pseudo)
}

pub fn is_valid_ipv4(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && (pkt[0] >> 4) == 4
}

/// 兼容上游网关丢弃 <=40 字节小包的限制：对无选项短 TCP 包补 4 个 NOP TCP 选项，
/// 其他短包用 IP NOP 选项补齐，不改变传输层数据载荷。
pub fn pad_for_gateway(pkt: &[u8]) -> Vec<u8> {
    if pkt.len() > GATEWAY_MIN_LEN || !is_valid_ipv4(pkt) {
        return pkt.to_vec();
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl || pkt.len() < ihl {
        return pkt.to_vec();
    }
    if pkt[9] == PROTO_TCP {
        if let Some(out) = pad_tcp(pkt, ihl) {
            return out;
        }
    }
    pad_ip_options(pkt, ihl)
}

fn pad_tcp(pkt: &[u8], ihl: usize) -> Option<Vec<u8>> {
    if ihl != 20 || pkt.len() > GATEWAY_MIN_LEN {
        return None;
    }
    let tcp = &pkt[ihl..];
    if tcp.len() < 20 {
        return None;
    }
    let doff = ((tcp[12] >> 4) as usize) * 4;
    if doff != 20 || tcp.len() != doff {
        return None;
    }
    if tcp[13] & 0x10 == 0 {
        return None;
    }
    let mut out = pkt.to_vec();
    out.resize(pkt.len() + 4, 1); // 4 x NOP
    let len_u16 = out.len() as u16;
    out[2..4].copy_from_slice(&len_u16.to_be_bytes());
    out[ihl + 12] = 6 << 4; // TCP data offset = 24 bytes
    out[ihl + 16..ihl + 18].fill(0);
    let csum = tcp_checksum(&out[12..16], &out[16..20], &out[ihl..]);
    out[ihl + 16..ihl + 18].copy_from_slice(&csum.to_be_bytes());
    out[10..12].fill(0);
    let hcsum = checksum(&out[..ihl]);
    out[10..12].copy_from_slice(&hcsum.to_be_bytes());
    Some(out)
}

fn pad_ip_options(pkt: &[u8], ihl: usize) -> Vec<u8> {
    if ihl != 20 || pkt.len() > GATEWAY_MIN_LEN {
        return pkt.to_vec();
    }
    let mut add = GATEWAY_MIN_LEN + 1 - pkt.len();
    if add < 4 {
        add = 4;
    }
    add = (add + 3) & !3;
    if add > 40 {
        return pkt.to_vec();
    }
    let mut out = Vec::with_capacity(pkt.len() + add);
    out.extend_from_slice(&pkt[..20]);
    out.resize(20 + add, 1);
    out.extend_from_slice(&pkt[20..]);
    out[0] = 0x40 | ((20 + add) / 4) as u8;
    let len_u16 = out.len() as u16;
    out[2..4].copy_from_slice(&len_u16.to_be_bytes());
    out[10..12].fill(0);
    let hcsum = checksum(&out[..20 + add]);
    out[10..12].copy_from_slice(&hcsum.to_be_bytes());
    out
}

/// 去除 Legacy 下行数据帧中通道层预留的 2 字节前缀（如果存在）。
pub fn strip_vnic_prefix(p: &[u8]) -> &[u8] {
    if p.len() >= 20 && p[0] >> 4 == 4 {
        return p;
    }
    if p.len() >= 22 && p[2] >> 4 == 4 {
        return &p[2..];
    }
    p
}

pub fn is_interesting_proto(pkt: &[u8]) -> bool {
    is_valid_ipv4(pkt) && matches!(pkt[9], PROTO_TCP | PROTO_UDP | PROTO_ICMP)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tcp_ack(payload: &[u8]) -> Vec<u8> {
        let len = 40 + payload.len();
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[8] = 128;
        p[9] = PROTO_TCP;
        p[12..16].copy_from_slice(&[10, 0, 0, 2]);
        p[16..20].copy_from_slice(&[172, 16, 0, 10]);
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 5 << 4;
        p[33] = 0x10;
        p[20 + 20..].copy_from_slice(payload);
        let hc = checksum(&p[..20]);
        p[10..12].copy_from_slice(&hc.to_be_bytes());
        p[36..38].fill(0);
        let tc = tcp_checksum(&p[12..16], &p[16..20], &p[20..]);
        p[36..38].copy_from_slice(&tc.to_be_bytes());
        p
    }

    #[test]
    fn pure_ack_padded_with_tcp_nops() {
        let pkt = make_tcp_ack(&[]);
        assert_eq!(pkt.len(), 40);
        let out = pad_for_gateway(&pkt);
        assert_eq!(out.len(), 44);
        assert_eq!(out[32] >> 4, 6);
        assert_eq!(checksum(&out[..20]), 0);
        assert_eq!(tcp_checksum(&out[12..16], &out[16..20], &out[20..]), 0);
    }

    #[test]
    fn short_udp_padded_with_ip_options_without_touching_payload() {
        let mut pkt = vec![0u8; 33];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&33u16.to_be_bytes());
        pkt[9] = PROTO_UDP;
        pkt[28..33].copy_from_slice(&[1, 2, 3, 4, 5]);
        let out = pad_for_gateway(&pkt);
        assert!(out.len() > 40);
        assert_eq!(checksum(&out[..((out[0] & 0x0F) as usize) * 4]), 0);
        let ihl = ((out[0] & 0x0F) as usize) * 4;
        assert_eq!(&out[ihl + 8..], &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn strip_two_byte_vnic_prefix() {
        let mut inner = vec![0u8; 24];
        inner[0] = 0x45;
        assert_eq!(strip_vnic_prefix(&inner), &inner[..]);
        let mut with_prefix = vec![0u8, 0u8];
        with_prefix.extend_from_slice(&inner);
        assert_eq!(strip_vnic_prefix(&with_prefix), &inner[..]);
        assert!(!is_interesting_proto(&[0u8; 4]));
    }
}
