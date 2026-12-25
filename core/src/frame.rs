use crate::error::{Result, SecoError};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const MAGIC_V1: u32 = 0xC192_A4D6;
pub const MAGIC_LEGACY_1: u32 = 0xFEFC_EFBE;

pub const CMD_LEGACY_DATA: u16 = 0x02;
pub const CMD_LEGACY_REQVIP: u16 = 0x03;
pub const CMD_LEGACY_DHCP: u16 = 0x05;
pub const CMD_LEGACY_ACL: u16 = 0x06;
pub const CMD_LEGACY_KEEPALIVE: u16 = 0x07;
pub const CMD_LEGACY_KICKOUT: u16 = 0x08;
pub const CMD_LEGACY_UDP_KEY: u16 = 0x0D;
pub const CMD_LEGACY_FIRST_CONNECT: u16 = 0x1D;
pub const CMD_LEGACY_UDP_PORT: u16 = 0x1A;

pub const CMD_V1_AUTH: u16 = 0x01;
pub const CMD_V1_SECOND_AUTH: u16 = 0x02;
pub const CMD_V1_REQVIP: u16 = 0x03;
pub const CMD_V1_KEEPALIVE: u16 = 0x06;
pub const CMD_V1_UDP_PROBE: u16 = 0x07;
pub const CMD_V1_TUNNEL_SWITCH: u16 = 0x09;
pub const CMD_V1_KICKOUT: u16 = 0x32;
pub const CMD_V1_DATA_CONNECT: u16 = 0x64;
pub const CMD_V1_DATA_KEEPALIVE: u16 = 0x65;
pub const CMD_V1_DATA: u16 = 0x66;

const LEN_SANITY_LIMIT: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub is_v1: bool,
    pub cmd: u16,
    pub sid: u32,
    pub payload: Vec<u8>,
}

pub fn build_v1(cmd: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= u16::MAX as usize);
    let mut b = Vec::with_capacity(8 + payload.len());
    b.extend_from_slice(&MAGIC_V1.to_be_bytes());
    b.push(1);
    b.push(cmd);
    b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    b.extend_from_slice(payload);
    b
}

pub fn build_legacy(cmd: u16, payload: &[u8], sid: u32) -> Vec<u8> {
    assert!(payload.len() <= u16::MAX as usize);
    let mut b = Vec::with_capacity(16 + payload.len());
    b.extend_from_slice(&MAGIC_LEGACY_1.to_be_bytes());
    b.extend_from_slice(&MAGIC_V1.to_be_bytes());
    b.extend_from_slice(&sid.to_be_bytes());
    b.extend_from_slice(&cmd.to_be_bytes());
    b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    b.extend_from_slice(payload);
    b
}

#[derive(Default)]
pub struct FrameBuffer {
    buf: Vec<u8>,
}

enum ParseStatus {
    Incomplete,
    BadMagic,
    Ok(Frame, usize),
}

impl FrameBuffer {
    pub fn push(&mut self, data: &[u8]) -> Result<()> {
        if self.buf.len() + data.len() > 8 * 1024 * 1024 {
            return Err(SecoError::Protocol("帧缓冲区异常膨胀".into()));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn next_frame(&mut self) -> Result<Option<Frame>> {
        loop {
            match Self::parse(&self.buf)? {
                ParseStatus::Ok(f, consumed) => {
                    self.buf.drain(..consumed);
                    return Ok(Some(f));
                }
                ParseStatus::BadMagic => {
                    self.buf.drain(..1);
                }
                ParseStatus::Incomplete => return Ok(None),
            }
        }
    }

    fn parse(b: &[u8]) -> Result<ParseStatus> {
        if b.len() < 4 {
            return Ok(ParseStatus::Incomplete);
        }
        if u32::from_be_bytes([b[0], b[1], b[2], b[3]]) == MAGIC_V1 {
            if b.len() < 8 {
                return Ok(ParseStatus::Incomplete);
            }
            let l = u16::from_be_bytes([b[6], b[7]]) as usize;
            if b.len() < 8 + l {
                return Ok(ParseStatus::Incomplete);
            }
            return Ok(ParseStatus::Ok(
                Frame {
                    is_v1: true,
                    cmd: b[5] as u16,
                    sid: 0,
                    payload: b[8..8 + l].to_vec(),
                },
                8 + l,
            ));
        }
        if b.len() < 8 {
            return Ok(ParseStatus::Incomplete);
        }
        if u32::from_be_bytes([b[0], b[1], b[2], b[3]]) != MAGIC_LEGACY_1
            || u32::from_be_bytes([b[4], b[5], b[6], b[7]]) != MAGIC_V1
        {
            return Ok(ParseStatus::BadMagic);
        }
        if b.len() < 16 {
            return Ok(ParseStatus::Incomplete);
        }
        let cmd = u16::from_be_bytes([b[12], b[13]]);
        let sid = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
        let be = u16::from_be_bytes([b[14], b[15]]) as usize;
        let le = u16::from_le_bytes([b[14], b[15]]) as usize;
        let use_le = (be > LEN_SANITY_LIMIT && le <= LEN_SANITY_LIMIT)
            || (cmd == CMD_LEGACY_ACL && be > 256 && le <= 64);
        let l = if use_le { le } else { be };
        if b.len() < 16 + l {
            return Ok(ParseStatus::Incomplete);
        }
        Ok(ParseStatus::Ok(
            Frame {
                is_v1: false,
                cmd,
                sid,
                payload: b[16..16 + l].to_vec(),
            },
            16 + l,
        ))
    }
}

pub struct FrameReader<R> {
    inner: R,
    fb: FrameBuffer,
    scratch: Vec<u8>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            fb: FrameBuffer::default(),
            scratch: vec![0u8; 65536],
        }
    }

    pub async fn next(&mut self) -> Result<Frame> {
        loop {
            if let Some(f) = self.fb.next_frame()? {
                return Ok(f);
            }
            let n = self.inner.read(&mut self.scratch).await?;
            if n == 0 {
                return Err(SecoError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "TLS 连接已关闭",
                )));
            }
            self.fb.push(&self.scratch[..n])?;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub kind: u16,
    pub value: Vec<u8>,
}

pub fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + value.len());
    b.extend_from_slice(&kind.to_be_bytes());
    b.extend_from_slice(&(value.len() as u16).to_be_bytes());
    b.extend_from_slice(value);
    b
}

pub fn parse_tlvs(mut b: &[u8]) -> Result<Vec<Tlv>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 4 {
            return Err(SecoError::Protocol("TLV 头不完整".into()));
        }
        let kind = u16::from_be_bytes([b[0], b[1]]);
        let len = u16::from_be_bytes([b[2], b[3]]) as usize;
        b = &b[4..];
        if b.len() < len {
            return Err(SecoError::Protocol(format!("TLV {kind} 长度越界")));
        }
        out.push(Tlv {
            kind,
            value: b[..len].to_vec(),
        });
        b = &b[len..];
    }
    Ok(out)
}

pub fn escape_cred(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '&' => out.push_str("%26"),
            '+' => out.push_str("%2B"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_and_concatenated_frames() {
        let mut raw = build_legacy(0x06, &[1, 2, 3], 0x0102_0304);
        raw.extend_from_slice(&build_v1(0x65, &[]));
        let mut fb = FrameBuffer::default();
        for byte in &raw[..7] {
            fb.push(&[*byte]).unwrap();
        }
        assert!(fb.next_frame().unwrap().is_none());
        fb.push(&raw[7..]).unwrap();
        let f1 = fb.next_frame().unwrap().unwrap();
        assert_eq!(f1.cmd, 0x06);
        assert_eq!(f1.sid, 0x0102_0304);
        assert_eq!(f1.payload, vec![1, 2, 3]);
        let f2 = fb.next_frame().unwrap().unwrap();
        assert!(f2.is_v1);
        assert_eq!(f2.cmd, 0x65);
        assert!(fb.next_frame().unwrap().is_none());
    }

    #[test]
    fn resync_after_garbage_and_little_endian_length() {
        let mut pkt = build_legacy(0x06, &[9, 9, 9, 9], 123);
        let le_len = 4u16.to_le_bytes();
        pkt[14] = le_len[0];
        pkt[15] = le_len[1];
        let mut fb = FrameBuffer::default();
        fb.push(&[0x00, 0xFF, 0x12]).unwrap();
        fb.push(&pkt).unwrap();
        let f = fb.next_frame().unwrap().unwrap();
        assert_eq!(f.sid, 123);
        assert_eq!(f.payload, vec![9, 9, 9, 9]);
    }

    #[test]
    fn tlv_parse_and_escape() {
        let a = tlv(1, b"u%26");
        let b = tlv(2, b"p");
        let data = [a.as_slice(), b.as_slice()].concat();
        let parsed = parse_tlvs(&data).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(escape_cred("a%b&c+d"), "a%25b%26c%2Bd");
        assert!(parse_tlvs(&[0, 1]).is_err());
    }
}
