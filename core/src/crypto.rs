use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::{Result, SecoError};
use crate::frame::{build_v1, CMD_V1_DATA, MAGIC_V1};

pub const LEGACY_UDP_MAGIC: [u8; 8] = [0xFE, 0xFC, 0xEF, 0xBE, 0xC1, 0x92, 0xA4, 0xD6];
pub const LEGACY_UDP_HEADER_LEN: usize = 28;
pub const LEGACY_UDP_BODY_OFFSET: usize = 48;
pub const V1_GCM_HEADER_LEN: usize = 52;

pub fn sha256_hex(data: &[u8]) -> String {
    let h = Sha256::digest(data);
    h.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn encrypt_cbc_zero(key: &[u8], iv: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 16 || iv.len() != 16 {
        return Err(SecoError::Protocol("CBC 密钥或 IV 长度错误".into()));
    }
    let block = Aes128::new_from_slice(key).unwrap();
    let pad = (16 - (plain.len() % 16)) % 16;
    let mut out = vec![0u8; plain.len() + pad];
    out[..plain.len()].copy_from_slice(plain);
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in out.chunks_exact_mut(16) {
        for i in 0..16 {
            chunk[i] ^= prev[i];
        }
        let b = aes::Block::from_mut_slice(chunk);
        block.encrypt_block(b);
        prev.copy_from_slice(chunk);
    }
    Ok(out)
}

pub fn decrypt_cbc(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 16 || iv.len() != 16 || ct.is_empty() || ct.len() % 16 != 0 {
        return Err(SecoError::Protocol("CBC 密文长度不合法".into()));
    }
    let block = Aes128::new_from_slice(key).unwrap();
    let mut out = ct.to_vec();
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in out.chunks_exact_mut(16) {
        let cur = [chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7], chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15]];
        let b = aes::Block::from_mut_slice(chunk);
        block.decrypt_block(b);
        for i in 0..16 {
            chunk[i] ^= prev[i];
        }
        prev = cur;
    }
    Ok(out)
}

pub fn encode_legacy_udp(uid: u32, key: &[u8; 16], pkt: &[u8]) -> Result<Vec<u8>> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return Err(SecoError::Protocol("UDP 封装输入不是有效 IPv4 包".into()));
    }
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&uid.to_be_bytes());
    rand::rngs::OsRng.fill_bytes(&mut iv[4..]);
    let body = encrypt_cbc_zero(key, &iv, &pkt[20..])?;
    let mut out = Vec::with_capacity(LEGACY_UDP_BODY_OFFSET + body.len());
    out.extend_from_slice(&LEGACY_UDP_MAGIC);
    out.extend_from_slice(&[0x02, 0x1C, 0x00, 0x10]);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&pkt[..20]);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_legacy_udp(key: &[u8; 16], buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < LEGACY_UDP_BODY_OFFSET || buf[..8] != LEGACY_UDP_MAGIC {
        return None;
    }
    let ip_head = &buf[LEGACY_UDP_HEADER_LEN..LEGACY_UDP_BODY_OFFSET];
    if (ip_head[0] >> 4) != 4 {
        return None;
    }
    let total = u16::from_be_bytes([ip_head[2], ip_head[3]]) as usize;
    if total < 20 || LEGACY_UDP_BODY_OFFSET + (total - 20) > buf.len() {
        return None;
    }
    let plain = decrypt_cbc(key, &buf[12..28], &buf[LEGACY_UDP_BODY_OFFSET..]).ok()?;
    if plain.len() < total - 20 {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(ip_head);
    out.extend_from_slice(&plain[..total - 20]);
    Some(out)
}

pub fn encode_v1_gcm(vip: [u8; 4], key: &[u8; 32], ip_pkt: &[u8]) -> Result<Vec<u8>> {
    encode_v1_gcm_cmd(vip, key, CMD_V1_DATA as u8, ip_pkt)
}

pub fn encode_v1_gcm_cmd(vip: [u8; 4], key: &[u8; 32], cmd: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| SecoError::Protocol("GCM 密钥错误".into()))?;
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let nonce = Nonce::from_slice(&iv[..12]);
    let inner = build_v1(cmd, payload);
    let mut in_place = inner;
    let tag = cipher
        .encrypt_in_place_detached(nonce, b"", &mut in_place)
        .map_err(|_| SecoError::Protocol("GCM 加密失败".into()))?;
    let mut out = vec![0u8; V1_GCM_HEADER_LEN];
    out[0] = 1;
    out[1] = 2;
    out[4..8].copy_from_slice(&vip);
    out[20..36].copy_from_slice(&iv);
    out[36..52].copy_from_slice(&tag);
    out.extend_from_slice(&in_place);
    Ok(out)
}

pub fn decode_v1_gcm(key: &[u8; 32], buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < V1_GCM_HEADER_LEN + 16 + 8 || buf[0] != 1 || buf[1] != 2 {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = Nonce::from_slice(&buf[20..32]);
    let mut ct = buf[V1_GCM_HEADER_LEN..].to_vec();
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(&buf[36..52]);
    let tag = aes_gcm::Tag::from_slice(&tag_bytes);
    cipher.decrypt_in_place_detached(nonce, b"", &mut ct, tag).ok()?;
    if ct.len() < 8 || u32::from_be_bytes([ct[0], ct[1], ct[2], ct[3]]) != MAGIC_V1 {
        return None;
    }
    if ct[5] as u16 != CMD_V1_DATA {
        return None;
    }
    let l = u16::from_be_bytes([ct[6], ct[7]]) as usize;
    if 8 + l > ct.len() {
        return None;
    }
    Some(ct[8..8 + l].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_udp_roundtrip_and_wrong_key() {
        let key = [7u8; 16];
        let mut ip = vec![0u8; 40];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[9] = 6;
        ip[20..40].fill(0xAB);
        let enc = encode_legacy_udp(0x11223344, &key, &ip).unwrap();
        assert_eq!(&enc[..4], &LEGACY_UDP_MAGIC[..4]);
        let dec = decode_legacy_udp(&key, &enc).unwrap();
        assert_eq!(dec, ip);
        assert_ne!(decode_legacy_udp(&[8u8; 16], &enc).unwrap(), ip);
    }

    #[test]
    fn v1_gcm_roundtrip_and_tamper_rejected() {
        let key = [3u8; 32];
        let ip = vec![0x45u8; 120];
        let enc = encode_v1_gcm([10, 1, 2, 3], &key, &ip).unwrap();
        assert_eq!(decode_v1_gcm(&key, &enc).unwrap(), ip);
        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(decode_v1_gcm(&key, &tampered).is_none());
    }
}
