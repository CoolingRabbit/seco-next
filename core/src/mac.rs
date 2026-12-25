pub fn format_mac_dashed(bytes: &[u8; 6]) -> String {
    format!(
        "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

pub fn hardware_mac_string() -> Option<String> {
    hardware_mac_bytes().as_ref().map(format_mac_dashed)
}

#[cfg(target_os = "macos")]
pub fn hardware_mac_bytes() -> Option<[u8; 6]> {
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return None;
        }
        let mut best: Option<(u32, [u8; 6])> = None;
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
                continue;
            }
            if (*ifa.ifa_addr).sa_family as i32 != libc::AF_LINK {
                continue;
            }
            if (ifa.ifa_flags & libc::IFF_LOOPBACK as u32) != 0 {
                continue;
            }
            let name = String::from_utf8_lossy(std::ffi::CStr::from_ptr(ifa.ifa_name).to_bytes()).into_owned();
            if name.starts_with("utun")
                || name.starts_with("awdl")
                || name.starts_with("llw")
                || name.starts_with("bridge")
                || name.starts_with("vmnet")
                || name.starts_with("lo")
            {
                continue;
            }
            let sdl = ifa.ifa_addr as *const libc::sockaddr_dl;
            let nlen = (*sdl).sdl_nlen as usize;
            let alen = (*sdl).sdl_alen as usize;
            if alen != 6 {
                continue;
            }
            let mut mac = [0u8; 6];
            std::ptr::copy_nonoverlapping((ifa.ifa_addr as *const u8).add(8 + nlen), mac.as_mut_ptr(), 6);
            if mac == [0u8; 6] || mac == [0xffu8; 6] {
                continue;
            }
            let prio = if name == "en0" {
                0
            } else if name == "en1" {
                1
            } else if name.starts_with("en") {
                10
            } else {
                50
            };
            if best.as_ref().map(|(p, _)| prio < *p).unwrap_or(true) {
                best = Some((prio, mac));
            }
        }
        libc::freeifaddrs(ifap);
        best.map(|(_, m)| m)
    }
}

#[cfg(not(target_os = "macos"))]
pub fn hardware_mac_bytes() -> Option<[u8; 6]> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_formatting_and_host_hardware_lookup() {
        assert_eq!(format_mac_dashed(&[0x3c, 0x22, 0xfb, 0x01, 0x02, 0xab]), "3C22-FB01-02AB");
        if let Some(hw) = hardware_mac_string() {
            assert_eq!(hw.len(), 14, "dashed MAC string should be 14 chars: {hw}");
            let parts: Vec<&str> = hw.split('-').collect();
            assert_eq!(parts.len(), 3);
            assert!(parts.iter().all(|p| p.len() == 4 && p.chars().all(|c| c.is_ascii_hexdigit())));
        }
    }
}
