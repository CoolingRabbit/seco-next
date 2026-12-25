use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::io::Write as _;

use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

use crate::config::{NetworkConfig, RouteEntry};
use crate::error::{Result, SecoError};
use crate::session::parse_cidr;

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [libc::c_char; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

const SYSPROTO_CONTROL: libc::c_int = 2;
const AF_SYS_CONTROL: u16 = 2;
const CTLIOCGINFO: libc::c_ulong = 0xC0644E03;
const UTUN_OPT_IFNAME: libc::c_int = 2;

#[allow(deprecated)]
pub fn create_utun() -> Result<(AsyncFd<OwnedFd>, String)> {
    unsafe {
        let fd: RawFd = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL);
        if fd < 0 {
            return Err(SecoError::Io(io::Error::last_os_error()));
        }
        let mut info = CtlInfo { ctl_id: 0, ctl_name: [0; 96] };
        let name = b"com.apple.net.utun_control\0";
        for (i, b) in name.iter().enumerate().take(95) {
            info.ctl_name[i] = *b as libc::c_char;
        }
        if libc::ioctl(fd, CTLIOCGINFO, &mut info) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(SecoError::Io(e));
        }
        let sa = SockaddrCtl {
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit: 0,
            sc_reserved: [0; 5],
        };
        if libc::connect(fd, &sa as *const SockaddrCtl as *const libc::sockaddr, sa.sc_len as u32) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(SecoError::Io(io::Error::new(e.kind(), format!("连接 utun 控制通道失败: {e}"))));
        }
        let mut name_buf = [0u8; 64];
        let mut name_len = name_buf.len() as u32;
        if libc::getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name_buf.as_mut_ptr() as *mut _, &mut name_len) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(SecoError::Io(e));
        }
        let end = name_buf.iter().position(|&b| b == 0).unwrap_or(name_len as usize);
        let ifname = String::from_utf8_lossy(&name_buf[..end]).into_owned();
        libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        let owned = OwnedFd::from_raw_fd(fd);
        let afd = AsyncFd::new(owned).map_err(|e| SecoError::Io(io::Error::new(e.kind(), e.to_string())))?;
        Ok((afd, ifname))
    }
}

async fn utun_read(afd: &AsyncFd<OwnedFd>) -> io::Result<Vec<u8>> {
    loop {
        let mut guard = afd.readable().await?;
        let res = guard.try_io(|inner| {
            let mut buf = vec![0u8; 65536];
            let n = unsafe { libc::read(inner.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else if n >= 4 {
                buf.truncate(n as usize);
                Ok(buf[4..].to_vec())
            } else {
                Ok(Vec::new())
            }
        });
        match res {
            Ok(r) => return r,
            Err(_) => continue,
        }
    }
}

async fn utun_write(afd: &AsyncFd<OwnedFd>, ip: &[u8]) -> io::Result<()> {
    loop {
        let mut guard = afd.writable().await?;
        let res = guard.try_io(|inner| {
            let mut buf = Vec::with_capacity(4 + ip.len());
            buf.extend_from_slice(&[0, 0, 0, 2]); // AF_INET 大端 4 字节头
            buf.extend_from_slice(ip);
            let n = unsafe { libc::write(inner.as_raw_fd(), buf.as_ptr() as *const _, buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
        match res {
            Ok(r) => return r,
            Err(_) => continue,
        }
    }
}

pub async fn run_utun_bridge(
    afd: Arc<AsyncFd<OwnedFd>>,
    mut from_tunnel: mpsc::Receiver<Vec<u8>>,
    to_tunnel: mpsc::Sender<Vec<u8>>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = stop_rx.changed() => break,
            pkt = from_tunnel.recv() => {
                match pkt {
                    Some(ip) => {
                        if crate::packet::is_valid_ipv4(&ip) {
                            let _ = utun_write(&afd, &ip).await;
                        }
                    }
                    None => break,
                }
            }
            r = utun_read(&afd) => {
                match r {
                    Ok(ip) => {
                        if crate::packet::is_valid_ipv4(&ip) {
                            if to_tunnel.send(ip).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

pub struct TunSystemGuard {
    pub ifname: String,
    added_routes: Vec<String>,
    direct_gw_route_ip: Option<Ipv4Addr>,
    original_gateway: Option<String>,
    original_dns_ips: Vec<Ipv4Addr>,
    dns_modified: bool,
    cleaned: bool,
}

fn run_cmd(prog: &str, args: &[&str]) -> std::result::Result<String, String> {
    let out = Command::new(prog)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("执行 {prog} 失败: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn route_get(host: &str) -> (Option<String>, Option<String>) {
    if let Ok(out) = run_cmd("/sbin/route", &["-n", "get", host]) {
        let mut gw = None;
        let mut iface = None;
        for line in out.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("gateway:") {
                gw = Some(v.trim().to_string());
            }
            if let Some(v) = line.strip_prefix("interface:") {
                iface = Some(v.trim().to_string());
            }
        }
        (gw, iface)
    } else {
        (None, None)
    }
}

impl TunSystemGuard {
    pub fn apply(ifname: &str, ncfg: &NetworkConfig, gateway_host_ip: Ipv4Addr, custom_routes: &[String], full_tunnel: bool, mtu: u16) -> Result<Self> {
        let (orig_gw, _) = route_get(&gateway_host_ip.to_string());
        let orig_gw = orig_gw.filter(|g| g != &ifname);

        let mut guard = Self {
            ifname: ifname.to_string(),
            added_routes: Vec::new(),
            direct_gw_route_ip: Some(gateway_host_ip),
            original_gateway: orig_gw.clone(),
            original_dns_ips: Vec::new(),
            dns_modified: false,
            cleaned: false,
        };

        if let Some(gw) = &orig_gw {
            if gw != &gateway_host_ip.to_string() {
                // 确保外部网关地址直连原默认网关，避免全隧道或分流路由造成网关环路。
                let _ = run_cmd("/sbin/route", &["-n", "add", "-host", &gateway_host_ip.to_string(), gw]);
            }
        }

        let vip = ncfg.vip.to_string();
        run_cmd("/sbin/ifconfig", &[ifname, "inet", &vip, &vip, "netmask", "255.255.255.255", "mtu", &mtu.to_string(), "up"])
            .map_err(|e| SecoError::Io(io::Error::new(io::ErrorKind::Other, format!("ifconfig 配置 utun 失败: {e}"))))?;

        let mut routes: Vec<RouteEntry> = Vec::new();
        if full_tunnel {
            routes.push(RouteEntry { addr: Ipv4Addr::new(0, 0, 0, 0), prefix_len: 1 });
            routes.push(RouteEntry { addr: Ipv4Addr::new(128, 0, 0, 0), prefix_len: 1 });
        } else if !custom_routes.is_empty() {
            for c in custom_routes {
                if let Ok(r) = parse_cidr(c) {
                    routes.push(r);
                }
            }
        } else {
            routes.extend(ncfg.routes.iter().copied());
        }

        for r in &routes {
            if r.prefix_len == 0 {
                continue;
            }
            // 跳过与网关直连冲突的单机路由（防止把网关本身也吸进隧道）
            if r.prefix_len == 32 && r.addr == gateway_host_ip {
                continue;
            }
            let cidr = r.cidr();
            match run_cmd("/sbin/route", &["-n", "add", "-net", &cidr, "-interface", ifname]) {
                Ok(_) => guard.added_routes.push(cidr),
                Err(e) => {
                    // 若已存在则尝试覆盖替换一次
                    let _ = run_cmd("/sbin/route", &["-n", "change", "-net", &cidr, "-interface", ifname]);
                    eprintln!("[seco-core] route add {cidr} 警告: {e}");
                }
            }
        }

        if !ncfg.dns.is_empty() {
            if let Ok(show) = run_cmd("/usr/sbin/scutil", &["show State:/Network/Global/DNS"]) {
                // 解析形如 "0 : 10.0.0.1" 的历史 DNS 地址行
                for line in show.lines() {
                    let line = line.trim();
                    if let Some((_, rest)) = line.split_once(':') {
                        if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                            guard.original_dns_ips.push(ip);
                        }
                    }
                }
            }
            let mut script = String::from("d.init\nd.add ServerAddresses *");
            for d in &ncfg.dns {
                script.push(' ');
                script.push_str(&d.to_string());
            }
            script.push_str("\nset State:/Network/Global/DNS\nquit\n");
            if let Ok(mut child) = Command::new("/usr/sbin/scutil")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(script.as_bytes());
                }
                let _ = child.wait();
                guard.dns_modified = true;
            }
        }

        Ok(guard)
    }

    pub fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        for cidr in self.added_routes.drain(..).rev() {
            let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", &cidr, "-interface", &self.ifname]);
        }
        if let Some(gw_ip) = self.direct_gw_route_ip.take() {
            if let Some(orig_gw) = &self.original_gateway {
                let _ = run_cmd("/sbin/route", &["-n", "delete", "-host", &gw_ip.to_string(), orig_gw]);
            }
        }
        let _ = run_cmd("/sbin/ifconfig", &[&self.ifname, "inet", "down"]);

        if self.dns_modified {
            let mut script = String::from("remove State:/Network/Global/DNS\n");
            if !self.original_dns_ips.is_empty() {
                script.push_str("d.init\nd.add ServerAddresses *");
                for d in &self.original_dns_ips {
                    script.push(' ');
                    script.push_str(&d.to_string());
                }
                script.push_str("\nset State:/Network/Global/DNS\n");
            }
            script.push_str("quit\n");
            if let Ok(mut child) = Command::new("/usr/sbin/scutil")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(script.as_bytes());
                }
                let _ = child.wait();
            }
            self.dns_modified = false;
        }
    }
}

impl Drop for TunSystemGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}
