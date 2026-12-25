use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use seco_core::config::{ClientConfig, ProtocolMode, TransportMode};
use seco_core::engine::{start_session, EngineEvent, RunningSession, WorkMode};
use seco_core::protocol::VpnProtocolKind;
use seco_core::session::MfaCallback;
use seco_core::tls::{probe_gateway, TlsProbeInfo};
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, Mutex as TokioMutex};

const KEYRING_SERVICE: &str = "com.seco-next.vpn";
pub const EXPORT_FORMAT: &str = "seconext.profiles";
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default = "default_vendor")]
    pub vendor: String,
    #[serde(default)]
    pub gateway: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub client_os: String,
    #[serde(default = "default_tls12_only")]
    pub tls1_2_only: bool,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_auto")]
    pub protocol: String,
    #[serde(default = "default_auto")]
    pub transport: String,
    #[serde(default = "default_work_mode")]
    pub work_mode: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub full_tunnel: bool,
    #[serde(default)]
    pub custom_routes: String,
    #[serde(default)]
    pub ca_file: String,
    #[serde(default)]
    pub pin_sha256: String,
}

fn default_name() -> String { "新连接".into() }
fn default_vendor() -> String { "huawei".into() }
fn default_auto() -> String { "auto".into() }
fn default_work_mode() -> String { "proxy".into() }
fn default_listen() -> String { "127.0.0.1:1080".into() }
fn default_tls12_only() -> bool { true }

impl Default for Profile {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: default_name(),
            vendor: default_vendor(),
            gateway: String::new(),
            username: String::new(),
            mac: String::new(),
            client_os: String::new(),
            tls1_2_only: true,
            domain: String::new(),
            protocol: "auto".into(),
            transport: "auto".into(),
            work_mode: "proxy".into(),
            listen: default_listen(),
            full_tunnel: false,
            custom_routes: String::new(),
            ca_file: String::new(),
            pin_sha256: String::new(),
        }
    }
}

fn new_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("p{:x}{:x}", nanos, NEXT_ID.fetch_add(1, Ordering::Relaxed))
}

impl Profile {
    pub fn vendor_kind(&self) -> VpnProtocolKind {
        match self.vendor.as_str() {
            "openconnect" => VpnProtocolKind::OpenConnect,
            "fortinet" | "fortigate" => VpnProtocolKind::Fortinet,
            _ => VpnProtocolKind::Huawei,
        }
    }

    pub fn routes_list(&self) -> Vec<String> {
        self.custom_routes
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    }

    pub fn to_client_config(&self) -> ClientConfig {
        ClientConfig {
            vpn_protocol: self.vendor_kind(),
            gateway: self.gateway.trim().to_string(),
            username: self.username.trim().to_string(),
            mac: if self.mac.trim().is_empty() { None } else { Some(self.mac.trim().to_string()) },
            client_os: if self.client_os.trim().is_empty() { None } else { Some(self.client_os.trim().to_string()) },
            domain: if self.domain.trim().is_empty() { None } else { Some(self.domain.trim().to_string()) },
            protocol_mode: match self.protocol.as_str() {
                "legacy" => ProtocolMode::Legacy,
                "v1" => ProtocolMode::V1,
                _ => ProtocolMode::Auto,
            },
            transport: match self.transport.as_str() {
                "tcp" => TransportMode::Tcp,
                "udp" => TransportMode::Udp,
                _ => TransportMode::Auto,
            },
            ca_file: if self.ca_file.trim().is_empty() { None } else { Some(self.ca_file.trim().to_string()) },
            pin_sha256: if self.pin_sha256.trim().is_empty() { None } else { Some(self.pin_sha256.trim().to_string()) },
            custom_routes: self.routes_list(),
            full_tunnel: self.full_tunnel,
            tls1_2_only: self.tls1_2_only,
            ..Default::default()
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ExportProfile {
    name: String,
    #[serde(default = "default_vendor")]
    vendor: String,
    gateway: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    client_os: String,
    #[serde(default = "default_tls12_only")]
    tls1_2_only: bool,
    #[serde(default = "default_auto")]
    protocol: String,
    #[serde(default = "default_auto")]
    transport: String,
    #[serde(default = "default_work_mode")]
    work_mode: String,
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default)]
    full_tunnel: bool,
    #[serde(default)]
    custom_routes: String,
    #[serde(default)]
    ca_file: String,
    #[serde(default)]
    pin_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProfileBundle {
    format: String,
    version: u32,
    profiles: Vec<ExportProfile>,
}

pub fn export_profiles_json(profiles: &[Profile]) -> Result<String, String> {
    let items = profiles
        .iter()
        .map(|p| ExportProfile {
            name: p.name.clone(),
            vendor: p.vendor.clone(),
            gateway: p.gateway.clone(),
            domain: p.domain.clone(),
            client_os: p.client_os.clone(),
            tls1_2_only: p.tls1_2_only,
            protocol: p.protocol.clone(),
            transport: p.transport.clone(),
            work_mode: p.work_mode.clone(),
            listen: p.listen.clone(),
            full_tunnel: p.full_tunnel,
            custom_routes: p.custom_routes.clone(),
            ca_file: p.ca_file.clone(),
            pin_sha256: p.pin_sha256.clone(),
        })
        .collect();
    serde_json::to_string_pretty(&ProfileBundle {
        format: EXPORT_FORMAT.into(),
        version: 1,
        profiles: items,
    })
    .map_err(|e| e.to_string())
}

pub fn import_profiles_json(raw: &str) -> Result<Vec<Profile>, String> {
    let value: serde_json::Value = serde_json::from_str(raw).map_err(|e| format!("不是有效的 JSON 文件: {e}"))?;
    let list = match &value {
        serde_json::Value::Array(arr) => arr.clone(),
        serde_json::Value::Object(obj) => {
            if let Some(serde_json::Value::Array(arr)) = obj.get("profiles") {
                arr.clone()
            } else if obj.get("gateway").is_some() {
                vec![value.clone()]
            } else {
                return Err("JSON 中未找到 profiles 配置列表".into());
            }
        }
        _ => return Err("不支持的配置 JSON 结构".into()),
    };
    if list.is_empty() {
        return Err("导入文件中没有配置项".into());
    }
    let mut out = Vec::new();
    for item in list.into_iter().take(64) {
        if !item.is_object() {
            continue;
        }
        let mut p: Profile = serde_json::from_value(item).map_err(|e| format!("配置项格式错误: {e}"))?;
        p.id = new_id();
        p.username = String::new();
        p.mac = String::new();
        if p.name.trim().is_empty() {
            p.name = default_name();
        }
        out.push(p);
    }
    if out.is_empty() {
        return Err("未解析到有效配置项".into());
    }
    Ok(out)
}

pub fn config_dir() -> PathBuf {
    let base = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(".config").join("seco-next")
}

fn profiles_file() -> PathBuf {
    config_dir().join("profiles.json")
}

pub fn load_profiles() -> Vec<Profile> {
    match std::fs::read_to_string(profiles_file()) {
        Ok(s) => serde_json::from_str::<Vec<Profile>>(&s).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

pub fn save_profiles(profiles: &[Profile]) -> std::io::Result<()> {
    let dir = config_dir();
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join("profiles.json.tmp");
    let data = serde_json::to_string_pretty(profiles).unwrap_or_else(|_| "[]".into());
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, profiles_file())?;
    Ok(())
}

pub fn keyring_save(id: &str, password: &str) -> std::result::Result<(), String> {
    if password.is_empty() {
        return Ok(());
    }
    let entry = keyring::Entry::new(KEYRING_SERVICE, id).map_err(|e| e.to_string())?;
    entry.set_password(password).map_err(|e| e.to_string())
}

pub fn keyring_load(id: &str) -> Option<String> {
    keyring::Entry::new(KEYRING_SERVICE, id).ok()?.get_password().ok()
}

pub fn keyring_delete(id: &str) {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, id) {
        let _ = entry.delete_credential();
    }
}

pub fn find_core_binary() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("seco-core"));
            candidates.push(dir.join("../Resources/seco-core"));
        }
    }
    candidates.push(PathBuf::from("../core/target/release/seco-core"));
    candidates.push(PathBuf::from("../core/target/debug/seco-core"));

    candidates.into_iter().find(|p| p.is_file())
}

pub enum UiEvent {
    Log(String),
    State { state: String, detail: Option<String> },
    SessionStarted {
        summary: String,
        vip: String,
        endpoint_label: String,
        dns: Vec<String>,
        prefix_len: u8,
        routes_count: usize,
        full_tunnel: bool,
    },
    SessionStats { tx_bytes: u64, rx_bytes: u64, uptime_secs: u64 },
    SessionStopped { error: Option<String> },
    MfaRequired { prompt: String },
    ProbeDone(std::result::Result<TlsProbeInfo, String>),
}

struct ActiveProxy {
    id: u64,
    session: RunningSession,
}

struct VpnRunInfo {
    stop_file: PathBuf,
    mfa_base: PathBuf,
}

pub struct Bridge {
    rt: Arc<tokio::runtime::Runtime>,
    pub tx: mpsc::Sender<UiEvent>,
    pub rx: mpsc::Receiver<UiEvent>,
    proxy_session: Arc<TokioMutex<Option<ActiveProxy>>>,
    mfa_oneshot: Arc<Mutex<Option<oneshot::Sender<String>>>>,
    vpn_run: Arc<Mutex<Option<VpnRunInfo>>>,
    next_run_id: AtomicU64,
    connect_epoch: Arc<std::sync::atomic::AtomicU64>,
}

impl Default for Bridge {
    fn default() -> Self {
        Self::new()
    }
}

impl Bridge {
    pub fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (tx, rx) = mpsc::channel();
        Self {
            rt: Arc::new(rt),
            tx,
            rx,
            proxy_session: Arc::new(TokioMutex::new(None)),
            mfa_oneshot: Arc::new(Mutex::new(None)),
            vpn_run: Arc::new(Mutex::new(None)),
            next_run_id: AtomicU64::new(1),
            connect_epoch: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }

    pub fn connect_proxy(&self, profile: Profile, password: String) {
        let rt = self.rt.clone();
        let tx = self.tx.clone();
        let slot = self.proxy_session.clone();
        let mfa_slot = self.mfa_oneshot.clone();
        let epoch_ref = self.connect_epoch.clone();
        let my_epoch = epoch_ref.fetch_add(1, Ordering::Relaxed) + 1;
        let run_id = self.next_run_id.fetch_add(1, Ordering::Relaxed);

        rt.spawn(async move {
            if let Some(old) = slot.lock().await.take() {
                old.session.stop().await;
            }
            let _ = tx.send(UiEvent::State { state: "connecting".into(), detail: Some("正在与网关建立 TLS 连接…".into()) });

            let mfa_tx_ui = tx.clone();
            let mfa_cb: MfaCallback = Arc::new(move |prompt: String| {
                let mfa_tx_ui = mfa_tx_ui.clone();
                let mfa_slot = mfa_slot.clone();
                Box::pin(async move {
                    let (send_tx, recv_rx) = oneshot::channel::<String>();
                    if let Ok(mut guard) = mfa_slot.lock() {
                        *guard = Some(send_tx);
                    }
                    let _ = mfa_tx_ui.send(UiEvent::MfaRequired { prompt });
                    recv_rx.await.ok()
                })
            });

            let listen = if profile.listen.trim().is_empty() { "127.0.0.1:1080".to_string() } else { profile.listen.trim().to_string() };
            let allow = profile.routes_list();
            let routes_count = allow.len();
            let full_tunnel = profile.full_tunnel;
            let mode = WorkMode::Proxy { listen, allow_cidrs: allow };
            let cfg = profile.to_client_config();
            match start_session(cfg, password, mode, Some(mfa_cb)).await {
                Ok(session) => {
                    if epoch_ref.load(Ordering::Relaxed) != my_epoch {
                        session.stop().await;
                        let _ = tx.send(UiEvent::SessionStopped { error: None });
                        return;
                    }
                    let listen_actual = session.listen_addr.clone().unwrap_or_default();
                    let vip = session.network.vip.to_string();
                    let prefix_len = session.network.prefix_len;
                    let dns: Vec<String> = session.network.dns.iter().map(|d| d.to_string()).collect();
                    let mut ev_rx = session.subscribe();
                    {
                        let mut g = slot.lock().await;
                        *g = Some(ActiveProxy { id: run_id, session });
                    }
                    let _ = tx.send(UiEvent::Log(format!("本地代理已启动: {listen_actual}，虚拟 IP {vip}")));
                    let _ = tx.send(UiEvent::SessionStarted {
                        summary: format!("SOCKS5 / HTTP 混合代理 {listen_actual}"),
                        vip: vip.clone(),
                        endpoint_label: listen_actual,
                        dns,
                        prefix_len,
                        routes_count,
                        full_tunnel,
                    });

                    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            ev = ev_rx.recv() => {
                                match ev {
                                    Ok(EngineEvent::Log { message }) => { let _ = tx.send(UiEvent::Log(message)); }
                                    Ok(EngineEvent::State { state, detail }) => {
                                        if state != "connected" {
                                            let _ = tx.send(UiEvent::State { state, detail });
                                        }
                                    }
                                    Ok(EngineEvent::Stopped { error }) => {
                                        let _ = tx.send(UiEvent::SessionStopped { error });
                                        break;
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                        let _ = tx.send(UiEvent::SessionStopped { error: None });
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            _ = ticker.tick() => {
                                if let Ok(g) = slot.try_lock() {
                                    if let Some(entry) = g.as_ref().filter(|a| a.id == run_id) {
                                        let s = entry.session.traffic();
                                        let _ = tx.send(UiEvent::SessionStats { tx_bytes: s.tx_bytes, rx_bytes: s.rx_bytes, uptime_secs: s.uptime_secs });
                                    }
                                }
                            }
                        }
                    }
                    let mut g = slot.lock().await;
                    if g.as_ref().map(|a| a.id) == Some(run_id) {
                        *g = None;
                    }
                }
                Err(e) => {
                    let _ = tx.send(UiEvent::Log(format!("连接失败: {e}")));
                    let _ = tx.send(UiEvent::SessionStopped { error: Some(e.to_string()) });
                }
            }
        });
    }

    pub fn connect_system_vpn(&self, profile: Profile, password: String) {
        let Some(core_bin) = find_core_binary() else {
            let _ = self.tx.send(UiEvent::Log("未找到 seco-core 可执行文件，请确认已编译或内嵌到 App".into()));
            let _ = self.tx.send(UiEvent::SessionStopped { error: Some("seco-core binary missing".into()) });
            return;
        };
        let uid = self.next_run_id.fetch_add(1, Ordering::Relaxed);
        let base_tmp = std::env::temp_dir().join(format!("seco-vpn-run-{uid}-{}", std::process::id()));
        if std::fs::create_dir_all(&base_tmp).is_err() {
            let _ = self.tx.send(UiEvent::SessionStopped { error: Some("无法创建运行目录".into()) });
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&base_tmp, std::fs::Permissions::from_mode(0o700));
        }
        let pw_file = base_tmp.join("pw");
        let status_file = base_tmp.join("status.json");
        let stop_file = base_tmp.join("stop");
        let mfa_base = base_tmp.join("mfa");
        if std::fs::write(&pw_file, password.as_bytes()).is_err() {
            let _ = self.tx.send(UiEvent::SessionStopped { error: Some("写入临时凭据失败".into()) });
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&pw_file, std::fs::Permissions::from_mode(0o600));
        }

        let mut args: Vec<String> = vec![
            "vpn".into(),
            "--vpn-protocol".into(), profile.vendor_kind().cli_id().to_string(),
            "--gateway".into(), profile.gateway.trim().to_string(),
            "--user".into(), profile.username.trim().to_string(),
            "--password-stdin".into(),
            "--status-file".into(), path_s(&status_file),
            "--stop-file".into(), path_s(&stop_file),
            "--mfa-file".into(), path_s(&mfa_base),
        ];
        if !profile.domain.trim().is_empty() {
            args.push("--domain".into());
            args.push(profile.domain.trim().to_string());
        }
        if !profile.mac.trim().is_empty() {
            args.push("--mac".into());
            args.push(profile.mac.trim().to_string());
        }
        if !profile.client_os.trim().is_empty() {
            args.push("--client-os".into());
            args.push(profile.client_os.trim().to_string());
        }
        if !profile.tls1_2_only {
            args.push("--tls13".into());
        }
        args.push("--protocol".into());
        args.push(profile.protocol.clone());
        args.push("--transport".into());
        args.push(profile.transport.clone());
        if !profile.ca_file.trim().is_empty() {
            args.push("--ca".into());
            args.push(profile.ca_file.trim().to_string());
        }
        if !profile.pin_sha256.trim().is_empty() {
            args.push("--pin".into());
            args.push(profile.pin_sha256.trim().to_string());
        }
        if profile.full_tunnel {
            args.push("--full-tunnel".into());
        }
        for r in profile.routes_list() {
            args.push("--route".into());
            args.push(r);
        }

        let mut quoted = format!("'{}'", sh_escape(&core_bin.to_string_lossy()));
        for a in &args {
            quoted.push(' ');
            quoted.push('\'');
            quoted.push_str(&sh_escape(a));
            quoted.push('\'');
        }
        let script_cmd = format!(
            "(sleep 3; /bin/rm -f {}) & echo $$ > {}; exec {} < {}",
            sh_sq(&pw_file),
            sh_sq(&base_tmp.join("pid")),
            quoted,
            sh_sq(&pw_file)
        );
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(&script_cmd)
        );

        if let Some(prev) = self.vpn_run.lock().ok().and_then(|mut g| g.take()) {
            let _ = std::fs::write(&prev.stop_file, b"1");
        }

        let child = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&base_tmp);
                let _ = self.tx.send(UiEvent::SessionStopped { error: Some(format!("启动系统授权失败: {e}")) });
                return;
            }
        };

        {
            if let Ok(mut g) = self.vpn_run.lock() {
                *g = Some(VpnRunInfo { stop_file: stop_file.clone(), mfa_base: mfa_base.clone() });
            }
        }

        let _ = self.tx.send(UiEvent::State { state: "connecting".into(), detail: Some("等待系统管理员授权以创建 utun…".into()) });
        let _ = self.tx.send(UiEvent::Log("正在请求 macOS 管理员授权…".into()));

        let tx = self.tx.clone();
        let vpn_slot = self.vpn_run.clone();
        std::thread::spawn(move || {
            let mut last_status_content = String::new();
            let mut announced_ready = false;
            let mut last_mfa_prompt = String::new();
            loop {
                if let Ok(content) = std::fs::read_to_string(&status_file) {
                    if !content.trim().is_empty() && content != last_status_content {
                        last_status_content = content.clone();
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(content.trim()) {
                            match v.get("event").and_then(|e| e.as_str()) {
                                Some("ready") => {
                                    if !announced_ready {
                                        announced_ready = true;
                                        let ifname = v.get("ifname").and_then(|s| s.as_str()).unwrap_or("utun").to_string();
                                        let vip = v.get("vip").and_then(|s| s.as_str()).unwrap_or("-").to_string();
                                        let routes_count = v.get("routes").and_then(|r| r.as_array()).map(|a| a.len()).unwrap_or(0);
                                        let full_tunnel = v.get("full_tunnel").and_then(|b| b.as_bool()).unwrap_or(false);
                                        let _ = tx.send(UiEvent::Log(format!("全局 VPN 已就绪: 接口 {ifname}，虚拟 IP {vip}")));
                                        let _ = tx.send(UiEvent::SessionStarted {
                                            summary: format!("全局 VPN · {ifname}"),
                                            vip,
                                            endpoint_label: ifname,
                                            dns: Vec::new(),
                                            prefix_len: 32,
                                            routes_count,
                                            full_tunnel,
                                        });
                                    }
                                    let num = |k: &str| v.get(k).and_then(|n| n.as_u64()).unwrap_or(0);
                                    let _ = tx.send(UiEvent::SessionStats {
                                        tx_bytes: num("tx_bytes"),
                                        rx_bytes: num("rx_bytes"),
                                        uptime_secs: num("uptime_secs"),
                                    });
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if let Ok(prompt) = std::fs::read_to_string(format!("{}.prompt", mfa_base.to_string_lossy())) {
                    let p = prompt.trim().to_string();
                    if !p.is_empty() && p != last_mfa_prompt {
                        last_mfa_prompt = p.clone();
                        let _ = tx.send(UiEvent::MfaRequired { prompt: p });
                    }
                }

                match child.try_wait() {
                    Ok(Some(status)) => {
                        let stderr_text = read_stderr_tail(&mut child);
                        let _ = std::fs::remove_dir_all(&base_tmp);
                        if let Ok(mut g) = vpn_slot.lock() {
                            *g = None;
                        }
                        if status.success() {
                            let _ = tx.send(UiEvent::SessionStopped { error: None });
                        } else {
                            let msg = if stderr_text.trim().is_empty() {
                                format!("管理员授权被取消或引擎异常退出 ({status})")
                            } else {
                                format!("{stderr_text}")
                            };
                            let _ = tx.send(UiEvent::Log(format!("全局 VPN 退出: {msg}")));
                            let _ = tx.send(UiEvent::SessionStopped { error: Some(msg) });
                        }
                        break;
                    }
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(300)),
                    Err(_) => {
                        let _ = std::fs::remove_dir_all(&base_tmp);
                        if let Ok(mut g) = vpn_slot.lock() { *g = None; }
                        let _ = tx.send(UiEvent::SessionStopped { error: Some("监督进程状态读取失败".into()) });
                        break;
                    }
                }
            }
        });
    }

    pub fn submit_mfa(&self, code: String) {
        if code.trim().is_empty() {
            return;
        }
        if let Ok(mut g) = self.mfa_oneshot.lock() {
            if let Some(tx) = g.take() {
                let _ = tx.send(code.trim().to_string());
                return;
            }
        }
        if let Ok(g) = self.vpn_run.lock() {
            if let Some(run) = g.as_ref() {
                let base = run.mfa_base.to_string_lossy();
                let tmp = format!("{base}.code.tmp");
                let dst = format!("{base}.code");
                if std::fs::write(&tmp, code.trim().as_bytes()).is_ok() {
                    let _ = std::fs::rename(&tmp, &dst);
                    let _ = std::fs::remove_file(format!("{base}.prompt"));
                }
            }
        }
    }

    pub fn disconnect(&self) {
        self.connect_epoch.fetch_add(1, Ordering::Relaxed);
        let slot = self.proxy_session.clone();
        let tx = self.tx.clone();
        let rt = self.rt.clone();
        rt.spawn(async move {
            if let Some(entry) = slot.lock().await.take() {
                let _ = tx.send(UiEvent::Log("正在断开连接…".into()));
                entry.session.stop().await;
            }
        });

        if let Ok(g) = self.vpn_run.lock() {
            if let Some(run) = g.as_ref() {
                let _ = std::fs::write(&run.stop_file, b"1");
                let _ = self.tx.send(UiEvent::Log("已发送断开指令，正在还原路由与 DNS…".into()));
            }
        }
    }

    pub fn probe(&self, gateway: String) {
        if gateway.trim().is_empty() {
            let _ = self.tx.send(UiEvent::Log("请先填写远程网关地址再探测".into()));
            return;
        }
        let rt = self.rt.clone();
        let tx = self.tx.clone();
        rt.spawn(async move {
            let r = probe_gateway(gateway.trim()).await;
            let _ = tx.send(UiEvent::ProbeDone(r.map_err(|e| e.to_string())));
        });
    }
}

fn path_s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn sh_escape(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn sh_sq(s: &Path) -> String {
    format!("'{}'", sh_escape(&s.to_string_lossy()))
}

fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn read_stderr_tail(child: &mut std::process::Child) -> String {
    use std::io::Read;
    let mut s = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut s);
    }
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail: Vec<&str> = lines.into_iter().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    tail.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_and_import_strip_credentials() {
        let mut a = Profile {
            name: "公司网关".into(),
            gateway: "vpn.example.com:10443".into(),
            username: "secret_account".into(),
            mac: "0011-2233-4455".into(),
            client_os: "Mac64".into(),
            pin_sha256: "ab".repeat(32),
            custom_routes: "10.0.0.0/8".into(),
            ..Default::default()
        };
        a.id = "original-id".into();
        let b = Profile { name: "第二线路".into(), gateway: "203.0.113.9:443".into(), ..Default::default() };
        let json = export_profiles_json(&[a.clone(), b]).unwrap();

        assert!(!json.contains("secret_account"), "export must not contain username");
        assert!(!json.contains("username"), "export schema must not contain username field");
        assert!(!json.contains("\"mac\""), "export schema must not contain MAC field");
        assert!(!json.contains("password"), "export schema must not contain password field");
        assert!(!json.contains("original-id"), "export must not leak internal keychain IDs");
        assert!(json.contains("vpn.example.com:10443"));
        assert!(!json.contains("0011-2233-4455"), "custom MAC value must not be exported");
        assert!(json.contains("Mac64"));

        let injected = json.replace("\"name\": \"公司网关\"", "\"name\": \"公司网关\", \"username\": \"evil_user\", \"password\": \"evil_pw\", \"mac\": \"DEAD-BEEF-0001\"");
        let imported = import_profiles_json(&injected).unwrap();
        assert_eq!(imported.len(), 2);
        assert_eq!(imported[0].name, "公司网关");
        assert_eq!(imported[0].pin_sha256, "ab".repeat(32));
        assert_eq!(imported[0].custom_routes, "10.0.0.0/8");
        assert!(imported.iter().all(|p| p.username.is_empty() && p.mac.is_empty()));
        assert!(imported.iter().all(|p| p.id != "original-id"));

        let bare_array = serde_json::to_string(&imported).unwrap();
        let reimported = import_profiles_json(&bare_array).unwrap();
        assert_eq!(reimported.len(), 2);
        assert!(import_profiles_json("{\"foo\":1}").is_err());
        assert!(import_profiles_json("not json").is_err());
    }
}
