mod bridge;
mod text_input;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use bridge::{Bridge, Profile, UiEvent};
use gpui::{
    actions, canvas, div, linear, linear_color_stop, linear_gradient, point,
    prelude::*, px, rgba, size, svg, Animation, AnimationExt, App, AppContext, Bounds,
    ClickEvent, ClipboardItem, Context, Div, Entity, Focusable, FontWeight, KeyBinding, LineCap,
    LineJoin, Path, PathBuilder, PathPromptOptions, PathStyle, Pixels, ScrollHandle,
    StrokeOptions, TitlebarOptions, Window, WindowAppearance, WindowBackgroundAppearance,
    WindowBounds, WindowOptions,
};
use gpui_platform::application;
use seco_core::protocol::VpnProtocolKind;
use text_input::TextInput;

actions!(seco_gui, [SubmitAction, QuitApp]);

const ICON_PORTAL: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.1" stroke-linecap="round"><path d="M5 20V11a7 7 0 0 1 14 0v9"/><rect x="10.2" y="11" width="3.6" height="9" rx="1.8" fill="white" stroke="none"/></svg>"#;
const ICON_SLIDERS: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round"><line x1="4" y1="7" x2="20" y2="7"/><circle cx="9" cy="7" r="2.4" fill="white"/><line x1="4" y1="17" x2="20" y2="17"/><circle cx="15" cy="17" r="2.4" fill="white"/></svg>"#;
const ICON_LOGS: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="13" y2="17"/></svg>"#;
const ICON_CHEVRON_DOWN: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>"#;
const ICON_CHEVRON_LEFT: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"/></svg>"#;
const ICON_DOWNLOAD: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0l-4.5-4.5M12 15l4.5-4.5"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>"#;
const ICON_UPLOAD: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>"#;
const ICON_COPY: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>"#;
const ICON_PLUS: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>"#;
const ICON_ARROW_DOWN: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="4" x2="12" y2="20"/><polyline points="6 14 12 20 18 14"/></svg>"#;
const ICON_ARROW_UP: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="20" x2="12" y2="4"/><polyline points="6 10 12 4 18 10"/></svg>"#;
const ICON_TRASH: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>"#;
const ICON_SHIELD_CHECK: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l8 3.5v5.5c0 5.2-3.4 9.5-8 11-4.6-1.5-8-5.8-8-11V5.5z"/><polyline points="8.5 12 11 14.5 15.5 10"/></svg>"#;

const C_TEXT: u32 = 0xf1f5f9ff;
const C_MUTED: u32 = 0x94a3b8ff;
const C_DIM: u32 = 0x64748bff;
const C_CYAN: u32 = 0x38bdf8ff;
const C_MINT: u32 = 0x2dd4bfff;
const C_EMERALD: u32 = 0x34d399ff;
const C_AMBER: u32 = 0xfbbf24ff;
const C_ROSE: u32 = 0xfb7185ff;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PageView {
    Home,
    Settings,
    Logs,
}

fn boot_clock() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}

fn icon(data: &[u8], size_px: f32, color: u32) -> gpui::Svg {
    svg().data(data).size(px(size_px)).text_color(rgba(color))
}

fn glass_card() -> Div {
    div()
        .bg(rgba(0xffffff10))
        .border_1()
        .border_color(rgba(0xffffff1d))
        .rounded_2xl()
}

fn fmt_rate(bytes_per_sec: f32) -> String {
    let v = bytes_per_sec.max(0.0) as f64;
    if v < 1024.0 {
        format!("{v:.0} B/s")
    } else if v < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", v / 1024.0)
    } else {
        format!("{:.2} MB/s", v / (1024.0 * 1024.0))
    }
}

fn fmt_bytes(bytes: u64) -> String {
    let v = bytes as f64;
    if v < 1024.0 {
        format!("{bytes} B")
    } else if v < 1024.0 * 1024.0 {
        format!("{:.1} KB", v / 1024.0)
    } else if v < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} MB", v / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", v / (1024.0 * 1024.0 * 1024.0))
    }
}

fn fmt_uptime(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
}

fn circle_path(origin: gpui::Point<Pixels>, cx: f32, cy: f32, r: f32) -> Option<Path> {
    let k = 0.5522848_f32;
    let px_at = |x: f32, y: f32| point(origin.x + px(x), origin.y + px(y));
    let mut b = PathBuilder::fill();
    b.move_to(px_at(cx + r, cy));
    b.cubic_bezier_to(px_at(cx, cy + r), px_at(cx + r, cy + k * r), px_at(cx + k * r, cy + r));
    b.cubic_bezier_to(px_at(cx - r, cy), px_at(cx - k * r, cy + r), px_at(cx - r, cy + k * r));
    b.cubic_bezier_to(px_at(cx, cy - r), px_at(cx - r, cy - k * r), px_at(cx - k * r, cy - r));
    b.cubic_bezier_to(px_at(cx + r, cy), px_at(cx + k * r, cy - r), px_at(cx + r, cy - k * r));
    b.close();
    b.build().ok()
}

fn arc_stroke_path(
    origin: gpui::Point<Pixels>,
    cx: f32,
    cy: f32,
    r: f32,
    start_rad: f32,
    sweep_rad: f32,
    width: f32,
) -> Option<Path> {
    let steps = ((sweep_rad.abs() / (std::f32::consts::PI * 2.0)) * 120.0).ceil().max(2.0) as usize;
    let mut b = PathBuilder::stroke(px(width)).with_style(PathStyle::Stroke(StrokeOptions {
        line_width: width,
        line_cap: LineCap::Round,
        line_join: LineJoin::Round,
        miter_limit: 4.0,
    }));
    for i in 0..=steps {
        let a = start_rad + sweep_rad * (i as f32 / steps as f32);
        let p = point(origin.x + px(cx + r * a.cos()), origin.y + px(cy + r * a.sin()));
        if i == 0 {
            b.move_to(p);
        } else {
            b.line_to(p);
        }
    }
    b.build().ok()
}

struct AppView {
    bridge: Bridge,
    profiles: Vec<Profile>,
    selected_id: String,
    f_name: Entity<TextInput>,
    f_gateway: Entity<TextInput>,
    f_user: Entity<TextInput>,
    f_password: Entity<TextInput>,
    f_mac: Entity<TextInput>,
    f_client_os: Entity<TextInput>,
    f_domain: Entity<TextInput>,
    f_listen: Entity<TextInput>,
    f_routes: Entity<TextInput>,
    f_ca: Entity<TextInput>,
    f_pin: Entity<TextInput>,
    f_mfa: Entity<TextInput>,
    vendor_sel: String,
    protocol_sel: String,
    transport_sel: String,
    work_mode_sel: String,
    full_tunnel_flag: bool,
    tls12_only_flag: bool,

    view: PageView,
    view_gen: u64,
    dropdown_open: bool,

    connected: bool,
    connecting: bool,
    status_state: String,
    status_detail: Option<String>,
    summary_info: String,
    connected_profile_id: Option<String>,
    session_vip: String,
    endpoint_label: String,
    dns_list: Vec<String>,
    prefix_len: u8,
    routes_count: usize,
    full_tunnel_active: bool,

    rx_hist: VecDeque<f32>,
    tx_hist: VecDeque<f32>,
    rx_rate: f32,
    tx_rate: f32,
    last_bytes: Option<(u64, u64, Instant)>,
    tx_total: u64,
    rx_total: u64,
    uptime_secs: u64,
    last_clock_tick: Instant,

    mfa_prompt: Option<String>,
    focus_mfa_next: bool,
    probe_busy: bool,
    probe_info: Option<seco_core::tls::TlsProbeInfo>,
    probe_error: Option<String>,
    toast: Option<String>,
    toast_error: bool,
    toast_at: Option<Instant>,
    logs: Vec<String>,
    log_scroll: ScrollHandle,
    logs_dirty: bool,
}

impl AppView {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        window.set_background_appearance(WindowBackgroundAppearance::Blurred);
        cx.set_window_appearance(Some(WindowAppearance::Dark));

        let mut profiles = bridge::load_profiles();
        if profiles.is_empty() {
            profiles.push(Profile { name: "默认连接".into(), ..Default::default() });
            let _ = bridge::save_profiles(&profiles);
        }
        let p0 = profiles[0].clone();
        let selected_id = p0.id.clone();

        let mut mk = |label: &str, masked: bool, val: &str, cx: &mut Context<Self>| {
            let e = cx.new(|cx| TextInput::new(label, masked, cx));
            e.update(cx, |input, cx| input.set_text(val, window, cx));
            e
        };

        let mut view = Self {
            bridge: Bridge::new(),
            f_name: mk("如：公司内网", false, &p0.name, cx),
            f_gateway: mk("vpn.example.com:10443", false, &p0.gateway, cx),
            f_user: mk("VPN 用户名（仅保存在本机）", false, &p0.username, cx),
            f_password: mk("密码（保存在系统钥匙串）", true, &keyring_or_empty(&p0.id), cx),
            f_mac: mk("留空自动读取本机真实网卡 MAC", false, &p0.mac, cx),
            f_client_os: mk("默认 Mac64（也可填 Windows64）", false, &p0.client_os, cx),
            f_domain: mk("留空默认使用网关主机名", false, &p0.domain, cx),
            f_listen: mk("127.0.0.1:1080", false, &p0.listen, cx),
            f_routes: mk("如 10.20.0.0/16, 192.168.1.0/24", false, &p0.custom_routes, cx),
            f_ca: mk("可选：企业私有 CA 的 PEM 证书路径", false, &p0.ca_file, cx),
            f_pin: mk("可选：网关证书 SHA-256 指纹（64 位 hex）", false, &p0.pin_sha256, cx),
            f_mfa: mk("输入验证码", false, "", cx),
            vendor_sel: p0.vendor.clone(),
            protocol_sel: p0.protocol.clone(),
            transport_sel: p0.transport.clone(),
            work_mode_sel: p0.work_mode.clone(),
            full_tunnel_flag: p0.full_tunnel,
            tls12_only_flag: p0.tls1_2_only,
            profiles,
            selected_id,
            view: PageView::Home,
            view_gen: 0,
            dropdown_open: false,
            connected: false,
            connecting: false,
            status_state: "disconnected".into(),
            status_detail: None,
            summary_info: String::new(),
            connected_profile_id: None,
            session_vip: String::new(),
            endpoint_label: String::new(),
            dns_list: Vec::new(),
            prefix_len: 0,
            routes_count: 0,
            full_tunnel_active: false,
            rx_hist: VecDeque::from(vec![0.0; 60]),
            tx_hist: VecDeque::from(vec![0.0; 60]),
            rx_rate: 0.0,
            tx_rate: 0.0,
            last_bytes: None,
            tx_total: 0,
            rx_total: 0,
            uptime_secs: 0,
            last_clock_tick: Instant::now(),
            mfa_prompt: None,
            focus_mfa_next: false,
            probe_busy: false,
            probe_info: None,
            probe_error: None,
            toast: None,
            toast_error: false,
            toast_at: None,
            logs: vec!["欢迎使用 SecoNext —— 多协议 SSL VPN 客户端".into()],
            log_scroll: ScrollHandle::new(),
            logs_dirty: false,
        };
        view.log("点击「设置」配置网关与协议；点击中央圆环连接/断开");

        cx.spawn_in(window, async move |view, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(90)).await;
                let r = view.update_in(cx, |view, window, cx| {
                    view.poll_events(window, cx);
                    if view.last_clock_tick.elapsed() >= Duration::from_secs(1) {
                        view.last_clock_tick = Instant::now();
                        if let Some(at) = view.toast_at {
                            if at.elapsed() >= Duration::from_secs(4) {
                                view.toast = None;
                                view.toast_at = None;
                            }
                        }
                        if view.connected || view.toast.is_some() {
                            cx.notify();
                        }
                    }
                });
                if r.is_err() {
                    break;
                }
            }
        })
        .detach();

        view
    }

    fn log(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.logs.push(format!("[{}] {msg}", chrono_like_time()));
        if self.logs.len() > 300 {
            self.logs.remove(0);
        }
        self.logs_dirty = true;
    }

    fn show_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some(msg.into());
        self.toast_error = is_error;
        self.toast_at = Some(Instant::now());
    }

    fn switch_view(&mut self, view: PageView, cx: &mut Context<Self>) {
        if self.view != view {
            self.view = view;
            self.view_gen = self.view_gen.wrapping_add(1);
            self.dropdown_open = false;
            if view == PageView::Logs {
                self.logs_dirty = true;
            }
            cx.notify();
        }
    }

    fn poll_events(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut any = false;
        while let Ok(ev) = self.bridge.rx.try_recv() {
            any = true;
            match ev {
                UiEvent::Log(m) => self.log(m),
                UiEvent::State { state, detail } => {
                    self.connecting = matches!(state.as_str(), "connecting" | "reconnecting");
                    if state == "error" {
                        self.connected = false;
                        self.connecting = false;
                    }
                    self.status_state = state;
                    self.status_detail = detail;
                }
                UiEvent::SessionStarted { summary, vip, endpoint_label, dns, prefix_len, routes_count, full_tunnel } => {
                    self.connected = true;
                    self.connecting = false;
                    self.status_state = "connected".into();
                    self.status_detail = None;
                    self.summary_info = summary;
                    self.mfa_prompt = None;
                    self.connected_profile_id = Some(self.selected_id.clone());
                    self.session_vip = vip;
                    self.endpoint_label = endpoint_label;
                    self.dns_list = dns;
                    self.prefix_len = prefix_len;
                    self.routes_count = routes_count;
                    self.full_tunnel_active = full_tunnel;
                    self.rx_rate = 0.0;
                    self.tx_rate = 0.0;
                    self.rx_hist = VecDeque::from(vec![0.0; 60]);
                    self.tx_hist = VecDeque::from(vec![0.0; 60]);
                    self.last_bytes = Some((0, 0, Instant::now()));
                    self.tx_total = 0;
                    self.rx_total = 0;
                    self.uptime_secs = 0;
                }
                UiEvent::SessionStats { tx_bytes, rx_bytes, uptime_secs } => {
                    if let Some((prev_tx, prev_rx, at)) = self.last_bytes {
                        let dt = at.elapsed().as_secs_f32().max(0.05);
                        let rx_r = (rx_bytes.saturating_sub(prev_rx) as f32 / dt).max(0.0);
                        let tx_r = (tx_bytes.saturating_sub(prev_tx) as f32 / dt).max(0.0);
                        self.rx_rate = rx_r;
                        self.tx_rate = tx_r;
                        self.rx_hist.push_back(rx_r);
                        self.tx_hist.push_back(tx_r);
                        while self.rx_hist.len() > 60 {
                            self.rx_hist.pop_front();
                        }
                        while self.tx_hist.len() > 60 {
                            self.tx_hist.pop_front();
                        }
                    }
                    self.last_bytes = Some((tx_bytes, rx_bytes, Instant::now()));
                    self.tx_total = tx_bytes;
                    self.rx_total = rx_bytes;
                    self.uptime_secs = uptime_secs;
                }
                UiEvent::SessionStopped { error } => {
                    self.connected = false;
                    self.connecting = false;
                    self.mfa_prompt = None;
                    self.connected_profile_id = None;
                    self.rx_rate = 0.0;
                    self.tx_rate = 0.0;
                    self.last_bytes = None;
                    self.uptime_secs = 0;
                    if let Some(e) = error {
                        self.log(format!("连接结束: {e}"));
                        self.status_state = "error".into();
                        self.status_detail = Some(e.clone());
                        self.show_toast(e, true);
                    } else {
                        self.status_state = "disconnected".into();
                        self.status_detail = None;
                        self.summary_info.clear();
                        self.session_vip.clear();
                        self.endpoint_label.clear();
                    }
                }
                UiEvent::MfaRequired { prompt } => {
                    self.log(format!("需要二次验证: {prompt}"));
                    self.mfa_prompt = Some(prompt);
                    self.f_mfa.update(cx, |i, cx| i.set_text("", window, cx));
                    self.focus_mfa_next = true;
                }
                UiEvent::ProbeDone(res) => {
                    self.probe_busy = false;
                    match res {
                        Ok(info) => {
                            self.log(format!("探测完成：{}，{}，系统 CA 信任={}", info.detected_protocol, info.tls_version, info.system_ca_trusted));
                            self.show_toast(format!("网关探测成功：识别为 {}", info.detected_protocol.to_uppercase()), false);
                            self.probe_info = Some(info);
                            self.probe_error = None;
                        }
                        Err(e) => {
                            self.log(format!("网关探测失败: {e}"));
                            self.show_toast(format!("探测失败: {e}"), true);
                            self.probe_error = Some(e);
                            self.probe_info = None;
                        }
                    }
                }
            }
        }
        if self.view == PageView::Logs && self.logs_dirty {
            self.logs_dirty = false;
            self.log_scroll.scroll_to_bottom();
        }
        if any {
            cx.notify();
        }
    }

    fn collect_form(&self, cx: &App) -> (Profile, String) {
        let base = self.profiles.iter().find(|p| p.id == self.selected_id).cloned().unwrap_or_default();
        let p = Profile {
            id: base.id.clone(),
            name: nonempty_or(self.f_name.read(cx).value(), "未命名连接"),
            vendor: self.vendor_sel.clone(),
            gateway: self.f_gateway.read(cx).value().trim().to_string(),
            username: self.f_user.read(cx).value().trim().to_string(),
            mac: self.f_mac.read(cx).value().trim().to_string(),
            client_os: self.f_client_os.read(cx).value().trim().to_string(),
            domain: self.f_domain.read(cx).value().trim().to_string(),
            protocol: self.protocol_sel.clone(),
            transport: self.transport_sel.clone(),
            work_mode: self.work_mode_sel.clone(),
            listen: nonempty_or(self.f_listen.read(cx).value(), "127.0.0.1:1080"),
            full_tunnel: self.full_tunnel_flag,
            tls1_2_only: self.tls12_only_flag,
            custom_routes: self.f_routes.read(cx).value(),
            ca_file: self.f_ca.read(cx).value().trim().to_string(),
            pin_sha256: self.f_pin.read(cx).value().trim().to_string(),
        };
        let pw = self.f_password.read(cx).value();
        (p, pw)
    }

    fn load_profile(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if (self.connected || self.connecting) && id != self.selected_id {
            self.show_toast("连接进行中，请先断开再切换配置", true);
            self.dropdown_open = false;
            cx.notify();
            return;
        }
        if let Some(p) = self.profiles.iter().find(|p| p.id == id).cloned() {
            self.selected_id = p.id.clone();
            self.f_name.update(cx, |i, cx| i.set_text(&p.name, window, cx));
            self.f_gateway.update(cx, |i, cx| i.set_text(&p.gateway, window, cx));
            self.f_user.update(cx, |i, cx| i.set_text(&p.username, window, cx));
            let pw = bridge::keyring_load(&p.id).unwrap_or_default();
            self.f_password.update(cx, |i, cx| i.set_text(&pw, window, cx));
            self.f_mac.update(cx, |i, cx| i.set_text(&p.mac, window, cx));
            self.f_client_os.update(cx, |i, cx| i.set_text(&p.client_os, window, cx));
            self.f_domain.update(cx, |i, cx| i.set_text(&p.domain, window, cx));
            self.f_listen.update(cx, |i, cx| i.set_text(&p.listen, window, cx));
            self.f_routes.update(cx, |i, cx| i.set_text(&p.custom_routes, window, cx));
            self.f_ca.update(cx, |i, cx| i.set_text(&p.ca_file, window, cx));
            self.f_pin.update(cx, |i, cx| i.set_text(&p.pin_sha256, window, cx));
            self.vendor_sel = p.vendor.clone();
            self.protocol_sel = p.protocol;
            self.transport_sel = p.transport;
            self.work_mode_sel = p.work_mode;
            self.full_tunnel_flag = p.full_tunnel;
            self.tls12_only_flag = p.tls1_2_only;
            self.probe_info = None;
            self.probe_error = None;
            self.dropdown_open = false;
            cx.notify();
        }
    }

    fn save_current(&mut self, _window: &mut Window, cx: &mut Context<Self>, show_toast: bool) {
        let (p, pw) = self.collect_form(cx);
        if let Some(slot) = self.profiles.iter_mut().find(|x| x.id == p.id) {
            *slot = p.clone();
        } else {
            self.profiles.push(p.clone());
        }
        self.selected_id = p.id.clone();
        self.full_tunnel_flag = p.full_tunnel;
        self.tls12_only_flag = p.tls1_2_only;
        match bridge::save_profiles(&self.profiles) {
            Ok(_) => {
                if !pw.is_empty() {
                    match bridge::keyring_save(&p.id, &pw) {
                        Ok(_) => if show_toast { self.show_toast("配置已保存（密码已存入系统钥匙串）", false) },
                        Err(e) => {
                            self.log(format!("写入钥匙串失败（本次仍可正常连接）: {e}"));
                            if show_toast { self.show_toast("配置已保存，但钥匙串写入失败", true); }
                        }
                    }
                } else if show_toast {
                    self.show_toast("配置已保存", false);
                }
            }
            Err(e) => self.show_toast(format!("保存失败: {e}"), true),
        }
        cx.notify();
    }

    fn on_new(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.connected || self.connecting {
            self.show_toast("请先断开当前连接再新建配置", true);
            return;
        }
        let p = Profile { name: format!("新连接 {}", self.profiles.len() + 1), ..Default::default() };
        let id = p.id.clone();
        self.profiles.push(p);
        self.selected_id = id.clone();
        self.load_profile(&id, window, cx);
        let _ = bridge::save_profiles(&self.profiles);
        self.show_toast("已新建空白配置", false);
    }

    fn on_save(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.save_current(window, cx, true);
    }

    fn on_delete(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.connected || self.connecting {
            self.show_toast("请先断开连接再删除配置", true);
            return;
        }
        if self.profiles.len() <= 1 {
            self.show_toast("至少保留一个配置，可直接清空字段后保存", true);
            return;
        }
        if let Some(idx) = self.profiles.iter().position(|p| p.id == self.selected_id) {
            let removed = self.profiles.remove(idx);
            bridge::keyring_delete(&removed.id);
            let next_idx = idx.saturating_sub(1).min(self.profiles.len() - 1);
            let next_id = self.profiles[next_idx].id.clone();
            self.load_profile(&next_id, window, cx);
            let _ = bridge::save_profiles(&self.profiles);
            self.show_toast(format!("已删除「{}」", removed.name), false);
        }
        cx.notify();
    }

    fn on_toggle_connect(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.dropdown_open = false;
        if self.connected || self.connecting {
            self.bridge.disconnect();
            self.connected = false;
            self.connecting = false;
            self.status_state = "disconnected".into();
            self.mfa_prompt = None;
            self.summary_info.clear();
            self.session_vip.clear();
            self.endpoint_label.clear();
            self.rx_rate = 0.0;
            self.tx_rate = 0.0;
            self.log("用户主动断开");
            cx.notify();
            return;
        }
        self.save_current(window, cx, false);
        let (p, mut pw) = self.collect_form(cx);
        if pw.is_empty() {
            pw = bridge::keyring_load(&p.id).unwrap_or_default();
            if !pw.is_empty() {
                self.f_password.update(cx, |i, cx| i.set_text(&pw, window, cx));
            self.f_mac.update(cx, |i, cx| i.set_text(&p.mac, window, cx));
            self.f_client_os.update(cx, |i, cx| i.set_text(&p.client_os, window, cx));
            }
        }
        if !p.vendor_kind().is_implemented() {
            self.show_toast(format!("{} 协议适配器正在规划中，当前请使用「华为 SVN」协议", p.vendor_kind().short_label()), true);
            return;
        }
        if p.gateway.trim().is_empty() {
            self.show_toast("请先在右上角「设置」中填写远程网关地址", true);
            return;
        }
        if p.username.trim().is_empty() {
            self.show_toast("请先在「设置」中填写 VPN 用户名", true);
            return;
        }
        if pw.is_empty() {
            self.show_toast("请先在「设置」中输入 VPN 密码", true);
            return;
        }
        self.connecting = true;
        self.status_state = "connecting".into();
        self.status_detail = Some("正在初始化安全隧道…".into());
        self.summary_info.clear();
        self.mfa_prompt = None;
        if p.work_mode == "vpn" {
            self.log("启动全局 utun VPN（系统将弹出管理员授权框）");
            self.bridge.connect_system_vpn(p, pw);
        } else {
            self.log(format!("启动本地代理模式，监听 {}", p.listen));
            self.bridge.connect_proxy(p, pw);
        }
        cx.notify();
    }

    fn on_probe(&mut self, _: &ClickEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if self.probe_busy {
            return;
        }
        if self.vendor_sel != "huawei" {
            self.show_toast("网关协议探测目前仅支持华为 SVN 协议", true);
            return;
        }
        let gw = self.f_gateway.read(cx).value().trim().to_string();
        if gw.is_empty() {
            self.show_toast("请先填写远程网关地址再探测", true);
            return;
        }
        self.probe_busy = true;
        self.probe_error = None;
        self.probe_info = None;
        self.log(format!("正在探测网关 {gw}（不发送账号密码）…"));
        self.bridge.probe(gw);
        cx.notify();
    }

    fn apply_probe(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(info) = self.probe_info.clone() {
            self.f_pin.update(cx, |i, cx| i.set_text(&info.leaf_sha256, window, cx));
            if info.detected_protocol == "legacy" || info.detected_protocol == "v1" {
                self.protocol_sel = info.detected_protocol.clone();
            }
            self.save_current(window, cx, false);
            self.show_toast("已填入证书指纹并应用协议代际", false);
        }
        cx.notify();
    }

    fn on_submit_mfa(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mfa_prompt.is_some() {
            let code = self.f_mfa.read(cx).value().trim().to_string();
            if !code.is_empty() {
                self.bridge.submit_mfa(code);
                self.mfa_prompt = None;
                self.f_mfa.update(cx, |i, cx| i.set_text("", window, cx));
                self.log("已提交二次验证码");
                cx.notify();
            }
        }
    }

    fn on_action_submit(&mut self, _: &SubmitAction, window: &mut Window, cx: &mut Context<Self>) {
        if self.mfa_prompt.is_some() {
            self.on_submit_mfa(window, cx);
        } else if self.view == PageView::Settings {
            self.save_current(window, cx, true);
        }
    }

    fn on_export(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.save_current(window, cx, false);
        let profiles = self.profiles.clone();
        let count = profiles.len();
        let dir = downloads_dir().unwrap_or_else(bridge::config_dir);
        let receiver = cx.prompt_for_new_path(&dir, Some("seconext-profiles.json"));
        cx.spawn_in(window, async move |view, cx| {
            if let Ok(Ok(Some(path))) = receiver.await {
                let path = if path.extension().and_then(|e| e.to_str()) == Some("json") {
                    path
                } else {
                    path.with_extension("json")
                };
                let result = bridge::export_profiles_json(&profiles).and_then(|json| {
                    std::fs::write(&path, format!("{json}\n")).map_err(|e| format!("写入失败: {e}"))
                });
                let _ = view.update_in(cx, |this, _, cx| {
                    match result {
                        Ok(()) => {
                            this.log(format!("已导出配置到 {}", path.display()));
                            this.show_toast(format!("已导出 {count} 个配置（不含账号与密码）"), false);
                        }
                        Err(e) => this.show_toast(format!("导出失败: {e}"), true),
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn on_import(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.connected || self.connecting {
            self.show_toast("请先断开连接再导入配置", true);
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("导入 SecoNext 配置".into()),
        });
        cx.spawn_in(window, async move |view, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await {
                if let Some(path) = paths.into_iter().next() {
                    let parsed = std::fs::read_to_string(&path)
                        .map_err(|e| format!("读取文件失败: {e}"))
                        .and_then(|raw| bridge::import_profiles_json(&raw));
                    let _ = view.update_in(cx, |this, window, cx| {
                        match parsed {
                            Ok(imported) => {
                                let count = imported.len();
                                let first_id = imported.first().map(|p| p.id.clone());
                                this.profiles.extend(imported);
                                let _ = bridge::save_profiles(&this.profiles);
                                if let Some(id) = first_id {
                                    this.selected_id = id.clone();
                                    this.load_profile(&id, window, cx);
                                }
                                this.log(format!("从 {} 导入 {count} 个配置", path.display()));
                                this.show_toast(format!("已导入 {count} 个配置（不含账号密码，请填写本机凭据）"), false);
                            }
                            Err(e) => this.show_toast(e, true),
                        }
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    fn copy_text(&mut self, label: &str, text: &str, cx: &mut Context<Self>) {
        if !text.is_empty() && text != "-" && text != "—" {
            cx.write_to_clipboard(ClipboardItem::new_string(text.to_string()));
            self.show_toast(format!("已复制{label}: {text}"), false);
            cx.notify();
        }
    }

    fn render_titlebar(&mut self, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .h(px(52.))
            .flex_shrink_0()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .pl(px(84.))
            .pr_4()
            .border_b_1()
            .border_color(rgba(0xffffff0f));

        bar = bar.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(icon(ICON_PORTAL, 20., C_CYAN))
                .child(div().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(C_TEXT)).child("SecoNext"))
                .child(
                    div()
                        .px(px(6.))
                        .py(px(1.))
                        .rounded_full()
                        .bg(rgba(0xffffff14))
                        .text_size(px(10.))
                        .text_color(rgba(C_MUTED))
                        .child("0.3.1"),
                )
                .child(div().w(px(1.)).h(px(14.)).bg(rgba(0xffffff1a)).mx_1())
                .child(div().text_size(px(11.)).text_color(rgba(C_MUTED)).child("多协议 SSL VPN")),
        );

        let right = div().flex().flex_row().items_center().gap_2();
        let right = match self.view {
            PageView::Home => right
                .child(
                    div()
                        .id("nav-logs")
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .px_3()
                        .h(px(30.))
                        .rounded_lg()
                        .bg(rgba(0xffffff0d))
                        .border_1()
                        .border_color(rgba(0xffffff16))
                        .hover(|s| s.bg(rgba(0xffffff1c)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| { this.switch_view(PageView::Logs, cx); }))
                        .child(icon(ICON_LOGS, 14., C_MUTED))
                        .child(div().text_size(px(11.)).text_color(rgba(0xe2e8f0ff)).child("日志")),
                )
                .child(
                    div()
                        .id("nav-settings")
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .px_3()
                        .h(px(30.))
                        .rounded_lg()
                        .bg(rgba(0x38bdf81f))
                        .border_1()
                        .border_color(rgba(0x38bdf84d))
                        .hover(|s| s.bg(rgba(0x38bdf833)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| { this.switch_view(PageView::Settings, cx); }))
                        .child(icon(ICON_SLIDERS, 14., C_CYAN))
                        .child(div().text_size(px(11.)).text_color(rgba(C_TEXT)).child("设置")),
                ),
            _ => right.child(
                div()
                    .id("nav-back")
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .px_3()
                    .h(px(30.))
                    .rounded_lg()
                    .bg(rgba(0xffffff12))
                    .border_1()
                    .border_color(rgba(0xffffff20))
                    .hover(|s| s.bg(rgba(0xffffff22)))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| { this.switch_view(PageView::Home, cx); }))
                    .child(icon(ICON_CHEVRON_LEFT, 15., C_TEXT))
                    .child(div().text_size(px(12.)).text_color(rgba(C_TEXT)).child("返回主界面")),
            ),
        };
        bar.child(right)
    }

    fn render_home(&mut self, cx: &mut Context<Self>) -> Div {
        let cur_profile = self.profiles.iter().find(|p| p.id == self.selected_id).cloned().unwrap_or_default();
        let vendor_kind = cur_profile.vendor_kind();
        let vendor_badge = vendor_kind.short_label();

        let (status_text, status_col, status_bg, status_border) = match self.status_state.as_str() {
            "connected" => ("已连接", C_EMERALD, 0x34d3991f, 0x34d3994d),
            "connecting" | "reconnecting" => ("正在连接", C_AMBER, 0xfbbf241f, 0xfbbf2440),
            "error" => ("连接异常", C_ROSE, 0xfb71851f, 0xfb71854d),
            _ => ("未连接", C_MUTED, 0xffffff12, 0xffffff22),
        };

        let ring_mode: u8 = if self.connected { 2 } else if self.connecting { 1 } else { 0 };
        let active_col = match ring_mode {
            2 => C_EMERALD,
            1 => C_AMBER,
            _ => C_CYAN,
        };

        let ring_canvas = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                let o = bounds.origin;
                let c = 104.0;
                let r = 84.0;
                let now = boot_clock().elapsed().as_secs_f32();

                if let Some(p) = circle_path(o, c, c, 74.0) {
                    window.paint_path(p, rgba(match ring_mode { 2 => 0x34d39914, 1 => 0xfbbf2414, _ => 0xffffff0d }));
                }

                if let Some(p) = arc_stroke_path(o, c, c, r, 0.0, std::f32::consts::TAU * 0.999, 4.5) {
                    window.paint_path(p, rgba(0xffffff1a));
                }

                match ring_mode {
                    1 => {
                        let angle = now * 4.2 - std::f32::consts::FRAC_PI_2;
                        if let Some(p) = arc_stroke_path(o, c, c, r, angle - 1.5, 1.1, 5.0) {
                            window.paint_path(p, rgba(0xfbbf2455));
                        }
                        if let Some(p) = arc_stroke_path(o, c, c, r, angle - 0.5, 1.8, 5.5) {
                            window.paint_path(
                                p,
                                linear_gradient(45., linear_color_stop(rgba(0x38bdf8ff), 0.0), linear_color_stop(rgba(0x2dd4bfff), 1.0)),
                            );
                        }
                    }
                    2 => {
                        let pulse = 0.5 + 0.5 * (now * 2.6).sin();
                        let alpha = (0.08 + 0.16 * pulse) * 255.0;
                        if let Some(p) = arc_stroke_path(o, c, c, 94.0 + pulse * 3.0, 0.0, std::f32::consts::TAU * 0.999, 2.0) {
                            window.paint_path(p, rgba(0x34d39900 | alpha as u32));
                        }
                        if let Some(p) = arc_stroke_path(o, c, c, r, 0.0, std::f32::consts::TAU * 0.999, 5.5) {
                            window.paint_path(
                                p,
                                linear_gradient(135., linear_color_stop(rgba(0x2dd4bfff), 0.0), linear_color_stop(rgba(0x38bdf8ff), 1.0)),
                            );
                        }
                        let ang = now * 1.5;
                        let dx = c + r * ang.cos();
                        let dy = c + r * ang.sin();
                        if let Some(p) = circle_path(o, dx, dy, 8.0) {
                            window.paint_path(p, rgba(0x67e8f93b));
                        }
                        if let Some(p) = circle_path(o, dx, dy, 3.8) {
                            window.paint_path(p, rgba(0xe0f2feff));
                        }
                    }
                    _ => {
                        if let Some(p) = arc_stroke_path(o, c, c, r, -std::f32::consts::FRAC_PI_2 - 0.9, 3.4, 4.5) {
                            window.paint_path(
                                p,
                                linear_gradient(90., linear_color_stop(rgba(0x38bdf8aa), 0.0), linear_color_stop(rgba(0x2dd4bfdd), 1.0)),
                            );
                        }
                    }
                }
            },
        )
        .size_full();

        let ring_inner = div().size_full().child(ring_canvas);
        let ring_visual = if ring_mode != 0 {
            div()
                .size_full()
                .child(ring_inner)
                .with_animation("conn-ring-loop", Animation::new(Duration::from_millis(20)).repeat().with_easing(linear), |el, _| el)
                .into_any_element()
        } else {
            ring_inner.into_any_element()
        };

        let ring_label = match ring_mode {
            2 => "断 开",
            1 => "连接中",
            _ => "连 接",
        };
        let icon_data: &[u8] = if ring_mode == 2 { ICON_SHIELD_CHECK } else { ICON_PORTAL };

        let headline = match self.status_state.as_str() {
            "connected" => "已连接",
            "connecting" | "reconnecting" => "正在连接…",
            "error" => "连接异常",
            _ => "未连接",
        };
        let subline = if self.connected {
            self.summary_info.clone()
        } else if self.connecting {
            self.status_detail.clone().unwrap_or_else(|| "正在建立加密隧道…".into())
        } else if self.status_state == "error" {
            self.status_detail.clone().unwrap_or_else(|| "连接失败，请查看日志或检查配置".into())
        } else {
            "点击圆环一键连接 · 右上角「设置」管理网关与协议".to_string()
        };

        let subline_color = if self.status_state == "error" { C_ROSE } else { C_MUTED };

        let hero = div()
            .flex()
            .flex_col()
            .items_center()
            .pt(px(4.))
            .child(
                div()
                    .relative()
                    .w(px(208.))
                    .h(px(208.))
                    .cursor_pointer()
                    .id("hero-connect-ring")
                    .on_click(cx.listener(Self::on_toggle_connect))
                    .child(ring_visual)
                    .child(
                        div()
                            .absolute()
                            .inset_0()
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap(px(8.))
                            .child(icon(icon_data, 40., active_col))
                            .child(div().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(C_TEXT)).child(ring_label)),
                    ),
            )
            .child(div().mt_2().text_size(px(24.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(match self.status_state.as_str() { "connected" => C_EMERALD, "connecting" | "reconnecting" => C_AMBER, "error" => C_ROSE, _ => C_TEXT })).child(headline))
            .child(div().mt_1().px_4().text_size(px(12.)).text_color(rgba(subline_color)).child(subline));

        let vip_value = if self.session_vip.is_empty() { "—".into() } else { self.session_vip.clone() };
        let endpoint_value = if self.endpoint_label.is_empty() { "—".into() } else { self.endpoint_label.clone() };
        let route_value = if self.full_tunnel_active {
            "全隧道".to_string()
        } else if self.routes_count > 0 {
            format!("{} 条自定义网段", self.routes_count)
        } else if self.connected {
            "网关下发路由".to_string()
        } else {
            "—".to_string()
        };
        let route_sub = if !self.dns_list.is_empty() {
            format!("DNS {}", self.dns_list.join("  "))
        } else if cur_profile.work_mode == "vpn" {
            "全局路由 · DNS 由网关下发".to_string()
        } else {
            "网段白名单可在设置中限制".to_string()
        };

        let copy_vip_val = vip_value.clone();
        let copy_ep_val = endpoint_value.clone();

        let info_cards = div()
            .flex()
            .flex_row()
            .gap_3()
            .mt(px(12.))
            .w_full()
            .child(
                glass_card()
                    .flex_1()
                    .min_w(px(0.))
                    .p_3()
                    .h(px(88.))
                    .flex()
                    .flex_col()
                    .justify_between()
                    .child(div().text_size(px(11.)).text_color(rgba(C_MUTED)).child("分配到的虚拟 IP"))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .font_family("Menlo")
                                    .text_size(px(19.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if self.session_vip.is_empty() { rgba(C_DIM) } else { rgba(C_TEXT) })
                                    .child(vip_value),
                            )
                            .child(
                                div()
                                    .id("copy-vip")
                                    .p_1()
                                    .rounded_md()
                                    .hover(|s| s.bg(rgba(0xffffff1f)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let v = copy_vip_val.clone();
                                        this.copy_text("虚拟 IP", &v, cx);
                                    }))
                                    .child(icon(ICON_COPY, 14., C_DIM)),
                            ),
                    )
                    .child(div().text_size(px(11.)).text_color(rgba(C_DIM)).child(if self.connected { format!("隧道前缀 /{}", self.prefix_len) } else { "连接后由网关分配".into() })),
            )
            .child(
                glass_card()
                    .flex_1()
                    .min_w(px(0.))
                    .p_3()
                    .h(px(88.))
                    .flex()
                    .flex_col()
                    .justify_between()
                    .child(div().text_size(px(11.)).text_color(rgba(C_MUTED)).child(if cur_profile.work_mode == "vpn" { "系统接口" } else { "本地代理入口" }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .font_family("Menlo")
                                    .text_size(px(16.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if self.endpoint_label.is_empty() { rgba(C_DIM) } else { rgba(C_TEXT) })
                                    .truncate()
                                    .child(endpoint_value),
                            )
                            .child(
                                div()
                                    .id("copy-endpoint")
                                    .p_1()
                                    .rounded_md()
                                    .hover(|s| s.bg(rgba(0xffffff1f)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let v = copy_ep_val.clone();
                                        this.copy_text("接入地址", &v, cx);
                                    }))
                                    .child(icon(ICON_COPY, 14., C_DIM)),
                            ),
                    )
                    .child(div().text_size(px(11.)).text_color(rgba(C_DIM)).child(if cur_profile.work_mode == "vpn" { "macOS utun · 全局流量" } else { "SOCKS5 / HTTP 混合代理（免 root）" })),
            )
            .child(
                glass_card()
                    .flex_1()
                    .min_w(px(0.))
                    .p_3()
                    .h(px(88.))
                    .flex()
                    .flex_col()
                    .justify_between()
                    .child(div().text_size(px(11.)).text_color(rgba(C_MUTED)).child("路由与 DNS"))
                    .child(div().text_size(px(16.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(if self.connected { C_TEXT } else { C_DIM })).child(route_value))
                    .child(div().text_size(px(11.)).text_color(rgba(C_DIM)).truncate().child(route_sub)),
            );

        let peak_rx = self.rx_hist.iter().cloned().fold(0.0_f32, f32::max);
        let rx_hist: Vec<f32> = self.rx_hist.iter().copied().collect();
        let tx_hist: Vec<f32> = self.tx_hist.iter().copied().collect();
        let connected_for_dot = self.connected;

        let chart_canvas = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                let o = bounds.origin;
                let w = f32::from(bounds.size.width);
                let h = f32::from(bounds.size.height);
                if w < 10.0 || h < 10.0 {
                    return;
                }
                for frac in [0.2_f32, 0.55, 0.9] {
                    let y = o.y + px(h * frac);
                    let mut line = PathBuilder::stroke(px(1.));
                    line.move_to(point(o.x, y));
                    line.line_to(point(o.x + px(w), y));
                    if let Ok(p) = line.build() {
                        window.paint_path(p, rgba(0xffffff12));
                    }
                }

                let max_v = rx_hist.iter().cloned().fold(0.0_f32, f32::max).max(1024.0) * 1.15;
                let mut draw_series = |vals: &[f32], stroke_col: u32, fill_top: u32| {
                    let n = vals.len();
                    if n < 2 {
                        return;
                    }
                    let to_pt = |i: usize, v: f32| {
                        let x = (w - 6.0) * (i as f32 / (n - 1) as f32) + 3.0;
                        let norm = (v / max_v).clamp(0.0, 1.0);
                        let y = (h - 12.0) * (1.0 - norm) + 4.0;
                        point(o.x + px(x), o.y + px(y))
                    };
                    let pts: Vec<gpui::Point<Pixels>> = vals.iter().enumerate().map(|(i, &v)| to_pt(i, v)).collect();

                    let mut area = PathBuilder::fill();
                    area.move_to(pts[0]);
                    for i in 1..pts.len() {
                        let mid = point((pts[i - 1].x + pts[i].x) * 0.5, (pts[i - 1].y + pts[i].y) * 0.5);
                        area.curve_to(mid, pts[i - 1]);
                    }
                    area.line_to(pts[n - 1]);
                    area.line_to(point(pts[n - 1].x, o.y + px(h - 4.0)));
                    area.line_to(point(pts[0].x, o.y + px(h - 4.0)));
                    area.close();
                    if let Ok(p) = area.build() {
                        window.paint_path(
                            p,
                            linear_gradient(0., linear_color_stop(rgba(fill_top), 0.0), linear_color_stop(rgba(fill_top & 0xffffff00), 1.0)),
                        );
                    }

                    let mut stroke = PathBuilder::stroke(px(2.)).with_style(PathStyle::Stroke(StrokeOptions {
                        line_width: 2.0,
                        line_cap: LineCap::Round,
                        line_join: LineJoin::Round,
                        miter_limit: 4.0,
                    }));
                    stroke.move_to(pts[0]);
                    for i in 1..pts.len() {
                        let mid = point((pts[i - 1].x + pts[i].x) * 0.5, (pts[i - 1].y + pts[i].y) * 0.5);
                        stroke.curve_to(mid, pts[i - 1]);
                    }
                    stroke.line_to(pts[n - 1]);
                    if let Ok(p) = stroke.build() {
                        window.paint_path(p, rgba(stroke_col));
                    }

                    if connected_for_dot {
                        if let Some(last) = pts.last() {
                            let lx = f32::from(last.x - o.x);
                            let ly = f32::from(last.y - o.y);
                            if let Some(glow) = circle_path(point(o.x, o.y), lx, ly, 6.5) {
                                window.paint_path(glow, rgba(stroke_col & 0xffffff00 | 0x30));
                            }
                        }
                    }
                };
                draw_series(&rx_hist, 0x38bdf8ff, 0x38bdf845);
                draw_series(&tx_hist, 0x2dd4bfff, 0x2dd4bf22);
            },
        )
        .size_full();

        let chart_el = if self.connected {
            div()
                .size_full()
                .child(chart_canvas)
                .with_animation("speed-live-dot", Animation::new(Duration::from_millis(50)).repeat().with_easing(linear), |el, _| el)
                .into_any_element()
        } else {
            chart_canvas.into_any_element()
        };

        let speed_card = glass_card()
            .mt_3()
            .w_full()
            .h(px(138.))
            .p_4()
            .flex()
            .flex_row()
            .items_center()
            .gap_4()
            .child(
                div()
                    .w(px(292.))
                    .flex_shrink_0()
                    .flex()
                    .flex_col()
                    .justify_between()
                    .h_full()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_size(px(11.)).text_color(rgba(C_MUTED)).child("实时吞吐与连接时长"))
                            .child(div().font_family("Menlo").text_size(px(12.)).text_color(rgba(0xcbd5e1ff)).child(fmt_uptime(self.uptime_secs))),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(icon(ICON_ARROW_DOWN, 17., C_CYAN))
                            .child(div().w(px(34.)).text_size(px(11.)).text_color(rgba(C_MUTED)).child("下行"))
                            .child(div().font_family("Menlo").text_size(px(20.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(0x7dd3fcff)).child(fmt_rate(self.rx_rate))),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(icon(ICON_ARROW_UP, 16., C_MINT))
                            .child(div().w(px(34.)).text_size(px(11.)).text_color(rgba(C_MUTED)).child("上行"))
                            .child(div().font_family("Menlo").text_size(px(16.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(0x5eead4ff)).child(fmt_rate(self.tx_rate))),
                    )
                    .child(
                        div()
                            .text_size(px(10.))
                            .text_color(rgba(C_DIM))
                            .child(format!("累计 ↓ {} · ↑ {} · 峰值 {}", fmt_bytes(self.rx_total), fmt_bytes(self.tx_total), fmt_rate(peak_rx))),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .relative()
                    .rounded_xl()
                    .bg(rgba(0x02061738))
                    .child(chart_el),
            );

        let last_log = self.logs.last().cloned().unwrap_or_default();
        let footer = div()
            .mt_2()
            .px_1()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .truncate()
                    .text_size(px(10.))
                    .text_color(rgba(C_DIM))
                    .child(last_log),
            )
            .child(
                div()
                    .id("home-open-logs")
                    .ml_3()
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(rgba(C_CYAN))
                    .cursor_pointer()
                    .hover(|s| s.text_color(rgba(0x7dd3fcff)))
                    .on_click(cx.listener(|this, _, _, cx| { this.switch_view(PageView::Logs, cx); }))
                    .child("查看完整日志 ›"),
            );

        div()
            .size_full()
            .flex()
            .flex_col()
            .px_7()
            .pb(px(10.))
            .child(
                div()
                    .pt_3()
                    .pb_2()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .id("home-profile-picker")
                            .flex()
                            .items_center()
                            .gap_3()
                            .pl(px(8.))
                            .pr_3()
                            .py_1()
                            .rounded_2xl()
                            .bg(rgba(0xffffff10))
                            .border_1()
                            .border_color(rgba(0xffffff1f))
                            .hover(|s| s.bg(rgba(0xffffff18)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.dropdown_open = !this.dropdown_open;
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .px_2()
                                    .py(px(2.))
                                    .rounded_lg()
                                    .bg(if vendor_kind.is_implemented() { rgba(0x2dd4bf24) } else { rgba(0xfbbf2424) })
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgba(if vendor_kind.is_implemented() { C_MINT } else { C_AMBER }))
                                    .child(vendor_badge),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(div().text_size(px(13.)).font_weight(FontWeight::MEDIUM).text_color(rgba(C_TEXT)).child(cur_profile.name.clone()))
                                    .child(
                                        div()
                                            .text_size(px(10.))
                                            .text_color(rgba(C_MUTED))
                                            .child(if cur_profile.gateway.is_empty() { "未设置网关地址".into() } else { cur_profile.gateway.clone() }),
                                    ),
                            )
                            .child(icon(ICON_CHEVRON_DOWN, 14., C_MUTED)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgba(C_MUTED))
                                    .child(if cur_profile.work_mode == "vpn" { "全局 VPN 模式" } else { "本地代理模式（免 root）" }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .px_3()
                                    .py(px(5.))
                                    .rounded_full()
                                    .bg(rgba(status_bg))
                                    .border_1()
                                    .border_color(rgba(status_border))
                                    .child(div().w(px(7.)).h(px(7.)).rounded_full().bg(rgba(status_col)))
                                    .child(div().text_size(px(12.)).font_weight(FontWeight::MEDIUM).text_color(rgba(status_col)).child(status_text)),
                            ),
                    ),
            )
            .child(hero)
            .child(info_cards)
            .child(speed_card)
            .child(footer)
    }

    fn render_dropdown(&mut self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let mut list = div().flex().flex_col().gap_1().p_2().max_h(px(320.)).id("dropdown-scroll").overflow_scroll();
        for (idx, p) in self.profiles.iter().enumerate() {
            let pid = p.id.clone();
            let selected = p.id == self.selected_id;
            let vk = p.vendor_kind();
            list = list.child(
                div()
                    .id(("dropdown-item", idx))
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_3()
                    .py_2()
                    .rounded_xl()
                    .cursor_pointer()
                    .bg(if selected { rgba(0x38bdf824) } else { rgba(0x00000000) })
                    .hover(|s| s.bg(rgba(0xffffff14)))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.load_profile(&pid, window, cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(div().text_size(px(12.)).font_weight(FontWeight::MEDIUM).text_color(rgba(C_TEXT)).child(p.name.clone()))
                            .child(div().text_size(px(10.)).text_color(rgba(C_MUTED)).child(if p.gateway.is_empty() { "未设置网关".into() } else { p.gateway.clone() })),
                    )
                    .child(div().text_size(px(10.)).text_color(if vk.is_implemented() { rgba(C_MINT) } else { rgba(C_AMBER) }).child(vk.short_label())),
            );
        }

        div()
            .absolute()
            .top(px(114.))
            .left(px(28.))
            .w(px(330.))
            .rounded_2xl()
            .bg(rgba(0x101b2ef2))
            .border_1()
            .border_color(rgba(0xffffff2e))
            .shadow_lg()
            .child(list)
            .into_any_element()
    }

    fn render_settings(&mut self, cx: &mut Context<Self>) -> Div {
        let header = div()
            .px_6()
            .pt_4()
            .pb_3()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_size(px(19.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(C_TEXT)).child("连接与协议配置"))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(icon(ICON_SHIELD_CHECK, 13., C_MINT))
                            .child(div().text_size(px(11.)).text_color(rgba(C_MUTED)).child("导入导出仅包含网络与协议参数，绝不包含账号与密码；密码仅写入 macOS 钥匙串")),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id("btn-import")
                            .flex()
                            .items_center()
                            .gap_1()
                            .px_3()
                            .h(px(32.))
                            .rounded_lg()
                            .bg(rgba(0xffffff12))
                            .border_1()
                            .border_color(rgba(0xffffff22))
                            .hover(|s| s.bg(rgba(0xffffff20)))
                            .cursor_pointer()
                            .on_click(cx.listener(Self::on_import))
                            .child(icon(ICON_DOWNLOAD, 14., C_TEXT))
                            .child(div().text_size(px(12.)).text_color(rgba(C_TEXT)).child("导入")),
                    )
                    .child(
                        div()
                            .id("btn-export")
                            .flex()
                            .items_center()
                            .gap_1()
                            .px_3()
                            .h(px(32.))
                            .rounded_lg()
                            .bg(rgba(0xffffff12))
                            .border_1()
                            .border_color(rgba(0xffffff22))
                            .hover(|s| s.bg(rgba(0xffffff20)))
                            .cursor_pointer()
                            .on_click(cx.listener(Self::on_export))
                            .child(icon(ICON_UPLOAD, 14., C_TEXT))
                            .child(div().text_size(px(12.)).text_color(rgba(C_TEXT)).child("导出")),
                    )
                    .child(
                        div()
                            .id("btn-new")
                            .flex()
                            .items_center()
                            .gap_1()
                            .px_3()
                            .h(px(32.))
                            .rounded_lg()
                            .bg(rgba(0x38bdf833))
                            .border_1()
                            .border_color(rgba(0x38bdf866))
                            .hover(|s| s.bg(rgba(0x38bdf84d)))
                            .cursor_pointer()
                            .on_click(cx.listener(Self::on_new))
                            .child(icon(ICON_PLUS, 14., C_CYAN))
                            .child(div().text_size(px(12.)).font_weight(FontWeight::MEDIUM).text_color(rgba(C_TEXT)).child("新建")),
                    ),
            );

        let mut profile_list = div().flex_1().flex_col().gap_2().p_2().id("profile-list-scroll").overflow_scroll();
        for (idx, p) in self.profiles.iter().enumerate() {
            let pid = p.id.clone();
            let selected = p.id == self.selected_id;
            let vk = p.vendor_kind();
            profile_list = profile_list.child(
                div()
                    .id(("settings-profile", idx))
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .px_3()
                    .py_2()
                    .rounded_xl()
                    .border_1()
                    .border_color(if selected { rgba(0x38bdf880) } else { rgba(0xffffff00) })
                    .bg(if selected { rgba(0x38bdf824) } else { rgba(0xffffff06) })
                    .hover(|s| s.bg(rgba(0xffffff12)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.load_profile(&pid, window, cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_size(px(12.)).font_weight(FontWeight::MEDIUM).text_color(rgba(C_TEXT)).truncate().child(p.name.clone()))
                            .child(
                                div()
                                    .text_size(px(9.))
                                    .px_1()
                                    .rounded_md()
                                    .bg(rgba(0xffffff14))
                                    .text_color(if vk.is_implemented() { rgba(C_MINT) } else { rgba(C_AMBER) })
                                    .child(vk.short_label()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.))
                            .text_color(rgba(C_MUTED))
                            .truncate()
                            .child(if p.gateway.is_empty() { "未设置网关".into() } else { p.gateway.clone() }),
                    ),
            );
        }

        let sidebar = glass_card()
            .w(px(226.))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(
                div()
                    .px_4()
                    .pt_3()
                    .pb_1()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgba(C_MUTED))
                    .child(format!("我的连接 ({})", self.profiles.len())),
            )
            .child(profile_list);

        let vendor_opts = [("huawei", "华为 SVN"), ("openconnect", "OpenConnect"), ("fortinet", "FortiGate")];
        let vendor_seg = segmented(cx, "vendor-seg", &vendor_opts, &self.vendor_sel, |this, v| {
            this.vendor_sel = v.to_string();
            if v != "huawei" {
                this.protocol_sel = "auto".to_string();
            }
        });

        let mut proto_card = glass_card().p_4().flex().flex_col().gap_3().child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(field_label("SSL VPN 协议族"))
                .child(vendor_seg),
        );

        if self.vendor_sel != "huawei" {
            let vk = if self.vendor_sel == "openconnect" { VpnProtocolKind::OpenConnect } else { VpnProtocolKind::Fortinet };
            proto_card = proto_card.child(
                div()
                    .p_3()
                    .rounded_xl()
                    .bg(rgba(0xfbbf2418))
                    .border_1()
                    .border_color(rgba(0xfbbf2445))
                    .text_size(px(11.))
                    .text_color(rgba(0xfde68aff))
                    .child(format!(
                        "{} 多协议驱动接口已预留，适配器正在规划中（默认端口 {}）。当前可先保存或导入导出参数；连接请使用「华为 SVN」。",
                        vk.short_label(),
                        vk.default_port()
                    )),
            );
        }

        proto_card = proto_card
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(field_block("配置名称", self.f_name.clone()))
                    .child(field_block("远程网关（host 或 host:port）", self.f_gateway.clone())),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(field_block("认证域 Domain（留空默认网关主机名）", self.f_domain.clone()))
                    .when(self.vendor_sel == "huawei", |d| {
                        d.child(field_block("证书 SHA-256 指纹 Pin", self.f_pin.clone()))
                    })
                    .when(self.vendor_sel != "huawei", |d| {
                        let dp = if self.vendor_sel == "openconnect" { 443 } else { 443 };
                        d.child(
                            div()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(field_label("协议默认端口与状态"))
                                .child(
                                    div()
                                        .h(px(36.))
                                        .px_3()
                                        .flex()
                                        .items_center()
                                        .rounded_lg()
                                        .bg(rgba(0xffffff08))
                                        .border_1()
                                        .border_color(rgba(0xffffff14))
                                        .text_size(px(12.))
                                        .text_color(rgba(C_MUTED))
                                        .child(format!("默认端口 {dp} · 适配器规划中")),
                                ),
                        )
                    }),
            )
            .when(self.vendor_sel == "huawei", |d| {
                d.child(
                    div()
                        .flex()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(field_label("协议代际"))
                                .child(segmented(
                                    cx,
                                    "gen-seg",
                                    &[("auto", "自动识别"), ("legacy", "Legacy 老网关"), ("v1", "V1 新网关")],
                                    &self.protocol_sel,
                                    |this, v| this.protocol_sel = v.to_string(),
                                )),
                        )
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(field_label("数据面传输"))
                                .child(segmented(
                                    cx,
                                    "trans-seg",
                                    &[("auto", "自适应"), ("tcp", "可靠 TLS"), ("udp", "快速 UDP")],
                                    &self.transport_sel,
                                    |this, v| this.transport_sel = v.to_string(),
                                )),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .id("btn-probe")
                                    .px_3()
                                    .h(px(32.))
                                    .rounded_lg()
                                    .bg(rgba(0x38bdf826))
                                    .border_1()
                                    .border_color(rgba(0x38bdf859))
                                    .hover(|s| s.bg(rgba(0x38bdf840)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(Self::on_probe))
                                    .child(div().text_size(px(12.)).text_color(rgba(0x7dd3fcff)).child(if self.probe_busy { "正在探测网关…" } else { "探测网关证书与代际" })),
                            )
                            .child(div().text_size(px(10.)).text_color(rgba(C_DIM)).child("探测不会发送账号密码")),
                    )
                    .when_some(self.probe_info.clone(), |d, info| {
                        let trust = if info.system_ca_trusted { "系统 CA 直接信任" } else { "自签/私有 CA，建议核对指纹后填入 Pin" };
                        d.child(
                            div()
                                .p_3()
                                .rounded_xl()
                                .bg(rgba(0x2dd4bf14))
                                .border_1()
                                .border_color(rgba(0x2dd4bf45))
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .flex()
                                        .justify_between()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgba(0x5eead4ff))
                                                .child(format!("{} · 识别为 {}", info.tls_version, info.detected_protocol.to_uppercase())),
                                        )
                                        .child(
                                            div()
                                                .id("btn-apply-pin")
                                                .px_2()
                                                .py(px(4.))
                                                .rounded_lg()
                                                .bg(rgba(0x0f766e))
                                                .text_size(px(11.))
                                                .text_color(rgba(0xffffffff))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, window, cx| this.apply_probe(window, cx)))
                                                .child("填入指纹并应用"),
                                        ),
                                )
                                .child(div().text_size(px(10.)).text_color(rgba(C_MUTED)).child(format!("{trust}（{}）", info.cipher_suite)))
                                .child(div().text_size(px(10.)).text_color(rgba(C_DIM)).child(format!("指纹 {} · 有效期至 {}", info.leaf_sha256, info.not_after))),
                        )
                    })
                    .when_some(self.probe_error.clone(), |d, e| {
                        d.child(div().p_2().text_size(px(11.)).text_color(rgba(C_ROSE)).child(format!("探测失败：{e}")))
                    }),
            );

        let cred_card = glass_card()
            .p_4()
            .flex()
            .flex_col()
            .gap_3()
            .child(field_label("本机登录凭据（不写入配置文件，不参与导入导出）"))
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(field_block("用户名", self.f_user.clone()))
                    .child(field_block("密码（自动存入系统钥匙串）", self.f_password.clone())),
            );

        let mode_seg = segmented(
            cx,
            "work-mode-seg",
            &[("proxy", "本地代理（免 root）"), ("vpn", "全局 VPN（utun 需授权）")],
            &self.work_mode_sel,
            |this, v| this.work_mode_sel = v.to_string(),
        );
        let full = self.full_tunnel_flag;

        let mode_card = glass_card()
            .p_4()
            .flex()
            .flex_col()
            .gap_3()
            .child(field_label("工作模式与分流"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(div().flex_1().child(mode_seg))
                    .child(
                        div()
                            .id("btn-full-tunnel")
                            .flex()
                            .items_center()
                            .gap_2()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.full_tunnel_flag = !this.full_tunnel_flag;
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .w(px(34.))
                                    .h(px(20.))
                                    .rounded_full()
                                    .bg(if full { rgba(0x2dd4bfcc) } else { rgba(0xffffff26) })
                                    .flex()
                                    .items_center()
                                    .px(px(2.))
                                    .justify_start()
                                    .when(full, |d| d.justify_end())
                                    .child(div().w(px(16.)).h(px(16.)).rounded_full().bg(rgba(0xffffffff))),
                            )
                            .child(div().text_size(px(12.)).text_color(rgba(C_TEXT)).child("全隧道")),
                    )
                    .when(self.vendor_sel == "huawei", |d| {
                        let tls12 = self.tls12_only_flag;
                        d.child(
                            div()
                                .id("btn-tls12-only")
                                .flex()
                                .items_center()
                                .gap_2()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.tls12_only_flag = !this.tls12_only_flag;
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .w(px(34.))
                                        .h(px(20.))
                                        .rounded_full()
                                        .bg(if tls12 { rgba(0x2dd4bfcc) } else { rgba(0xffffff26) })
                                        .flex()
                                        .items_center()
                                        .px(px(2.))
                                        .justify_start()
                                        .when(tls12, |el| el.justify_end())
                                        .child(div().w(px(16.)).h(px(16.)).rounded_full().bg(rgba(0xffffffff))),
                                )
                                .child(div().text_size(px(12.)).text_color(rgba(C_TEXT)).child("TLS 1.2 伪装")),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .when(self.work_mode_sel != "vpn", |d| d.child(field_block("本地代理监听地址", self.f_listen.clone())))
                    .child(field_block("网段路由（代理模式作白名单，全局模式作分流路由）", self.f_routes.clone())),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(field_block("自定义 MAC（留空自动用本机真实 MAC，导出不含此项）", self.f_mac.clone()))
                    .child(field_block("Legacy OS 请求头标识（默认 Mac64，可填 Windows64）", self.f_client_os.clone())),
            )
            .child(field_block("自定义 CA 证书 PEM 路径（可选）", self.f_ca.clone()));

        let save_bar = div()
            .flex()
            .items_center()
            .justify_between()
            .pt_1()
            .pb_2()
            .child(
                div()
                    .id("btn-delete-profile")
                    .flex()
                    .items_center()
                    .gap_1()
                    .px_3()
                    .h(px(34.))
                    .rounded_xl()
                    .bg(rgba(0xfb71851a))
                    .border_1()
                    .border_color(rgba(0xfb71853d))
                    .hover(|s| s.bg(rgba(0xfb71852e)))
                    .cursor_pointer()
                    .on_click(cx.listener(Self::on_delete))
                    .child(icon(ICON_TRASH, 14., C_ROSE))
                    .child(div().text_size(px(12.)).text_color(rgba(C_ROSE)).child("删除当前配置")),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .id("btn-save-and-home")
                            .px_3()
                            .h(px(36.))
                            .rounded_xl()
                            .flex()
                            .items_center()
                            .bg(rgba(0xffffff12))
                            .border_1()
                            .border_color(rgba(0xffffff20))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgba(0xffffff22)))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save_current(window, cx, true);
                                this.switch_view(PageView::Home, cx);
                            }))
                            .child(div().text_size(px(12.)).text_color(rgba(C_TEXT)).child("保存并返回")),
                    )
                    .child(
                        div()
                            .id("btn-save")
                            .px_5()
                            .h(px(36.))
                            .rounded_xl()
                            .flex()
                            .items_center()
                            .bg(linear_gradient(45., linear_color_stop(rgba(0x0ea5e9ff), 0.0), linear_color_stop(rgba(0x14b8a6ff), 1.0)))
                            .cursor_pointer()
                            .on_click(cx.listener(Self::on_save))
                            .child(div().text_size(px(12.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(0xffffffff)).child("保存配置")),
                    ),
            );

        let right_scroll = div()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .pr(px(2.))
            .id("settings-right-scroll")
            .overflow_scroll()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .pr_2()
                    .child(proto_card)
                    .child(cred_card)
                    .child(mode_card)
                    .child(save_bar),
            );

        let body = div()
            .flex_1()
            .min_h(px(0.))
            .px_6()
            .pb_4()
            .flex()
            .flex_row()
            .gap_4()
            .overflow_hidden()
            .child(sidebar)
            .child(right_scroll);

        div().size_full().flex().flex_col().child(header).child(body)
    }

    fn render_logs(&mut self, cx: &mut Context<Self>) -> Div {
        let mut list = div().flex().flex_col().gap(px(4.)).p_4();
        for line in &self.logs {
            let color = if line.contains("失败") || line.contains("错误") || line.contains("退出:") {
                rgba(C_ROSE)
            } else if line.contains("已连接") || line.contains("已就绪") || line.contains("成功") || line.contains("已启动") {
                rgba(0x6ee7b7ff)
            } else {
                rgba(0xcbd5e1dd)
            };
            list = list.child(div().text_size(px(11.)).font_family("Menlo").line_height(px(17.)).text_color(color).child(line.clone()));
        }

        div()
            .size_full()
            .flex()
            .flex_col()
            .px_6()
            .pt_4()
            .pb_4()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(div().text_size(px(19.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(C_TEXT)).child("运行日志"))
                    .child(
                        div()
                            .id("btn-clear-logs")
                            .px_3()
                            .h(px(30.))
                            .rounded_lg()
                            .bg(rgba(0xffffff12))
                            .border_1()
                            .border_color(rgba(0xffffff20))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.logs.clear();
                                cx.notify();
                            }))
                            .child(div().text_size(px(11.)).text_color(rgba(C_MUTED)).child("清空日志")),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .id("logs-scroll-container")
                    .overflow_scroll()
                    .track_scroll(&self.log_scroll)
                    .rounded_2xl()
                    .bg(rgba(0x0206177a))
                    .border_1()
                    .border_color(rgba(0xffffff1a))
                    .child(list),
            )
    }

    fn render_mfa_modal(&mut self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let prompt = self.mfa_prompt.clone().unwrap_or_default();
        div()
            .absolute()
            .inset_0()
            .bg(rgba(0x020617a8))
            .flex()
            .items_center()
            .justify_center()
            .child(
                glass_card()
                    .w(px(430.))
                    .p_5()
                    .bg(rgba(0x162238f2))
                    .border_color(rgba(0xfbbf2466))
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().w(px(8.)).h(px(8.)).rounded_full().bg(rgba(C_AMBER)))
                            .child(div().text_size(px(16.)).font_weight(FontWeight::SEMIBOLD).text_color(rgba(C_AMBER)).child("需要二次身份验证")),
                    )
                    .child(div().text_size(px(12.)).text_color(rgba(0xe2e8f0ff)).child(prompt))
                    .child(self.f_mfa.clone())
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap_2()
                            .pt_1()
                            .child(
                                div()
                                    .id("mfa-cancel")
                                    .px_3()
                                    .h(px(34.))
                                    .flex()
                                    .items_center()
                                    .rounded_xl()
                                    .bg(rgba(0xffffff12))
                                    .text_size(px(12.))
                                    .text_color(rgba(C_MUTED))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.mfa_prompt = None;
                                        this.bridge.disconnect();
                                        this.connected = false;
                                        this.connecting = false;
                                        this.status_state = "disconnected".into();
                                        cx.notify();
                                    }))
                                    .child("取消"),
                            )
                            .child(
                                div()
                                    .id("mfa-submit")
                                    .px_4()
                                    .h(px(34.))
                                    .flex()
                                    .items_center()
                                    .rounded_xl()
                                    .bg(rgba(0xd97706))
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba(0xffffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| this.on_submit_mfa(window, cx)))
                                    .child("提交并继续连接"),
                            ),
                    ),
            )
            .into_any_element()
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.focus_mfa_next {
            self.focus_mfa_next = false;
            window.focus(&self.f_mfa.focus_handle(cx), cx);
        }

        let titlebar = self.render_titlebar(cx);
        let body: gpui::AnyElement = match self.view {
            PageView::Home => self.render_home(cx).into_any_element(),
            PageView::Settings => self.render_settings(cx).into_any_element(),
            PageView::Logs => self.render_logs(cx).into_any_element(),
        };
        let page_id: gpui::ElementId = match self.view {
            PageView::Home => ("page-home", self.view_gen).into(),
            PageView::Settings => ("page-settings", self.view_gen).into(),
            PageView::Logs => ("page-logs", self.view_gen).into(),
        };

        let mut root = div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .bg(linear_gradient(
                135.,
                linear_color_stop(rgba(0x0f172acc), 0.0),
                linear_color_stop(rgba(0x0c1a2ab8), 1.0),
            ))
            .on_action(cx.listener(Self::on_action_submit))
            .child(titlebar)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .relative()
                    .child(body)
                    .with_animation(
                        page_id,
                        Animation::new(Duration::from_millis(220)).with_easing(|x: f32| 1.0 - (1.0 - x).powi(3)),
                        |el, delta| el.opacity(0.25 + 0.75 * delta),
                    ),
            );

        if self.dropdown_open {
            root = root
                .child(
                    div()
                        .absolute()
                        .inset_0()
                        .on_mouse_down(gpui::MouseButton::Left, cx.listener(|this, _, _, cx| {
                            this.dropdown_open = false;
                            cx.notify();
                        })),
                )
                .child(self.render_dropdown(cx));
        }

        if self.mfa_prompt.is_some() {
            root = root.child(self.render_mfa_modal(cx));
        }

        if let Some(msg) = self.toast.clone() {
            let accent = if self.toast_error { C_ROSE } else { C_MINT };
            root = root.child(
                div()
                    .absolute()
                    .bottom(px(16.))
                    .left(px(180.))
                    .right(px(180.))
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .px_4()
                            .py_2()
                            .rounded_full()
                            .bg(rgba(0x101b2ef5))
                            .border_1()
                            .border_color(rgba((accent & 0xffffff00) | 0x66))
                            .text_size(px(11.))
                            .text_color(rgba(C_TEXT))
                            .child(msg),
                    ),
            );
        }

        root
    }
}

fn keyring_or_empty(id: &str) -> String {
    bridge::keyring_load(id).unwrap_or_default()
}

fn nonempty_or(s: String, def: &str) -> String {
    if s.trim().is_empty() { def.to_string() } else { s.trim().to_string() }
}

fn downloads_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let dl = home.join("Downloads");
    Some(if dl.is_dir() { dl } else { home })
}

fn chrono_like_time() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let local = secs % 86400 + 8 * 3600;
    format!("{:02}:{:02}:{:02}", (local / 3600) % 24, (local / 60) % 60, local % 60)
}

fn field_label(text: &str) -> Div {
    div().text_size(px(11.)).text_color(rgba(C_MUTED)).child(text.to_string())
}

fn field_block(label: &str, input: Entity<TextInput>) -> Div {
    div()
        .flex_1()
        .min_w(px(0.))
        .flex()
        .flex_col()
        .gap_1()
        .child(field_label(label))
        .child(input)
}

fn segmented(
    cx: &mut Context<AppView>,
    group_id: &'static str,
    options: &[(&str, &str)],
    current: &str,
    apply: fn(&mut AppView, &str),
) -> Div {
    let mut row = div()
        .w_full()
        .p_1()
        .gap_1()
        .rounded_xl()
        .bg(rgba(0xffffff0d))
        .border_1()
        .border_color(rgba(0xffffff16))
        .flex()
        .flex_row();
    for (i, (key, label)) in options.iter().enumerate() {
        let k = key.to_string();
        let active = *key == current;
        row = row.child(
            div()
                .id((group_id, i))
                .flex_1()
                .py(px(6.))
                .rounded_lg()
                .text_size(px(11.))
                .text_center()
                .font_weight(if active { FontWeight::MEDIUM } else { FontWeight::NORMAL })
                .cursor_pointer()
                .bg(if active { rgba(0x38bdf838) } else { rgba(0x00000000) })
                .text_color(if active { rgba(0xe0f2feff) } else { rgba(C_MUTED) })
                .hover(|s| s.bg(rgba(0xffffff14)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    apply(this, &k);
                    cx.notify();
                }))
                .child(label.to_string()),
        );
    }
    row
}

fn main() {
    application().run(|cx: &mut App| {
        cx.bind_keys([
            KeyBinding::new("backspace", text_input::Backspace, Some("TextInput")),
            KeyBinding::new("delete", text_input::Delete, Some("TextInput")),
            KeyBinding::new("left", text_input::Left, Some("TextInput")),
            KeyBinding::new("right", text_input::Right, Some("TextInput")),
            KeyBinding::new("shift-left", text_input::SelectLeft, Some("TextInput")),
            KeyBinding::new("shift-right", text_input::SelectRight, Some("TextInput")),
            KeyBinding::new("cmd-a", text_input::SelectAll, Some("TextInput")),
            KeyBinding::new("cmd-v", text_input::Paste, Some("TextInput")),
            KeyBinding::new("cmd-c", text_input::Copy, Some("TextInput")),
            KeyBinding::new("cmd-x", text_input::Cut, Some("TextInput")),
            KeyBinding::new("home", text_input::Home, Some("TextInput")),
            KeyBinding::new("end", text_input::End, Some("TextInput")),
            KeyBinding::new("enter", SubmitAction, Some("TextInput")),
            KeyBinding::new("cmd-q", QuitApp, None),
        ]);
        cx.on_action(|_: &QuitApp, cx| cx.quit());

        let bounds = Bounds::centered(None, size(px(980.), px(720.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: None,
                    appears_transparent: true,
                    traffic_light_position: Some(point(px(18.), px(19.))),
                }),
                window_background: WindowBackgroundAppearance::Blurred,
                ..Default::default()
            },
            |window, cx| cx.new(|cx| AppView::new(window, cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
