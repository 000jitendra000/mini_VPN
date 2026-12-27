#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use eframe::egui;
use tinyvpn::firewall;
use tinyvpn::nat::NatStatsSnapshot;
use tinyvpn::routing;
use tinyvpn::session_api::{self, HostNatMode, SessionEvent, SessionState};

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

const EMBEDDED_ICO: &[u8] = include_bytes!("../../assets/tiny-vpn.ico");

// ============================================================================
// Design System Palette
// ============================================================================
const BG_CANVAS: egui::Color32 = egui::Color32::from_rgb(11, 17, 32); // #0B1120
const BG_BAR: egui::Color32 = egui::Color32::from_rgb(15, 23, 42); // #0F172A
const BORDER_SUBTLE: egui::Color32 = egui::Color32::from_rgb(30, 41, 59); // #1E293B
const CARD_BG: egui::Color32 = egui::Color32::from_rgb(17, 24, 39); // #111827
const CARD_BORDER: egui::Color32 = egui::Color32::from_rgb(31, 41, 55); // #1F2937
const INSET_BG: egui::Color32 = egui::Color32::from_rgb(8, 13, 26); // #080D1A

const INPUT_BG: egui::Color32 = egui::Color32::from_rgb(15, 23, 42); // #0F172A
const INPUT_BORDER_IDLE: egui::Color32 = egui::Color32::from_rgb(51, 65, 85); // #334155
const INPUT_BORDER_HOVER: egui::Color32 = egui::Color32::from_rgb(71, 85, 105);

const TEAL_PRIMARY: egui::Color32 = egui::Color32::from_rgb(20, 184, 166); // #14B8A6
const TEAL_HOVER: egui::Color32 = egui::Color32::from_rgb(45, 212, 191); // #2DD4BF
const TEAL_ACTIVE: egui::Color32 = egui::Color32::from_rgb(13, 148, 136); // #0D9488
const TEAL_TEXT_DARK: egui::Color32 = egui::Color32::from_rgb(4, 47, 46); // #042F2E
const TEAL_PILL_BG: egui::Color32 = egui::Color32::from_rgb(15, 41, 41); // #0F2929
const TEAL_TOKEN: egui::Color32 = egui::Color32::from_rgb(94, 234, 212); // #5EEAD4

const RED_SOLID: egui::Color32 = egui::Color32::from_rgb(220, 38, 38); // #DC2626
const RED_HOVER: egui::Color32 = egui::Color32::from_rgb(239, 68, 68); // #EF4444
const RED_ACTIVE: egui::Color32 = egui::Color32::from_rgb(185, 28, 28); // #B91C1C
const RED_OUTLINE_BG: egui::Color32 = egui::Color32::from_rgb(31, 18, 21); // #1F1215
const RED_OUTLINE_BORDER: egui::Color32 = egui::Color32::from_rgb(127, 29, 29); // #7F1D1D
const RED_OUTLINE_TEXT: egui::Color32 = egui::Color32::from_rgb(252, 165, 165); // #FCA5A5

const SEC_BTN_BG: egui::Color32 = egui::Color32::from_rgb(30, 41, 59); // #1E293B
const SEC_BTN_HOVER: egui::Color32 = egui::Color32::from_rgb(51, 65, 85); // #334155
const SEC_BTN_TEXT: egui::Color32 = egui::Color32::from_rgb(226, 232, 240); // #E2E8F0

const OK_PILL_BG: egui::Color32 = egui::Color32::from_rgb(6, 78, 59); // #064E3B
const OK_DOT: egui::Color32 = egui::Color32::from_rgb(16, 185, 129); // #10B981
const OK_TEXT: egui::Color32 = egui::Color32::from_rgb(167, 243, 208); // #A7F3D0
const OK_COPY_TEXT: egui::Color32 = egui::Color32::from_rgb(110, 231, 183); // #6EE7B7

const WARN_PILL_BG: egui::Color32 = egui::Color32::from_rgb(69, 26, 3); // #451A03
const WARN_DOT: egui::Color32 = egui::Color32::from_rgb(245, 158, 11); // #F59E0B
const WARN_TEXT: egui::Color32 = egui::Color32::from_rgb(253, 230, 138); // #FDE68A

const ERR_CARD_BG: egui::Color32 = egui::Color32::from_rgb(42, 18, 21); // #2A1215
const ERR_CARD_BORDER: egui::Color32 = egui::Color32::from_rgb(153, 27, 27); // #991B1B
const ERR_PILL_BG: egui::Color32 = egui::Color32::from_rgb(69, 10, 10); // #450A0A
const ERR_BODY_TEXT: egui::Color32 = egui::Color32::from_rgb(254, 202, 202); // #FECACA

const IDLE_DOT: egui::Color32 = egui::Color32::from_rgb(100, 116, 139); // #64748B
const TEXT_HEADING: egui::Color32 = egui::Color32::from_rgb(248, 250, 252); // #F8FAFC
const TEXT_BODY: egui::Color32 = egui::Color32::from_rgb(203, 213, 225); // #CBD5E1
const TEXT_MUTED: egui::Color32 = egui::Color32::from_rgb(148, 163, 184); // #94A3B8
const TEXT_DISABLED: egui::Color32 = egui::Color32::from_rgb(100, 116, 139); // #64748B

/// Decode the largest uncompressed 32bpp DIB frame from the embedded `.ico`.
fn load_embedded_icon() -> Option<egui::IconData> {
    if EMBEDDED_ICO.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([EMBEDDED_ICO[0], EMBEDDED_ICO[1]]);
    let ico_type = u16::from_le_bytes([EMBEDDED_ICO[2], EMBEDDED_ICO[3]]);
    let count = u16::from_le_bytes([EMBEDDED_ICO[4], EMBEDDED_ICO[5]]) as usize;
    if reserved != 0 || ico_type != 1 || count == 0 || EMBEDDED_ICO.len() < 6 + count * 16 {
        return None;
    }

    let mut best: Option<(u32, usize, usize)> = None;
    for i in 0..count {
        let e = &EMBEDDED_ICO[6 + i * 16..6 + (i + 1) * 16];
        let w = if e[0] == 0 { 256 } else { e[0] as u32 };
        let h = if e[1] == 0 { 256 } else { e[1] as u32 };
        let bytes_in_res = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        if offset + bytes_in_res > EMBEDDED_ICO.len() {
            continue;
        }
        if bytes_in_res >= 40 && &EMBEDDED_ICO[offset..offset + 4] != b"\x89PNG" {
            let score = w.min(h);
            if best.map_or(true, |(bs, _, _)| score > bs) {
                best = Some((score, offset, bytes_in_res));
            }
        }
    }

    let (_, offset, len) = best?;
    let dib = &EMBEDDED_ICO[offset..offset + len];
    let hdr_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]) as usize;
    let width = i32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]).unsigned_abs();
    let height_dbl = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]).unsigned_abs();
    let height = height_dbl / 2;
    let bpp = u16::from_le_bytes([dib[14], dib[15]]);
    if hdr_size < 40 || bpp != 32 || width == 0 || height == 0 {
        return None;
    }
    let px_bytes = (width as usize) * (height as usize) * 4;
    if dib.len() < hdr_size + px_bytes {
        return None;
    }
    let src = &dib[hdr_size..hdr_size + px_bytes];
    let mut rgba = vec![0u8; px_bytes];
    for y in 0..height as usize {
        let src_row = (height as usize - 1 - y) * (width as usize) * 4;
        let dst_row = y * (width as usize) * 4;
        for x in 0..width as usize {
            let s = src_row + x * 4;
            let d = dst_row + x * 4;
            rgba[d] = src[s + 2];
            rgba[d + 1] = src[s + 1];
            rgba[d + 2] = src[s];
            rgba[d + 3] = src[s + 3];
        }
    }
    Some(egui::IconData {
        rgba,
        width,
        height,
    })
}

/// Sanitize a pasted invite or reply token.
///
/// If the text contains a known token prefix (`tvpn2o:`, `tvpn2a:`, `tvpn1:`),
/// extracts from the earliest prefix up to the next whitespace (ignoring e.g.
/// a leading `"tiny-vpn join "` CLI snippet). Otherwise strips all whitespace.
fn sanitize_token(raw: &str) -> String {
    let earliest = ["tvpn2o:", "tvpn2a:", "tvpn1:"]
        .iter()
        .filter_map(|prefix| raw.find(prefix))
        .min();

    if let Some(idx) = earliest {
        raw[idx..]
            .chars()
            .take_while(|c| !c.is_whitespace())
            .collect()
    } else {
        raw.split_whitespace().collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Host,
    Join,
}

struct ConnectedInfo {
    role_label: &'static str,
    mode: String,
    peer_addr: String,
    tunnel_ip: String,
    started_at: Instant,
}

struct TinyVpnApp {
    tab: ActiveTab,
    state: SessionState,
    worker_handle: Option<JoinHandle<()>>,
    event_rx: Option<Receiver<SessionEvent>>,
    answer_tx: Option<Sender<String>>,
    session_cancel: Option<Arc<AtomicBool>>,
    cleanup_rx: Option<Receiver<Result<(), String>>>,
    firewall_cleaned_at: Option<Instant>,
    closing_since: Option<Instant>,

    // Host tab state
    host_offer: String,
    answer_input: String,
    host_nat_mode: HostNatMode,
    host_lan_ip: String,
    host_stun: Option<String>,
    host_nat_type: String,
    copied_offer_at: Option<Instant>,

    // Join tab state
    invite_input: String,
    full_tunnel: bool,
    client_answer: String,
    join_lan_ip: String,
    join_stun: Option<String>,
    join_nat_type: String,
    copied_answer_at: Option<Instant>,

    // Connection & logs
    connected_info: Option<ConnectedInfo>,
    nat_stats: Option<NatStatsSnapshot>,
    last_error: Option<String>,
    logs: Vec<String>,
    log_expanded: bool,
    copied_log_at: Option<Instant>,
}

impl TinyVpnApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        Self::apply_theme(&cc.egui_ctx);
        Self {
            tab: ActiveTab::Host,
            state: SessionState::Idle,
            worker_handle: None,
            event_rx: None,
            answer_tx: None,
            session_cancel: None,
            cleanup_rx: None,
            firewall_cleaned_at: None,
            closing_since: None,

            host_offer: String::new(),
            answer_input: String::new(),
            host_nat_mode: HostNatMode::UserspaceNat,
            host_lan_ip: String::new(),
            host_stun: None,
            host_nat_type: String::new(),
            copied_offer_at: None,

            invite_input: String::new(),
            full_tunnel: true,
            client_answer: String::new(),
            join_lan_ip: String::new(),
            join_stun: None,
            join_nat_type: String::new(),
            copied_answer_at: None,

            connected_info: None,
            nat_stats: None,
            last_error: None,
            logs: vec!["TinyVPN ready. Choose Host or Join to start.".to_string()],
            log_expanded: false,
            copied_log_at: None,
        }
    }

    fn apply_theme(ctx: &egui::Context) {
        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 10.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);

        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG_CANVAS;
        visuals.window_fill = BG_CANVAS;
        visuals.extreme_bg_color = INPUT_BG;
        visuals.faint_bg_color = INSET_BG;

        visuals.widgets.noninteractive.bg_fill = CARD_BG;
        visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, CARD_BORDER);
        visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_BODY);
        visuals.widgets.noninteractive.rounding = egui::Rounding::same(8.0_f32);

        visuals.widgets.inactive.bg_fill = SEC_BTN_BG;
        visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, INPUT_BORDER_IDLE);
        visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, SEC_BTN_TEXT);
        visuals.widgets.inactive.rounding = egui::Rounding::same(8.0_f32);

        visuals.widgets.hovered.bg_fill = SEC_BTN_HOVER;
        visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, INPUT_BORDER_HOVER);
        visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_HEADING);
        visuals.widgets.hovered.rounding = egui::Rounding::same(8.0_f32);

        visuals.widgets.active.bg_fill = TEAL_ACTIVE;
        visuals.widgets.active.bg_stroke = egui::Stroke::new(1.5_f32, TEAL_PRIMARY);
        visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_HEADING);
        visuals.widgets.active.rounding = egui::Rounding::same(8.0_f32);

        visuals.selection.bg_fill = egui::Color32::from_rgb(19, 78, 74);
        visuals.selection.stroke = egui::Stroke::new(1.5_f32, TEAL_PRIMARY);

        style.visuals = visuals;
        ctx.set_style(style);
    }

    fn is_idle(&self) -> bool {
        self.state == SessionState::Idle && self.worker_handle.is_none()
    }

    fn copy_toast_active(&self) -> bool {
        let within_2s = |t: Instant| t.elapsed() < Duration::from_secs(2);
        let within_2_5s = |t: Instant| t.elapsed() < Duration::from_millis(2500);
        self.copied_offer_at.is_some_and(within_2s)
            || self.copied_answer_at.is_some_and(within_2s)
            || self.copied_log_at.is_some_and(within_2s)
            || self.firewall_cleaned_at.is_some_and(within_2_5s)
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 250 {
            let drain = self.logs.len() - 250;
            self.logs.drain(..drain);
        }
    }

    fn reset_transient_session_fields(&mut self) {
        self.host_offer.clear();
        self.answer_input.clear();
        self.host_lan_ip.clear();
        self.host_stun = None;
        self.host_nat_type.clear();
        self.copied_offer_at = None;

        self.client_answer.clear();
        self.join_lan_ip.clear();
        self.join_stun = None;
        self.join_nat_type.clear();
        self.copied_answer_at = None;

        self.connected_info = None;
        self.nat_stats = None;
    }

    fn start_hosting(&mut self) {
        self.reset_transient_session_fields();
        self.last_error = None;
        let (event_tx, event_rx) = mpsc::channel();
        let (answer_tx, answer_rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.event_rx = Some(event_rx);
        self.answer_tx = Some(answer_tx);
        self.session_cancel = Some(Arc::clone(&cancel));
        self.state = SessionState::Discovering;
        self.worker_handle = Some(session_api::spawn_p2p_host(
            self.host_nat_mode,
            cancel,
            event_tx,
            answer_rx,
        ));
    }

    fn start_joining(&mut self, clean_token: String) {
        self.reset_transient_session_fields();
        self.last_error = None;
        let (event_tx, event_rx) = mpsc::channel();
        self.event_rx = Some(event_rx);
        self.answer_tx = None;
        self.state = SessionState::Discovering;
        self.worker_handle = Some(session_api::spawn_p2p_join(
            clean_token,
            self.full_tunnel,
            event_tx,
        ));
    }

    fn submit_host_answer(&mut self, clean_answer: String) {
        if self.state == SessionState::WaitingForAnswer {
            self.last_error = None;
            if let Some(tx) = &self.answer_tx {
                let _ = tx.send(clean_answer);
            }
        }
    }

    fn stop_session(&mut self) {
        if self.state != SessionState::Idle {
            self.state = SessionState::Stopping;
        }
        self.push_log("Stopping session and restoring firewall/routing/DNS...");
        if let Some(cancel) = &self.session_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        routing::request_shutdown();
        self.answer_tx.take();
    }

    fn trigger_firewall_cleanup(&mut self) {
        if self.cleanup_rx.is_some() || !self.is_idle() {
            return;
        }
        self.firewall_cleaned_at = None;
        self.push_log("Cleaning orphaned tiny-vpn firewall and NAT rules...");
        let (tx, rx) = mpsc::channel();
        self.cleanup_rx = Some(rx);
        std::thread::spawn(move || {
            let res = firewall::cleanup_stale_rules().map_err(|e| e.to_string());
            let _ = tx.send(res);
        });
    }

    fn poll_background_events(&mut self) {
        if let Some(rx) = &self.cleanup_rx {
            if let Ok(res) = rx.try_recv() {
                match res {
                    Ok(()) => {
                        self.firewall_cleaned_at = Some(Instant::now());
                        self.push_log("Cleaned stale tiny-vpn-* firewall and NAT rules.");
                    }
                    Err(e) => {
                        self.push_log(format!("[WARN] Firewall cleanup failed: {e}"));
                        self.last_error = Some(format!("Firewall cleanup failed: {e}"));
                    }
                }
                self.cleanup_rx = None;
            }
        }

        let mut events = Vec::new();
        if let Some(rx) = &self.event_rx {
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        }

        for ev in events {
            match ev {
                SessionEvent::Log(line) => self.push_log(line),
                SessionEvent::StateChanged(new_state) => {
                    if self.state != SessionState::Stopping || new_state == SessionState::Idle {
                        self.state = new_state;
                    }
                }
                SessionEvent::HostOfferReady {
                    offer,
                    lan_ip,
                    stun_endpoint,
                    nat_type,
                } => {
                    self.host_offer = offer;
                    self.host_lan_ip = lan_ip;
                    self.host_stun = stun_endpoint;
                    self.host_nat_type = nat_type;
                }
                SessionEvent::ClientAnswerReady {
                    answer,
                    lan_ip,
                    stun_endpoint,
                    nat_type,
                } => {
                    self.client_answer = answer;
                    self.join_lan_ip = lan_ip;
                    self.join_stun = stun_endpoint;
                    self.join_nat_type = nat_type;
                }
                SessionEvent::Connected {
                    peer_addr,
                    tunnel_ip,
                    mode,
                } => {
                    let role_label = match self.tab {
                        ActiveTab::Host => "Host",
                        ActiveTab::Join => "Client",
                    };
                    self.connected_info = Some(ConnectedInfo {
                        role_label,
                        mode,
                        peer_addr,
                        tunnel_ip,
                        started_at: Instant::now(),
                    });
                }
                SessionEvent::NatStats(snap) => {
                    self.nat_stats = Some(snap);
                }
                SessionEvent::Stopped(err_opt) => {
                    self.state = SessionState::Idle;
                    self.answer_tx = None;
                    self.session_cancel = None;
                    if let Some(handle) = self.worker_handle.take() {
                        let _ = handle.join();
                    }
                    self.event_rx = None;
                    self.reset_transient_session_fields();

                    match err_opt {
                        Some(err) => {
                            self.push_log(format!("Session ended with error: {err}"));
                            self.last_error = Some(err);
                        }
                        None => {
                            if self.tab == ActiveTab::Join {
                                self.invite_input.clear();
                            }
                            self.push_log("Session stopped cleanly.");
                        }
                    }
                }
            }
        }

        if let Some(handle) = &self.worker_handle {
            if handle.is_finished() {
                if let Some(h) = self.worker_handle.take() {
                    let _ = h.join();
                }
                self.state = SessionState::Idle;
                self.answer_tx = None;
                self.event_rx = None;
                self.reset_transient_session_fields();
            }
        }
    }

    /// Map `SessionState` to `(label, dot_color, pill_bg, pill_text)`.
    fn status_pill_style(&self) -> (&'static str, egui::Color32, egui::Color32, egui::Color32) {
        match self.state {
            SessionState::Idle => ("Idle", IDLE_DOT, SEC_BTN_BG, TEXT_BODY),
            SessionState::Discovering => ("Discovering", WARN_DOT, WARN_PILL_BG, WARN_TEXT),
            SessionState::WaitingForAnswer => {
                ("Waiting for Reply", WARN_DOT, WARN_PILL_BG, WARN_TEXT)
            }
            SessionState::Punching | SessionState::Handshaking => {
                ("Connecting", WARN_DOT, WARN_PILL_BG, WARN_TEXT)
            }
            SessionState::Connected => ("Connected", OK_DOT, OK_PILL_BG, OK_TEXT),
            SessionState::Stopping => ("Stopping", RED_HOVER, ERR_PILL_BG, RED_OUTLINE_TEXT),
        }
    }

    fn primary_teal_button(
        ui: &mut egui::Ui,
        label: &str,
        width: f32,
        height: f32,
        enabled: bool,
    ) -> egui::Response {
        ui.scope(|ui| {
            let visuals = &mut ui.style_mut().visuals;
            visuals.widgets.inactive.bg_fill = TEAL_PRIMARY;
            visuals.widgets.inactive.bg_stroke = egui::Stroke::NONE;
            visuals.widgets.hovered.bg_fill = TEAL_HOVER;
            visuals.widgets.hovered.bg_stroke = egui::Stroke::NONE;
            visuals.widgets.active.bg_fill = TEAL_ACTIVE;
            visuals.widgets.active.bg_stroke = egui::Stroke::NONE;

            let text_col = if enabled {
                TEAL_TEXT_DARK
            } else {
                TEXT_DISABLED
            };
            let btn = egui::Button::new(
                egui::RichText::new(label)
                    .size(14.0)
                    .strong()
                    .color(text_col),
            )
            .fill(if enabled { TEAL_PRIMARY } else { SEC_BTN_BG })
            .rounding(egui::Rounding::same(10.0_f32))
            .min_size(egui::vec2(width, height));

            ui.add_enabled(enabled, btn)
        })
        .inner
    }

    fn solid_red_button(
        ui: &mut egui::Ui,
        label: &str,
        width: f32,
        height: f32,
    ) -> egui::Response {
        ui.scope(|ui| {
            let visuals = &mut ui.style_mut().visuals;
            visuals.widgets.inactive.bg_fill = RED_SOLID;
            visuals.widgets.inactive.bg_stroke = egui::Stroke::NONE;
            visuals.widgets.hovered.bg_fill = RED_HOVER;
            visuals.widgets.hovered.bg_stroke = egui::Stroke::NONE;
            visuals.widgets.active.bg_fill = RED_ACTIVE;
            visuals.widgets.active.bg_stroke = egui::Stroke::NONE;

            ui.add(
                egui::Button::new(
                    egui::RichText::new(label)
                        .size(14.0)
                        .strong()
                        .color(TEXT_HEADING),
                )
                .fill(RED_SOLID)
                .rounding(egui::Rounding::same(10.0_f32))
                .min_size(egui::vec2(width, height)),
            )
        })
        .inner
    }

    fn outline_red_button(
        ui: &mut egui::Ui,
        label: &str,
        width: f32,
        height: f32,
    ) -> egui::Response {
        ui.scope(|ui| {
            let visuals = &mut ui.style_mut().visuals;
            visuals.widgets.inactive.bg_fill = RED_OUTLINE_BG;
            visuals.widgets.inactive.bg_stroke =
                egui::Stroke::new(1.0_f32, RED_OUTLINE_BORDER);
            visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(48, 22, 26);
            visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, RED_ACTIVE);
            visuals.widgets.active.bg_fill = egui::Color32::from_rgb(65, 24, 28);
            visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, RED_HOVER);

            ui.add(
                egui::Button::new(
                    egui::RichText::new(label)
                        .size(13.5)
                        .strong()
                        .color(RED_OUTLINE_TEXT),
                )
                .fill(RED_OUTLINE_BG)
                .stroke(egui::Stroke::new(1.0_f32, RED_OUTLINE_BORDER))
                .rounding(egui::Rounding::same(10.0_f32))
                .min_size(egui::vec2(width, height)),
            )
        })
        .inner
    }

    fn copy_button(
        ui: &mut egui::Ui,
        idle_label: &str,
        copied_at: Option<Instant>,
        primary: bool,
    ) -> bool {
        let copied = copied_at.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
        if copied {
            ui.add(
                egui::Button::new(
                    egui::RichText::new("✓ Copied")
                        .size(12.5)
                        .strong()
                        .color(OK_COPY_TEXT),
                )
                .fill(OK_PILL_BG)
                .stroke(egui::Stroke::new(1.0_f32, OK_DOT))
                .rounding(egui::Rounding::same(8.0_f32)),
            )
            .clicked()
        } else if primary {
            ui.scope(|ui| {
                let visuals = &mut ui.style_mut().visuals;
                visuals.widgets.inactive.bg_fill = TEAL_PRIMARY;
                visuals.widgets.inactive.bg_stroke = egui::Stroke::NONE;
                visuals.widgets.hovered.bg_fill = TEAL_HOVER;
                visuals.widgets.hovered.bg_stroke = egui::Stroke::NONE;
                visuals.widgets.active.bg_fill = TEAL_ACTIVE;
                visuals.widgets.active.bg_stroke = egui::Stroke::NONE;

                ui.add(
                    egui::Button::new(
                        egui::RichText::new(idle_label)
                            .size(12.5)
                            .strong()
                            .color(TEAL_TEXT_DARK),
                    )
                    .fill(TEAL_PRIMARY)
                    .rounding(egui::Rounding::same(8.0_f32)),
                )
                .clicked()
            })
            .inner
        } else {
            ui.add(
                egui::Button::new(
                    egui::RichText::new(idle_label)
                        .size(12.5)
                        .strong()
                        .color(SEC_BTN_TEXT),
                )
                .fill(SEC_BTN_BG)
                .stroke(egui::Stroke::new(1.0_f32, INPUT_BORDER_IDLE))
                .rounding(egui::Rounding::same(8.0_f32)),
            )
            .clicked()
        }
    }

    fn render_nat_strip(ui: &mut egui::Ui, lan_ip: &str, stun: &Option<String>, nat_type: &str) {
        egui::Frame::none()
            .fill(INSET_BG)
            .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(egui::Rounding::same(8.0_f32))
            .inner_margin(egui::Margin::same(10.0_f32))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let lan_text = if lan_ip.is_empty() {
                        "LAN: detecting..."
                    } else {
                        lan_ip
                    };
                    if lan_ip.is_empty() {
                        ui.label(
                            egui::RichText::new(lan_text)
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    } else {
                        ui.label(
                            egui::RichText::new(format!("LAN: {lan_ip}"))
                                .size(12.0)
                                .color(TEXT_BODY),
                        );
                    }

                    ui.label(egui::RichText::new("•").size(12.0).color(INPUT_BORDER_IDLE));

                    let public_str = match stun {
                        Some(ep) => format!("Public: {ep}"),
                        None => "Public: LAN only".to_string(),
                    };
                    ui.label(egui::RichText::new(public_str).size(12.0).color(TEXT_BODY));

                    ui.label(egui::RichText::new("•").size(12.0).color(INPUT_BORDER_IDLE));

                    let (nat_label, nat_bg, nat_fg) = if nat_type.contains("Cone") {
                        ("Cone NAT (P2P Ready)", OK_PILL_BG, OK_TEXT)
                    } else if nat_type.contains("Symmetric") {
                        ("Symmetric NAT", ERR_PILL_BG, RED_OUTLINE_TEXT)
                    } else if stun.is_some() {
                        ("NAT: Unknown", SEC_BTN_BG, TEXT_BODY)
                    } else {
                        ("LAN Only", SEC_BTN_BG, TEXT_BODY)
                    };

                    egui::Frame::none()
                        .fill(nat_bg)
                        .rounding(egui::Rounding::same(6.0_f32))
                        .inner_margin(egui::Margin::symmetric(8.0_f32, 2.0_f32))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(nat_label)
                                    .size(11.5)
                                    .strong()
                                    .color(nat_fg),
                            );
                        });
                });
            });
    }

    fn render_header(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header")
            .exact_height(56.0)
            .frame(
                egui::Frame::none()
                    .fill(BG_BAR)
                    .inner_margin(egui::Margin::symmetric(16.0_f32, 0.0_f32)),
            )
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.set_height(ui.available_height());
                    ui.horizontal(|ui| {
                        ui.set_height(ui.available_height());

                        // Left: 10px teal circle + "TinyVPN" + "P2P" pill
                        ui.horizontal(|ui| {
                            let (dot_rect, _) = ui.allocate_exact_size(
                                egui::vec2(10.0, 10.0),
                                egui::Sense::hover(),
                            );
                            ui.painter().circle_filled(
                                dot_rect.center(),
                                5.0,
                                TEAL_PRIMARY,
                            );

                            ui.label(
                                egui::RichText::new("TinyVPN")
                                    .size(18.0)
                                    .strong()
                                    .color(TEXT_HEADING),
                            );

                            egui::Frame::none()
                                .fill(TEAL_PILL_BG)
                                .rounding(egui::Rounding::same(6.0_f32))
                                .inner_margin(egui::Margin::symmetric(7.0_f32, 2.0_f32))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new("P2P")
                                            .size(10.0)
                                            .strong()
                                            .color(TEAL_TOKEN),
                                    );
                                });
                        });

                        // Right: Single status pill
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let (label, dot_col, bg_col, txt_col) = self.status_pill_style();
                            egui::Frame::none()
                                .fill(bg_col)
                                .rounding(egui::Rounding::same(14.0_f32))
                                .inner_margin(egui::Margin::symmetric(10.0_f32, 4.0_f32))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (r, _) = ui.allocate_exact_size(
                                            egui::vec2(7.0, 7.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().circle_filled(r.center(), 3.5, dot_col);
                                        ui.label(
                                            egui::RichText::new(label)
                                                .size(12.0)
                                                .strong()
                                                .color(txt_col),
                                        );
                                    });
                                });
                        });
                    });
                });

                // Crisp 1.0px bottom separator
                let rect = ui.max_rect();
                ui.painter().hline(
                    rect.x_range(),
                    rect.bottom(),
                    egui::Stroke::new(1.0_f32, BORDER_SUBTLE),
                );
            });
    }

    fn render_footer(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("footer")
            .frame(
                egui::Frame::none()
                    .fill(BG_BAR)
                    .inner_margin(egui::Margin::symmetric(16.0_f32, 8.0_f32)),
            )
            .show(ctx, |ui| {
                // Crisp 1.0px top separator
                let panel_rect = ui.max_rect();
                ui.painter().hline(
                    panel_rect.x_range(),
                    panel_rect.top(),
                    egui::Stroke::new(1.0_f32, BORDER_SUBTLE),
                );

                // Action row (~40px)
                ui.horizontal(|ui| {
                    ui.set_min_height(32.0);
                    let arrow = if self.log_expanded { "▾" } else { "▸" };
                    let toggle_label = format!("{arrow} Activity Log ({})", self.logs.len());
                    let toggle_btn = egui::Button::new(
                        egui::RichText::new(toggle_label)
                            .size(12.0)
                            .color(TEXT_BODY),
                    )
                    .fill(egui::Color32::TRANSPARENT)
                    .stroke(egui::Stroke::NONE);
                    if ui.add(toggle_btn).clicked() {
                        self.log_expanded = !self.log_expanded;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let clean_enabled = self.is_idle() && self.cleanup_rx.is_none();
                        let clean_btn = egui::Button::new(
                            egui::RichText::new("Clean Firewall")
                                .size(12.0)
                                .color(if clean_enabled {
                                    SEC_BTN_TEXT
                                } else {
                                    TEXT_DISABLED
                                }),
                        )
                        .fill(SEC_BTN_BG)
                        .stroke(egui::Stroke::new(1.0_f32, INPUT_BORDER_IDLE))
                        .rounding(egui::Rounding::same(8.0_f32));

                        if ui.add_enabled(clean_enabled, clean_btn).clicked() {
                            self.trigger_firewall_cleanup();
                        }

                        if self
                            .firewall_cleaned_at
                            .is_some_and(|t| t.elapsed() < Duration::from_millis(2500))
                        {
                            ui.label(
                                egui::RichText::new("Firewall cleaned")
                                    .size(12.0)
                                    .color(OK_DOT),
                            );
                        }
                    });
                });

                // Collapsible Log Drawer
                if self.log_expanded {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Session Events")
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if Self::copy_button(ui, "Copy Log", self.copied_log_at, false) {
                                ctx.copy_text(self.logs.join("\n"));
                                self.copied_log_at = Some(Instant::now());
                            }
                        });
                    });
                    ui.add_space(4.0);

                    egui::Frame::none()
                        .fill(INSET_BG)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(egui::Rounding::same(8.0_f32))
                        .inner_margin(egui::Margin::same(10.0_f32))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .id_salt("activity_log_scroll")
                                .min_scrolled_height(130.0)
                                .max_height(130.0)
                                .auto_shrink([false, false])
                                .stick_to_bottom(true)
                                .show(ui, |ui| {
                                    for line in &self.logs {
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(line)
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(TEXT_MUTED),
                                            )
                                            .wrap(),
                                        );
                                    }
                                });
                        });
                }
            });
    }

    fn render_mode_switcher(&mut self, ui: &mut egui::Ui) {
        let is_idle = self.is_idle();
        egui::Frame::none()
            .fill(BG_BAR)
            .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(egui::Rounding::same(10.0_f32))
            .inner_margin(egui::Margin::same(4.0_f32))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add_enabled_ui(is_idle, |ui| {
                    let half = ((ui.available_width() - 6.0) / 2.0).max(80.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;

                        for (tab_val, title) in [
                            (ActiveTab::Host, "Host  (Share Network)"),
                            (ActiveTab::Join, "Join  (Connect to Host)"),
                        ] {
                            let selected = self.tab == tab_val;
                            let fill = if selected {
                                SEC_BTN_BG
                            } else {
                                egui::Color32::TRANSPARENT
                            };
                            let stroke = if selected {
                                egui::Stroke::new(1.5_f32, TEAL_PRIMARY)
                            } else {
                                egui::Stroke::NONE
                            };
                            let text_col = if selected {
                                TEXT_HEADING
                            } else {
                                TEXT_MUTED
                            };

                            let mut rt = egui::RichText::new(title).size(13.0).color(text_col);
                            if selected {
                                rt = rt.strong();
                            }

                            let btn = egui::Button::new(rt)
                                .fill(fill)
                                .stroke(stroke)
                                .rounding(egui::Rounding::same(8.0_f32))
                                .min_size(egui::vec2(half, 36.0));

                            if ui.add(btn).clicked() {
                                self.tab = tab_val;
                            }
                        }
                    });
                });
            });
    }

    fn render_error_banner(&mut self, ui: &mut egui::Ui) {
        let Some(err_msg) = self.last_error.clone() else {
            return;
        };

        let mut dismiss = false;
        egui::Frame::none()
            .fill(ERR_CARD_BG)
            .stroke(egui::Stroke::new(1.0_f32, ERR_CARD_BORDER))
            .rounding(egui::Rounding::same(10.0_f32))
            .inner_margin(egui::Margin::same(12.0_f32))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Connection Error")
                            .size(13.5)
                            .strong()
                            .color(RED_OUTLINE_TEXT),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let x_btn = egui::Button::new(
                            egui::RichText::new("×")
                                .size(15.0)
                                .strong()
                                .color(RED_OUTLINE_TEXT),
                        )
                        .fill(egui::Color32::TRANSPARENT)
                        .stroke(egui::Stroke::NONE)
                        .min_size(egui::vec2(24.0, 22.0));
                        if ui.add(x_btn).clicked() {
                            dismiss = true;
                        }
                    });
                });
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(err_msg)
                            .size(12.5)
                            .color(ERR_BODY_TEXT),
                    )
                    .wrap(),
                );
            });

        if dismiss {
            self.last_error = None;
        }
    }

    fn render_connected_view(&mut self, ui: &mut egui::Ui) {
        let Some(info) = &self.connected_info else {
            return;
        };
        let secs = info.started_at.elapsed().as_secs();
        let uptime = format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60);

        ui.vertical_centered(|ui| {
            ui.add_space(4.0);
            let (badge_rect, _) =
                ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
            ui.painter()
                .circle_filled(badge_rect.center(), 11.0, OK_PILL_BG);
            ui.painter()
                .circle_filled(badge_rect.center(), 6.0, OK_DOT);
            ui.add_space(4.0);

            ui.label(
                egui::RichText::new("Tunnel Connected")
                    .size(19.0)
                    .strong()
                    .color(OK_DOT),
            );
            let subtitle = if info.mode.is_empty() {
                "Encrypted Direct P2P".to_string()
            } else {
                format!("Encrypted {}", info.mode)
            };
            ui.label(egui::RichText::new(subtitle).size(13.0).color(TEXT_MUTED));
        });

        ui.add_space(10.0);

        egui::Frame::none()
            .fill(INSET_BG)
            .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(egui::Rounding::same(8.0_f32))
            .inner_margin(egui::Margin::same(12.0_f32))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::Grid::new("connected_details_grid")
                    .num_columns(2)
                    .min_col_width(110.0)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new("Role").size(13.0).color(TEXT_MUTED));
                        ui.label(
                            egui::RichText::new(info.role_label)
                                .size(13.0)
                                .strong()
                                .color(TEXT_HEADING),
                        );
                        ui.end_row();

                        ui.label(egui::RichText::new("Tunnel IP").size(13.0).color(TEXT_MUTED));
                        ui.label(
                            egui::RichText::new(&info.tunnel_ip)
                                .monospace()
                                .size(13.0)
                                .color(TEXT_HEADING),
                        );
                        ui.end_row();

                        ui.label(egui::RichText::new("Peer").size(13.0).color(TEXT_MUTED));
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&info.peer_addr)
                                    .monospace()
                                    .size(13.0)
                                    .color(TEXT_BODY),
                            )
                            .wrap(),
                        );
                        ui.end_row();

                        ui.label(egui::RichText::new("Uptime").size(13.0).color(TEXT_MUTED));
                        ui.label(
                            egui::RichText::new(uptime)
                                .monospace()
                                .size(13.0)
                                .color(TEXT_HEADING),
                        );
                        ui.end_row();
                    });
            });

        if info.role_label == "Host" && self.host_nat_mode == HostNatMode::UserspaceNat {
            let snap = self.nat_stats.unwrap_or_default();
            ui.add_space(6.0);
            egui::Frame::none()
                .fill(INSET_BG)
                .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                .rounding(egui::Rounding::same(8.0_f32))
                .inner_margin(egui::Margin::symmetric(12.0_f32, 8.0_f32))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        egui::RichText::new(format!(
                            "Active Flows: TCP {} · UDP {}",
                            snap.active_tcp_flows, snap.active_udp_flows
                        ))
                        .monospace()
                        .size(12.0)
                        .color(TEXT_BODY),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "Traffic: ↓ {} · ↑ {}  (Retransmits: {})",
                            format_bytes(snap.rx_bytes),
                            format_bytes(snap.tx_bytes),
                            snap.tcp_retransmits
                        ))
                        .monospace()
                        .size(12.0)
                        .color(TEAL_TOKEN),
                    );
                });
        }

        ui.add_space(14.0);
        let w = ui.available_width();
        if Self::solid_red_button(ui, "Disconnect", w, 44.0).clicked() {
            self.stop_session();
        }
    }

    fn render_spinner_view(&mut self, ui: &mut egui::Ui, status_title: &str) {
        ui.vertical_centered(|ui| {
            ui.add_space(12.0);
            ui.add(egui::Spinner::new().size(28.0).color(TEAL_PRIMARY));
            ui.add_space(10.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(status_title)
                        .size(14.5)
                        .strong()
                        .color(TEXT_HEADING),
                )
                .wrap(),
            );
            ui.add_space(12.0);
        });

        if self.state != SessionState::Stopping {
            let w = ui.available_width();
            if Self::outline_red_button(ui, "Cancel", w, 40.0).clicked() {
                self.stop_session();
            }
        }
    }

    fn render_host_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        match self.state {
            SessionState::Idle => {
                ui.label(
                    egui::RichText::new("Share Your Connection")
                        .size(15.0)
                        .strong()
                        .color(TEXT_HEADING),
                );
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(
                            "Create a direct encrypted tunnel to another Windows PC with no relay server.",
                        )
                        .size(13.0)
                        .color(TEXT_MUTED),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                egui::Frame::none()
                    .fill(INSET_BG)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(egui::Rounding::same(8.0_f32))
                    .inner_margin(egui::Margin::same(10.0_f32))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            egui::RichText::new("Host NAT Mode")
                                .size(12.5)
                                .strong()
                                .color(TEXT_BODY),
                        );
                        ui.add_space(2.0);
                        for (mode, title, subtitle) in [
                            (
                                HostNatMode::UserspaceNat,
                                "Userspace NAT (Recommended)",
                                "Pure-Rust TCP/UDP NAT · No WinNAT or ICS needed",
                            ),
                            (
                                HostNatMode::KernelNat,
                                "Windows Kernel NAT (Legacy)",
                                "Wintun + WinNAT / ICS",
                            ),
                            (
                                HostNatMode::TunnelOnly,
                                "Tunnel Only",
                                "Private 10.13.13.x tunnel · No internet sharing",
                            ),
                        ] {
                            ui.radio_value(
                                &mut self.host_nat_mode,
                                mode,
                                egui::RichText::new(title).size(13.0).color(TEXT_HEADING),
                            );
                            ui.indent(format!("nat_hint_{title}"), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(subtitle)
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    )
                                    .wrap(),
                                );
                            });
                        }
                    });

                ui.add_space(8.0);
                let w = ui.available_width();
                if Self::primary_teal_button(ui, "Start Hosting", w, 46.0, true).clicked() {
                    self.start_hosting();
                }
            }
            SessionState::Discovering => {
                self.render_spinner_view(ui, "Discovering network & NAT...");
            }
            SessionState::Punching => {
                self.render_spinner_view(ui, "Punching direct P2P link...");
            }
            SessionState::Handshaking => {
                self.render_spinner_view(ui, "Authenticating encrypted session...");
            }
            SessionState::Stopping => {
                self.render_spinner_view(ui, "Cleaning up routes & firewall...");
            }
            SessionState::WaitingForAnswer => {
                Self::render_nat_strip(
                    ui,
                    &self.host_lan_ip,
                    &self.host_stun,
                    &self.host_nat_type,
                );

                // Step 1 Block: Read-only invite token (button strictly on header row)
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("1. Send this invite code")
                            .size(14.0)
                            .strong()
                            .color(TEXT_HEADING),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if Self::copy_button(ui, "Copy Invite", self.copied_offer_at, false) {
                            ctx.copy_text(self.host_offer.clone());
                            self.copied_offer_at = Some(Instant::now());
                        }
                    });
                });

                egui::Frame::none()
                    .fill(INSET_BG)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(egui::Rounding::same(8.0_f32))
                    .inner_margin(egui::Margin::same(10.0_f32))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&self.host_offer)
                                    .monospace()
                                    .size(12.0)
                                    .color(TEAL_TOKEN),
                            )
                            .selectable(true)
                            .wrap(),
                        );
                    });

                // Subtle 1px horizontal divider
                let div_w = ui.available_width();
                let (div_rect, _) =
                    ui.allocate_exact_size(egui::vec2(div_w, 6.0), egui::Sense::hover());
                ui.painter().hline(
                    div_rect.x_range(),
                    div_rect.center().y,
                    egui::Stroke::new(1.0_f32, CARD_BORDER),
                );

                // Step 2 Block: Paste reply code
                ui.label(
                    egui::RichText::new("2. Paste peer's reply code")
                        .size(14.0)
                        .strong()
                        .color(TEXT_HEADING),
                );

                let edit_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.answer_input)
                        .desired_width(f32::INFINITY)
                        .hint_text("tvpn2a:...")
                        .margin(egui::Margin::symmetric(10.0_f32, 9.0_f32))
                        .font(egui::TextStyle::Monospace),
                );

                let clean_answer = sanitize_token(&self.answer_input);
                let answer_valid = clean_answer.starts_with("tvpn2a:");
                if !self.answer_input.trim().is_empty() && !answer_valid {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new("Reply code should start with tvpn2a:")
                                .size(12.0)
                                .color(WARN_DOT),
                        )
                        .wrap(),
                    );
                }

                if edit_resp.lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    && answer_valid
                {
                    self.submit_host_answer(clean_answer.clone());
                }

                // Bottom button row: 68% Connect Peer | 32% Stop
                let gap = 8.0_f32;
                let total_w = ui.available_width();
                let left_w = ((total_w - gap) * 0.68).floor().max(120.0);
                let right_w = (total_w - gap - left_w).max(70.0);

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    if Self::primary_teal_button(ui, "Connect Peer", left_w, 42.0, answer_valid)
                        .clicked()
                    {
                        self.submit_host_answer(clean_answer);
                    }
                    if Self::outline_red_button(ui, "Stop", right_w, 42.0).clicked() {
                        self.stop_session();
                    }
                });
            }
            SessionState::Connected => {
                self.render_connected_view(ui);
            }
        }
    }

    fn render_join_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        match self.state {
            SessionState::Idle => {
                ui.label(
                    egui::RichText::new("Connect to a Host")
                        .size(15.0)
                        .strong()
                        .color(TEXT_HEADING),
                );
                ui.label(
                    egui::RichText::new("Invite Code")
                        .size(13.0)
                        .strong()
                        .color(TEXT_BODY),
                );

                ui.add(
                    egui::TextEdit::multiline(&mut self.invite_input)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste tvpn2o:... or tvpn1:... invite code")
                        .margin(egui::Margin::symmetric(10.0_f32, 9.0_f32))
                        .font(egui::TextStyle::Monospace),
                );

                let clean_invite = sanitize_token(&self.invite_input);
                let invite_valid =
                    clean_invite.starts_with("tvpn2o:") || clean_invite.starts_with("tvpn1:");

                if !self.invite_input.trim().is_empty() && !invite_valid {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new("Invite code should start with tvpn2o: or tvpn1:")
                                .size(12.0)
                                .color(WARN_DOT),
                        )
                        .wrap(),
                    );
                }

                egui::Frame::none()
                    .fill(INSET_BG)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(egui::Rounding::same(8.0_f32))
                    .inner_margin(egui::Margin::same(10.0_f32))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.checkbox(
                            &mut self.full_tunnel,
                            egui::RichText::new("Route all internet traffic (Full Tunnel)")
                                .size(13.0)
                                .color(TEXT_BODY),
                        );
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(
                                    "Uncheck for local tunnel-only mode (10.13.13.x without changing your internet route).",
                                )
                                .size(12.0)
                                .color(TEXT_MUTED),
                            )
                            .wrap(),
                        );
                    });

                ui.add_space(4.0);
                let w = ui.available_width();
                if Self::primary_teal_button(ui, "Connect", w, 46.0, invite_valid).clicked() {
                    self.start_joining(clean_invite);
                }
            }
            SessionState::Discovering => {
                self.render_spinner_view(ui, "Discovering network & NAT...");
            }
            SessionState::Handshaking => {
                self.render_spinner_view(ui, "Authenticating encrypted session...");
            }
            SessionState::Stopping => {
                self.render_spinner_view(ui, "Cleaning up routes & firewall...");
            }
            SessionState::WaitingForAnswer => {
                self.render_spinner_view(ui, "Preparing direct connection...");
            }
            SessionState::Punching => {
                if self.client_answer.is_empty() {
                    self.render_spinner_view(ui, "Connecting to peer...");
                } else {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Send this reply code back to the host")
                                .size(14.0)
                                .strong()
                                .color(TEXT_HEADING),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if Self::copy_button(ui, "Copy Reply", self.copied_answer_at, true) {
                                ctx.copy_text(self.client_answer.clone());
                                self.copied_answer_at = Some(Instant::now());
                            }
                        });
                    });

                    egui::Frame::none()
                        .fill(INSET_BG)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(egui::Rounding::same(8.0_f32))
                        .inner_margin(egui::Margin::same(10.0_f32))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&self.client_answer)
                                        .monospace()
                                        .size(12.0)
                                        .color(TEAL_TOKEN),
                                )
                                .selectable(true)
                                .wrap(),
                            );
                        });

                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(16.0).color(WARN_DOT));
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(
                                    "Punching direct connection... waiting for host",
                                )
                                .size(13.0)
                                .color(TEXT_BODY),
                            )
                            .wrap(),
                        );
                    });

                    Self::render_nat_strip(
                        ui,
                        &self.join_lan_ip,
                        &self.join_stun,
                        &self.join_nat_type,
                    );

                    ui.add_space(4.0);
                    let w = ui.available_width();
                    if Self::outline_red_button(ui, "Cancel", w, 40.0).clicked() {
                        self.stop_session();
                    }
                }
            }
            SessionState::Connected => {
                self.render_connected_view(ui);
            }
        }
    }
}

impl eframe::App for TinyVpnApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background_events();

        if self.state != SessionState::Idle
            || self.cleanup_rx.is_some()
            || self.copy_toast_active()
        {
            ctx.request_repaint_after(Duration::from_millis(100));
        }

        // Graceful shutdown on window close so firewall/NAT/Wintun guards drop cleanly.
        if ctx.input(|i| i.viewport().close_requested()) && !self.is_idle() {
            if self.closing_since.is_none() {
                self.closing_since = Some(Instant::now());
                self.stop_session();
            }
            if self
                .closing_since
                .is_some_and(|t| t.elapsed() < Duration::from_millis(2500))
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
        }
        if let Some(started) = self.closing_since {
            if self.is_idle() || started.elapsed() >= Duration::from_millis(2500) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        self.render_header(ctx);
        self.render_footer(ctx);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG_CANVAS)
                    .inner_margin(egui::Margin::same(16.0_f32)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 14.0;

                        self.render_mode_switcher(ui);
                        self.render_error_banner(ui);

                        egui::Frame::none()
                            .fill(CARD_BG)
                            .stroke(egui::Stroke::new(1.0_f32, CARD_BORDER))
                            .rounding(egui::Rounding::same(12.0_f32))
                            .inner_margin(egui::Margin::same(18.0_f32))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 10.0;

                                if self.state == SessionState::Connected {
                                    self.render_connected_view(ui);
                                } else {
                                    match self.tab {
                                        ActiveTab::Host => self.render_host_card(ui, ctx),
                                        ActiveTab::Join => self.render_join_card(ui, ctx),
                                    }
                                }
                            });
                    });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if !self.is_idle() {
            if let Some(cancel) = &self.session_cancel {
                cancel.store(true, Ordering::Relaxed);
            }
            routing::request_shutdown();
            self.answer_tx.take();
            if let Some(handle) = self.worker_handle.take() {
                let deadline = Instant::now() + Duration::from_millis(2500);
                while !handle.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                if handle.is_finished() {
                    let _ = handle.join();
                }
            }
        }
    }
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("TinyVPN")
        .with_inner_size([480.0, 650.0])
        .with_min_inner_size([440.0, 560.0])
        .with_resizable(true);

    if let Some(icon) = load_embedded_icon() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "TinyVPN",
        options,
        Box::new(|cc| Ok(Box::new(TinyVpnApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::{format_bytes, sanitize_token};

    #[test]
    fn format_bytes_human_readable() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
    }

    #[test]
    fn sanitize_token_strips_cli_prefix_and_whitespace() {
        assert_eq!(
            sanitize_token("  tiny-vpn join tvpn2o:abcDEF_123 \n"),
            "tvpn2o:abcDEF_123"
        );
        assert_eq!(sanitize_token("\ttvpn2a:xyz_987\r\n  "), "tvpn2a:xyz_987");
        assert_eq!(
            sanitize_token("Send this:\n  tvpn1:payload123\nNext step"),
            "tvpn1:payload123"
        );
    }

    #[test]
    fn sanitize_token_collapses_whitespace_when_no_prefix() {
        assert_eq!(sanitize_token("  foo  bar\n"), "foobar");
    }
}
