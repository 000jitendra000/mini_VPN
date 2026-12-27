//! Sans-I/O Transmission Control Block (Phase 4 hardened RFC 9293 + RFC 7323 TCP).
//!
//! Features:
//! - RFC 7323 Window Scaling (up to 256 KiB receive buffer / 512 KiB send buffer)
//! - Wraparound-safe out-of-order receive queue + out-of-order `FIN`
//! - RTO retransmission with exponential backoff & `MAX_RETRANSMITS` abort
//! - 3-duplicate-ACK Fast Retransmit & simple slow-start / congestion-avoidance `cwnd`
//! - Zero-window persist probing
//!
//! Zero OS dependencies, zero `unsafe`, zero new crates.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::nat::wire::{
    build_tcp_segment, Ipv4Header, TcpHeader, TcpOptions, TcpPacket, PROTO_TCP, TCP_FLAG_ACK,
    TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};

pub const UNSCALED_TCP_RECV_BUF_CAP: usize = 65_535;
pub const SCALED_TCP_RECV_BUF_CAP: usize = 262_144;
pub const DEFAULT_TCP_SEND_BUF_CAP: usize = 524_288;
pub const OUR_WINDOW_SCALE_SHIFT: u8 = 4;

pub const MAX_OOO_SEGMENTS: usize = 64;
pub const MAX_OOO_BYTES: usize = 262_144;

pub const INITIAL_RTO: Duration = Duration::from_millis(200);
pub const MAX_RTO: Duration = Duration::from_millis(6_400);
pub const MAX_RETRANSMITS: u8 = 10;

pub const INITIAL_PERSIST_INTERVAL: Duration = Duration::from_millis(500);
pub const MAX_PERSIST_INTERVAL: Duration = Duration::from_secs(5);

const MAX_SEGMENTS_PER_TICK: usize = 16;

// ============================================================================
// 32-bit Wrapping Sequence Number Arithmetic (RFC 9293)
// ============================================================================

#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
pub fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

// ============================================================================
// Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlowKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Connecting,
    SynReceived,
    Established,
    CloseWait,
    LastAck,
    FinWait1,
    FinWait2,
    Closing,
    TimeWait,
    Closed,
}

#[derive(Debug, Default)]
pub struct TcbEffects {
    pub outbound_packets: Vec<Vec<u8>>,
    pub upstream_shutdown_write: bool,
    pub close_upstream: bool,
}

pub struct Tcb {
    pub key: TcpFlowKey,
    pub state: TcpState,

    pub iss: u32,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub snd_wnd: u32,
    pub fin_sent_seq: Option<u32>,

    pub irs: u32,
    pub rcv_nxt: u32,

    pub our_mss: u16,
    pub peer_mss: u16,

    // RFC 7323 Window Scaling
    pub window_scaling_enabled: bool,
    pub peer_wnd_shift: u8,
    pub our_wnd_shift: u8,
    pub recv_buf_cap: usize,

    // Buffers
    pub to_upstream: VecDeque<u8>,
    pub unacked_to_client: VecDeque<u8>,
    pub pending_to_client: VecDeque<u8>,

    // Out-of-order receive queue (wraparound-safe, ordered by seq.wrapping_sub(rcv_nxt))
    ooo_segments: Vec<(u32, Vec<u8>)>,
    ooo_bytes: usize,
    ooo_fin_seq: Option<u32>,

    // Retransmission, fast retransmit, congestion control, and persist probe
    pub rto: Duration,
    pub retransmit_deadline: Option<Instant>,
    pub retransmit_count: u8,
    pub dup_ack_count: u8,
    pub last_ack_wnd: u32,
    pub cwnd: u32,
    pub ssthresh: u32,

    pub persist_interval: Duration,
    pub persist_deadline: Option<Instant>,

    // Observability counters
    pub retransmits_sent: u64,
    pub fast_retransmits_sent: u64,
    pub ooo_buffered: u64,

    pub upstream_eof: bool,
    pub last_active: Instant,
    pub time_wait_since: Option<Instant>,
}

impl Tcb {
    pub fn new_from_syn(
        key: TcpFlowKey,
        syn_hdr: &TcpHeader,
        syn_opts: &TcpOptions,
        iss: u32,
        mtu: u16,
        now: Instant,
    ) -> Self {
        let our_mss = mtu.saturating_sub(40).max(536);
        let peer_mss = syn_opts.mss.unwrap_or(536).min(our_mss).max(536);
        let rcv_nxt = syn_hdr.seq_num.wrapping_add(1);

        let (window_scaling_enabled, peer_wnd_shift, our_wnd_shift, recv_buf_cap) =
            match syn_opts.window_scale {
                Some(peer_shift) => (
                    true,
                    peer_shift.min(14),
                    OUR_WINDOW_SCALE_SHIFT,
                    SCALED_TCP_RECV_BUF_CAP,
                ),
                None => (false, 0, 0, UNSCALED_TCP_RECV_BUF_CAP),
            };

        let init_cwnd = (10u32).saturating_mul(peer_mss as u32);
        let init_wnd = syn_hdr.window_size as u32; // SYN window is never scaled (RFC 7323)

        Self {
            key,
            state: TcpState::Connecting,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            snd_wnd: init_wnd,
            fin_sent_seq: None,
            irs: syn_hdr.seq_num,
            rcv_nxt,
            our_mss,
            peer_mss,
            window_scaling_enabled,
            peer_wnd_shift,
            our_wnd_shift,
            recv_buf_cap,
            to_upstream: VecDeque::new(),
            unacked_to_client: VecDeque::new(),
            pending_to_client: VecDeque::new(),
            ooo_segments: Vec::new(),
            ooo_bytes: 0,
            ooo_fin_seq: None,
            rto: INITIAL_RTO,
            retransmit_deadline: None,
            retransmit_count: 0,
            dup_ack_count: 0,
            last_ack_wnd: init_wnd,
            cwnd: init_cwnd,
            ssthresh: u32::MAX,
            persist_interval: INITIAL_PERSIST_INTERVAL,
            persist_deadline: None,
            retransmits_sent: 0,
            fast_retransmits_sent: 0,
            ooo_buffered: 0,
            upstream_eof: false,
            last_active: now,
            time_wait_since: None,
        }
    }

    /// Available bytes in `to_upstream`.
    pub fn rcv_wnd(&self) -> usize {
        self.recv_buf_cap.saturating_sub(self.to_upstream.len())
    }

    /// Wire-encoded receive window field for the current state (RFC 7323).
    pub fn advertised_window(&self, is_syn_ack: bool) -> u16 {
        let avail = self.rcv_wnd();
        if is_syn_ack {
            avail.min(u16::MAX as usize) as u16
        } else {
            ((avail >> self.our_wnd_shift).min(u16::MAX as usize)) as u16
        }
    }

    pub fn can_accept_upstream_data(&self) -> bool {
        matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && !self.upstream_eof
            && self.pending_to_client.len() + self.unacked_to_client.len()
                < DEFAULT_TCP_SEND_BUF_CAP
    }

    fn syn_ack_options(&self) -> TcpOptions {
        TcpOptions {
            mss: Some(self.our_mss),
            window_scale: if self.window_scaling_enabled {
                Some(self.our_wnd_shift)
            } else {
                None
            },
            sack_permitted: false,
        }
    }

    fn build_packet(
        &self,
        seq_num: u32,
        ack_num: u32,
        flags: u8,
        options: &TcpOptions,
        payload: &[u8],
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> Option<Vec<u8>> {
        let is_syn_ack = (flags & TCP_FLAG_SYN) != 0;
        let hdr = TcpHeader {
            src_port: self.key.dst_port,
            dst_port: self.key.client_port,
            seq_num,
            ack_num,
            flags,
            window_size: self.advertised_window(is_syn_ack),
            urgent_ptr: 0,
        };
        let seg = build_tcp_segment(
            self.key.dst_ip,
            self.key.client_ip,
            &hdr,
            options,
            payload,
        )
        .ok()?;
        Ipv4Header::write_packet(
            self.key.dst_ip,
            self.key.client_ip,
            PROTO_TCP,
            next_ip_id(),
            64,
            &seg,
        )
        .ok()
    }

    pub fn build_ack_packet(&self, next_ip_id: &mut dyn FnMut() -> u16) -> Option<Vec<u8>> {
        self.build_packet(
            self.snd_nxt,
            self.rcv_nxt,
            TCP_FLAG_ACK,
            &TcpOptions::default(),
            b"",
            next_ip_id,
        )
    }

    fn update_persist_timer(&mut self, now: Instant) {
        let need_persist = matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && self.snd_wnd == 0
            && !self.pending_to_client.is_empty()
            && self.unacked_to_client.is_empty();
        if need_persist {
            if self.persist_deadline.is_none() {
                self.persist_deadline = Some(now + self.persist_interval);
            }
        } else {
            self.persist_deadline = None;
            self.persist_interval = INITIAL_PERSIST_INTERVAL;
        }
    }

    fn retransmit_leading(&self, next_ip_id: &mut dyn FnMut() -> u16) -> Option<Vec<u8>> {
        if self.state == TcpState::SynReceived {
            return self.build_packet(
                self.iss,
                self.rcv_nxt,
                TCP_FLAG_SYN | TCP_FLAG_ACK,
                &self.syn_ack_options(),
                b"",
                next_ip_id,
            );
        }
        if !self.unacked_to_client.is_empty() {
            let len = self.unacked_to_client.len().min(self.peer_mss as usize);
            let chunk: Vec<u8> = self.unacked_to_client.iter().take(len).copied().collect();
            return self.build_packet(
                self.snd_una,
                self.rcv_nxt,
                TCP_FLAG_ACK | TCP_FLAG_PSH,
                &TcpOptions::default(),
                &chunk,
                next_ip_id,
            );
        }
        if let Some(fin_seq) = self.fin_sent_seq {
            if seq_le(self.snd_una, fin_seq) {
                return self.build_packet(
                    fin_seq,
                    self.rcv_nxt,
                    TCP_FLAG_FIN | TCP_FLAG_ACK,
                    &TcpOptions::default(),
                    b"",
                    next_ip_id,
                );
            }
        }
        None
    }

    fn insert_ooo_segment(&mut self, seg_seq: u32, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let rel = seg_seq.wrapping_sub(self.rcv_nxt) as usize;
        if rel >= self.recv_buf_cap {
            return;
        }

        // Replace duplicate start sequence only if the new payload is longer.
        if let Some(pos) = self.ooo_segments.iter().position(|(s, _)| *s == seg_seq) {
            if data.len() > self.ooo_segments[pos].1.len() {
                let extra = data.len() - self.ooo_segments[pos].1.len();
                if self.ooo_bytes + extra <= MAX_OOO_BYTES {
                    self.ooo_bytes += extra;
                    self.ooo_segments[pos].1 = data.to_vec();
                    self.ooo_buffered += 1;
                }
            }
            return;
        }

        if self.ooo_segments.len() >= MAX_OOO_SEGMENTS
            || self.ooo_bytes + data.len() > MAX_OOO_BYTES
        {
            return;
        }

        self.ooo_bytes += data.len();
        self.ooo_segments.push((seg_seq, data.to_vec()));
        self.ooo_buffered += 1;
    }

    fn drain_ooo_segments(&mut self) -> bool {
        let mut advanced = false;
        loop {
            let Some(next_idx) = self
                .ooo_segments
                .iter()
                .enumerate()
                .filter(|(_, (s, _))| seq_le(*s, self.rcv_nxt))
                .min_by_key(|(_, (s, _))| s.wrapping_sub(self.rcv_nxt))
                .map(|(idx, _)| idx)
            else {
                break;
            };

            let (seg_seq, data) = self.ooo_segments.swap_remove(next_idx);
            self.ooo_bytes = self.ooo_bytes.saturating_sub(data.len());

            let already = self.rcv_nxt.wrapping_sub(seg_seq) as usize;
            if already >= data.len() {
                continue;
            }
            let fresh = &data[already..];
            let avail = self.rcv_wnd();
            if avail == 0 {
                // Keep unaccepted remainder queued so it can be drained once space frees.
                let new_seq = self.rcv_nxt;
                self.ooo_bytes += fresh.len();
                self.ooo_segments.push((new_seq, fresh.to_vec()));
                break;
            }
            let accept = fresh.len().min(avail);
            self.to_upstream.extend(&fresh[..accept]);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(accept as u32);
            advanced = true;

            if accept < fresh.len() {
                let rem = &fresh[accept..];
                let new_seq = self.rcv_nxt;
                self.ooo_bytes += rem.len();
                self.ooo_segments.push((new_seq, rem.to_vec()));
                break;
            }
        }
        advanced
    }

    fn apply_in_order_fin(&mut self, fin_acked_now: bool, now: Instant, effects: &mut TcbEffects) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        match self.state {
            TcpState::Established => {
                self.state = TcpState::CloseWait;
                effects.upstream_shutdown_write = true;
            }
            TcpState::FinWait1 => {
                if fin_acked_now {
                    self.state = TcpState::TimeWait;
                    self.time_wait_since = Some(now);
                } else {
                    self.state = TcpState::Closing;
                }
            }
            TcpState::FinWait2 => {
                self.state = TcpState::TimeWait;
                self.time_wait_since = Some(now);
            }
            _ => {}
        }
    }

    pub fn on_upstream_connected(
        &mut self,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> TcbEffects {
        let mut effects = TcbEffects::default();
        if self.state != TcpState::Connecting {
            return effects;
        }
        self.last_active = now;
        self.state = TcpState::SynReceived;
        if let Some(pkt) = self.build_packet(
            self.iss,
            self.rcv_nxt,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
            &self.syn_ack_options(),
            b"",
            next_ip_id,
        ) {
            effects.outbound_packets.push(pkt);
        }
        self.snd_nxt = self.iss.wrapping_add(1);
        self.retransmit_deadline = Some(now + self.rto);
        effects
    }

    pub fn on_upstream_connect_failed(
        &mut self,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> TcbEffects {
        let mut effects = TcbEffects::default();
        self.last_active = now;
        self.state = TcpState::Closed;
        self.retransmit_deadline = None;
        self.persist_deadline = None;
        effects.close_upstream = true;
        if let Some(pkt) = self.build_packet(
            0,
            self.rcv_nxt,
            TCP_FLAG_RST | TCP_FLAG_ACK,
            &TcpOptions::default(),
            b"",
            next_ip_id,
        ) {
            effects.outbound_packets.push(pkt);
        }
        effects
    }

    pub fn on_upstream_error(
        &mut self,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> TcbEffects {
        let mut effects = TcbEffects::default();
        self.last_active = now;
        if self.state == TcpState::Closed {
            return effects;
        }
        self.state = TcpState::Closed;
        self.retransmit_deadline = None;
        self.persist_deadline = None;
        effects.close_upstream = true;
        if let Some(pkt) = self.build_packet(
            self.snd_nxt,
            self.rcv_nxt,
            TCP_FLAG_RST | TCP_FLAG_ACK,
            &TcpOptions::default(),
            b"",
            next_ip_id,
        ) {
            effects.outbound_packets.push(pkt);
        }
        effects
    }

    pub fn on_upstream_data(
        &mut self,
        data: &[u8],
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> TcbEffects {
        let mut effects = TcbEffects::default();
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) || data.is_empty() {
            return effects;
        }
        self.last_active = now;
        self.pending_to_client.extend(data);
        effects.outbound_packets = self.flush_to_client(now, next_ip_id);
        effects
    }

    pub fn on_upstream_eof(
        &mut self,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> TcbEffects {
        let mut effects = TcbEffects::default();
        self.last_active = now;
        self.upstream_eof = true;
        effects.outbound_packets = self.flush_to_client(now, next_ip_id);
        effects
    }

    /// Periodic timer hook handling RTO exponential backoff, `MAX_RETRANSMITS`
    /// abort, and zero-window persist probes.
    pub fn on_tick(
        &mut self,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> TcbEffects {
        let mut effects = TcbEffects::default();
        if matches!(self.state, TcpState::Closed | TcpState::Connecting | TcpState::TimeWait) {
            return effects;
        }

        // 1. RTO retransmission check
        if let Some(dl) = self.retransmit_deadline {
            if now >= dl {
                if self.retransmit_count >= MAX_RETRANSMITS {
                    self.state = TcpState::Closed;
                    self.retransmit_deadline = None;
                    self.persist_deadline = None;
                    effects.close_upstream = true;
                    if let Some(pkt) = self.build_packet(
                        self.snd_nxt,
                        self.rcv_nxt,
                        TCP_FLAG_RST | TCP_FLAG_ACK,
                        &TcpOptions::default(),
                        b"",
                        next_ip_id,
                    ) {
                        effects.outbound_packets.push(pkt);
                    }
                    return effects;
                }

                let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
                self.retransmit_count += 1;
                self.retransmits_sent += 1;
                self.ssthresh = (in_flight / 2).max(2 * self.peer_mss as u32);
                self.cwnd = 2 * self.peer_mss as u32;
                self.rto = (self.rto * 2).min(MAX_RTO);
                self.retransmit_deadline = Some(now + self.rto);

                if let Some(pkt) = self.retransmit_leading(next_ip_id) {
                    effects.outbound_packets.push(pkt);
                }
                return effects;
            }
        }

        // 2. Zero-window persist probe check
        self.update_persist_timer(now);
        if let Some(dl) = self.persist_deadline {
            if now >= dl {
                if let Some(pkt) = self.build_packet(
                    self.snd_una.wrapping_sub(1),
                    self.rcv_nxt,
                    TCP_FLAG_ACK,
                    &TcpOptions::default(),
                    b"",
                    next_ip_id,
                ) {
                    effects.outbound_packets.push(pkt);
                }
                self.persist_interval = (self.persist_interval * 2).min(MAX_PERSIST_INTERVAL);
                self.persist_deadline = Some(now + self.persist_interval);
            }
        }

        effects
    }

    pub fn on_client_segment(
        &mut self,
        tcp: &TcpPacket<'_>,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> TcbEffects {
        let mut effects = TcbEffects::default();
        self.last_active = now;

        if self.state == TcpState::Closed {
            return effects;
        }

        let flags = tcp.header.flags;
        let seg_seq = tcp.header.seq_num;
        let seg_ack = tcp.header.ack_num;
        let has_syn = (flags & TCP_FLAG_SYN) != 0;
        let has_ack = (flags & TCP_FLAG_ACK) != 0;
        let has_rst = (flags & TCP_FLAG_RST) != 0;
        let has_fin = (flags & TCP_FLAG_FIN) != 0;

        // 1. RST handling (never reply to RST with RST).
        if has_rst {
            let win_end = self.rcv_nxt.wrapping_add(self.rcv_wnd() as u32);
            let in_window = self.state == TcpState::SynReceived
                || seg_seq == self.rcv_nxt
                || (seq_ge(seg_seq, self.rcv_nxt) && seq_lt(seg_seq, win_end));
            if in_window {
                self.state = TcpState::Closed;
                self.retransmit_deadline = None;
                self.persist_deadline = None;
                effects.close_upstream = true;
            }
            return effects;
        }

        // 2. Duplicate SYN handling.
        if has_syn {
            match self.state {
                TcpState::Connecting => return effects,
                TcpState::SynReceived => {
                    if let Some(pkt) = self.build_packet(
                        self.iss,
                        self.rcv_nxt,
                        TCP_FLAG_SYN | TCP_FLAG_ACK,
                        &self.syn_ack_options(),
                        b"",
                        next_ip_id,
                    ) {
                        effects.outbound_packets.push(pkt);
                    }
                    return effects;
                }
                _ => {
                    if let Some(pkt) = self.build_ack_packet(next_ip_id) {
                        effects.outbound_packets.push(pkt);
                    }
                    return effects;
                }
            }
        }

        if self.state == TcpState::Connecting {
            return effects;
        }

        // 3. ACK processing (including window scaling & Fast Retransmit).
        let mut fin_acked_now = false;
        let seg_wnd = (tcp.header.window_size as u32) << self.peer_wnd_shift;
        if has_ack {
            let ack_valid = seq_le(self.snd_una, seg_ack) && seq_le(seg_ack, self.snd_nxt);
            if ack_valid {
                if self.state == TcpState::SynReceived {
                    if seg_ack == self.iss.wrapping_add(1) {
                        self.snd_una = seg_ack;
                        self.snd_wnd = seg_wnd;
                        self.last_ack_wnd = seg_wnd;
                        self.retransmit_deadline = None;
                        self.retransmit_count = 0;
                        self.dup_ack_count = 0;
                        self.rto = INITIAL_RTO;
                        self.state = TcpState::Established;
                    } else {
                        return effects;
                    }
                } else if seq_gt(seg_ack, self.snd_una) {
                    let acked_bytes = seg_ack.wrapping_sub(self.snd_una);
                    self.snd_wnd = seg_wnd;
                    self.last_ack_wnd = seg_wnd;
                    let drain_n = (acked_bytes as usize).min(self.unacked_to_client.len());
                    if drain_n > 0 {
                        self.unacked_to_client.drain(..drain_n);
                    }
                    self.snd_una = seg_ack;

                    self.dup_ack_count = 0;
                    self.retransmit_count = 0;
                    self.rto = INITIAL_RTO;

                    // Simple cwnd growth: slow start vs congestion avoidance.
                    if self.cwnd < self.ssthresh {
                        self.cwnd = self
                            .cwnd
                            .saturating_add(acked_bytes)
                            .min(DEFAULT_TCP_SEND_BUF_CAP as u32);
                    } else {
                        let inc = ((self.peer_mss as u32).saturating_mul(self.peer_mss as u32)
                            / self.cwnd.max(1))
                        .max(1);
                        self.cwnd = self
                            .cwnd
                            .saturating_add(inc)
                            .min(DEFAULT_TCP_SEND_BUF_CAP as u32);
                    }

                    if self.snd_una == self.snd_nxt {
                        self.retransmit_deadline = None;
                    } else {
                        self.retransmit_deadline = Some(now + self.rto);
                    }

                    if let Some(fin_seq) = self.fin_sent_seq {
                        if seq_ge(seg_ack, fin_seq.wrapping_add(1)) {
                            fin_acked_now = true;
                            match self.state {
                                TcpState::LastAck => {
                                    self.state = TcpState::Closed;
                                    self.retransmit_deadline = None;
                                    self.persist_deadline = None;
                                    effects.close_upstream = true;
                                    return effects;
                                }
                                TcpState::FinWait1 => {
                                    self.state = TcpState::FinWait2;
                                }
                                TcpState::Closing => {
                                    self.state = TcpState::TimeWait;
                                    self.time_wait_since = Some(now);
                                }
                                _ => {}
                            }
                        }
                    }
                } else {
                    // seg_ack == snd_una
                    let is_pure_dup_ack = tcp.data.is_empty()
                        && !has_fin
                        && seg_wnd == self.last_ack_wnd
                        && self.snd_una != self.snd_nxt;
                    if is_pure_dup_ack {
                        self.dup_ack_count = self.dup_ack_count.saturating_add(1);
                        if self.dup_ack_count == 3 {
                            let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
                            self.ssthresh = (in_flight / 2).max(2 * self.peer_mss as u32);
                            self.cwnd = self.ssthresh;
                            self.fast_retransmits_sent += 1;
                            self.retransmit_deadline = Some(now + self.rto);
                            if let Some(pkt) = self.retransmit_leading(next_ip_id) {
                                effects.outbound_packets.push(pkt);
                            }
                        }
                    } else {
                        // Window update or non-pure ACK
                        self.snd_wnd = seg_wnd;
                        self.last_ack_wnd = seg_wnd;
                        if seg_wnd > 0 {
                            self.dup_ack_count = 0;
                        }
                    }
                }
            }
        }

        // 4. Client payload processing (in-order, overlapping, and wraparound-safe OOO buffering).
        let mut need_ack = false;
        let payload = tcp.data;
        if matches!(
            self.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        ) && !payload.is_empty()
        {
            if seq_le(seg_seq, self.rcv_nxt) {
                let already = self.rcv_nxt.wrapping_sub(seg_seq) as usize;
                if already < payload.len() {
                    let fresh = &payload[already..];
                    let avail = self.rcv_wnd();
                    let accept = fresh.len().min(avail);
                    if accept > 0 {
                        self.to_upstream.extend(&fresh[..accept]);
                        self.rcv_nxt = self.rcv_nxt.wrapping_add(accept as u32);
                        let _ = self.drain_ooo_segments();
                        need_ack = true;
                    } else {
                        need_ack = true;
                    }
                } else {
                    // Duplicate already-received data: re-ACK rcv_nxt.
                    need_ack = true;
                }
            } else {
                // Out-of-order segment: buffer and immediately emit dup-ACK.
                self.insert_ooo_segment(seg_seq, payload);
                need_ack = true;
            }
        }

        // 5. Client FIN processing (including out-of-order FIN).
        if has_fin {
            if self.state == TcpState::TimeWait {
                self.time_wait_since = Some(now);
                need_ack = true;
            } else {
                let fin_seq = seg_seq.wrapping_add(payload.len() as u32);
                if fin_seq == self.rcv_nxt {
                    self.ooo_fin_seq = None;
                    self.apply_in_order_fin(fin_acked_now, now, &mut effects);
                    need_ack = true;
                } else if seq_gt(fin_seq, self.rcv_nxt) {
                    let rel = fin_seq.wrapping_sub(self.rcv_nxt) as usize;
                    if rel <= self.recv_buf_cap {
                        self.ooo_fin_seq = Some(fin_seq);
                    }
                    need_ack = true;
                }
            }
        } else if let Some(fin_seq) = self.ooo_fin_seq {
            // Check whether gap-filling just made a previously buffered FIN contiguous.
            if fin_seq == self.rcv_nxt
                && matches!(
                    self.state,
                    TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                )
            {
                self.ooo_fin_seq = None;
                self.apply_in_order_fin(fin_acked_now, now, &mut effects);
                need_ack = true;
            }
        }

        // 6. Update persist timer & flush any newly unblocked data/FIN.
        self.update_persist_timer(now);
        let flushed = self.flush_to_client(now, next_ip_id);
        let flushed_any = !flushed.is_empty();
        effects.outbound_packets.extend(flushed);

        if need_ack && !flushed_any {
            if let Some(ack_pkt) = self.build_ack_packet(next_ip_id) {
                effects.outbound_packets.push(ack_pkt);
            }
        }

        effects
    }

    /// Segment and transmit queued `pending_to_client` bytes within
    /// `min(snd_wnd, cwnd)` and `peer_mss`, emitting `FIN | ACK` once upstream
    /// EOF is reached and all queued bytes have been sent.
    pub fn flush_to_client(
        &mut self,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return out;
        }

        let mut sent_segments = 0usize;
        while sent_segments < MAX_SEGMENTS_PER_TICK && !self.pending_to_client.is_empty() {
            let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
            let eff_wnd = self.snd_wnd.min(self.cwnd);
            let avail_wnd = eff_wnd.saturating_sub(in_flight) as usize;
            if avail_wnd == 0 {
                break;
            }
            let chunk_len = self
                .pending_to_client
                .len()
                .min(self.peer_mss as usize)
                .min(avail_wnd);
            let mut chunk = Vec::with_capacity(chunk_len);
            for _ in 0..chunk_len {
                if let Some(b) = self.pending_to_client.pop_front() {
                    chunk.push(b);
                }
            }
            let next_in_flight = in_flight.wrapping_add(chunk_len as u32);
            let is_last = self.pending_to_client.is_empty()
                || sent_segments + 1 == MAX_SEGMENTS_PER_TICK
                || eff_wnd.saturating_sub(next_in_flight) == 0;
            let flags = if is_last {
                TCP_FLAG_ACK | TCP_FLAG_PSH
            } else {
                TCP_FLAG_ACK
            };

            if let Some(pkt) = self.build_packet(
                self.snd_nxt,
                self.rcv_nxt,
                flags,
                &TcpOptions::default(),
                &chunk,
                next_ip_id,
            ) {
                out.push(pkt);
            }
            self.unacked_to_client.extend(&chunk);
            self.snd_nxt = self.snd_nxt.wrapping_add(chunk_len as u32);
            if self.retransmit_deadline.is_none() {
                self.retransmit_deadline = Some(now + self.rto);
            }
            sent_segments += 1;
        }

        if self.pending_to_client.is_empty() && self.upstream_eof && self.fin_sent_seq.is_none() {
            if let Some(pkt) = self.build_packet(
                self.snd_nxt,
                self.rcv_nxt,
                TCP_FLAG_FIN | TCP_FLAG_ACK,
                &TcpOptions::default(),
                b"",
                next_ip_id,
            ) {
                out.push(pkt);
            }
            self.fin_sent_seq = Some(self.snd_nxt);
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            if self.retransmit_deadline.is_none() {
                self.retransmit_deadline = Some(now + self.rto);
            }
            self.state = match self.state {
                TcpState::Established => TcpState::FinWait1,
                TcpState::CloseWait => TcpState::LastAck,
                other => other,
            };
        }

        self.update_persist_timer(now);
        out
    }
}

/// Build an RFC 9293 stateless `RST` (or `RST | ACK`) packet for an unknown
/// 4-tuple. Returns `None` if the incoming segment already carries `RST`.
pub fn build_stateless_rst(
    key: TcpFlowKey,
    tcp: &TcpPacket<'_>,
    next_ip_id: &mut dyn FnMut() -> u16,
) -> Option<Vec<u8>> {
    if (tcp.header.flags & TCP_FLAG_RST) != 0 {
        return None;
    }

    let (seq_num, ack_num, flags) = if (tcp.header.flags & TCP_FLAG_ACK) != 0 {
        (tcp.header.ack_num, 0, TCP_FLAG_RST)
    } else {
        let mut seg_len = tcp.data.len() as u32;
        if (tcp.header.flags & TCP_FLAG_SYN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        if (tcp.header.flags & TCP_FLAG_FIN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        (
            0,
            tcp.header.seq_num.wrapping_add(seg_len),
            TCP_FLAG_RST | TCP_FLAG_ACK,
        )
    };

    let hdr = TcpHeader {
        src_port: key.dst_port,
        dst_port: key.client_port,
        seq_num,
        ack_num,
        flags,
        window_size: 0,
        urgent_ptr: 0,
    };
    let seg = build_tcp_segment(key.dst_ip, key.client_ip, &hdr, &TcpOptions::default(), b"").ok()?;
    Ipv4Header::write_packet(key.dst_ip, key.client_ip, PROTO_TCP, next_ip_id(), 64, &seg).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::wire::Ipv4Packet;

    fn test_key() -> TcpFlowKey {
        TcpFlowKey {
            client_ip: Ipv4Addr::new(10, 13, 13, 2),
            client_port: 50000,
            dst_ip: Ipv4Addr::new(1, 1, 1, 1),
            dst_port: 443,
        }
    }

    fn client_seg(
        key: TcpFlowKey,
        seq_num: u32,
        ack_num: u32,
        flags: u8,
        window_size: u16,
        mss: Option<u16>,
        payload: &[u8],
    ) -> Vec<u8> {
        let hdr = TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num,
            ack_num,
            flags,
            window_size,
            urgent_ptr: 0,
        };
        let opts = TcpOptions {
            mss,
            ..TcpOptions::default()
        };
        build_tcp_segment(key.client_ip, key.dst_ip, &hdr, &opts, payload).unwrap()
    }

    fn parse_reply(raw_ip: &[u8]) -> (Ipv4Addr, Ipv4Addr, TcpHeader, TcpOptions, Vec<u8>) {
        let ip = Ipv4Packet::parse(raw_ip).unwrap();
        let tcp = TcpPacket::parse(ip.src, ip.dst, ip.payload).unwrap();
        (ip.src, ip.dst, tcp.header, tcp.options, tcp.data.to_vec())
    }

    #[test]
    fn three_way_handshake_and_bidirectional_flow_control() {
        let key = test_key();
        let t0 = Instant::now();
        let mut id = 1u16;
        let mut next_id = || {
            let v = id;
            id = id.wrapping_add(1);
            v
        };

        let syn_bytes = client_seg(key, 1000, 0, TCP_FLAG_SYN, 64240, Some(1460), b"");
        let syn_pkt = TcpPacket::parse(key.client_ip, key.dst_ip, &syn_bytes).unwrap();
        let mut tcb = Tcb::new_from_syn(key, &syn_pkt.header, &syn_pkt.options, 5000, 1380, t0);
        assert_eq!(tcb.state, TcpState::Connecting);
        assert_eq!(tcb.peer_mss, 1340);
        assert!(!tcb.window_scaling_enabled);

        let eff = tcb.on_upstream_connected(t0, &mut next_id);
        assert_eq!(tcb.state, TcpState::SynReceived);
        assert_eq!(eff.outbound_packets.len(), 1);
        let (_, _, synack, synack_opts, _) = parse_reply(&eff.outbound_packets[0]);
        assert_eq!(synack.flags, TCP_FLAG_SYN | TCP_FLAG_ACK);
        assert_eq!(synack.seq_num, 5000);
        assert_eq!(synack.ack_num, 1001);
        assert_eq!(synack_opts.mss, Some(1340));
        assert_eq!(synack_opts.window_scale, None);

        let ack_bytes = client_seg(key, 1001, 5001, TCP_FLAG_ACK, 2000, None, b"GET /");
        let ack_pkt = TcpPacket::parse(key.client_ip, key.dst_ip, &ack_bytes).unwrap();
        let eff = tcb.on_client_segment(&ack_pkt, t0, &mut next_id);
        assert_eq!(tcb.state, TcpState::Established);
        assert_eq!(tcb.to_upstream.iter().copied().collect::<Vec<_>>(), b"GET /");
        assert_eq!(tcb.rcv_wnd(), UNSCALED_TCP_RECV_BUF_CAP - 5);
        assert_eq!(eff.outbound_packets.len(), 1);

        let eff = tcb.on_upstream_data(&vec![0xAB; 3000], t0, &mut next_id);
        assert_eq!(eff.outbound_packets.len(), 2);
        let (_, _, h1, _, d1) = parse_reply(&eff.outbound_packets[0]);
        let (_, _, h2, _, d2) = parse_reply(&eff.outbound_packets[1]);
        assert_eq!(d1.len(), 1340);
        assert_eq!(d2.len(), 660);
        assert_eq!(h1.seq_num, 5001);
        assert_eq!(h2.seq_num, 5001 + 1340);
        assert_eq!(tcb.pending_to_client.len(), 1000);

        let ack2 = client_seg(key, 1006, 7001, TCP_FLAG_ACK, 2000, None, b"");
        let ack2_pkt = TcpPacket::parse(key.client_ip, key.dst_ip, &ack2).unwrap();
        let eff = tcb.on_client_segment(&ack2_pkt, t0, &mut next_id);
        assert_eq!(eff.outbound_packets.len(), 1);
        let (_, _, h3, _, d3) = parse_reply(&eff.outbound_packets[0]);
        assert_eq!(h3.seq_num, 7001);
        assert_eq!(d3.len(), 1000);
        assert!(tcb.pending_to_client.is_empty());
    }

    #[test]
    fn passive_and_active_close_transitions() {
        let key = test_key();
        let t0 = Instant::now();
        let mut id = 1u16;
        let mut next_id = || {
            let v = id;
            id = id.wrapping_add(1);
            v
        };

        let syn_b = client_seg(key, 10, 0, TCP_FLAG_SYN, 64240, Some(1340), b"");
        let syn_p = TcpPacket::parse(key.client_ip, key.dst_ip, &syn_b).unwrap();
        let mut tcb = Tcb::new_from_syn(key, &syn_p.header, &syn_p.options, 100, 1380, t0);
        let _ = tcb.on_upstream_connected(t0, &mut next_id);
        let ack_b = client_seg(key, 11, 101, TCP_FLAG_ACK, 64240, None, b"");
        let _ = tcb.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &ack_b).unwrap(),
            t0,
            &mut next_id,
        );

        let fin_b = client_seg(key, 11, 101, TCP_FLAG_FIN | TCP_FLAG_ACK, 64240, None, b"");
        let eff = tcb.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &fin_b).unwrap(),
            t0,
            &mut next_id,
        );
        assert_eq!(tcb.state, TcpState::CloseWait);
        assert!(eff.upstream_shutdown_write);
        assert_eq!(eff.outbound_packets.len(), 1);

        let _ = tcb.on_upstream_data(b"bye", t0, &mut next_id);
        let eof_eff = tcb.on_upstream_eof(t0, &mut next_id);
        assert_eq!(tcb.state, TcpState::LastAck);
        let (_, _, fin_hdr, _, _) = parse_reply(&eof_eff.outbound_packets[0]);
        assert_ne!(fin_hdr.flags & TCP_FLAG_FIN, 0);

        let final_ack = client_seg(key, 12, 105, TCP_FLAG_ACK, 64240, None, b"");
        let close_eff = tcb.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &final_ack).unwrap(),
            t0,
            &mut next_id,
        );
        assert_eq!(tcb.state, TcpState::Closed);
        assert!(close_eff.close_upstream);

        let mut tcb2 = Tcb::new_from_syn(key, &syn_p.header, &syn_p.options, 200, 1380, t0);
        let _ = tcb2.on_upstream_connected(t0, &mut next_id);
        let ack2_b = client_seg(key, 11, 201, TCP_FLAG_ACK, 64240, None, b"");
        let _ = tcb2.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &ack2_b).unwrap(),
            t0,
            &mut next_id,
        );
        let _ = tcb2.on_upstream_eof(t0, &mut next_id);
        assert_eq!(tcb2.state, TcpState::FinWait1);
        let ack_fin = client_seg(key, 11, 202, TCP_FLAG_ACK, 64240, None, b"");
        let _ = tcb2.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &ack_fin).unwrap(),
            t0,
            &mut next_id,
        );
        assert_eq!(tcb2.state, TcpState::FinWait2);
        let cli_fin = client_seg(key, 11, 202, TCP_FLAG_FIN | TCP_FLAG_ACK, 64240, None, b"");
        let _ = tcb2.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &cli_fin).unwrap(),
            t0,
            &mut next_id,
        );
        assert_eq!(tcb2.state, TcpState::TimeWait);
        assert!(tcb2.time_wait_since.is_some());
    }

    #[test]
    fn sequence_wraparound_across_u32_max() {
        let key = test_key();
        let t0 = Instant::now();
        let mut id = 1u16;
        let mut next_id = || {
            let v = id;
            id = id.wrapping_add(1);
            v
        };

        let client_irs = u32::MAX - 5;
        let server_iss = u32::MAX - 10;
        let syn_b = client_seg(key, client_irs, 0, TCP_FLAG_SYN, 64240, Some(1340), b"");
        let syn_p = TcpPacket::parse(key.client_ip, key.dst_ip, &syn_b).unwrap();
        let mut tcb = Tcb::new_from_syn(key, &syn_p.header, &syn_p.options, server_iss, 1380, t0);
        let _ = tcb.on_upstream_connected(t0, &mut next_id);

        let ack_b = client_seg(
            key,
            client_irs.wrapping_add(1),
            server_iss.wrapping_add(1),
            TCP_FLAG_ACK,
            64240,
            None,
            b"0123456789",
        );
        let _ = tcb.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &ack_b).unwrap(),
            t0,
            &mut next_id,
        );
        assert_eq!(tcb.state, TcpState::Established);
        assert_eq!(tcb.rcv_nxt, 5);

        let eff = tcb.on_upstream_data(b"ABCDEFGHIJKLMNOP", t0, &mut next_id);
        assert_eq!(eff.outbound_packets.len(), 1);
        assert_eq!(tcb.snd_nxt, 6);

        let ack_wrap = client_seg(key, 5, 6, TCP_FLAG_ACK | TCP_FLAG_FIN, 64240, None, b"");
        let _ = tcb.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &ack_wrap).unwrap(),
            t0,
            &mut next_id,
        );
        assert_eq!(tcb.state, TcpState::CloseWait);
        assert_eq!(tcb.snd_una, 6);
        assert!(tcb.unacked_to_client.is_empty());
    }

    #[test]
    fn partial_overlap_trim_and_stateless_rst() {
        let key = test_key();
        let t0 = Instant::now();
        let mut id = 1u16;
        let mut next_id = || {
            let v = id;
            id = id.wrapping_add(1);
            v
        };

        let syn_b = client_seg(key, 100, 0, TCP_FLAG_SYN, 64240, Some(1340), b"");
        let syn_p = TcpPacket::parse(key.client_ip, key.dst_ip, &syn_b).unwrap();
        let mut tcb = Tcb::new_from_syn(key, &syn_p.header, &syn_p.options, 200, 1380, t0);
        let _ = tcb.on_upstream_connected(t0, &mut next_id);
        let ack_b = client_seg(key, 101, 201, TCP_FLAG_ACK, 64240, None, b"abcd");
        let _ = tcb.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &ack_b).unwrap(),
            t0,
            &mut next_id,
        );
        assert_eq!(tcb.rcv_nxt, 105);

        let overlap_b = client_seg(key, 103, 201, TCP_FLAG_ACK, 64240, None, b"cdefg");
        let _ = tcb.on_client_segment(
            &TcpPacket::parse(key.client_ip, key.dst_ip, &overlap_b).unwrap(),
            t0,
            &mut next_id,
        );
        assert_eq!(tcb.rcv_nxt, 108);
        assert_eq!(
            tcb.to_upstream.iter().copied().collect::<Vec<_>>(),
            b"abcdefg"
        );

        let stray_b = client_seg(key, 500, 600, TCP_FLAG_ACK, 1000, None, b"");
        let stray = TcpPacket::parse(key.client_ip, key.dst_ip, &stray_b).unwrap();
        let rst_ip = build_stateless_rst(key, &stray, &mut next_id).unwrap();
        let (_, _, rst_hdr, _, _) = parse_reply(&rst_ip);
        assert_eq!(rst_hdr.flags, TCP_FLAG_RST);
        assert_eq!(rst_hdr.seq_num, 600);

        let rst_in_b = client_seg(key, 500, 0, TCP_FLAG_RST, 0, None, b"");
        let rst_in = TcpPacket::parse(key.client_ip, key.dst_ip, &rst_in_b).unwrap();
        assert!(build_stateless_rst(key, &rst_in, &mut next_id).is_none());
    }
}
