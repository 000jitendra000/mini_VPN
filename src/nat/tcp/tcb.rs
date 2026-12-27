//! Sans-I/O Transmission Control Block (Phase 3 clean-path RFC 9293 passive TCP).
//!
//! Zero OS dependencies, zero `unsafe`, zero new crates.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::Instant;

use crate::nat::wire::{
    build_tcp_segment, Ipv4Header, TcpHeader, TcpOptions, TcpPacket, PROTO_TCP, TCP_FLAG_ACK,
    TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};

pub const DEFAULT_TCP_RECV_BUF_CAP: usize = 65_535;
pub const DEFAULT_TCP_SEND_BUF_CAP: usize = 131_072;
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

    /// Bytes received from the VPN client awaiting `TcpStream::write`.
    pub to_upstream: VecDeque<u8>,
    /// Payload bytes transmitted in `snd_una..snd_nxt` (excluding SYN/FIN),
    /// retained for future Phase 4 retransmission support.
    pub unacked_to_client: VecDeque<u8>,
    /// Bytes read from upstream `TcpStream` awaiting `snd_wnd` space.
    pub pending_to_client: VecDeque<u8>,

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

        Self {
            key,
            state: TcpState::Connecting,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            snd_wnd: syn_hdr.window_size as u32,
            fin_sent_seq: None,
            irs: syn_hdr.seq_num,
            rcv_nxt,
            our_mss,
            peer_mss,
            to_upstream: VecDeque::new(),
            unacked_to_client: VecDeque::new(),
            pending_to_client: VecDeque::new(),
            upstream_eof: false,
            last_active: now,
            time_wait_since: None,
        }
    }

    pub fn rcv_wnd(&self) -> u16 {
        DEFAULT_TCP_RECV_BUF_CAP.saturating_sub(self.to_upstream.len()) as u16
    }

    pub fn can_accept_upstream_data(&self) -> bool {
        matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && !self.upstream_eof
            && self.pending_to_client.len() + self.unacked_to_client.len()
                < DEFAULT_TCP_SEND_BUF_CAP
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
        let hdr = TcpHeader {
            src_port: self.key.dst_port,
            dst_port: self.key.client_port,
            seq_num,
            ack_num,
            flags,
            window_size: self.rcv_wnd(),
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
        let opts = TcpOptions {
            mss: Some(self.our_mss),
            ..TcpOptions::default()
        };
        if let Some(pkt) = self.build_packet(
            self.iss,
            self.rcv_nxt,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
            &opts,
            b"",
            next_ip_id,
        ) {
            effects.outbound_packets.push(pkt);
        }
        self.snd_nxt = self.iss.wrapping_add(1);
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
        effects.outbound_packets = self.flush_to_client(next_ip_id);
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
        effects.outbound_packets = self.flush_to_client(next_ip_id);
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
                effects.close_upstream = true;
            }
            return effects;
        }

        // 2. Duplicate SYN handling.
        if has_syn {
            match self.state {
                TcpState::Connecting => return effects,
                TcpState::SynReceived => {
                    let opts = TcpOptions {
                        mss: Some(self.our_mss),
                        ..TcpOptions::default()
                    };
                    if let Some(pkt) = self.build_packet(
                        self.iss,
                        self.rcv_nxt,
                        TCP_FLAG_SYN | TCP_FLAG_ACK,
                        &opts,
                        b"",
                        next_ip_id,
                    ) {
                        effects.outbound_packets.push(pkt);
                    }
                    return effects;
                }
                _ => {
                    // Unexpected SYN in synchronized state: send challenge ACK.
                    if let Some(pkt) = self.build_ack_packet(next_ip_id) {
                        effects.outbound_packets.push(pkt);
                    }
                    return effects;
                }
            }
        }

        // Ignore non-SYN segments while still waiting for upstream connect.
        if self.state == TcpState::Connecting {
            return effects;
        }

        // 3. ACK processing.
        let mut fin_acked_now = false;
        if has_ack {
            let ack_valid = seq_le(self.snd_una, seg_ack) && seq_le(seg_ack, self.snd_nxt);
            if ack_valid {
                if self.state == TcpState::SynReceived {
                    if seg_ack == self.iss.wrapping_add(1) {
                        self.snd_una = seg_ack;
                        self.snd_wnd = tcp.header.window_size as u32;
                        self.state = TcpState::Established;
                    } else {
                        return effects;
                    }
                } else {
                    self.snd_wnd = tcp.header.window_size as u32;
                    let acked_bytes = seg_ack.wrapping_sub(self.snd_una) as usize;
                    let drain_n = acked_bytes.min(self.unacked_to_client.len());
                    if drain_n > 0 {
                        self.unacked_to_client.drain(..drain_n);
                    }
                    self.snd_una = seg_ack;

                    if let Some(fin_seq) = self.fin_sent_seq {
                        if seq_ge(seg_ack, fin_seq.wrapping_add(1)) {
                            fin_acked_now = true;
                            match self.state {
                                TcpState::LastAck => {
                                    self.state = TcpState::Closed;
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
                }
            }
        }

        // 4. Client payload processing (in-order & overlapping retransmissions).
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
                    let avail = self.rcv_wnd() as usize;
                    let accept = fresh.len().min(avail);
                    if accept > 0 {
                        self.to_upstream.extend(&fresh[..accept]);
                        self.rcv_nxt = self.rcv_nxt.wrapping_add(accept as u32);
                        need_ack = true;
                    } else {
                        // Zero receive window: remind peer of our current ACK/window.
                        need_ack = true;
                    }
                }
            } else {
                // Strictly ahead of rcv_nxt (out-of-order in Phase 3): drop and dup-ACK.
                need_ack = true;
            }
        }

        // 5. Client FIN processing.
        if has_fin {
            if self.state == TcpState::TimeWait {
                self.time_wait_since = Some(now);
                need_ack = true;
            } else {
                let fin_seq = seg_seq.wrapping_add(payload.len() as u32);
                if fin_seq == self.rcv_nxt {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    need_ack = true;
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
                } else if seq_gt(fin_seq, self.rcv_nxt) {
                    need_ack = true;
                }
            }
        }

        // 6. Flush any newly unblocked server->client data/FIN.
        let flushed = self.flush_to_client(next_ip_id);
        let flushed_any = !flushed.is_empty();
        effects.outbound_packets.extend(flushed);

        if need_ack && !flushed_any {
            if let Some(ack_pkt) = self.build_ack_packet(next_ip_id) {
                effects.outbound_packets.push(ack_pkt);
            }
        }

        effects
    }

    /// Segment and transmit queued `pending_to_client` bytes within `snd_wnd`
    /// and `peer_mss`, emitting `FIN | ACK` once upstream EOF is reached and
    /// all queued bytes have been sent.
    pub fn flush_to_client(&mut self, next_ip_id: &mut dyn FnMut() -> u16) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return out;
        }

        let mut sent_segments = 0usize;
        while sent_segments < MAX_SEGMENTS_PER_TICK && !self.pending_to_client.is_empty() {
            let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
            let avail_wnd = self.snd_wnd.saturating_sub(in_flight) as usize;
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
            let is_last = self.pending_to_client.is_empty()
                || sent_segments + 1 == MAX_SEGMENTS_PER_TICK
                || self.snd_wnd.saturating_sub(
                    self.snd_nxt
                        .wrapping_add(chunk_len as u32)
                        .wrapping_sub(self.snd_una),
                ) == 0;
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
            self.state = match self.state {
                TcpState::Established => TcpState::FinWait1,
                TcpState::CloseWait => TcpState::LastAck,
                other => other,
            };
        }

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

        let eff = tcb.on_upstream_connected(t0, &mut next_id);
        assert_eq!(tcb.state, TcpState::SynReceived);
        assert_eq!(eff.outbound_packets.len(), 1);
        let (_, _, synack, synack_opts, _) = parse_reply(&eff.outbound_packets[0]);
        assert_eq!(synack.flags, TCP_FLAG_SYN | TCP_FLAG_ACK);
        assert_eq!(synack.seq_num, 5000);
        assert_eq!(synack.ack_num, 1001);
        assert_eq!(synack_opts.mss, Some(1340));

        let ack_bytes = client_seg(key, 1001, 5001, TCP_FLAG_ACK, 2000, None, b"GET /");
        let ack_pkt = TcpPacket::parse(key.client_ip, key.dst_ip, &ack_bytes).unwrap();
        let eff = tcb.on_client_segment(&ack_pkt, t0, &mut next_id);
        assert_eq!(tcb.state, TcpState::Established);
        assert_eq!(tcb.to_upstream.iter().copied().collect::<Vec<_>>(), b"GET /");
        assert_eq!(tcb.rcv_wnd() as usize, DEFAULT_TCP_RECV_BUF_CAP - 5);
        assert_eq!(eff.outbound_packets.len(), 1);

        // Upstream sends 3000 bytes; peer snd_wnd is 2000 and peer_mss is 1340.
        let eff = tcb.on_upstream_data(&vec![0xAB; 3000], t0, &mut next_id);
        assert_eq!(eff.outbound_packets.len(), 2);
        let (_, _, h1, _, d1) = parse_reply(&eff.outbound_packets[0]);
        let (_, _, h2, _, d2) = parse_reply(&eff.outbound_packets[1]);
        assert_eq!(d1.len(), 1340);
        assert_eq!(d2.len(), 660); // bounded by snd_wnd=2000
        assert_eq!(h1.seq_num, 5001);
        assert_eq!(h2.seq_num, 5001 + 1340);
        assert_eq!(tcb.pending_to_client.len(), 1000);

        // Client ACKs all 2000 bytes and keeps window 2000 -> remaining 1000 bytes flush.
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

        // Passive close: Client FIN -> CloseWait -> trailing data -> upstream EOF -> LastAck -> Closed
        let syn_b = client_seg(key, 10, 0, TCP_FLAG_SYN, 64240, Some(1340), b"");
        let mut tcb = Tcb::new_from_syn(
            key,
            &TcpPacket::parse(key.client_ip, key.dst_ip, &syn_b).unwrap().header,
            &TcpPacket::parse(key.client_ip, key.dst_ip, &syn_b).unwrap().options,
            100,
            1380,
            t0,
        );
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

        // Active close: upstream EOF -> FinWait1 -> ACK -> FinWait2 -> Client FIN -> TimeWait
        let mut tcb2 = Tcb::new_from_syn(
            key,
            &TcpPacket::parse(key.client_ip, key.dst_ip, &syn_b).unwrap().header,
            &TcpPacket::parse(key.client_ip, key.dst_ip, &syn_b).unwrap().options,
            200,
            1380,
            t0,
        );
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
            b"0123456789", // crosses u32::MAX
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

        // Overlapping retransmission: seq=103 carries "cdefg" -> only "efg" is fresh.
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

        // Stateless RST for unknown 4-tuple
        let stray_b = client_seg(key, 500, 600, TCP_FLAG_ACK, 1000, None, b"");
        let stray = TcpPacket::parse(key.client_ip, key.dst_ip, &stray_b).unwrap();
        let rst_ip = build_stateless_rst(key, &stray, &mut next_id).unwrap();
        let (_, _, rst_hdr, _, _) = parse_reply(&rst_ip);
        assert_eq!(rst_hdr.flags, TCP_FLAG_RST);
        assert_eq!(rst_hdr.seq_num, 600);

        // Never emit RST in response to RST
        let rst_in_b = client_seg(key, 500, 0, TCP_FLAG_RST, 0, None, b"");
        let rst_in = TcpPacket::parse(key.client_ip, key.dst_ip, &rst_in_b).unwrap();
        assert!(build_stateless_rst(key, &rst_in, &mut next_id).is_none());
    }
}
