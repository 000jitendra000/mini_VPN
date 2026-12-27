//! Deterministic lossy wire simulator and Phase 4 TCP hardening tests.
//!
//! Zero external crates, zero OS sockets, zero `unsafe`, 100% virtual clock.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::tcb::{
    seq_gt, seq_le, Tcb, TcpFlowKey, TcpState, INITIAL_PERSIST_INTERVAL, INITIAL_RTO,
    MAX_RETRANSMITS,
};
use crate::nat::wire::{
    build_tcp_segment, Ipv4Header, Ipv4Packet, TcpHeader, TcpOptions, TcpPacket, PROTO_TCP,
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
};

/// Deterministic PRNG (xorshift64).
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_pct(&mut self) -> u8 {
        (self.next_u64() % 100) as u8
    }

    fn next_range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + (self.next_u64() % (hi_inclusive - lo + 1))
    }
}

struct LossyLink {
    drop_pct: u8,
    reorder_pct: u8,
    dup_pct: u8,
    base_rtt_ms: u64,
    queue: Vec<(Instant, Vec<u8>)>,
    rng: XorShift64,
}

impl LossyLink {
    fn new(seed: u64, drop_pct: u8, reorder_pct: u8, dup_pct: u8, base_rtt_ms: u64) -> Self {
        Self {
            drop_pct,
            reorder_pct,
            dup_pct,
            base_rtt_ms,
            queue: Vec::new(),
            rng: XorShift64(seed),
        }
    }

    fn send(&mut self, pkt: Vec<u8>, now: Instant) {
        if self.rng.next_pct() < self.drop_pct {
            return;
        }
        let one_way = self.base_rtt_ms / 2;
        let extra = if self.rng.next_pct() < self.reorder_pct {
            self.rng.next_range(5, 45)
        } else {
            0
        };
        let deliver_at = now + Duration::from_millis(one_way + extra);
        if self.rng.next_pct() < self.dup_pct {
            let dup_at = deliver_at + Duration::from_millis(self.rng.next_range(1, 10));
            self.queue.push((dup_at, pkt.clone()));
        }
        self.queue.push((deliver_at, pkt));
    }

    fn deliver_ready(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut ready = Vec::new();
        let mut pending = Vec::with_capacity(self.queue.len());
        for (ts, pkt) in self.queue.drain(..) {
            if ts <= now {
                ready.push((ts, pkt));
            } else {
                pending.push((ts, pkt));
            }
        }
        self.queue = pending;
        ready.sort_by_key(|(ts, _)| *ts);
        ready.into_iter().map(|(_, p)| p).collect()
    }
}

/// Minimal simulated TCP client supporting Window Scaling, OOO buffering,
/// retransmissions, and controlled zero-window testing.
struct SimClient {
    key: TcpFlowKey,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    wnd_shift: u8,
    peer_wnd_shift: u8,
    advertised_wnd: u16,
    mss: u16,
    send_buf: Vec<u8>,
    received: Vec<u8>,
    ooo: Vec<(u32, Vec<u8>)>,
    got_fin: bool,
    fin_sent: bool,
    fin_seq: Option<u32>,
    rto_deadline: Option<Instant>,
    rto: Duration,
    established: bool,
}

impl SimClient {
    fn new(key: TcpFlowKey, iss: u32, wnd_shift: u8, mss: u16, send_buf: Vec<u8>) -> Self {
        Self {
            key,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            rcv_nxt: 0,
            wnd_shift,
            peer_wnd_shift: 0,
            advertised_wnd: 64_240,
            mss,
            send_buf,
            received: Vec::new(),
            ooo: Vec::new(),
            got_fin: false,
            fin_sent: false,
            fin_seq: None,
            rto_deadline: None,
            rto: Duration::from_millis(120),
            established: false,
        }
    }

    fn build_pkt(
        &self,
        seq_num: u32,
        ack_num: u32,
        flags: u8,
        opts: TcpOptions,
        payload: &[u8],
    ) -> Vec<u8> {
        let hdr = TcpHeader {
            src_port: self.key.client_port,
            dst_port: self.key.dst_port,
            seq_num,
            ack_num,
            flags,
            window_size: self.advertised_wnd,
            urgent_ptr: 0,
        };
        let seg = build_tcp_segment(
            self.key.client_ip,
            self.key.dst_ip,
            &hdr,
            &opts,
            payload,
        )
        .unwrap();
        Ipv4Header::write_packet(
            self.key.client_ip,
            self.key.dst_ip,
            PROTO_TCP,
            1,
            64,
            &seg,
        )
        .unwrap()
    }

    fn start_syn(&mut self, now: Instant) -> Vec<u8> {
        let opts = TcpOptions {
            mss: Some(self.mss),
            window_scale: if self.wnd_shift > 0 {
                Some(self.wnd_shift)
            } else {
                None
            },
            sack_permitted: false,
        };
        self.snd_nxt = self.iss.wrapping_add(1);
        self.rto_deadline = Some(now + self.rto);
        self.build_pkt(self.iss, 0, TCP_FLAG_SYN, opts, b"")
    }

    fn drain_ooo(&mut self) {
        loop {
            let Some(idx) = self
                .ooo
                .iter()
                .enumerate()
                .filter(|(_, (s, _))| seq_le(*s, self.rcv_nxt))
                .min_by_key(|(_, (s, _))| s.wrapping_sub(self.rcv_nxt))
                .map(|(i, _)| i)
            else {
                break;
            };
            let (s, d) = self.ooo.swap_remove(idx);
            let already = self.rcv_nxt.wrapping_sub(s) as usize;
            if already < d.len() {
                let fresh = &d[already..];
                self.received.extend_from_slice(fresh);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(fresh.len() as u32);
            }
        }
    }

    fn on_server_pkt(&mut self, raw_ip: &[u8], now: Instant) -> Vec<Vec<u8>> {
        let ip = Ipv4Packet::parse(raw_ip).unwrap();
        let tcp = TcpPacket::parse(ip.src, ip.dst, ip.payload).unwrap();
        let mut out = Vec::new();
        let flags = tcp.header.flags;

        if (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) != 0 {
            if !self.established {
                self.peer_wnd_shift = tcp.options.window_scale.unwrap_or(0);
                self.rcv_nxt = tcp.header.seq_num.wrapping_add(1);
                self.snd_una = tcp.header.ack_num;
                self.established = true;
                self.rto_deadline = None;
            }
            out.push(self.build_pkt(
                self.snd_nxt,
                self.rcv_nxt,
                TCP_FLAG_ACK,
                TcpOptions::default(),
                b"",
            ));
            out.extend(self.flush_send(now));
            return out;
        }

        if (flags & TCP_FLAG_ACK) != 0 && seq_gt(tcp.header.ack_num, self.snd_una) {
            self.snd_una = tcp.header.ack_num;
            if self.snd_una == self.snd_nxt {
                self.rto_deadline = None;
            } else {
                self.rto_deadline = Some(now + self.rto);
            }
        }

        let mut need_ack = false;
        if !tcp.data.is_empty() {
            if seq_le(tcp.header.seq_num, self.rcv_nxt) {
                let already = self.rcv_nxt.wrapping_sub(tcp.header.seq_num) as usize;
                if already < tcp.data.len() {
                    let fresh = &tcp.data[already..];
                    self.received.extend_from_slice(fresh);
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(fresh.len() as u32);
                    self.drain_ooo();
                }
                need_ack = true;
            } else {
                if !self.ooo.iter().any(|(s, d)| *s == tcp.header.seq_num && d.len() >= tcp.data.len()) {
                    self.ooo.push((tcp.header.seq_num, tcp.data.to_vec()));
                }
                need_ack = true;
            }
        }

        if (flags & TCP_FLAG_FIN) != 0 {
            let fin_seq = tcp.header.seq_num.wrapping_add(tcp.data.len() as u32);
            if fin_seq == self.rcv_nxt && !self.got_fin {
                self.got_fin = true;
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                need_ack = true;
            } else if self.got_fin {
                need_ack = true;
            }
        }

        if need_ack {
            out.push(self.build_pkt(
                self.snd_nxt,
                self.rcv_nxt,
                TCP_FLAG_ACK,
                TcpOptions::default(),
                b"",
            ));
        }
        out.extend(self.flush_send(now));
        out
    }

    fn flush_send(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !self.established {
            return out;
        }
        let data_start_seq = self.iss.wrapping_add(1);
        let max_in_flight = 8usize * self.mss as usize;
        while out.len() < 4 {
            let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
            if in_flight >= max_in_flight {
                break;
            }
            let sent_offset = self.snd_nxt.wrapping_sub(data_start_seq) as usize;
            if sent_offset >= self.send_buf.len() {
                if !self.fin_sent {
                    self.fin_sent = true;
                    self.fin_seq = Some(self.snd_nxt);
                    out.push(self.build_pkt(
                        self.snd_nxt,
                        self.rcv_nxt,
                        TCP_FLAG_FIN | TCP_FLAG_ACK,
                        TcpOptions::default(),
                        b"",
                    ));
                    self.snd_nxt = self.snd_nxt.wrapping_add(1);
                    if self.rto_deadline.is_none() {
                        self.rto_deadline = Some(now + self.rto);
                    }
                }
                break;
            }
            let end = (sent_offset + self.mss as usize).min(self.send_buf.len());
            out.push(self.build_pkt(
                self.snd_nxt,
                self.rcv_nxt,
                TCP_FLAG_ACK,
                TcpOptions::default(),
                &self.send_buf[sent_offset..end],
            ));
            self.snd_nxt = self.snd_nxt.wrapping_add((end - sent_offset) as u32);
            if self.rto_deadline.is_none() {
                self.rto_deadline = Some(now + self.rto);
            }
        }
        out
    }

    fn on_tick(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(dl) = self.rto_deadline {
            if now >= dl {
                if !self.established {
                    let opts = TcpOptions {
                        mss: Some(self.mss),
                        window_scale: if self.wnd_shift > 0 {
                            Some(self.wnd_shift)
                        } else {
                            None
                        },
                        sack_permitted: false,
                    };
                    out.push(self.build_pkt(self.iss, 0, TCP_FLAG_SYN, opts, b""));
                } else {
                    let data_start_seq = self.iss.wrapping_add(1);
                    let off = self.snd_una.wrapping_sub(data_start_seq) as usize;
                    if off < self.send_buf.len() {
                        let end = (off + self.mss as usize).min(self.send_buf.len());
                        out.push(self.build_pkt(
                            self.snd_una,
                            self.rcv_nxt,
                            TCP_FLAG_ACK,
                            TcpOptions::default(),
                            &self.send_buf[off..end],
                        ));
                    } else if self.fin_seq == Some(self.snd_una) {
                        out.push(self.build_pkt(
                            self.snd_una,
                            self.rcv_nxt,
                            TCP_FLAG_FIN | TCP_FLAG_ACK,
                            TcpOptions::default(),
                            b"",
                        ));
                    }
                }
                self.rto_deadline = Some(now + self.rto);
            }
        }
        out
    }
}

fn test_key() -> TcpFlowKey {
    TcpFlowKey {
        client_ip: Ipv4Addr::new(10, 13, 13, 2),
        client_port: 54321,
        dst_ip: Ipv4Addr::new(1, 1, 1, 1),
        dst_port: 443,
    }
}

fn parse_tcp(raw_ip: &[u8]) -> TcpPacket<'_> {
    let ip = Ipv4Packet::parse(raw_ip).unwrap();
    TcpPacket::parse(ip.src, ip.dst, ip.payload).unwrap()
}

fn make_syn_and_tcb(
    key: TcpFlowKey,
    client_irs: u32,
    server_iss: u32,
    wnd_scale: Option<u8>,
    t0: Instant,
) -> (Tcb, u16) {
    let hdr = TcpHeader {
        src_port: key.client_port,
        dst_port: key.dst_port,
        seq_num: client_irs,
        ack_num: 0,
        flags: TCP_FLAG_SYN,
        window_size: 64_240,
        urgent_ptr: 0,
    };
    let opts = TcpOptions {
        mss: Some(1340),
        window_scale: wnd_scale,
        sack_permitted: false,
    };
    (Tcb::new_from_syn(key, &hdr, &opts, server_iss, 1380, t0), 1)
}

#[test]
fn sim_lossy_reordered_bidirectional_transfer() {
    const TOTAL: usize = 128 * 1024;
    let key = test_key();
    let t0 = Instant::now();
    let client_data: Vec<u8> = (0..TOTAL).map(|i| (i * 31 % 251) as u8).collect();
    let server_data: Vec<u8> = (0..TOTAL).map(|i| (i * 17 % 241) as u8).collect();

    let mut c2s = LossyLink::new(0xDEAD_BEEF_CAFE_0001, 10, 15, 5, 20);
    let mut s2c = LossyLink::new(0xDEAD_BEEF_CAFE_0002, 10, 15, 5, 20);
    let mut client = SimClient::new(key, 10_000, 4, 1340, client_data.clone());
    let mut server_queue: VecDeque<u8> = server_data.iter().copied().collect();
    let mut server_received: Vec<u8> = Vec::with_capacity(TOTAL);
    let mut server_eof_sent = false;
    let mut tcb: Option<Tcb> = None;
    let mut ip_id = 1u16;
    let mut next_id = || {
        let v = ip_id;
        ip_id = ip_id.wrapping_add(1);
        v
    };

    let syn = client.start_syn(t0);
    c2s.send(syn, t0);

    let mut now = t0;
    let step = Duration::from_millis(5);
    let limit = t0 + Duration::from_secs(120);

    while now < limit {
        // Deliver client -> server packets
        for raw in c2s.deliver_ready(now) {
            let tcp = parse_tcp(&raw);
            if tcb.is_none() {
                if (tcp.header.flags & TCP_FLAG_SYN) != 0 {
                    let mut new_tcb =
                        Tcb::new_from_syn(key, &tcp.header, &tcp.options, 50_000, 1380, now);
                    let eff = new_tcb.on_upstream_connected(now, &mut next_id);
                    for p in eff.outbound_packets {
                        s2c.send(p, now);
                    }
                    tcb = Some(new_tcb);
                }
                continue;
            }
            if let Some(t) = tcb.as_mut() {
                let eff = t.on_client_segment(&tcp, now, &mut next_id);
                for p in eff.outbound_packets {
                    s2c.send(p, now);
                }
                while let Some(b) = t.to_upstream.pop_front() {
                    server_received.push(b);
                }
            }
        }

        // Feed upstream server data & timers
        if let Some(t) = tcb.as_mut() {
            if matches!(t.state, TcpState::Established | TcpState::CloseWait) {
                if !server_queue.is_empty() && t.can_accept_upstream_data() {
                    let n = server_queue.len().min(4096);
                    let chunk: Vec<u8> = server_queue.drain(..n).collect();
                    let eff = t.on_upstream_data(&chunk, now, &mut next_id);
                    for p in eff.outbound_packets {
                        s2c.send(p, now);
                    }
                } else if server_queue.is_empty() && !server_eof_sent {
                    server_eof_sent = true;
                    let eff = t.on_upstream_eof(now, &mut next_id);
                    for p in eff.outbound_packets {
                        s2c.send(p, now);
                    }
                }
            }

            let tick_eff = t.on_tick(now, &mut next_id);
            for p in tick_eff.outbound_packets {
                s2c.send(p, now);
            }
        }

        // Deliver server -> client packets
        for raw in s2c.deliver_ready(now) {
            for p in client.on_server_pkt(&raw, now) {
                c2s.send(p, now);
            }
        }

        for p in client.on_tick(now) {
            c2s.send(p, now);
        }

        if let Some(t) = tcb.as_ref() {
            if t.state == TcpState::Closed || t.state == TcpState::TimeWait {
                break;
            }
        }

        now += step;
    }

    assert_eq!(server_received, client_data, "client->upstream data mismatch");
    assert_eq!(client.received, server_data, "upstream->client data mismatch");
    let final_state = tcb.unwrap().state;
    assert!(
        matches!(final_state, TcpState::Closed | TcpState::TimeWait),
        "unexpected final state: {final_state:?}"
    );
}

#[test]
fn sim_fast_retransmit_on_three_dup_acks() {
    let key = test_key();
    let t0 = Instant::now();
    let (mut tcb, mut id) = make_syn_and_tcb(key, 1000, 5000, Some(4), t0);
    let mut next_id = || {
        let v = id;
        id = id.wrapping_add(1);
        v
    };

    let _ = tcb.on_upstream_connected(t0, &mut next_id);
    let mut client = SimClient::new(key, 1000, 4, 1340, vec![]);
    let _ = client.start_syn(t0);
    let synack = tcb.build_ack_packet(&mut next_id);
    drop(synack);
    let ack_seg = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: 1001,
            ack_num: 5001,
            flags: TCP_FLAG_ACK,
            window_size: 4000, // 4000 << 4 = 64000
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"",
    )
    .unwrap();
    let _ = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &ack_seg).unwrap(), t0, &mut next_id);

    // Emit 5 MSS segments (6700 bytes); drop segment #1 (seq=5001) so segments #2..#5 trigger dup ACKs.
    let eff = tcb.on_upstream_data(&vec![0xCC; 5 * 1340], t0, &mut next_id);
    assert_eq!(eff.outbound_packets.len(), 5);
    let dropped_seq = parse_tcp(&eff.outbound_packets[0]).header.seq_num;

    // Client receives segments #2..#5 (skipping #1) at t0 + 10ms (well before 200ms INITIAL_RTO)
    let now = t0 + Duration::from_millis(10);
    client.established = true;
    client.rcv_nxt = 5001;
    let mut dup_acks = Vec::new();
    for raw in &eff.outbound_packets[1..] {
        dup_acks.extend(client.on_server_pkt(raw, now));
    }
    assert!(dup_acks.len() >= 3);

    let mut retransmitted = false;
    for raw in dup_acks {
        let tcp = parse_tcp(&raw);
        let eff_fr = tcb.on_client_segment(&tcp, now, &mut next_id);
        for pkt in eff_fr.outbound_packets {
            if parse_tcp(&pkt).header.seq_num == dropped_seq {
                retransmitted = true;
            }
        }
    }

    assert!(retransmitted, "expected fast retransmit of dropped segment");
    assert!(tcb.fast_retransmits_sent >= 1);
    assert!(now.duration_since(t0) < INITIAL_RTO);
}

#[test]
fn sim_out_of_order_fin_completes_after_gap_fills() {
    let key = test_key();
    let t0 = Instant::now();
    let (mut tcb, mut id) = make_syn_and_tcb(key, 100, 500, Some(4), t0);
    let mut next_id = || {
        let v = id;
        id = id.wrapping_add(1);
        v
    };

    let _ = tcb.on_upstream_connected(t0, &mut next_id);
    let ack = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: 101,
            ack_num: 501,
            flags: TCP_FLAG_ACK,
            window_size: 4000,
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"",
    )
    .unwrap();
    let _ = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &ack).unwrap(), t0, &mut next_id);
    assert_eq!(tcb.state, TcpState::Established);

    // Deliver FIN at seq=106 BEFORE the missing 5-byte payload at seq=101..106.
    let ooo_fin = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: 106,
            ack_num: 501,
            flags: TCP_FLAG_FIN | TCP_FLAG_ACK,
            window_size: 4000,
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"",
    )
    .unwrap();
    let eff1 = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &ooo_fin).unwrap(), t0, &mut next_id);
    assert_eq!(tcb.state, TcpState::Established);
    assert!(!eff1.upstream_shutdown_write);
    assert_eq!(eff1.outbound_packets.len(), 1);
    assert_eq!(parse_tcp(&eff1.outbound_packets[0]).header.ack_num, 101);

    // Fill gap with seq=101, "hello" -> must advance to 107 (data + FIN) and CloseWait!
    let gap = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: 101,
            ack_num: 501,
            flags: TCP_FLAG_ACK,
            window_size: 4000,
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"hello",
    )
    .unwrap();
    let eff2 = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &gap).unwrap(), t0, &mut next_id);
    assert_eq!(tcb.state, TcpState::CloseWait);
    assert!(eff2.upstream_shutdown_write);
    assert_eq!(tcb.to_upstream.iter().copied().collect::<Vec<_>>(), b"hello");
    assert_eq!(tcb.rcv_nxt, 107);
}

#[test]
fn sim_out_of_order_across_u32_max_wraparound() {
    let key = test_key();
    let t0 = Instant::now();
    let irs = u32::MAX - 400;
    let (mut tcb, mut id) = make_syn_and_tcb(key, irs, 1000, Some(4), t0);
    let mut next_id = || {
        let v = id;
        id = id.wrapping_add(1);
        v
    };

    let _ = tcb.on_upstream_connected(t0, &mut next_id);
    let ack = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: irs.wrapping_add(1),
            ack_num: 1001,
            flags: TCP_FLAG_ACK,
            window_size: 4000,
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"",
    )
    .unwrap();
    let _ = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &ack).unwrap(), t0, &mut next_id);

    let full_payload: Vec<u8> = (0..900usize).map(|i| (i % 256) as u8).collect();
    let seg1_seq = irs.wrapping_add(1); // 300B
    let seg2_seq = seg1_seq.wrapping_add(300); // crosses u32::MAX -> 0
    let seg3_seq = seg2_seq.wrapping_add(300); // completely wrapped past 0

    // Deliver seg3, then seg2, then seg1.
    for (seq, chunk) in [
        (seg3_seq, &full_payload[600..900]),
        (seg2_seq, &full_payload[300..600]),
        (seg1_seq, &full_payload[0..300]),
    ] {
        let seg = build_tcp_segment(
            key.client_ip,
            key.dst_ip,
            &TcpHeader {
                src_port: key.client_port,
                dst_port: key.dst_port,
                seq_num: seq,
                ack_num: 1001,
                flags: TCP_FLAG_ACK,
                window_size: 4000,
                urgent_ptr: 0,
            },
            &TcpOptions::default(),
            chunk,
        )
        .unwrap();
        let _ = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &seg).unwrap(), t0, &mut next_id);
    }

    assert_eq!(tcb.to_upstream.iter().copied().collect::<Vec<_>>(), full_payload);
    assert_eq!(tcb.rcv_nxt, seg1_seq.wrapping_add(900));
    assert_eq!(tcb.ooo_buffered, 2);
}

#[test]
fn sim_window_scaling_and_zero_window_persist_recovery() {
    let key = test_key();
    let t0 = Instant::now();
    let (mut tcb, mut id) = make_syn_and_tcb(key, 100, 1000, Some(4), t0);
    let mut next_id = || {
        let v = id;
        id = id.wrapping_add(1);
        v
    };

    let synack = tcb.on_upstream_connected(t0, &mut next_id);
    assert_eq!(parse_tcp(&synack.outbound_packets[0]).options.window_scale, Some(4));

    // Advertise scaled window: 8192 << 4 = 131_072 (> 65_535).
    let ack_big = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: 101,
            ack_num: 1001,
            flags: TCP_FLAG_ACK,
            window_size: 8192,
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"",
    )
    .unwrap();
    let _ = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &ack_big).unwrap(), t0, &mut next_id);
    assert_eq!(tcb.snd_wnd, 131_072);

    // Drop peer window to 0, queue data, swallow reopening ACK, verify persist probe recovers.
    let zero_wnd = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: 101,
            ack_num: 1001,
            flags: TCP_FLAG_ACK,
            window_size: 0,
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"",
    )
    .unwrap();
    let _ = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &zero_wnd).unwrap(), t0, &mut next_id);
    let eff = tcb.on_upstream_data(b"after-zero-window", t0, &mut next_id);
    assert!(eff.outbound_packets.is_empty());

    // Advance past INITIAL_PERSIST_INTERVAL -> must emit zero-window probe ACK.
    let probe_eff = tcb.on_tick(t0 + INITIAL_PERSIST_INTERVAL, &mut next_id);
    assert_eq!(probe_eff.outbound_packets.len(), 1);
    let probe_hdr = parse_tcp(&probe_eff.outbound_packets[0]).header;
    assert_eq!(probe_hdr.flags, TCP_FLAG_ACK);
    assert_eq!(probe_hdr.seq_num, tcb.snd_una.wrapping_sub(1));

    // Peer responds with reopened window -> remaining data flushes cleanly.
    let reopen = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: 101,
            ack_num: 1001,
            flags: TCP_FLAG_ACK,
            window_size: 1000,
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"",
    )
    .unwrap();
    let reopen_eff = tcb.on_client_segment(
        &TcpPacket::parse(key.client_ip, key.dst_ip, &reopen).unwrap(),
        t0 + INITIAL_PERSIST_INTERVAL + Duration::from_millis(10),
        &mut next_id,
    );
    assert_eq!(reopen_eff.outbound_packets.len(), 1);
    assert_eq!(parse_tcp(&reopen_eff.outbound_packets[0]).data, b"after-zero-window");
}

#[test]
fn sim_rto_backoff_aborts_dead_peer() {
    let key = test_key();
    let t0 = Instant::now();
    let (mut tcb, mut id) = make_syn_and_tcb(key, 100, 1000, Some(4), t0);
    let mut next_id = || {
        let v = id;
        id = id.wrapping_add(1);
        v
    };

    let _ = tcb.on_upstream_connected(t0, &mut next_id);
    let ack = build_tcp_segment(
        key.client_ip,
        key.dst_ip,
        &TcpHeader {
            src_port: key.client_port,
            dst_port: key.dst_port,
            seq_num: 101,
            ack_num: 1001,
            flags: TCP_FLAG_ACK,
            window_size: 4000,
            urgent_ptr: 0,
        },
        &TcpOptions::default(),
        b"",
    )
    .unwrap();
    let _ = tcb.on_client_segment(&TcpPacket::parse(key.client_ip, key.dst_ip, &ack).unwrap(), t0, &mut next_id);

    let _ = tcb.on_upstream_data(b"blackholed", t0, &mut next_id);

    let mut got_rst = false;
    for _ in 0..1000 {
        let Some(now) = tcb.retransmit_deadline else {
            break;
        };
        let eff = tcb.on_tick(now, &mut next_id);
        for pkt in eff.outbound_packets {
            if (parse_tcp(&pkt).header.flags & TCP_FLAG_RST) != 0 {
                got_rst = true;
            }
        }
        if tcb.state == TcpState::Closed {
            break;
        }
    }

    assert_eq!(tcb.retransmits_sent, MAX_RETRANSMITS as u64);
    assert!(got_rst, "expected RST after MAX_RETRANSMITS");
    assert_eq!(tcb.state, TcpState::Closed);
}
