//! Pure-Rust userspace TCP NAT proxy table (Phase 4 hardened).
//!
//! Uses non-blocking `TcpStream` sockets and lightweight `std::thread` + `mpsc`
//! connect workers — zero external crates, zero `unsafe`.

pub mod tcb;
#[cfg(test)]
mod sim;

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crate::nat::wire::{TcpPacket, TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN};
use tcb::{build_stateless_rst, Tcb, TcpFlowKey, TcpState};

pub const DEFAULT_MAX_TCP_FLOWS: usize = 512;
pub const DEFAULT_MAX_PENDING_CONNECTS: usize = 64;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const SYN_RECEIVED_TIMEOUT: Duration = Duration::from_secs(30);
pub const ESTABLISHED_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const CLOSING_TIMEOUT: Duration = Duration::from_secs(30);
pub const TIME_WAIT_DURATION: Duration = Duration::from_secs(4);

const MAX_READ_CHUNKS_PER_TICK: usize = 4;
const READ_SCRATCH_SIZE: usize = 8192;

struct ConnectResult {
    key: TcpFlowKey,
    stream: io::Result<TcpStream>,
}

struct TcpFlow {
    tcb: Tcb,
    stream: Option<TcpStream>,
}

#[derive(Debug, Default)]
pub struct TcpHandleResult {
    pub outbound_packets: Vec<Vec<u8>>,
    pub flow_created: bool,
    pub rst_sent: u64,
    pub retransmits: u64,
    pub fast_retransmits: u64,
    pub ooo_buffered: u64,
}

#[derive(Debug, Default)]
pub struct TcpPollStats {
    pub rx_packets: u64,
    pub flows_closed: u64,
    pub connect_failures: u64,
    pub rst_sent: u64,
    pub retransmits: u64,
    pub fast_retransmits: u64,
    pub ooo_buffered: u64,
}

pub struct TcpNatTable {
    flows: HashMap<TcpFlowKey, TcpFlow>,
    connect_tx: Sender<ConnectResult>,
    connect_rx: Receiver<ConnectResult>,
    pending_connects: usize,
    next_iss: u32,
    mtu: u16,
    max_flows: usize,
    read_scratch: [u8; READ_SCRATCH_SIZE],
}

impl TcpNatTable {
    pub fn new(mtu: u16) -> Self {
        Self::with_max_flows(mtu, DEFAULT_MAX_TCP_FLOWS)
    }

    pub fn with_max_flows(mtu: u16, max_flows: usize) -> Self {
        let (connect_tx, connect_rx) = mpsc::channel();
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() ^ (d.as_secs() as u32).rotate_left(13))
            .unwrap_or(0x1357_9BDF);
        Self {
            flows: HashMap::new(),
            connect_tx,
            connect_rx,
            pending_connects: 0,
            next_iss: seed,
            mtu,
            max_flows: max_flows.max(1),
            read_scratch: [0u8; READ_SCRATCH_SIZE],
        }
    }

    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    fn take_iss(&mut self) -> u32 {
        let iss = self.next_iss;
        self.next_iss = self.next_iss.wrapping_add(64_000);
        iss
    }

    fn flush_to_upstream(
        flow: &mut TcpFlow,
        next_ip_id: &mut dyn FnMut() -> u16,
        now: Instant,
    ) -> (Vec<Vec<u8>>, bool) {
        let mut out = Vec::new();
        let mut close_now = false;
        let prev_wnd = flow.tcb.advertised_window(false);

        let Some(stream) = flow.stream.as_mut() else {
            return (out, false);
        };

        while !flow.tcb.to_upstream.is_empty() {
            let (first, second) = flow.tcb.to_upstream.as_slices();
            let slice = if !first.is_empty() { first } else { second };
            match stream.write(slice) {
                Ok(0) => break,
                Ok(n) => {
                    flow.tcb.to_upstream.drain(..n);
                }
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::Interrupted =>
                {
                    break;
                }
                Err(_) => {
                    let eff = flow.tcb.on_upstream_error(now, next_ip_id);
                    out.extend(eff.outbound_packets);
                    close_now = eff.close_upstream;
                    return (out, close_now);
                }
            }
        }

        if prev_wnd == 0 && flow.tcb.advertised_window(false) > 0 {
            if let Some(ack) = flow.tcb.build_ack_packet(next_ip_id) {
                out.push(ack);
            }
        }

        (out, close_now)
    }

    pub fn handle_client_tcp(
        &mut self,
        client_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        tcp: &TcpPacket<'_>,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> TcpHandleResult {
        let mut result = TcpHandleResult::default();
        if tcp.header.src_port == 0 || tcp.header.dst_port == 0 {
            return result;
        }

        let key = TcpFlowKey {
            client_ip,
            client_port: tcp.header.src_port,
            dst_ip,
            dst_port: tcp.header.dst_port,
        };

        if !self.flows.contains_key(&key) {
            let is_syn_only = (tcp.header.flags & TCP_FLAG_SYN) != 0
                && (tcp.header.flags & TCP_FLAG_ACK) == 0
                && (tcp.header.flags & TCP_FLAG_RST) == 0;

            if !is_syn_only {
                if let Some(rst) = build_stateless_rst(key, tcp, next_ip_id) {
                    result.outbound_packets.push(rst);
                    result.rst_sent += 1;
                }
                return result;
            }

            if self.flows.len() >= self.max_flows
                || self.pending_connects >= DEFAULT_MAX_PENDING_CONNECTS
            {
                if let Some(rst) = build_stateless_rst(key, tcp, next_ip_id) {
                    result.outbound_packets.push(rst);
                    result.rst_sent += 1;
                }
                return result;
            }

            let iss = self.take_iss();
            let tcb = Tcb::new_from_syn(key, &tcp.header, &tcp.options, iss, self.mtu, now);
            self.flows.insert(key, TcpFlow { tcb, stream: None });
            self.pending_connects += 1;
            result.flow_created = true;

            let tx = self.connect_tx.clone();
            let target = SocketAddr::V4(SocketAddrV4::new(dst_ip, tcp.header.dst_port));
            thread::spawn(move || {
                let res = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT).and_then(|s| {
                    s.set_nonblocking(true)?;
                    let _ = s.set_nodelay(true);
                    Ok(s)
                });
                let _ = tx.send(ConnectResult { key, stream: res });
            });
            return result;
        }

        let mut close_now = false;
        if let Some(flow) = self.flows.get_mut(&key) {
            let prev_rt = flow.tcb.retransmits_sent;
            let prev_fr = flow.tcb.fast_retransmits_sent;
            let prev_ooo = flow.tcb.ooo_buffered;

            let eff = flow.tcb.on_client_segment(tcp, now, next_ip_id);
            result.retransmits += flow.tcb.retransmits_sent - prev_rt;
            result.fast_retransmits += flow.tcb.fast_retransmits_sent - prev_fr;
            result.ooo_buffered += flow.tcb.ooo_buffered - prev_ooo;
            result.outbound_packets.extend(eff.outbound_packets);

            if eff.upstream_shutdown_write {
                if let Some(stream) = flow.stream.as_ref() {
                    let _ = stream.shutdown(Shutdown::Write);
                }
            }
            if eff.close_upstream {
                close_now = true;
            } else {
                let (wr_pkts, wr_close) = Self::flush_to_upstream(flow, next_ip_id, now);
                result.outbound_packets.extend(wr_pkts);
                close_now = wr_close;
            }
        }

        if close_now {
            if let Some(flow) = self.flows.remove(&key) {
                drop(flow.stream);
            }
        }

        result
    }

    pub fn poll(
        &mut self,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> (Vec<Vec<u8>>, TcpPollStats) {
        let mut outbound = Vec::new();
        let mut stats = TcpPollStats::default();

        // 1. Drain completed async connect attempts.
        while let Ok(conn) = self.connect_rx.try_recv() {
            self.pending_connects = self.pending_connects.saturating_sub(1);
            let Some(flow) = self.flows.get_mut(&conn.key) else {
                continue;
            };
            if flow.tcb.state != TcpState::Connecting {
                continue;
            }
            match conn.stream {
                Ok(stream) => {
                    flow.stream = Some(stream);
                    let eff = flow.tcb.on_upstream_connected(now, next_ip_id);
                    stats.rx_packets += eff.outbound_packets.len() as u64;
                    outbound.extend(eff.outbound_packets);
                }
                Err(_) => {
                    let eff = flow.tcb.on_upstream_connect_failed(now, next_ip_id);
                    stats.connect_failures += 1;
                    stats.rst_sent += eff.outbound_packets.len() as u64;
                    outbound.extend(eff.outbound_packets);
                }
            }
        }

        // 2. Drive active flows & timers (RTO retransmit, persist probes, I/O).
        let scratch = &mut self.read_scratch;
        let mut closed_keys: Vec<TcpFlowKey> = Vec::new();

        for (&key, flow) in self.flows.iter_mut() {
            if flow.tcb.state == TcpState::Closed {
                closed_keys.push(key);
                continue;
            }

            // Timer ticks (RTO backoff + zero-window persist probe)
            let prev_rt = flow.tcb.retransmits_sent;
            let tick_eff = flow.tcb.on_tick(now, next_ip_id);
            stats.retransmits += flow.tcb.retransmits_sent - prev_rt;
            for pkt in &tick_eff.outbound_packets {
                if pkt.len() >= 34 && (pkt[33] & TCP_FLAG_RST) != 0 {
                    stats.rst_sent += 1;
                } else {
                    stats.rx_packets += 1;
                }
            }
            outbound.extend(tick_eff.outbound_packets);
            if tick_eff.close_upstream {
                closed_keys.push(key);
                continue;
            }

            if flow.stream.is_some() {
                let (wr_pkts, wr_close) = Self::flush_to_upstream(flow, next_ip_id, now);
                for pkt in &wr_pkts {
                    if pkt.len() >= 34 && (pkt[33] & TCP_FLAG_RST) != 0 {
                        stats.rst_sent += 1;
                    }
                }
                outbound.extend(wr_pkts);
                if wr_close {
                    closed_keys.push(key);
                    continue;
                }

                for _ in 0..MAX_READ_CHUNKS_PER_TICK {
                    if !flow.tcb.can_accept_upstream_data() {
                        break;
                    }
                    let max_chunk = (flow.tcb.peer_mss as usize).min(scratch.len());
                    let read_res = match flow.stream.as_mut() {
                        Some(s) => s.read(&mut scratch[..max_chunk]),
                        None => break,
                    };
                    match read_res {
                        Ok(0) => {
                            let eff = flow.tcb.on_upstream_eof(now, next_ip_id);
                            stats.rx_packets += eff.outbound_packets.len() as u64;
                            outbound.extend(eff.outbound_packets);
                            break;
                        }
                        Ok(n) => {
                            let eff = flow.tcb.on_upstream_data(&scratch[..n], now, next_ip_id);
                            stats.rx_packets += eff.outbound_packets.len() as u64;
                            outbound.extend(eff.outbound_packets);
                        }
                        Err(ref e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::Interrupted =>
                        {
                            break;
                        }
                        Err(_) => {
                            let eff = flow.tcb.on_upstream_error(now, next_ip_id);
                            stats.rst_sent += eff.outbound_packets.len() as u64;
                            outbound.extend(eff.outbound_packets);
                            closed_keys.push(key);
                            break;
                        }
                    }
                }

                let flushed = flow.tcb.flush_to_client(now, next_ip_id);
                stats.rx_packets += flushed.len() as u64;
                outbound.extend(flushed);
            }

            let expired = match flow.tcb.state {
                TcpState::Closed => true,
                TcpState::TimeWait => flow
                    .tcb
                    .time_wait_since
                    .is_some_and(|t| now.saturating_duration_since(t) >= TIME_WAIT_DURATION),
                TcpState::SynReceived
                | TcpState::CloseWait
                | TcpState::LastAck
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing => {
                    now.saturating_duration_since(flow.tcb.last_active)
                        >= CLOSING_TIMEOUT.min(SYN_RECEIVED_TIMEOUT)
                }
                TcpState::Established => {
                    now.saturating_duration_since(flow.tcb.last_active) >= ESTABLISHED_IDLE_TIMEOUT
                }
                TcpState::Connecting => false,
            };
            if expired {
                closed_keys.push(key);
            }
        }

        closed_keys.sort_by_key(|k| {
            (
                k.client_ip.octets(),
                k.client_port,
                k.dst_ip.octets(),
                k.dst_port,
            )
        });
        closed_keys.dedup();
        for key in closed_keys {
            if self.flows.remove(&key).is_some() {
                stats.flows_closed += 1;
            }
        }

        (outbound, stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::wire::{
        build_tcp_segment, Ipv4Packet, TcpHeader, TcpOptions, TCP_FLAG_FIN, TCP_FLAG_RST,
    };
    use std::net::TcpListener;

    fn make_client_tcp(
        client_ip: Ipv4Addr,
        client_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq_num: u32,
        ack_num: u32,
        flags: u8,
        mss: Option<u16>,
        payload: &[u8],
    ) -> Vec<u8> {
        let hdr = TcpHeader {
            src_port: client_port,
            dst_port,
            seq_num,
            ack_num,
            flags,
            window_size: 64240,
            urgent_ptr: 0,
        };
        let opts = TcpOptions {
            mss,
            ..TcpOptions::default()
        };
        build_tcp_segment(client_ip, dst_ip, &hdr, &opts, payload).unwrap()
    }

    fn parse_ip_tcp(raw: &[u8]) -> (Ipv4Addr, Ipv4Addr, TcpHeader, Vec<u8>) {
        let ip = Ipv4Packet::parse(raw).unwrap();
        let tcp = TcpPacket::parse(ip.src, ip.dst, ip.payload).unwrap();
        (ip.src, ip.dst, tcp.header, tcp.data.to_vec())
    }

    #[test]
    fn tcp_nat_echo_and_clean_teardown_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => stream.write_all(&buf[..n]).unwrap(),
                    Err(e) => panic!("echo read error: {e}"),
                }
            }
        });

        let mut table = TcpNatTable::new(1380);
        let client_ip = Ipv4Addr::new(10, 13, 13, 2);
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let client_port = 51234u16;
        let mut ip_id = 1u16;
        let mut next_id = || {
            let v = ip_id;
            ip_id = ip_id.wrapping_add(1);
            v
        };

        let syn_b = make_client_tcp(client_ip, client_port, dst_ip, port, 1000, 0, TCP_FLAG_SYN, Some(1460), b"");
        let syn_p = TcpPacket::parse(client_ip, dst_ip, &syn_b).unwrap();
        let res = table.handle_client_tcp(client_ip, dst_ip, &syn_p, Instant::now(), &mut next_id);
        assert!(res.flow_created);
        assert_eq!(table.active_flows(), 1);

        let deadline = Instant::now() + Duration::from_secs(2);
        let synack_raw = loop {
            let (pkts, _) = table.poll(Instant::now(), &mut next_id);
            if !pkts.is_empty() {
                break pkts[0].clone();
            }
            assert!(Instant::now() < deadline, "timed out waiting for SYN-ACK");
            thread::sleep(Duration::from_millis(5));
        };
        let (src, dst, synack_hdr, _) = parse_ip_tcp(&synack_raw);
        assert_eq!(src, dst_ip);
        assert_eq!(dst, client_ip);
        assert_eq!(synack_hdr.flags, TCP_FLAG_SYN | TCP_FLAG_ACK);
        assert_eq!(synack_hdr.ack_num, 1001);

        let mut client_seq = 1001u32;
        let mut client_ack = synack_hdr.seq_num.wrapping_add(1);

        let ack_b = make_client_tcp(client_ip, client_port, dst_ip, port, client_seq, client_ack, TCP_FLAG_ACK, None, b"");
        let ack_p = TcpPacket::parse(client_ip, dst_ip, &ack_b).unwrap();
        let _ = table.handle_client_tcp(client_ip, dst_ip, &ack_p, Instant::now(), &mut next_id);

        let payload: Vec<u8> = (0..5000usize).map(|i| (i % 251) as u8).collect();
        for chunk in payload.chunks(1340) {
            let seg_b = make_client_tcp(
                client_ip,
                client_port,
                dst_ip,
                port,
                client_seq,
                client_ack,
                TCP_FLAG_ACK,
                None,
                chunk,
            );
            let seg_p = TcpPacket::parse(client_ip, dst_ip, &seg_b).unwrap();
            client_seq = client_seq.wrapping_add(chunk.len() as u32);
            let _ = table.handle_client_tcp(client_ip, dst_ip, &seg_p, Instant::now(), &mut next_id);
        }

        let fin_b = make_client_tcp(
            client_ip,
            client_port,
            dst_ip,
            port,
            client_seq,
            client_ack,
            TCP_FLAG_FIN | TCP_FLAG_ACK,
            None,
            b"",
        );
        let fin_p = TcpPacket::parse(client_ip, dst_ip, &fin_b).unwrap();
        client_seq = client_seq.wrapping_add(1);
        let _ = table.handle_client_tcp(client_ip, dst_ip, &fin_p, Instant::now(), &mut next_id);

        let mut echoed = Vec::new();
        let mut got_server_fin = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while !got_server_fin && Instant::now() < deadline {
            let (pkts, _) = table.poll(Instant::now(), &mut next_id);
            for raw in pkts {
                let (_, _, hdr, data) = parse_ip_tcp(&raw);
                if !data.is_empty() {
                    assert!(data.len() <= 1340, "segment exceeded peer MSS: {}", data.len());
                    echoed.extend_from_slice(&data);
                    client_ack = client_ack.wrapping_add(data.len() as u32);
                }
                if (hdr.flags & TCP_FLAG_FIN) != 0 {
                    got_server_fin = true;
                    client_ack = client_ack.wrapping_add(1);
                }
            }
            if !got_server_fin {
                let ack_progress = make_client_tcp(client_ip, client_port, dst_ip, port, client_seq, client_ack, TCP_FLAG_ACK, None, b"");
                let ack_prog_p = TcpPacket::parse(client_ip, dst_ip, &ack_progress).unwrap();
                let _ = table.handle_client_tcp(client_ip, dst_ip, &ack_prog_p, Instant::now(), &mut next_id);
                thread::sleep(Duration::from_millis(5));
            }
        }

        assert!(got_server_fin, "expected server FIN");
        assert_eq!(echoed, payload);

        let final_ack_b = make_client_tcp(client_ip, client_port, dst_ip, port, client_seq, client_ack, TCP_FLAG_ACK, None, b"");
        let final_ack_p = TcpPacket::parse(client_ip, dst_ip, &final_ack_b).unwrap();
        let _ = table.handle_client_tcp(client_ip, dst_ip, &final_ack_p, Instant::now(), &mut next_id);
        assert_eq!(table.active_flows(), 0);

        echo_thread.join().unwrap();
    }

    #[test]
    fn tcp_nat_connection_refused_emits_rst() {
        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let mut table = TcpNatTable::new(1380);
        let client_ip = Ipv4Addr::new(10, 13, 13, 2);
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let mut ip_id = 1u16;
        let mut next_id = || {
            let v = ip_id;
            ip_id = ip_id.wrapping_add(1);
            v
        };

        let syn_b = make_client_tcp(client_ip, 52000, dst_ip, closed_port, 777, 0, TCP_FLAG_SYN, Some(1460), b"");
        let syn_p = TcpPacket::parse(client_ip, dst_ip, &syn_b).unwrap();
        let _ = table.handle_client_tcp(client_ip, dst_ip, &syn_p, Instant::now(), &mut next_id);

        let deadline = Instant::now() + Duration::from_secs(2);
        let rst_raw = loop {
            let (pkts, _) = table.poll(Instant::now(), &mut next_id);
            if !pkts.is_empty() {
                break pkts[0].clone();
            }
            assert!(Instant::now() < deadline, "timed out waiting for RST");
            thread::sleep(Duration::from_millis(10));
        };

        let (_, _, hdr, _) = parse_ip_tcp(&rst_raw);
        assert_eq!(hdr.flags, TCP_FLAG_RST | TCP_FLAG_ACK);
        assert_eq!(hdr.ack_num, 778);

        let _ = table.poll(Instant::now(), &mut next_id);
        assert_eq!(table.active_flows(), 0);
    }
}
