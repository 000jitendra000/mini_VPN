//! Pure-Rust userspace UDP NAT table (Phase 2).
//!
//! Maps each `(client_ip, client_port, dst_ip, dst_port)` flow to a
//! non-blocking connected `std::net::UdpSocket`. Zero `unsafe`, zero new crates.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use super::wire::{build_udp_segment, Ipv4Header, UdpPacket, PROTO_UDP};

pub const DEFAULT_MAX_UDP_FLOWS: usize = 512;
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

const MAX_BURST_PER_FLOW: usize = 16;
const SCRATCH_BUF_SIZE: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpForwardOutcome {
    Sent {
        created_flow: bool,
        evicted_flows: usize,
    },
    Malformed,
    SocketError,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpPollStats {
    pub rx_packets: u64,
    pub dropped_oversized: u64,
    pub socket_errors: u64,
}

struct UdpFlow {
    socket: UdpSocket,
    #[allow(dead_code)]
    created_at: Instant,
    last_active: Instant,
    idle_timeout: Duration,
}

pub struct UdpNatTable {
    flows: HashMap<UdpFlowKey, UdpFlow>,
    max_flows: usize,
    max_udp_payload: usize,
    scratch_buf: [u8; SCRATCH_BUF_SIZE],
    dropped_oversized: u64,
    evicted_flows: u64,
    socket_errors: u64,
}

impl UdpNatTable {
    pub fn new(mtu: u16) -> Self {
        Self::with_max_flows(mtu, DEFAULT_MAX_UDP_FLOWS)
    }

    pub fn with_max_flows(mtu: u16, max_flows: usize) -> Self {
        Self {
            flows: HashMap::new(),
            max_flows: max_flows.max(1),
            max_udp_payload: (mtu as usize).saturating_sub(28),
            scratch_buf: [0u8; SCRATCH_BUF_SIZE],
            dropped_oversized: 0,
            evicted_flows: 0,
            socket_errors: 0,
        }
    }

    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    pub fn max_udp_payload(&self) -> usize {
        self.max_udp_payload
    }

    pub fn dropped_oversized(&self) -> u64 {
        self.dropped_oversized
    }

    pub fn evicted_flows(&self) -> u64 {
        self.evicted_flows
    }

    pub fn socket_errors(&self) -> u64 {
        self.socket_errors
    }

    /// Forward one client-originated UDP packet out to `dst_ip:udp.dst_port`.
    pub fn handle_client_udp(
        &mut self,
        client_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        udp: &UdpPacket<'_>,
        now: Instant,
    ) -> UdpForwardOutcome {
        if udp.src_port == 0 || udp.dst_port == 0 {
            return UdpForwardOutcome::Malformed;
        }

        let key = UdpFlowKey {
            client_ip,
            client_port: udp.src_port,
            dst_ip,
            dst_port: udp.dst_port,
        };

        let mut created_flow = false;
        let mut evicted_flows = 0usize;

        if !self.flows.contains_key(&key) {
            if self.flows.len() >= self.max_flows {
                evicted_flows += self.evict_expired(now);
            }
            if self.flows.len() >= self.max_flows {
                if let Some((oldest_key, _)) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last_active)
                    .map(|(k, f)| (*k, f.last_active))
                {
                    self.flows.remove(&oldest_key);
                    self.evicted_flows += 1;
                    evicted_flows += 1;
                }
            }

            let sock = match UdpSocket::bind("0.0.0.0:0") {
                Ok(s) => s,
                Err(_) => {
                    self.socket_errors += 1;
                    return UdpForwardOutcome::SocketError;
                }
            };
            crate::transport::configure_udp_socket_buffers(&sock);
            if sock.set_nonblocking(true).is_err() {
                self.socket_errors += 1;
                return UdpForwardOutcome::SocketError;
            }
            if sock.connect(SocketAddrV4::new(dst_ip, udp.dst_port)).is_err() {
                self.socket_errors += 1;
                return UdpForwardOutcome::SocketError;
            }

            let idle_timeout = if udp.dst_port == 53 {
                DEFAULT_DNS_IDLE_TIMEOUT
            } else {
                DEFAULT_UDP_IDLE_TIMEOUT
            };

            self.flows.insert(
                key,
                UdpFlow {
                    socket: sock,
                    created_at: now,
                    last_active: now,
                    idle_timeout,
                },
            );
            created_flow = true;
        }

        let Some(flow) = self.flows.get_mut(&key) else {
            return UdpForwardOutcome::SocketError;
        };
        flow.last_active = now;

        match flow.socket.send(udp.data) {
            Ok(_) => UdpForwardOutcome::Sent {
                created_flow,
                evicted_flows,
            },
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                UdpForwardOutcome::Sent {
                    created_flow,
                    evicted_flows,
                }
            }
            Err(_) => {
                self.socket_errors += 1;
                UdpForwardOutcome::SocketError
            }
        }
    }

    /// Drain inbound replies across all active UDP flows (bounded burst per
    /// flow), wrapping valid replies into raw IPv4/UDP packets addressed back
    /// to each flow's client endpoint.
    pub fn poll_replies(
        &mut self,
        now: Instant,
        next_ip_id: &mut dyn FnMut() -> u16,
    ) -> (Vec<Vec<u8>>, UdpPollStats) {
        let mut replies = Vec::new();
        let mut poll_stats = UdpPollStats::default();
        let mut remove_keys: Vec<UdpFlowKey> = Vec::new();

        let scratch = &mut self.scratch_buf;
        let max_payload = self.max_udp_payload;

        for (&key, flow) in self.flows.iter_mut() {
            for _ in 0..MAX_BURST_PER_FLOW {
                match flow.socket.recv(scratch) {
                    Ok(n) => {
                        flow.last_active = now;
                        if n > max_payload {
                            self.dropped_oversized += 1;
                            poll_stats.dropped_oversized += 1;
                            continue;
                        }
                        let seg = match build_udp_segment(
                            key.dst_ip,
                            key.client_ip,
                            key.dst_port,
                            key.client_port,
                            &scratch[..n],
                        ) {
                            Ok(s) => s,
                            Err(_) => {
                                self.socket_errors += 1;
                                poll_stats.socket_errors += 1;
                                continue;
                            }
                        };
                        match Ipv4Header::write_packet(
                            key.dst_ip,
                            key.client_ip,
                            PROTO_UDP,
                            next_ip_id(),
                            64,
                            &seg,
                        ) {
                            Ok(ip_pkt) => {
                                replies.push(ip_pkt);
                                poll_stats.rx_packets += 1;
                            }
                            Err(_) => {
                                self.socket_errors += 1;
                                poll_stats.socket_errors += 1;
                            }
                        }
                    }
                    Err(ref e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::Interrupted
                            || e.kind() == io::ErrorKind::ConnectionReset =>
                    {
                        break;
                    }
                    Err(_) => {
                        self.socket_errors += 1;
                        poll_stats.socket_errors += 1;
                        remove_keys.push(key);
                        break;
                    }
                }
            }
        }

        for key in remove_keys {
            self.flows.remove(&key);
        }

        (replies, poll_stats)
    }

    /// Evict all flows whose idle time has reached or exceeded their timeout.
    pub fn evict_expired(&mut self, now: Instant) -> usize {
        let before = self.flows.len();
        self.flows
            .retain(|_, flow| now.saturating_duration_since(flow.last_active) < flow.idle_timeout);
        let evicted = before - self.flows.len();
        self.evicted_flows += evicted as u64;
        evicted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::wire::Ipv4Packet;

    #[test]
    fn udp_nat_forwards_and_rewrites_reply_end_to_end() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        echo_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let echo_port = echo_sock.local_addr().unwrap().port();
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let client_ip = Ipv4Addr::new(10, 13, 13, 2);
        let payload = b"userspace-udp-nat-echo-test";

        let echo_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, peer) = echo_sock.recv_from(&mut buf).unwrap();
            echo_sock.send_to(&buf[..n], peer).unwrap();
        });

        let mut table = UdpNatTable::new(1380);
        let seg = build_udp_segment(client_ip, dst_ip, 40000, echo_port, payload).unwrap();
        let parsed_udp = UdpPacket::parse(client_ip, dst_ip, &seg).unwrap();

        let outcome = table.handle_client_udp(client_ip, dst_ip, &parsed_udp, Instant::now());
        assert_eq!(
            outcome,
            UdpForwardOutcome::Sent {
                created_flow: true,
                evicted_flows: 0,
            }
        );

        echo_thread.join().unwrap();

        let mut ip_id = 100u16;
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut replies = Vec::new();
        while replies.is_empty() && Instant::now() < deadline {
            let (batch, _) = table.poll_replies(Instant::now(), &mut || {
                let id = ip_id;
                ip_id = ip_id.wrapping_add(1);
                id
            });
            replies = batch;
            if replies.is_empty() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        assert_eq!(replies.len(), 1);
        let rep_ip = Ipv4Packet::parse(&replies[0]).unwrap();
        assert_eq!(rep_ip.src, dst_ip);
        assert_eq!(rep_ip.dst, client_ip);
        assert_eq!(rep_ip.protocol, PROTO_UDP);
        assert_eq!(rep_ip.ttl, 64);

        let rep_udp = UdpPacket::parse(rep_ip.src, rep_ip.dst, rep_ip.payload).unwrap();
        assert_eq!(rep_udp.src_port, echo_port);
        assert_eq!(rep_udp.dst_port, 40000);
        assert_eq!(rep_udp.data, payload);
    }

    #[test]
    fn oversized_reply_is_dropped_and_counted() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        echo_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let echo_port = echo_sock.local_addr().unwrap().port();
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let client_ip = Ipv4Addr::new(10, 13, 13, 2);

        let echo_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (_n, peer) = echo_sock.recv_from(&mut buf).unwrap();
            let oversized = vec![0x5Au8; 1400]; // exceeds 1352 max payload
            echo_sock.send_to(&oversized, peer).unwrap();
        });

        let mut table = UdpNatTable::new(1380);
        assert_eq!(table.max_udp_payload(), 1352);
        let seg = build_udp_segment(client_ip, dst_ip, 40001, echo_port, b"go").unwrap();
        let parsed_udp = UdpPacket::parse(client_ip, dst_ip, &seg).unwrap();
        assert!(matches!(
            table.handle_client_udp(client_ip, dst_ip, &parsed_udp, Instant::now()),
            UdpForwardOutcome::Sent { .. }
        ));

        echo_thread.join().unwrap();

        let mut ip_id = 1u16;
        let deadline = Instant::now() + Duration::from_secs(1);
        while table.dropped_oversized() == 0 && Instant::now() < deadline {
            let (replies, _) = table.poll_replies(Instant::now(), &mut || {
                let id = ip_id;
                ip_id += 1;
                id
            });
            assert!(replies.is_empty());
            if table.dropped_oversized() == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(table.dropped_oversized(), 1);
    }

    #[test]
    fn dns_expires_before_generic_udp_flow() {
        let mut table = UdpNatTable::new(1380);
        let client_ip = Ipv4Addr::new(10, 13, 13, 2);
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let t0 = Instant::now();

        let dns_seg = build_udp_segment(client_ip, dst_ip, 50000, 53, b"q").unwrap();
        let dns_udp = UdpPacket::parse(client_ip, dst_ip, &dns_seg).unwrap();
        let _ = table.handle_client_udp(client_ip, dst_ip, &dns_udp, t0);

        let game_seg = build_udp_segment(client_ip, dst_ip, 50001, 27015, b"g").unwrap();
        let game_udp = UdpPacket::parse(client_ip, dst_ip, &game_seg).unwrap();
        let _ = table.handle_client_udp(client_ip, dst_ip, &game_udp, t0);

        assert_eq!(table.active_flows(), 2);
        assert_eq!(table.evict_expired(t0 + Duration::from_secs(16)), 1);
        assert_eq!(table.active_flows(), 1);
        assert_eq!(table.evict_expired(t0 + Duration::from_secs(60)), 1);
        assert_eq!(table.active_flows(), 0);
    }

    #[test]
    fn lru_evicts_oldest_flow_at_max_capacity() {
        let mut table = UdpNatTable::with_max_flows(1380, 2);
        let client_ip = Ipv4Addr::new(10, 13, 13, 2);
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let t0 = Instant::now();

        for (idx, src_port) in [41000u16, 41001, 41002].into_iter().enumerate() {
            let seg = build_udp_segment(client_ip, dst_ip, src_port, 9000, b"x").unwrap();
            let udp = UdpPacket::parse(client_ip, dst_ip, &seg).unwrap();
            let _ = table.handle_client_udp(
                client_ip,
                dst_ip,
                &udp,
                t0 + Duration::from_secs(idx as u64),
            );
        }

        assert_eq!(table.active_flows(), 2);
        assert_eq!(table.evicted_flows(), 1);
        assert!(!table.flows.contains_key(&UdpFlowKey {
            client_ip,
            client_port: 41000,
            dst_ip,
            dst_port: 9000,
        }));
    }
}
