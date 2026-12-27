//! Hand-rolled userspace NAT stack (Phase 3: wire codecs, policy, gateway ICMP,
//! UDP NAT table, TCP proxy table, sans-I/O `NatEngine`, and encrypted-tunnel
//! host driver).
//!
//! Completely OS-agnostic with zero external dependencies and zero `unsafe`.

pub mod driver;
pub mod icmp;
pub mod policy;
pub mod tcp;
pub mod udp;
pub mod wire;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use policy::{NatPolicy, PacketAction};
use tcp::TcpNatTable;
use udp::{UdpForwardOutcome, UdpNatTable};
use wire::{Ipv4Packet, TcpPacket, UdpPacket, PROTO_ICMP, PROTO_TCP, PROTO_UDP};

const EVICT_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatConfig {
    pub gateway_ip: Ipv4Addr,
    pub client_ip: Ipv4Addr,
    pub mtu: u16,
    pub allow_private_lan: bool,
}

impl Default for NatConfig {
    fn default() -> Self {
        Self {
            gateway_ip: Ipv4Addr::new(10, 13, 13, 1),
            client_ip: Ipv4Addr::new(10, 13, 13, 2),
            mtu: crate::protocol::DEFAULT_TUN_MTU,
            allow_private_lan: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct NatStats {
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub icmp_replies: AtomicU64,
    pub dropped_policy: AtomicU64,
    pub dropped_malformed: AtomicU64,
    pub unhandled_udp: AtomicU64,
    pub unhandled_tcp: AtomicU64,
    pub udp_tx_packets: AtomicU64,
    pub udp_rx_packets: AtomicU64,
    pub udp_flows_created: AtomicU64,
    pub udp_flows_evicted: AtomicU64,
    pub udp_dropped_oversized: AtomicU64,
    pub udp_errors: AtomicU64,
    pub active_udp_flows: AtomicUsize,
    pub tcp_tx_packets: AtomicU64,
    pub tcp_rx_packets: AtomicU64,
    pub tcp_flows_created: AtomicU64,
    pub tcp_flows_closed: AtomicU64,
    pub tcp_connect_failures: AtomicU64,
    pub tcp_rst_sent: AtomicU64,
    pub tcp_retransmits: AtomicU64,
    pub tcp_fast_retransmits: AtomicU64,
    pub tcp_ooo_buffered: AtomicU64,
    pub active_tcp_flows: AtomicUsize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NatStatsSnapshot {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub icmp_replies: u64,
    pub dropped_policy: u64,
    pub dropped_malformed: u64,
    pub unhandled_udp: u64,
    pub unhandled_tcp: u64,
    pub udp_tx_packets: u64,
    pub udp_rx_packets: u64,
    pub udp_flows_created: u64,
    pub udp_flows_evicted: u64,
    pub udp_dropped_oversized: u64,
    pub udp_errors: u64,
    pub active_udp_flows: usize,
    pub tcp_tx_packets: u64,
    pub tcp_rx_packets: u64,
    pub tcp_flows_created: u64,
    pub tcp_flows_closed: u64,
    pub tcp_connect_failures: u64,
    pub tcp_rst_sent: u64,
    pub tcp_retransmits: u64,
    pub tcp_fast_retransmits: u64,
    pub tcp_ooo_buffered: u64,
    pub active_tcp_flows: usize,
}

impl NatStats {
    pub fn snapshot(&self) -> NatStatsSnapshot {
        NatStatsSnapshot {
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            icmp_replies: self.icmp_replies.load(Ordering::Relaxed),
            dropped_policy: self.dropped_policy.load(Ordering::Relaxed),
            dropped_malformed: self.dropped_malformed.load(Ordering::Relaxed),
            unhandled_udp: self.unhandled_udp.load(Ordering::Relaxed),
            unhandled_tcp: self.unhandled_tcp.load(Ordering::Relaxed),
            udp_tx_packets: self.udp_tx_packets.load(Ordering::Relaxed),
            udp_rx_packets: self.udp_rx_packets.load(Ordering::Relaxed),
            udp_flows_created: self.udp_flows_created.load(Ordering::Relaxed),
            udp_flows_evicted: self.udp_flows_evicted.load(Ordering::Relaxed),
            udp_dropped_oversized: self.udp_dropped_oversized.load(Ordering::Relaxed),
            udp_errors: self.udp_errors.load(Ordering::Relaxed),
            active_udp_flows: self.active_udp_flows.load(Ordering::Relaxed),
            tcp_tx_packets: self.tcp_tx_packets.load(Ordering::Relaxed),
            tcp_rx_packets: self.tcp_rx_packets.load(Ordering::Relaxed),
            tcp_flows_created: self.tcp_flows_created.load(Ordering::Relaxed),
            tcp_flows_closed: self.tcp_flows_closed.load(Ordering::Relaxed),
            tcp_connect_failures: self.tcp_connect_failures.load(Ordering::Relaxed),
            tcp_rst_sent: self.tcp_rst_sent.load(Ordering::Relaxed),
            tcp_retransmits: self.tcp_retransmits.load(Ordering::Relaxed),
            tcp_fast_retransmits: self.tcp_fast_retransmits.load(Ordering::Relaxed),
            tcp_ooo_buffered: self.tcp_ooo_buffered.load(Ordering::Relaxed),
            active_tcp_flows: self.active_tcp_flows.load(Ordering::Relaxed),
        }
    }
}

pub struct NatEngine {
    config: NatConfig,
    policy: NatPolicy,
    udp: UdpNatTable,
    tcp: TcpNatTable,
    stats: NatStats,
    next_ip_id: u16,
    last_evict: Instant,
}

impl NatEngine {
    pub fn new(config: NatConfig) -> Self {
        let policy = NatPolicy {
            gateway_ip: config.gateway_ip,
            client_ip: config.client_ip,
            allow_private_lan: config.allow_private_lan,
        };
        let udp = UdpNatTable::new(config.mtu);
        let tcp = TcpNatTable::new(config.mtu);
        Self {
            config,
            policy,
            udp,
            tcp,
            stats: NatStats::default(),
            next_ip_id: 1,
            last_evict: Instant::now(),
        }
    }

    pub fn config(&self) -> &NatConfig {
        &self.config
    }

    pub fn stats(&self) -> &NatStats {
        &self.stats
    }

    pub fn has_active_flows(&self) -> bool {
        self.udp.active_flows() > 0 || self.tcp.active_flows() > 0
    }

    fn take_ip_id(&mut self) -> u16 {
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        id
    }

    /// Process a single raw IPv4 packet received from the VPN client and return
    /// zero or more raw IPv4 reply packets to encrypt and send back.
    pub fn handle_client_packet(&mut self, raw_ipv4: &[u8]) -> Vec<Vec<u8>> {
        let ip = match Ipv4Packet::parse(raw_ipv4) {
            Ok(pkt) => pkt,
            Err(_) => {
                self.stats.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                return Vec::new();
            }
        };
        self.stats.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.stats
            .rx_bytes
            .fetch_add(raw_ipv4.len() as u64, Ordering::Relaxed);

        match self.policy.classify_destination(ip.dst) {
            PacketAction::LocalGateway => {
                if ip.protocol == PROTO_ICMP {
                    let ip_id = self.take_ip_id();
                    if let Some(reply) = icmp::handle_local_icmp(&ip, ip_id) {
                        self.stats.icmp_replies.fetch_add(1, Ordering::Relaxed);
                        self.stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                        self.stats
                            .tx_bytes
                            .fetch_add(reply.len() as u64, Ordering::Relaxed);
                        return vec![reply];
                    }
                }
                Vec::new()
            }
            PacketAction::Drop(_) => {
                self.stats.dropped_policy.fetch_add(1, Ordering::Relaxed);
                Vec::new()
            }
            PacketAction::ForwardPublic => {
                let now = Instant::now();
                match ip.protocol {
                    PROTO_UDP => {
                        let udp_pkt = match UdpPacket::parse(ip.src, ip.dst, ip.payload) {
                            Ok(u) => u,
                            Err(_) => {
                                self.stats.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                                return Vec::new();
                            }
                        };
                        match self.udp.handle_client_udp(ip.src, ip.dst, &udp_pkt, now) {
                            UdpForwardOutcome::Sent {
                                created_flow,
                                evicted_flows,
                            } => {
                                self.stats.udp_tx_packets.fetch_add(1, Ordering::Relaxed);
                                if created_flow {
                                    self.stats.udp_flows_created.fetch_add(1, Ordering::Relaxed);
                                }
                                if evicted_flows > 0 {
                                    self.stats
                                        .udp_flows_evicted
                                        .fetch_add(evicted_flows as u64, Ordering::Relaxed);
                                }
                            }
                            UdpForwardOutcome::Malformed => {
                                self.stats.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                            }
                            UdpForwardOutcome::SocketError => {
                                self.stats.udp_errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        self.stats
                            .active_udp_flows
                            .store(self.udp.active_flows(), Ordering::Relaxed);
                        Vec::new()
                    }
                    PROTO_TCP => {
                        let tcp_pkt = match TcpPacket::parse(ip.src, ip.dst, ip.payload) {
                            Ok(t) => t,
                            Err(_) => {
                                self.stats.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                                return Vec::new();
                            }
                        };
                        let mut next_id = self.next_ip_id;
                        let res = self.tcp.handle_client_tcp(
                            ip.src,
                            ip.dst,
                            &tcp_pkt,
                            now,
                            &mut || {
                                let id = next_id;
                                next_id = next_id.wrapping_add(1);
                                id
                            },
                        );
                        self.next_ip_id = next_id;

                        self.stats.tcp_tx_packets.fetch_add(1, Ordering::Relaxed);
                        if res.flow_created {
                            self.stats.tcp_flows_created.fetch_add(1, Ordering::Relaxed);
                        }
                        if res.rst_sent > 0 {
                            self.stats
                                .tcp_rst_sent
                                .fetch_add(res.rst_sent, Ordering::Relaxed);
                        }
                        if res.retransmits > 0 {
                            self.stats
                                .tcp_retransmits
                                .fetch_add(res.retransmits, Ordering::Relaxed);
                        }
                        if res.fast_retransmits > 0 {
                            self.stats
                                .tcp_fast_retransmits
                                .fetch_add(res.fast_retransmits, Ordering::Relaxed);
                        }
                        if res.ooo_buffered > 0 {
                            self.stats
                                .tcp_ooo_buffered
                                .fetch_add(res.ooo_buffered, Ordering::Relaxed);
                        }
                        if !res.outbound_packets.is_empty() {
                            let n = res.outbound_packets.len() as u64;
                            let bytes: u64 =
                                res.outbound_packets.iter().map(|p| p.len() as u64).sum();
                            self.stats.tcp_rx_packets.fetch_add(n, Ordering::Relaxed);
                            self.stats.tx_packets.fetch_add(n, Ordering::Relaxed);
                            self.stats.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
                        }
                        self.stats
                            .active_tcp_flows
                            .store(self.tcp.active_flows(), Ordering::Relaxed);
                        res.outbound_packets
                    }
                    _ => Vec::new(),
                }
            }
        }
    }

    /// Poll active outbound UDP and TCP sockets for inbound replies and
    /// periodically evict idle UDP flows.
    pub fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut next_id = self.next_ip_id;
        let (mut replies, udp_stats) = self.udp.poll_replies(now, &mut || {
            let id = next_id;
            next_id = next_id.wrapping_add(1);
            id
        });
        let (tcp_replies, tcp_stats) = self.tcp.poll(now, &mut || {
            let id = next_id;
            next_id = next_id.wrapping_add(1);
            id
        });
        self.next_ip_id = next_id;

        if udp_stats.rx_packets > 0 {
            self.stats
                .udp_rx_packets
                .fetch_add(udp_stats.rx_packets, Ordering::Relaxed);
            self.stats
                .tx_packets
                .fetch_add(udp_stats.rx_packets, Ordering::Relaxed);
        }
        if udp_stats.dropped_oversized > 0 {
            self.stats
                .udp_dropped_oversized
                .fetch_add(udp_stats.dropped_oversized, Ordering::Relaxed);
        }
        if udp_stats.socket_errors > 0 {
            self.stats
                .udp_errors
                .fetch_add(udp_stats.socket_errors, Ordering::Relaxed);
        }

        if tcp_stats.rx_packets > 0 || tcp_stats.rst_sent > 0 {
            let total_tcp_out = tcp_replies.len() as u64;
            self.stats
                .tcp_rx_packets
                .fetch_add(total_tcp_out, Ordering::Relaxed);
            self.stats
                .tx_packets
                .fetch_add(total_tcp_out, Ordering::Relaxed);
        }
        if tcp_stats.flows_closed > 0 {
            self.stats
                .tcp_flows_closed
                .fetch_add(tcp_stats.flows_closed, Ordering::Relaxed);
        }
        if tcp_stats.connect_failures > 0 {
            self.stats
                .tcp_connect_failures
                .fetch_add(tcp_stats.connect_failures, Ordering::Relaxed);
        }
        if tcp_stats.rst_sent > 0 {
            self.stats
                .tcp_rst_sent
                .fetch_add(tcp_stats.rst_sent, Ordering::Relaxed);
        }
        if tcp_stats.retransmits > 0 {
            self.stats
                .tcp_retransmits
                .fetch_add(tcp_stats.retransmits, Ordering::Relaxed);
        }
        if tcp_stats.fast_retransmits > 0 {
            self.stats
                .tcp_fast_retransmits
                .fetch_add(tcp_stats.fast_retransmits, Ordering::Relaxed);
        }
        if tcp_stats.ooo_buffered > 0 {
            self.stats
                .tcp_ooo_buffered
                .fetch_add(tcp_stats.ooo_buffered, Ordering::Relaxed);
        }

        replies.extend(tcp_replies);
        if !replies.is_empty() {
            let bytes: u64 = replies.iter().map(|p| p.len() as u64).sum();
            self.stats.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }

        if now.saturating_duration_since(self.last_evict) >= EVICT_INTERVAL {
            let evicted = self.udp.evict_expired(now);
            if evicted > 0 {
                self.stats
                    .udp_flows_evicted
                    .fetch_add(evicted as u64, Ordering::Relaxed);
            }
            self.last_evict = now;
        }

        self.stats
            .active_udp_flows
            .store(self.udp.active_flows(), Ordering::Relaxed);
        self.stats
            .active_tcp_flows
            .store(self.tcp.active_flows(), Ordering::Relaxed);

        replies
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire::{
        build_icmp_echo_request, build_tcp_segment, build_udp_segment, IcmpPacket, Ipv4Header,
        TcpHeader, TcpOptions, ICMP_ECHO_REPLY, TCP_FLAG_SYN,
    };

    #[test]
    fn nat_engine_replies_to_gateway_ping_and_tracks_stats() {
        let cfg = NatConfig::default();
        let mut engine = NatEngine::new(cfg.clone());

        // 1. Valid ICMP Echo Request to 10.13.13.1
        let req_icmp = build_icmp_echo_request(0x00AB, 1, b"hello");
        let req_ip = Ipv4Header::write_packet(
            cfg.client_ip,
            cfg.gateway_ip,
            PROTO_ICMP,
            1,
            64,
            &req_icmp,
        )
        .unwrap();
        let replies = engine.handle_client_packet(&req_ip);
        assert_eq!(replies.len(), 1);
        let rep_ip = Ipv4Packet::parse(&replies[0]).unwrap();
        assert_eq!(rep_ip.src, cfg.gateway_ip);
        assert_eq!(rep_ip.dst, cfg.client_ip);
        let rep_icmp = IcmpPacket::parse(rep_ip.payload).unwrap();
        assert_eq!(rep_icmp.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(rep_icmp.as_echo().data, b"hello");

        // 2. Malformed packet
        assert!(engine.handle_client_packet(&[0x45, 0x00]).is_empty());

        // 3. Blocked destination
        let blocked_udp = build_udp_segment(
            cfg.client_ip,
            Ipv4Addr::new(127, 0, 0, 1),
            50000,
            80,
            b"x",
        )
        .unwrap();
        let blocked_ip = Ipv4Header::write_packet(
            cfg.client_ip,
            Ipv4Addr::new(127, 0, 0, 1),
            PROTO_UDP,
            2,
            64,
            &blocked_udp,
        )
        .unwrap();
        assert!(engine.handle_client_packet(&blocked_ip).is_empty());

        let snap = engine.stats().snapshot();
        assert_eq!(snap.rx_packets, 2);
        assert_eq!(snap.tx_packets, 1);
        assert_eq!(snap.icmp_replies, 1);
        assert_eq!(snap.dropped_malformed, 1);
        assert_eq!(snap.dropped_policy, 1);
        assert_eq!(snap.unhandled_udp, 0);
        assert_eq!(snap.unhandled_tcp, 0);
    }

    #[test]
    fn nat_engine_blocks_loopback_and_rfc1918_udp_and_tcp_by_policy() {
        let cfg = NatConfig::default();
        let mut engine = NatEngine::new(cfg.clone());

        for (id, dst) in [
            (1u16, Ipv4Addr::new(127, 0, 0, 1)),
            (2u16, Ipv4Addr::new(192, 168, 1, 1)),
        ] {
            let udp = build_udp_segment(cfg.client_ip, dst, 51000, 53, b"dns").unwrap();
            let ip = Ipv4Header::write_packet(cfg.client_ip, dst, PROTO_UDP, id, 64, &udp).unwrap();
            assert!(engine.handle_client_packet(&ip).is_empty());
        }

        for (id, dst, port) in [
            (3u16, Ipv4Addr::new(127, 0, 0, 1), 80u16),
            (4u16, Ipv4Addr::new(192, 168, 1, 1), 443u16),
        ] {
            let syn = build_tcp_segment(
                cfg.client_ip,
                dst,
                &TcpHeader {
                    src_port: 52000 + id,
                    dst_port: port,
                    seq_num: 100,
                    ack_num: 0,
                    flags: TCP_FLAG_SYN,
                    window_size: 64240,
                    urgent_ptr: 0,
                },
                &TcpOptions::default(),
                b"",
            )
            .unwrap();
            let ip = Ipv4Header::write_packet(cfg.client_ip, dst, PROTO_TCP, id, 64, &syn).unwrap();
            assert!(engine.handle_client_packet(&ip).is_empty());
        }

        let snap = engine.stats().snapshot();
        assert_eq!(snap.dropped_policy, 4);
        assert_eq!(snap.active_udp_flows, 0);
        assert_eq!(snap.udp_flows_created, 0);
        assert_eq!(snap.active_tcp_flows, 0);
        assert_eq!(snap.tcp_flows_created, 0);
    }
}
