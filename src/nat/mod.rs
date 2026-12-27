//! Hand-rolled userspace NAT stack (Phase 1: wire codecs, policy, gateway ICMP,
//! sans-I/O `NatEngine`, and encrypted-tunnel host driver).
//!
//! Completely OS-agnostic with zero external dependencies and zero `unsafe`.

pub mod driver;
pub mod icmp;
pub mod policy;
pub mod wire;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};

use policy::{NatPolicy, PacketAction};
use wire::{Ipv4Packet, PROTO_ICMP, PROTO_TCP, PROTO_UDP};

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
    pub icmp_replies: AtomicU64,
    pub dropped_policy: AtomicU64,
    pub dropped_malformed: AtomicU64,
    pub unhandled_udp: AtomicU64,
    pub unhandled_tcp: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NatStatsSnapshot {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub icmp_replies: u64,
    pub dropped_policy: u64,
    pub dropped_malformed: u64,
    pub unhandled_udp: u64,
    pub unhandled_tcp: u64,
}

impl NatStats {
    pub fn snapshot(&self) -> NatStatsSnapshot {
        NatStatsSnapshot {
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            icmp_replies: self.icmp_replies.load(Ordering::Relaxed),
            dropped_policy: self.dropped_policy.load(Ordering::Relaxed),
            dropped_malformed: self.dropped_malformed.load(Ordering::Relaxed),
            unhandled_udp: self.unhandled_udp.load(Ordering::Relaxed),
            unhandled_tcp: self.unhandled_tcp.load(Ordering::Relaxed),
        }
    }
}

pub struct NatEngine {
    config: NatConfig,
    policy: NatPolicy,
    stats: NatStats,
    next_ip_id: u16,
}

impl NatEngine {
    pub fn new(config: NatConfig) -> Self {
        let policy = NatPolicy {
            gateway_ip: config.gateway_ip,
            client_ip: config.client_ip,
            allow_private_lan: config.allow_private_lan,
        };
        Self {
            config,
            policy,
            stats: NatStats::default(),
            next_ip_id: 1,
        }
    }

    pub fn config(&self) -> &NatConfig {
        &self.config
    }

    pub fn stats(&self) -> &NatStats {
        &self.stats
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

        match self.policy.classify_destination(ip.dst) {
            PacketAction::LocalGateway => {
                if ip.protocol == PROTO_ICMP {
                    let ip_id = self.take_ip_id();
                    if let Some(reply) = icmp::handle_local_icmp(&ip, ip_id) {
                        self.stats.icmp_replies.fetch_add(1, Ordering::Relaxed);
                        self.stats.tx_packets.fetch_add(1, Ordering::Relaxed);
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
                match ip.protocol {
                    PROTO_UDP => {
                        self.stats.unhandled_udp.fetch_add(1, Ordering::Relaxed);
                    }
                    PROTO_TCP => {
                        self.stats.unhandled_tcp.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                Vec::new()
            }
        }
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

        // 4. Unhandled public UDP and TCP
        let pub_dst = Ipv4Addr::new(1, 1, 1, 1);
        let pub_udp = build_udp_segment(cfg.client_ip, pub_dst, 50001, 53, b"dns").unwrap();
        let pub_udp_ip =
            Ipv4Header::write_packet(cfg.client_ip, pub_dst, PROTO_UDP, 3, 64, &pub_udp).unwrap();
        assert!(engine.handle_client_packet(&pub_udp_ip).is_empty());

        let pub_tcp = build_tcp_segment(
            cfg.client_ip,
            pub_dst,
            &TcpHeader {
                src_port: 50002,
                dst_port: 443,
                seq_num: 1,
                ack_num: 0,
                flags: TCP_FLAG_SYN,
                window_size: 64240,
                urgent_ptr: 0,
            },
            &TcpOptions::default(),
            b"",
        )
        .unwrap();
        let pub_tcp_ip =
            Ipv4Header::write_packet(cfg.client_ip, pub_dst, PROTO_TCP, 4, 64, &pub_tcp).unwrap();
        assert!(engine.handle_client_packet(&pub_tcp_ip).is_empty());

        let snap = engine.stats().snapshot();
        assert_eq!(snap.rx_packets, 4);
        assert_eq!(snap.tx_packets, 1);
        assert_eq!(snap.icmp_replies, 1);
        assert_eq!(snap.dropped_malformed, 1);
        assert_eq!(snap.dropped_policy, 1);
        assert_eq!(snap.unhandled_udp, 1);
        assert_eq!(snap.unhandled_tcp, 1);
    }
}
