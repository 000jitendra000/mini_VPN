//! Zero-dependency RFC 5389 STUN Binding client for NAT endpoint discovery
//! and hole-punch keepalives.

use std::net::{SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::crypto;

pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun1.l.google.com:19302",
];

const STUN_BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
const STUN_BINDING_RESPONSE: [u8; 2] = [0x01, 0x01];
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatType {
    Cone,
    Symmetric,
    Unknown,
}

impl std::fmt::Display for NatType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NatType::Cone => write!(f, "Cone (Endpoint-Independent NAT — P2P friendly)"),
            NatType::Symmetric => write!(f, "Symmetric (Port-Varying NAT — P2P may fail)"),
            NatType::Unknown => write!(f, "Unknown"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunDiscovery {
    pub mapped_addr: Option<SocketAddrV4>,
    pub nat_type: NatType,
}

/// Build a 20-byte RFC 5389 STUN Binding Request with the given 12-byte
/// transaction ID.
pub fn build_binding_request(txn_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST);
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&txn_id);
    pkt
}

/// Parse an RFC 5389 STUN Binding Success Response, verifying message type,
/// magic cookie, and transaction ID. Prefers `XOR-MAPPED-ADDRESS` (`0x0020`)
/// over `MAPPED-ADDRESS` (`0x0001`) for IPv4.
pub fn parse_binding_response(bytes: &[u8], expected_txn_id: &[u8; 12]) -> Option<SocketAddrV4> {
    if bytes.len() < 20 {
        return None;
    }
    if bytes[0..2] != STUN_BINDING_RESPONSE {
        return None;
    }
    if bytes[4..8] != STUN_MAGIC_COOKIE {
        return None;
    }
    if &bytes[8..20] != expected_txn_id {
        return None;
    }

    let msg_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    let end = bytes.len().min(20 + msg_len);
    let mut pos = 20usize;
    let mut fallback: Option<SocketAddrV4> = None;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let attr_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        let val_start = pos + 4;
        let val_end = val_start + attr_len;
        if val_end > end {
            break;
        }
        let val = &bytes[val_start..val_end];

        if attr_type == ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let xport = u16::from_be_bytes([val[2], val[3]]);
            let port = xport ^ 0x2112;
            let ip = std::net::Ipv4Addr::new(
                val[4] ^ STUN_MAGIC_COOKIE[0],
                val[5] ^ STUN_MAGIC_COOKIE[1],
                val[6] ^ STUN_MAGIC_COOKIE[2],
                val[7] ^ STUN_MAGIC_COOKIE[3],
            );
            return Some(SocketAddrV4::new(ip, port));
        } else if attr_type == ATTR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = std::net::Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            fallback = Some(SocketAddrV4::new(ip, port));
        }

        let padded_len = (attr_len + 3) & !3;
        pos = val_start + padded_len;
    }

    fallback
}

fn generate_txn_id() -> [u8; 12] {
    let rand = crypto::generate_random();
    let mut txn_id = [0u8; 12];
    txn_id.copy_from_slice(&rand[..12]);
    txn_id
}

fn resolve_ipv4(server: &str) -> Option<SocketAddrV4> {
    let addrs = server.to_socket_addrs().ok()?;
    for addr in addrs {
        if let SocketAddr::V4(v4) = addr {
            return Some(v4);
        }
    }
    None
}

fn query_one_server(
    socket: &UdpSocket,
    target: SocketAddrV4,
    timeout: Duration,
) -> Option<SocketAddrV4> {
    let mut buf = [0u8; 512];
    let target_addr = SocketAddr::V4(target);

    for _attempt in 0..2 {
        let txn_id = generate_txn_id();
        let req = build_binding_request(txn_id);
        if socket.send_to(&req, target_addr).is_err() {
            return None;
        }

        let deadline = Instant::now() + timeout;
        loop {
            match socket.recv_from(&mut buf) {
                Ok((n, _src)) => {
                    if let Some(mapped) = parse_binding_response(&buf[..n], &txn_id) {
                        return Some(mapped);
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    continue;
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(_) => return None,
            }
        }
    }
    None
}

/// Discover the socket's public IPv4 mapping and classify NAT type using
/// up to 2 distinct STUN servers on the caller's existing `socket`.
/// Never fails hard if offline; returns `mapped_addr: None` instead.
pub fn discover_public_endpoint(
    socket: &UdpSocket,
    servers: &[&str],
    timeout: Duration,
) -> StunDiscovery {
    let prev_timeout = socket.read_timeout().ok().flatten();
    let _ = socket.set_read_timeout(Some(timeout));

    let mut seen_targets: Vec<SocketAddrV4> = Vec::new();
    let mut mapped_results: Vec<SocketAddrV4> = Vec::new();
    let mut queried_servers = 0usize;

    for server in servers {
        if queried_servers >= 2 && !mapped_results.is_empty() {
            break;
        }
        let Some(target) = resolve_ipv4(server) else {
            continue;
        };
        if seen_targets.contains(&target) {
            continue;
        }
        seen_targets.push(target);
        queried_servers += 1;

        if let Some(mapped) = query_one_server(socket, target, timeout) {
            mapped_results.push(mapped);
            if mapped_results.len() >= 2 {
                break;
            }
        }
    }

    let _ = socket.set_read_timeout(prev_timeout);

    match mapped_results.as_slice() {
        [first, second, ..] => {
            let nat_type = if first == second {
                NatType::Cone
            } else {
                NatType::Symmetric
            };
            StunDiscovery {
                mapped_addr: Some(*first),
                nat_type,
            }
        }
        [first] => StunDiscovery {
            mapped_addr: Some(*first),
            nat_type: NatType::Unknown,
        },
        [] => StunDiscovery {
            mapped_addr: None,
            nat_type: NatType::Unknown,
        },
    }
}

/// Best-effort single fire-and-forget STUN Binding Request to keep the caller
/// socket's NAT mapping alive while waiting for out-of-band token exchange.
pub fn send_stun_keepalive(socket: &UdpSocket, server: &str) {
    if let Some(target) = resolve_ipv4(server) {
        let req = build_binding_request(generate_txn_id());
        let _ = socket.send_to(&req, SocketAddr::V4(target));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_build_binding_request_layout() {
        let txn_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_binding_request(txn_id);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[2..4], &[0x00, 0x00]);
        assert_eq!(&req[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&req[8..20], &txn_id);
    }

    #[test]
    fn test_parse_xor_mapped_address_with_preceding_unknown_attr() {
        let txn_id = [0xAA; 12];
        // Unknown attribute (type 0x8022, len 5, padded to 8) + XOR-MAPPED-ADDRESS (len 8)
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE);
        resp.extend_from_slice(&24u16.to_be_bytes()); // attr payload len = (4+8) + (4+8) = 24
        resp.extend_from_slice(&STUN_MAGIC_COOKIE);
        resp.extend_from_slice(&txn_id);

        // Unknown attr (5 bytes value + 3 padding)
        resp.extend_from_slice(&0x8022u16.to_be_bytes());
        resp.extend_from_slice(&5u16.to_be_bytes());
        resp.extend_from_slice(&[1, 2, 3, 4, 5, 0, 0, 0]);

        // XOR-MAPPED-ADDRESS for 203.0.113.45:51525
        let port = 51525u16 ^ 0x2112;
        resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01]);
        resp.extend_from_slice(&port.to_be_bytes());
        resp.extend_from_slice(&[203 ^ 0x21, 0 ^ 0x12, 113 ^ 0xA4, 45 ^ 0x42]);

        let parsed = parse_binding_response(&resp, &txn_id);
        assert_eq!(
            parsed,
            Some(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 45), 51525))
        );
    }

    #[test]
    fn test_parse_mapped_address_fallback_and_xor_preference() {
        let txn_id = [0x55; 12];
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE);
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE);
        resp.extend_from_slice(&txn_id);

        // MAPPED-ADDRESS only: 198.51.100.7:12345
        resp.extend_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01]);
        resp.extend_from_slice(&12345u16.to_be_bytes());
        resp.extend_from_slice(&[198, 51, 100, 7]);

        assert_eq!(
            parse_binding_response(&resp, &txn_id),
            Some(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 12345))
        );

        // Append XOR-MAPPED-ADDRESS (198.51.100.8:54321) and update header len -> XOR preferred
        let xport = 54321u16 ^ 0x2112;
        resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01]);
        resp.extend_from_slice(&xport.to_be_bytes());
        resp.extend_from_slice(&[198 ^ 0x21, 51 ^ 0x12, 100 ^ 0xA4, 8 ^ 0x42]);
        resp[2..4].copy_from_slice(&24u16.to_be_bytes());

        assert_eq!(
            parse_binding_response(&resp, &txn_id),
            Some(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 8), 54321))
        );
    }

    #[test]
    fn test_parse_rejects_wrong_txn_id_and_truncated_attrs() {
        let txn_id = [0x11; 12];
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE);
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE);
        resp.extend_from_slice(&txn_id);
        resp.extend_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01, 0x10, 0x00, 1, 2, 3, 4]);

        assert!(parse_binding_response(&resp, &[0x22; 12]).is_none());
        assert!(parse_binding_response(&resp[..resp.len() - 2], &txn_id).is_none());
        assert!(parse_binding_response(&resp[..10], &txn_id).is_none());
    }
}
