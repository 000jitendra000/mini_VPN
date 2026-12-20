//! Invite token codec and LAN IP auto-detection (Task 2A / Task 3A.1).
//!
//! Supports both Direct IPv4 (`0x04`) and Relay Room IPv4 (`0x05`) endpoint tokens
//! under the unified `tvpn1:<base64url>` format.

use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use sha2::{Digest, Sha256};

pub const INVITE_VERSION_1: u8 = 0x01;
pub const ENDPOINT_TYPE_DIRECT_IPV4: u8 = 0x04;
pub const ENDPOINT_TYPE_RELAY_IPV4: u8 = 0x05;

pub const RAW_DIRECT_INVITE_LEN: usize = 42;
pub const RAW_RELAY_INVITE_LEN: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteEndpoint {
    Direct {
        host_ip: Ipv4Addr,
        port: u16,
    },
    Relay {
        relay_ip: Ipv4Addr,
        relay_port: u16,
        room_id: [u8; 8],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct  InviteCode {
    pub endpoint: InviteEndpoint,
    pub psk: [u8; 32],
}

impl InviteCode {
    /// Convenience constructor for a direct peer-to-peer invite.
    pub fn direct(host_ip: Ipv4Addr, port: u16, psk: [u8; 32]) -> Self {
        InviteCode {
            endpoint: InviteEndpoint::Direct { host_ip, port },
            psk,
        }
    }

    /// Convenience constructor for a relay room invite.
    pub fn relay(relay_ip: Ipv4Addr, relay_port: u16, room_id: [u8; 8], psk: [u8; 32]) -> Self {
        InviteCode {
            endpoint: InviteEndpoint::Relay {
                relay_ip,
                relay_port,
                room_id,
            },
            psk,
        }
    }

    /// Encode invite parameters into a `tvpn1:<base64url>` token.
    pub fn encode(&self) -> String {
        match &self.endpoint {
            InviteEndpoint::Direct { host_ip, port } => {
                let mut raw = [0u8; RAW_DIRECT_INVITE_LEN];
                raw[0] = INVITE_VERSION_1;
                raw[1] = ENDPOINT_TYPE_DIRECT_IPV4;
                raw[2..6].copy_from_slice(&host_ip.octets());
                raw[6..8].copy_from_slice(&port.to_be_bytes());
                raw[8..40].copy_from_slice(&self.psk);

                let checksum = Sha256::digest(&raw[0..40]);
                raw[40..42].copy_from_slice(&checksum[0..2]);

                format!("tvpn1:{}", base64url_encode(&raw))
            }
            InviteEndpoint::Relay {
                relay_ip,
                relay_port,
                room_id,
            } => {
                let mut raw = [0u8; RAW_RELAY_INVITE_LEN];
                raw[0] = INVITE_VERSION_1;
                raw[1] = ENDPOINT_TYPE_RELAY_IPV4;
                raw[2..6].copy_from_slice(&relay_ip.octets());
                raw[6..8].copy_from_slice(&relay_port.to_be_bytes());
                raw[8..16].copy_from_slice(room_id);
                raw[16..48].copy_from_slice(&self.psk);

                let checksum = Sha256::digest(&raw[0..48]);
                raw[48..50].copy_from_slice(&checksum[0..2]);

                format!("tvpn1:{}", base64url_encode(&raw))
            }
        }
    }

    /// Decode a `tvpn1:<base64url>` token into `InviteCode`.
    pub fn decode(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        let payload = match trimmed.strip_prefix("tvpn1:") {
            Some(p) => p,
            None => return Err("Invalid invite token: missing 'tvpn1:' prefix".to_string()),
        };

        let decoded = base64url_decode(payload)
            .map_err(|e| format!("Invalid invite token base64url encoding: {e}"))?;

        if decoded.len() < 2 {
            return Err("Invalid invite token: truncated payload".to_string());
        }

        let version = decoded[0];
        if version != INVITE_VERSION_1 {
            return Err(format!("Unsupported invite version: {version:#04x}"));
        }

        let endpoint_type = decoded[1];
        match endpoint_type {
            ENDPOINT_TYPE_DIRECT_IPV4 => {
                if decoded.len() != RAW_DIRECT_INVITE_LEN {
                    return Err(format!(
                        "Invalid direct invite token length: expected {} bytes, got {}",
                        RAW_DIRECT_INVITE_LEN,
                        decoded.len()
                    ));
                }

                let host_ip = Ipv4Addr::new(decoded[2], decoded[3], decoded[4], decoded[5]);
                let port = u16::from_be_bytes([decoded[6], decoded[7]]);
                if port == 0 {
                    return Err("Invalid invite token: port cannot be 0".to_string());
                }

                let mut psk = [0u8; 32];
                psk.copy_from_slice(&decoded[8..40]);

                let expected_checksum = Sha256::digest(&decoded[0..40]);
                if &decoded[40..42] != &expected_checksum[0..2] {
                    return Err("Invite token checksum verification failed (corrupted token or typo)".to_string());
                }

                Ok(InviteCode::direct(host_ip, port, psk))
            }
            ENDPOINT_TYPE_RELAY_IPV4 => {
                if decoded.len() != RAW_RELAY_INVITE_LEN {
                    return Err(format!(
                        "Invalid relay invite token length: expected {} bytes, got {}",
                        RAW_RELAY_INVITE_LEN,
                        decoded.len()
                    ));
                }

                let relay_ip = Ipv4Addr::new(decoded[2], decoded[3], decoded[4], decoded[5]);
                let relay_port = u16::from_be_bytes([decoded[6], decoded[7]]);
                if relay_port == 0 {
                    return Err("Invalid relay invite token: relay port cannot be 0".to_string());
                }

                let mut room_id = [0u8; 8];
                room_id.copy_from_slice(&decoded[8..16]);
                if room_id == [0u8; 8] {
                    return Err("Invalid relay invite token: room_id cannot be all zeros".to_string());
                }

                let mut psk = [0u8; 32];
                psk.copy_from_slice(&decoded[16..48]);

                let expected_checksum = Sha256::digest(&decoded[0..48]);
                if &decoded[48..50] != &expected_checksum[0..2] {
                    return Err("Invite token checksum verification failed (corrupted token or typo)".to_string());
                }

                Ok(InviteCode::relay(relay_ip, relay_port, room_id, psk))
            }
            _ => Err(format!("Unsupported endpoint type: {endpoint_type:#04x}")),
        }
    }
}

/// Detect the primary local LAN IPv4 address via UDP socket route resolution.
/// Connects to a public IP (without sending packets) so the OS selects the default outbound interface.
pub fn detect_local_ipv4() -> io::Result<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("8.8.8.8:80")?;
    match socket.local_addr()?.ip() {
        IpAddr::V4(ipv4) => {
            let octets = ipv4.octets();
            if octets[0] == 10 && octets[1] == 13 && octets[2] == 13 {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("default route resolved to VPN tunnel IP {ipv4}, ignoring"),
                ));
            }
            Ok(ipv4)
        }
        IpAddr::V6(_) => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "local address is IPv6, expected IPv4",
        )),
    }
}

// ----------------------------------------------------------------------------
// RFC 4648 Base64URL (no padding) codec
// ----------------------------------------------------------------------------

const BASE64URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4 + 2) / 3);
    let mut chunks = data.chunks_exact(3);

    for chunk in &mut chunks {
        let b0 = chunk[0] as usize;
        let b1 = chunk[1] as usize;
        let b2 = chunk[2] as usize;

        out.push(BASE64URL_ALPHABET[b0 >> 2] as char);
        out.push(BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        out.push(BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        out.push(BASE64URL_ALPHABET[b2 & 0x3f] as char);
    }

    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let b0 = rem[0] as usize;
            out.push(BASE64URL_ALPHABET[b0 >> 2] as char);
            out.push(BASE64URL_ALPHABET[(b0 & 0x03) << 4] as char);
        }
        2 => {
            let b0 = rem[0] as usize;
            let b1 = rem[1] as usize;
            out.push(BASE64URL_ALPHABET[b0 >> 2] as char);
            out.push(BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
            out.push(BASE64URL_ALPHABET[(b1 & 0x0f) << 2] as char);
        }
        _ => {}
    }

    out
}

fn base64url_char_value(c: u8) -> Result<u8, String> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(format!("invalid base64url character '{}'", c as char)),
    }
}

pub fn base64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut chunks = bytes.chunks_exact(4);

    for chunk in &mut chunks {
        let v0 = base64url_char_value(chunk[0])? as u32;
        let v1 = base64url_char_value(chunk[1])? as u32;
        let v2 = base64url_char_value(chunk[2])? as u32;
        let v3 = base64url_char_value(chunk[3])? as u32;

        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xff) as u8);
        out.push(((triple >> 8) & 0xff) as u8);
        out.push((triple & 0xff) as u8);
    }

    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        1 => {
            return Err("invalid base64url length: trailing single character".to_string());
        }
        2 => {
            let v0 = base64url_char_value(rem[0])? as u32;
            let v1 = base64url_char_value(rem[1])? as u32;
            if (v1 & 0x0f) != 0 {
                return Err("non-zero unused bits in base64url remainder".to_string());
            }
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
        }
        3 => {
            let v0 = base64url_char_value(rem[0])? as u32;
            let v1 = base64url_char_value(rem[1])? as u32;
            let v2 = base64url_char_value(rem[2])? as u32;
            if (v2 & 0x03) != 0 {
                return Err("non-zero unused bits in base64url remainder".to_string());
            }
            let pair = (v0 << 10) | (v1 << 4) | (v2 >> 2);
            out.push(((pair >> 8) & 0xff) as u8);
            out.push((pair & 0xff) as u8);
        }
        _ => unreachable!(),
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64url_vectors() {
        assert_eq!(base64url_encode(b""), "");
        assert_eq!(base64url_decode("").unwrap(), b"");

        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_decode("Zg").unwrap(), b"f");

        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_decode("Zm8").unwrap(), b"fo");

        assert_eq!(base64url_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_decode("Zm9v").unwrap(), b"foo");

        assert_eq!(base64url_encode(b"foob"), "Zm9vYg");
        assert_eq!(base64url_decode("Zm9vYg").unwrap(), b"foob");

        assert_eq!(base64url_encode(b"fooba"), "Zm9vYmE");
        assert_eq!(base64url_decode("Zm9vYmE").unwrap(), b"fooba");

        assert_eq!(base64url_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url_decode("Zm9vYmFy").unwrap(), b"foobar");

        // Test vectors containing '-' and '_'
        let data = [0xfb, 0xff, 0xfe];
        let encoded = base64url_encode(&data);
        assert_eq!(encoded, "-__-");
        assert_eq!(base64url_decode(&encoded).unwrap(), data);
    }

    #[test]
    fn test_base64url_invalid() {
        assert!(base64url_decode("Z").is_err()); // Single char
        assert!(base64url_decode("Zm9v=").is_err()); // Padding disallowed
        assert!(base64url_decode("Zm9v+").is_err()); // '+' disallowed in base64url
        assert!(base64url_decode("Zm9v/").is_err()); // '/' disallowed in base64url
    }

    #[test]
    fn test_invite_code_round_trip() {
        let invite = InviteCode::direct(Ipv4Addr::new(192, 168, 1, 100), 9001, [0x42; 32]);

        let token = invite.encode();
        assert!(token.starts_with("tvpn1:"));
        assert_eq!(token.len(), 6 + 56); // "tvpn1:" (6 chars) + 42 bytes * 4 / 3 = 56 chars

        let decoded = InviteCode::decode(&token).unwrap();
        assert_eq!(decoded, invite);
    }

    #[test]
    fn test_relay_invite_code_round_trip() {
        let room_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        let invite = InviteCode::relay(Ipv4Addr::new(203, 0, 113, 50), 9000, room_id, [0x55; 32]);

        let token = invite.encode();
        assert!(token.starts_with("tvpn1:"));
        // 50 bytes base64url = ceil(50 * 4 / 3) = 67 chars. Total length = 6 + 67 = 73
        assert_eq!(token.len(), 6 + 67);

        let decoded = InviteCode::decode(&token).unwrap();
        assert_eq!(decoded, invite);
    }

    #[test]
    fn test_invite_code_whitespace_trimming() {
        let invite = InviteCode::direct(Ipv4Addr::new(10, 0, 0, 5), 8080, [0xAB; 32]);

        let token = invite.encode();
        let padded = format!("  \n\t {} \r\n ", token);
        let decoded = InviteCode::decode(&padded).unwrap();
        assert_eq!(decoded, invite);
    }

    #[test]
    fn test_invite_code_rejects_missing_prefix() {
        let invite = InviteCode::direct(Ipv4Addr::new(10, 0, 0, 5), 8080, [0xAB; 32]);
        let token = invite.encode();
        let without_prefix = &token[6..];
        assert!(InviteCode::decode(without_prefix).is_err());
        assert!(InviteCode::decode(&format!("tvpn2:{without_prefix}")).is_err());
    }

    #[test]
    fn test_invite_code_rejects_corrupted_token() {
        let invite = InviteCode::direct(Ipv4Addr::new(10, 0, 0, 5), 8080, [0xAB; 32]);
        let token = invite.encode();
        let mut chars: Vec<char> = token.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();

        let err = InviteCode::decode(&corrupted).unwrap_err();
        assert!(err.contains("checksum") || err.contains("unused bits"));
    }

    #[test]
    fn test_relay_invite_code_rejects_corrupted_token() {
        let room_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let invite = InviteCode::relay(Ipv4Addr::new(198, 51, 100, 1), 9000, room_id, [0x99; 32]);
        let token = invite.encode();
        let mut chars: Vec<char> = token.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();

        let err = InviteCode::decode(&corrupted).unwrap_err();
        assert!(err.contains("checksum") || err.contains("unused bits"));
    }

    #[test]
    fn test_invite_code_rejects_truncated_token() {
        let invite = InviteCode::direct(Ipv4Addr::new(10, 0, 0, 5), 8080, [0xAB; 32]);
        let token = invite.encode();
        let truncated = &token[..token.len() - 4];
        assert!(InviteCode::decode(truncated).is_err());
    }

    #[test]
    fn test_invite_code_rejects_port_zero() {
        let mut raw = [0u8; RAW_DIRECT_INVITE_LEN];
        raw[0] = INVITE_VERSION_1;
        raw[1] = ENDPOINT_TYPE_DIRECT_IPV4;
        raw[2..6].copy_from_slice(&[10, 0, 0, 1]);
        raw[6..8].copy_from_slice(&0u16.to_be_bytes());
        raw[8..40].copy_from_slice(&[0x11; 32]);
        let checksum = Sha256::digest(&raw[0..40]);
        raw[40..42].copy_from_slice(&checksum[0..2]);

        let token = format!("tvpn1:{}", base64url_encode(&raw));
        let err = InviteCode::decode(&token).unwrap_err();
        assert!(err.contains("port cannot be 0"));
    }

    #[test]
    fn test_relay_invite_code_rejects_port_zero() {
        let mut raw = [0u8; RAW_RELAY_INVITE_LEN];
        raw[0] = INVITE_VERSION_1;
        raw[1] = ENDPOINT_TYPE_RELAY_IPV4;
        raw[2..6].copy_from_slice(&[10, 0, 0, 1]);
        raw[6..8].copy_from_slice(&0u16.to_be_bytes());
        raw[8..16].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        raw[16..48].copy_from_slice(&[0x22; 32]);
        let checksum = Sha256::digest(&raw[0..48]);
        raw[48..50].copy_from_slice(&checksum[0..2]);

        let token = format!("tvpn1:{}", base64url_encode(&raw));
        let err = InviteCode::decode(&token).unwrap_err();
        assert!(err.contains("relay port cannot be 0"));
    }

    #[test]
    fn test_relay_invite_code_rejects_zero_room_id() {
        let mut raw = [0u8; RAW_RELAY_INVITE_LEN];
        raw[0] = INVITE_VERSION_1;
        raw[1] = ENDPOINT_TYPE_RELAY_IPV4;
        raw[2..6].copy_from_slice(&[10, 0, 0, 1]);
        raw[6..8].copy_from_slice(&9000u16.to_be_bytes());
        raw[8..16].copy_from_slice(&[0u8; 8]);
        raw[16..48].copy_from_slice(&[0x33; 32]);
        let checksum = Sha256::digest(&raw[0..48]);
        raw[48..50].copy_from_slice(&checksum[0..2]);

        let token = format!("tvpn1:{}", base64url_encode(&raw));
        let err = InviteCode::decode(&token).unwrap_err();
        assert!(err.contains("room_id cannot be all zeros"));
    }
}
