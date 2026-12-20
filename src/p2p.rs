//! Serverless P2P Offer/Answer token codecs, authenticated UDP hole-punching,
//! and NAT pinhole keepalive guard.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::invite::{base64url_decode, base64url_encode};
use crate::rendezvous::TunnelSocket;

pub const MSG_P2P_PUNCH_PROBE: u8 = 0x16;
pub const MSG_P2P_PUNCH_ACK: u8 = 0x17;
pub const MSG_P2P_KEEPALIVE: u8 = 0x18;

pub const OFFER_PREFIX: &str = "tvpn2o:";
pub const ANSWER_PREFIX: &str = "tvpn2a:";
pub const TOKEN_VERSION: u8 = 1;
pub const MAX_CANDIDATES: usize = 4;

pub const HOST_PUNCH_TIMEOUT: Duration = Duration::from_secs(60);
pub const CLIENT_PUNCH_TIMEOUT: Duration = Duration::from_secs(180);

/// Format a slice of IPv4 socket candidates for diagnostic logs.
pub fn format_candidates(candidates: &[SocketAddrV4]) -> String {
    let items: Vec<String> = candidates.iter().map(|c| c.to_string()).collect();
    format!("[{}]", items.join(", "))
}

const PUNCH_PACKET_LEN: usize = 10;
const KEEPALIVE_PACKET_LEN: usize = 9;
const ROLE_HOST: u8 = 0;
const ROLE_CLIENT: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pOffer {
    pub psk: [u8; 32],
    pub candidates: Vec<SocketAddrV4>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pAnswer {
    pub session_tag: [u8; 8],
    pub candidates: Vec<SocketAddrV4>,
}

/// Derive an 8-byte session authentication tag from the offer's 32-byte PSK.
pub fn compute_session_tag(psk: &[u8; 32]) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(b"tiny-vpn-p2p-v1");
    hasher.update(psk);
    let digest = hasher.finalize();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

/// Constant-time verification of an Answer's `session_tag` against `psk`.
pub fn verify_session_tag(psk: &[u8; 32], tag: &[u8; 8]) -> bool {
    bool::from(compute_session_tag(psk).ct_eq(tag))
}

fn encode_candidates(candidates: &[SocketAddrV4], out: &mut Vec<u8>) {
    let count = candidates.len().min(MAX_CANDIDATES);
    out.push(count as u8);
    for cand in candidates.iter().take(count) {
        out.extend_from_slice(&cand.ip().octets());
        out.extend_from_slice(&cand.port().to_be_bytes());
    }
}

fn decode_candidates(bytes: &[u8]) -> Result<Vec<SocketAddrV4>, String> {
    if bytes.is_empty() {
        return Err("truncated candidate count".to_string());
    }
    let count = bytes[0] as usize;
    if count == 0 || count > MAX_CANDIDATES {
        return Err(format!("invalid candidate count {count} (expected 1..={MAX_CANDIDATES})"));
    }
    let expected_len = 1 + count * 6;
    if bytes.len() != expected_len {
        return Err(format!(
            "invalid candidate payload length: expected {expected_len}, got {}",
            bytes.len()
        ));
    }

    let mut cands = Vec::with_capacity(count);
    for i in 0..count {
        let off = 1 + i * 6;
        let ip = Ipv4Addr::new(bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]);
        let port = u16::from_be_bytes([bytes[off + 4], bytes[off + 5]]);
        if port == 0 {
            return Err("candidate port cannot be 0".to_string());
        }
        cands.push(SocketAddrV4::new(ip, port));
    }
    Ok(cands)
}

pub fn encode_offer(offer: &P2pOffer) -> String {
    assert!(
        !offer.candidates.is_empty() && offer.candidates.len() <= MAX_CANDIDATES,
        "offer must contain 1..={MAX_CANDIDATES} candidates"
    );
    let mut raw = Vec::with_capacity(1 + 32 + 1 + offer.candidates.len() * 6);
    raw.push(TOKEN_VERSION);
    raw.extend_from_slice(&offer.psk);
    encode_candidates(&offer.candidates, &mut raw);
    format!("{OFFER_PREFIX}{}", base64url_encode(&raw))
}

pub fn decode_offer(s: &str) -> Result<P2pOffer, String> {
    let trimmed = s.trim();
    let payload = trimmed
        .strip_prefix(OFFER_PREFIX)
        .ok_or_else(|| "Invalid P2P offer: missing 'tvpn2o:' prefix".to_string())?;
    let raw = base64url_decode(payload)
        .map_err(|e| format!("Invalid P2P offer base64url encoding: {e}"))?;
    if raw.len() < 1 + 32 + 1 {
        return Err("Invalid P2P offer: truncated payload".to_string());
    }
    if raw[0] != TOKEN_VERSION {
        return Err(format!("Unsupported P2P offer version: {}", raw[0]));
    }
    let mut psk = [0u8; 32];
    psk.copy_from_slice(&raw[1..33]);
    let candidates = decode_candidates(&raw[33..])
        .map_err(|e| format!("Invalid P2P offer candidates: {e}"))?;
    Ok(P2pOffer { psk, candidates })
}

pub fn encode_answer(answer: &P2pAnswer) -> String {
    assert!(
        !answer.candidates.is_empty() && answer.candidates.len() <= MAX_CANDIDATES,
        "answer must contain 1..={MAX_CANDIDATES} candidates"
    );
    let mut raw = Vec::with_capacity(1 + 8 + 1 + answer.candidates.len() * 6);
    raw.push(TOKEN_VERSION);
    raw.extend_from_slice(&answer.session_tag);
    encode_candidates(&answer.candidates, &mut raw);
    format!("{ANSWER_PREFIX}{}", base64url_encode(&raw))
}

pub fn decode_answer(s: &str) -> Result<P2pAnswer, String> {
    let trimmed = s.trim();
    let payload = trimmed
        .strip_prefix(ANSWER_PREFIX)
        .ok_or_else(|| "Invalid P2P answer: missing 'tvpn2a:' prefix".to_string())?;
    let raw = base64url_decode(payload)
        .map_err(|e| format!("Invalid P2P answer base64url encoding: {e}"))?;
    if raw.len() < 1 + 8 + 1 {
        return Err("Invalid P2P answer: truncated payload".to_string());
    }
    if raw[0] != TOKEN_VERSION {
        return Err(format!("Unsupported P2P answer version: {}", raw[0]));
    }
    let mut session_tag = [0u8; 8];
    session_tag.copy_from_slice(&raw[1..9]);
    let candidates = decode_candidates(&raw[9..])
        .map_err(|e| format!("Invalid P2P answer candidates: {e}"))?;
    Ok(P2pAnswer {
        session_tag,
        candidates,
    })
}

fn dedup_candidates(candidates: &[SocketAddrV4]) -> Vec<SocketAddrV4> {
    let mut out = Vec::with_capacity(candidates.len());
    for &c in candidates {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

fn build_punch_packet(msg_type: u8, session_tag: &[u8; 8], role: u8) -> [u8; PUNCH_PACKET_LEN] {
    let mut pkt = [0u8; PUNCH_PACKET_LEN];
    pkt[0] = msg_type;
    pkt[1..9].copy_from_slice(session_tag);
    pkt[9] = role;
    pkt
}

/// Perform authenticated simultaneous UDP hole-punching on `socket` against all
/// deduplicated `remote_candidates`. Never rebinds `socket`.
pub fn establish_direct_p2p(
    socket: UdpSocket,
    psk: &[u8; 32],
    is_host: bool,
    remote_candidates: &[SocketAddrV4],
    timeout: Duration,
) -> io::Result<TunnelSocket> {
    let candidates = dedup_candidates(remote_candidates);
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no remote P2P candidates supplied",
        ));
    }

    socket.set_read_timeout(Some(Duration::from_millis(100)))?;

    let session_tag = compute_session_tag(psk);
    let my_role = if is_host { ROLE_HOST } else { ROLE_CLIENT };
    let expected_peer_role = if is_host { ROLE_CLIENT } else { ROLE_HOST };
    let probe_pkt = build_punch_packet(MSG_P2P_PUNCH_PROBE, &session_tag, my_role);
    let ack_pkt = build_punch_packet(MSG_P2P_PUNCH_ACK, &session_tag, my_role);

    let start = Instant::now();
    let mut last_probe = Instant::now() - Duration::from_secs(1);
    let mut verified_peer: Option<SocketAddr> = None;
    let mut probe_seen_at: Option<Instant> = None;
    let mut buf = [0u8; 256];

    while start.elapsed() < timeout {
        if crate::routing::shutdown_requested() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }

        if let (Some(peer), Some(seen_at)) = (verified_peer, probe_seen_at) {
            if seen_at.elapsed() >= Duration::from_millis(300) {
                return Ok(TunnelSocket::new_direct(socket, peer));
            }
        }

        if last_probe.elapsed() >= Duration::from_millis(150) {
            for &cand in &candidates {
                let _ = socket.send_to(&probe_pkt, SocketAddr::V4(cand));
            }
            if let Some(peer) = verified_peer {
                let _ = socket.send_to(&probe_pkt, peer);
            }
            last_probe = Instant::now();
        }

        match socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                // Ignore STUN responses (leading 0x01) and non-punch packets.
                if n != PUNCH_PACKET_LEN || buf[0] == 0x01 {
                    continue;
                }
                let tag_ok = bool::from(buf[1..9].ct_eq(&session_tag));
                if !tag_ok || buf[9] != expected_peer_role {
                    continue;
                }

                match buf[0] {
                    MSG_P2P_PUNCH_PROBE => {
                        verified_peer = Some(src);
                        if probe_seen_at.is_none() {
                            probe_seen_at = Some(Instant::now());
                        }
                        for _ in 0..3 {
                            let _ = socket.send_to(&ack_pkt, src);
                        }
                    }
                    MSG_P2P_PUNCH_ACK => {
                        for _ in 0..2 {
                            let _ = socket.send_to(&ack_pkt, src);
                        }
                        return Ok(TunnelSocket::new_direct(socket, src));
                    }
                    _ => {}
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted
                    || e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => return Err(e),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "direct P2P hole-punching timed out after {}s (if either peer is behind Symmetric NAT or restrictive firewalling, try `host --relay`)",
            timeout.as_secs()
        ),
    ))
}

/// RAII keepalive sender that periodically emits `[0x18 | session_tag (8B)]`
/// every 15 seconds so idle NAT pinholes remain open.
pub struct KeepaliveGuard {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl KeepaliveGuard {
    pub fn start_for_tunnel(
        tunnel: &TunnelSocket,
        session_tag: [u8; 8],
    ) -> io::Result<Self> {
        Self::start(tunnel.as_udp_socket(), tunnel.remote_addr(), session_tag)
    }

    pub fn start(
        socket: &UdpSocket,
        peer: SocketAddr,
        session_tag: [u8; 8],
    ) -> io::Result<Self> {
        let sock = socket.try_clone()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);

        let mut pkt = [0u8; KEEPALIVE_PACKET_LEN];
        pkt[0] = MSG_P2P_KEEPALIVE;
        pkt[1..9].copy_from_slice(&session_tag);

        let handle = thread::spawn(move || {
            let mut ticks = 0u32;
            while !stop_clone.load(Ordering::Relaxed) && !crate::routing::shutdown_requested() {
                thread::sleep(Duration::from_millis(250));
                ticks += 1;
                if ticks >= 60 {
                    ticks = 0;
                    let _ = sock.send_to(&pkt, peer);
                }
            }
        });

        Ok(KeepaliveGuard {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for KeepaliveGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rendezvous::LinkMode;

    #[test]
    fn test_offer_answer_round_trip_and_verification() {
        let psk = [0x42; 32];
        let offer = P2pOffer {
            psk,
            candidates: vec![
                SocketAddrV4::new(Ipv4Addr::new(10, 11, 100, 65), 41807),
                SocketAddrV4::new(Ipv4Addr::new(137, 97, 91, 162), 51525),
            ],
        };

        let encoded_offer = encode_offer(&offer);
        assert!(encoded_offer.starts_with(OFFER_PREFIX));
        let decoded_offer = decode_offer(&format!("  {encoded_offer}\n")).unwrap();
        assert_eq!(decoded_offer, offer);

        let tag = compute_session_tag(&decoded_offer.psk);
        let answer = P2pAnswer {
            session_tag: tag,
            candidates: vec![SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 12), 40000)],
        };
        let encoded_answer = encode_answer(&answer);
        assert!(encoded_answer.starts_with(ANSWER_PREFIX));
        let decoded_answer = decode_answer(&encoded_answer).unwrap();
        assert_eq!(decoded_answer, answer);
        assert!(verify_session_tag(&psk, &decoded_answer.session_tag));
        assert!(!verify_session_tag(&[0x99; 32], &decoded_answer.session_tag));
    }

    #[test]
    fn test_offer_answer_rejects_malformed_tokens() {
        assert!(decode_offer("tvpn1:abc").is_err());
        assert!(decode_answer("tvpn2o:abc").is_err());
        assert!(decode_offer("tvpn2o:!!!").is_err());

        // Zero candidate count in offer
        let mut bad_offer = vec![TOKEN_VERSION];
        bad_offer.extend_from_slice(&[0x11; 32]);
        bad_offer.push(0); // cand_count = 0
        assert!(decode_offer(&format!("{OFFER_PREFIX}{}", base64url_encode(&bad_offer))).is_err());

        // Trailing bytes in answer
        let mut bad_answer = vec![TOKEN_VERSION];
        bad_answer.extend_from_slice(&[0xAA; 8]);
        bad_answer.push(1);
        bad_answer.extend_from_slice(&[10, 0, 0, 1, 0x23, 0x29]);
        bad_answer.push(0xFF);
        assert!(decode_answer(&format!("{ANSWER_PREFIX}{}", base64url_encode(&bad_answer))).is_err());
    }

    #[test]
    fn test_localhost_direct_p2p_hole_punch() {
        let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let host_v4 = match host_sock.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let client_v4 = match client_sock.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };

        let psk = [0x77; 32];
        let dummy_cand = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 1);

        let host_handle = thread::spawn(move || {
            establish_direct_p2p(
                host_sock,
                &psk,
                true,
                &[dummy_cand, client_v4],
                Duration::from_secs(3),
            )
        });
        let client_handle = thread::spawn(move || {
            establish_direct_p2p(
                client_sock,
                &psk,
                false,
                &[dummy_cand, host_v4],
                Duration::from_secs(3),
            )
        });

        let start = Instant::now();
        let host_tunnel = host_handle.join().unwrap().unwrap();
        let client_tunnel = client_handle.join().unwrap().unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));

        assert_eq!(host_tunnel.mode(), LinkMode::Direct);
        assert_eq!(client_tunnel.mode(), LinkMode::Direct);
        assert_eq!(host_tunnel.remote_addr(), SocketAddr::V4(client_v4));
        assert_eq!(client_tunnel.remote_addr(), SocketAddr::V4(host_v4));

        // Ensure keepalive guard cleans up cleanly
        let _ka = KeepaliveGuard::start(
            host_tunnel.as_udp_socket(),
            host_tunnel.remote_addr(),
            compute_session_tag(&psk),
        )
        .unwrap();
    }
}
