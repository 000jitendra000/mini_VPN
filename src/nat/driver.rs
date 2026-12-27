//! Encrypted-tunnel host driver for the sans-I/O `NatEngine`.
//!
//! Runs directly against an authenticated `TunnelSocket` and session ciphers
//! without opening any TUN/Wintun adapter or modifying OS routing/NAT tables.

use std::io;
use std::time::Duration;

use crate::crypto::{self, Cipher, Direction};
use crate::protocol;
use crate::rendezvous::{TunnelSocket, RELAY_HEADER_SIZE};
use crate::routing;
use crate::transport::UDP_RECV_BUFFER_SIZE;

use super::{NatConfig, NatEngine, NatStatsSnapshot};

const MSG_TYPE_OFFSET: usize = 0;
const ENVELOPE_OFFSET: usize = 1;
const FRAME_OFFSET: usize = ENVELOPE_OFFSET + crypto::COUNTER_SIZE;
const PAYLOAD_OFFSET: usize = FRAME_OFFSET + protocol::HEADER_SIZE;

/// Run a Phase 1 userspace NAT host loop over an already-authenticated tunnel.
///
/// Decrypts incoming client VPN data frames, feeds raw IPv4 payloads into
/// `NatEngine`, encrypts any returned IPv4 reply packets with
/// `server_to_client`, and transmits them back over `tunnel`.
pub fn run_userspace_host_session<F>(
    tunnel: &TunnelSocket,
    client_to_server: &Cipher,
    server_to_client: &Cipher,
    config: NatConfig,
    mut log: F,
) -> io::Result<NatStatsSnapshot>
where
    F: FnMut(String),
{
    tunnel.set_read_timeout(Some(Duration::from_millis(250)))?;
    let mut engine = NatEngine::new(config);
    let mut rx_buf = [0u8; RELAY_HEADER_SIZE + UDP_RECV_BUFFER_SIZE];
    let mut tx_buf = [0u8; RELAY_HEADER_SIZE + UDP_RECV_BUFFER_SIZE];

    log(format!(
        "Userspace NAT active: gateway={} client={} mtu={}",
        engine.config().gateway_ip,
        engine.config().client_ip,
        engine.config().mtu
    ));

    loop {
        if routing::shutdown_requested() {
            let snap = engine.stats().snapshot();
            log(format!(
                "Userspace NAT stopping (rx={} tx={} icmp={} dropped_policy={} dropped_malformed={} unhandled_udp={} unhandled_tcp={})",
                snap.rx_packets,
                snap.tx_packets,
                snap.icmp_replies,
                snap.dropped_policy,
                snap.dropped_malformed,
                snap.unhandled_udp,
                snap.unhandled_tcp
            ));
            return Ok(snap);
        }

        let (pkt, _src) = match tunnel.recv_vpn_packet_in_place(&mut rx_buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted
                    || e.kind() == io::ErrorKind::ConnectionReset =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };

        if pkt.len() <= 1 || pkt[0] != protocol::MSG_TYPE_ENCRYPTED_DATA {
            continue;
        }

        let plaintext = match client_to_server
            .decrypt_in_place(Direction::ClientToServer, &mut pkt[1..])
        {
            Ok(pt) => pt,
            Err(_) => continue,
        };

        let raw_ipv4 = match protocol::decode_frame_payload(plaintext) {
            Ok(payload) => payload,
            Err(_) => continue,
        };

        let replies = engine.handle_client_packet(raw_ipv4);
        for reply in replies {
            if reply.len() > protocol::MAX_PAYLOAD_SIZE {
                continue;
            }
            let payload_start = RELAY_HEADER_SIZE + PAYLOAD_OFFSET;
            tx_buf[payload_start..payload_start + reply.len()].copy_from_slice(&reply);
            let frame_len = match protocol::write_data_frame_header(
                &mut tx_buf[RELAY_HEADER_SIZE + FRAME_OFFSET..payload_start],
                reply.len(),
            ) {
                Ok(len) => len,
                Err(_) => continue,
            };
            tx_buf[RELAY_HEADER_SIZE + MSG_TYPE_OFFSET] = protocol::MSG_TYPE_ENCRYPTED_DATA;
            let env_len = server_to_client.encrypt_in_place(
                Direction::ServerToClient,
                &mut tx_buf[RELAY_HEADER_SIZE + ENVELOPE_OFFSET..],
                frame_len,
            );
            let vpn_len = ENVELOPE_OFFSET + env_len;
            tunnel.send_prepared_packet(&mut tx_buf, vpn_len)?;
        }
    }
}
