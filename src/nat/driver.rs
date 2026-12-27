//! Encrypted-tunnel host driver for the sans-I/O `NatEngine`.
//!
//! Runs directly against an authenticated `TunnelSocket` and session ciphers
//! without opening any TUN/Wintun adapter or modifying OS routing/NAT tables.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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

const ACTIVE_READ_TIMEOUT_MS: u64 = 2;
const IDLE_READ_TIMEOUT_MS: u64 = 25;
const STATS_EMIT_INTERVAL: Duration = Duration::from_millis(750);

fn send_reply_packet(
    tunnel: &TunnelSocket,
    server_to_client: &Cipher,
    tx_buf: &mut [u8],
    reply: &[u8],
) -> io::Result<()> {
    if reply.len() > protocol::MAX_PAYLOAD_SIZE {
        return Ok(());
    }
    let payload_start = RELAY_HEADER_SIZE + PAYLOAD_OFFSET;
    tx_buf[payload_start..payload_start + reply.len()].copy_from_slice(reply);
    let frame_len = match protocol::write_data_frame_header(
        &mut tx_buf[RELAY_HEADER_SIZE + FRAME_OFFSET..payload_start],
        reply.len(),
    ) {
        Ok(len) => len,
        Err(_) => return Ok(()),
    };
    tx_buf[RELAY_HEADER_SIZE + MSG_TYPE_OFFSET] = protocol::MSG_TYPE_ENCRYPTED_DATA;
    let env_len = server_to_client.encrypt_in_place(
        Direction::ServerToClient,
        &mut tx_buf[RELAY_HEADER_SIZE + ENVELOPE_OFFSET..],
        frame_len,
    );
    let vpn_len = ENVELOPE_OFFSET + env_len;
    tunnel.send_prepared_packet(tx_buf, vpn_len)?;
    Ok(())
}

/// Run the userspace NAT host loop over an already-authenticated tunnel.
///
/// Exits within `<= 25 ms` when either `cancel` is set to `true` or
/// `routing::shutdown_requested()` becomes `true`. Emits periodic
/// `NatStatsSnapshot` updates to `stats_callback` when provided.
pub fn run_userspace_host_session<F>(
    tunnel: &TunnelSocket,
    client_to_server: &Cipher,
    server_to_client: &Cipher,
    config: NatConfig,
    cancel: Option<Arc<AtomicBool>>,
    mut stats_callback: Option<Box<dyn FnMut(NatStatsSnapshot) + Send>>,
    mut log: F,
) -> io::Result<NatStatsSnapshot>
where
    F: FnMut(String),
{
    let mut current_timeout_ms = IDLE_READ_TIMEOUT_MS;
    tunnel.set_read_timeout(Some(Duration::from_millis(current_timeout_ms)))?;

    let mut engine = NatEngine::new(config);
    let mut rx_buf = [0u8; RELAY_HEADER_SIZE + UDP_RECV_BUFFER_SIZE];
    let mut tx_buf = [0u8; RELAY_HEADER_SIZE + UDP_RECV_BUFFER_SIZE];
    let mut last_stats_emit = Instant::now();

    log(format!(
        "Userspace NAT active: gateway={} client={} mtu={}",
        engine.config().gateway_ip,
        engine.config().client_ip,
        engine.config().mtu
    ));

    loop {
        let should_stop = routing::shutdown_requested()
            || cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed));
        if should_stop {
            let snap = engine.stats().snapshot();
            if let Some(cb) = stats_callback.as_mut() {
                cb(snap);
            }
            log(format!(
                "Userspace NAT stopping (rx={}B/{}pkts tx={}B/{}pkts icmp={} udp_tx={} udp_rx={} udp_flows={} tcp_tx={} tcp_rx={} tcp_flows={} tcp_created={} tcp_closed={} tcp_fail={} tcp_rst={} tcp_rto={} tcp_fr={} tcp_ooo={} dropped_policy={} dropped_malformed={})",
                snap.rx_bytes,
                snap.rx_packets,
                snap.tx_bytes,
                snap.tx_packets,
                snap.icmp_replies,
                snap.udp_tx_packets,
                snap.udp_rx_packets,
                snap.active_udp_flows,
                snap.tcp_tx_packets,
                snap.tcp_rx_packets,
                snap.active_tcp_flows,
                snap.tcp_flows_created,
                snap.tcp_flows_closed,
                snap.tcp_connect_failures,
                snap.tcp_rst_sent,
                snap.tcp_retransmits,
                snap.tcp_fast_retransmits,
                snap.tcp_ooo_buffered,
                snap.dropped_policy,
                snap.dropped_malformed
            ));
            return Ok(snap);
        }

        let desired_timeout_ms = if engine.has_active_flows() {
            ACTIVE_READ_TIMEOUT_MS
        } else {
            IDLE_READ_TIMEOUT_MS
        };
        if desired_timeout_ms != current_timeout_ms {
            tunnel.set_read_timeout(Some(Duration::from_millis(desired_timeout_ms)))?;
            current_timeout_ms = desired_timeout_ms;
        }

        match tunnel.recv_vpn_packet_in_place(&mut rx_buf) {
            Ok((pkt, _src)) => {
                if pkt.len() > 1 && pkt[0] == protocol::MSG_TYPE_ENCRYPTED_DATA {
                    if let Ok(plaintext) = client_to_server
                        .decrypt_in_place(Direction::ClientToServer, &mut pkt[1..])
                    {
                        if let Ok(raw_ipv4) = protocol::decode_frame_payload(plaintext) {
                            let replies = engine.handle_client_packet(raw_ipv4);
                            for reply in replies {
                                send_reply_packet(tunnel, server_to_client, &mut tx_buf, &reply)?;
                            }
                        }
                    }
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted
                    || e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => return Err(e),
        }

        let polled_replies = engine.poll(Instant::now());
        for reply in polled_replies {
            send_reply_packet(tunnel, server_to_client, &mut tx_buf, &reply)?;
        }

        if let Some(cb) = stats_callback.as_mut() {
            if last_stats_emit.elapsed() >= STATS_EMIT_INTERVAL {
                cb(engine.stats().snapshot());
                last_stats_emit = Instant::now();
            }
        }
    }
}
