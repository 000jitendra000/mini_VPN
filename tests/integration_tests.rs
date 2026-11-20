//! End-to-end integration tests for tiny-vpn.
//!
//! Exercises rendezvous registration, hole-punching / relay fallback,
//! handshake v2 negotiation, and bidirectional encrypted frame transport
//! without needing OS-level root or TUN permissions.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use tinyvpn::crypto;
use tinyvpn::invite;
use tinyvpn::protocol;
use tinyvpn::rendezvous::{self, LinkMode, PeerRole, RelayAction, RelayState, RendezvousOptions};
use tinyvpn::{client, server};

fn spawn_test_relay(stop_flag: Arc<AtomicBool>) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind relay socket");
    let addr = sock.local_addr().expect("relay local addr");
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .expect("set read timeout");

    thread::spawn(move || {
        let mut state = RelayState::new();
        let mut buf = [0u8; 2048];
        while !stop_flag.load(Ordering::Relaxed) {
            match sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    let actions = state.handle_datagram(src, &buf[..n], Instant::now());
                    for action in actions {
                        match action {
                            RelayAction::Send { to, data } => {
                                let _ = sock.send_to(&data, to);
                            }
                        }
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
    });

    addr
}

#[test]
fn test_e2e_relay_direct_p2p_handshake_and_encrypted_exchange() {
    let stop_relay = Arc::new(AtomicBool::new(false));
    let relay_addr = spawn_test_relay(stop_relay.clone());

    let (relay_ip, relay_port) = match relay_addr {
        SocketAddr::V4(v4) => (*v4.ip(), v4.port()),
        _ => unreachable!(),
    };

    let psk = crypto::generate_random();
    let room_id = rendezvous::generate_room_id();

    // Verify InviteCode round-trip
    let invite = invite::InviteCode::relay(relay_ip, relay_port, room_id, psk);
    let token = invite.encode();
    let decoded_invite = invite::InviteCode::decode(&token).expect("decode invite token");
    assert_eq!(decoded_invite, invite);

    // Verify InviteCode round-trip
    let invite = invite::InviteCode::relay(relay_ip, relay_port, room_id, psk);
    let token = invite.encode();
    let decoded_invite = invite::InviteCode::decode(&token).expect("decode invite token");
    assert_eq!(decoded_invite, invite);

    let host_sock = UdpSocket::bind("127.0.0.1:0").expect("bind host socket");
    let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");

    let expected_tunnel_config = protocol::TunnelConfig {
        client_ip: [10, 13, 13, 2],
        server_ip: [10, 13, 13, 1],
        netmask: [255, 255, 255, 0],
        mtu: 1380,
    };

    let host_handle = thread::spawn(move || -> Result<(), String> {
        let options = RendezvousOptions {
            register_timeout: Some(Duration::from_secs(3)),
            punch_timeout: Duration::from_millis(2000),
            force_relay: false,
        };

        let tunnel = rendezvous::establish_via_relay(
            host_sock,
            relay_addr,
            room_id,
            PeerRole::Host,
            options,
        )
        .map_err(|e| format!("host establish_via_relay failed: {e}"))?;

        if tunnel.mode() != LinkMode::Direct {
            return Err(format!("expected LinkMode::Direct, got {:?}", tunnel.mode()));
        }

        let auth_server = server::wait_for_client_and_authenticate_tunnel(
            tunnel,
            psk,
            expected_tunnel_config,
        )
        .map_err(|e| format!("host authenticate failed: {e}"))?;

        auth_server
            .tunnel()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;

        // 1. Recv encrypted frame from client
        let mut buf = [0u8; 512];
        let deadline = Instant::now() + Duration::from_secs(5);
        let body = loop {
            if Instant::now() > deadline {
                return Err("host timed out waiting for client encrypted data".to_string());
            }
            match auth_server.tunnel().recv_vpn_packet(&mut buf) {
                Ok((n, _)) => {
                    if let Ok(protocol::UdpMessage::EncryptedData(b)) = protocol::UdpMessage::decode(&buf[..n]) {
                        break b;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => return Err(format!("host recv_vpn_packet error: {e}")),
            }
        };

        let plaintext = auth_server
            .ciphers
            .client_to_server
            .decrypt(crypto::Direction::ClientToServer, body)
            .map_err(|e| format!("host decrypt error: {e}"))?;
        let frame = protocol::Frame::decode(&plaintext)
            .map_err(|e| format!("host decode Frame error: {e}"))?;
        if frame.payload != b"CLIENT_TO_HOST_VPN_DATA" {
            return Err("host received wrong payload".to_string());
        }

        // 2. Send encrypted frame to client
        let host_frame = protocol::Frame::data(b"HOST_TO_CLIENT_VPN_DATA".to_vec())
            .unwrap()
            .encode();
        let envelope = auth_server
            .ciphers
            .server_to_client
            .encrypt(crypto::Direction::ServerToClient, &host_frame);
        let datagram = protocol::encode_encrypted_data(&envelope);
        auth_server
            .tunnel()
            .send_vpn_packet(&datagram)
            .map_err(|e| format!("host send_vpn_packet error: {e}"))?;

        Ok(())
    });

    let client_handle = thread::spawn(move || -> Result<(), String> {
        let options = RendezvousOptions {
            register_timeout: Some(Duration::from_secs(3)),
            punch_timeout: Duration::from_millis(2000),
            force_relay: false,
        };

        let tunnel = rendezvous::establish_via_relay(
            client_sock,
            relay_addr,
            room_id,
            PeerRole::Client,
            options,
        )
        .map_err(|e| format!("client establish_via_relay failed: {e}"))?;

        if tunnel.mode() != LinkMode::Direct {
            return Err(format!("expected LinkMode::Direct, got {:?}", tunnel.mode()));
        }

        let (ciphers, negotiated_config) = client::perform_handshake_tunnel(&tunnel, &psk)
            .map_err(|e| format!("client handshake failed: {e}"))?;

        if negotiated_config != expected_tunnel_config {
            return Err(format!(
                "client negotiated config mismatch: expected {:?}, got {:?}",
                expected_tunnel_config, negotiated_config
            ));
        }

        tunnel
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;

        // 1. Send encrypted frame to host
        let client_frame = protocol::Frame::data(b"CLIENT_TO_HOST_VPN_DATA".to_vec())
            .unwrap()
            .encode();
        let envelope = ciphers
            .client_to_server
            .encrypt(crypto::Direction::ClientToServer, &client_frame);
        let datagram = protocol::encode_encrypted_data(&envelope);
        tunnel
            .send_vpn_packet(&datagram)
            .map_err(|e| format!("client send_vpn_packet error: {e}"))?;

        // 2. Recv encrypted frame from host
        let mut buf = [0u8; 512];
        let deadline = Instant::now() + Duration::from_secs(5);
        let body = loop {
            if Instant::now() > deadline {
                return Err("client timed out waiting for host encrypted data".to_string());
            }
            match tunnel.recv_vpn_packet(&mut buf) {
                Ok((n, _)) => {
                    if let Ok(protocol::UdpMessage::EncryptedData(b)) = protocol::UdpMessage::decode(&buf[..n]) {
                        break b;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => return Err(format!("client recv_vpn_packet error: {e}")),
            }
        };

        let plaintext = ciphers
            .server_to_client
            .decrypt(crypto::Direction::ServerToClient, body)
            .map_err(|e| format!("client decrypt error: {e}"))?;
        let frame = protocol::Frame::decode(&plaintext)
            .map_err(|e| format!("client decode Frame error: {e}"))?;
        if frame.payload != b"HOST_TO_CLIENT_VPN_DATA" {
            return Err("client received wrong payload".to_string());
        }

        Ok(())
    });

    let host_res = host_handle.join().expect("host thread join");
    let client_res = client_handle.join().expect("client thread join");

    stop_relay.store(true, Ordering::Relaxed);

    assert!(host_res.is_ok(), "Host error: {:?}", host_res.err());
    assert!(client_res.is_ok(), "Client error: {:?}", client_res.err());
}

#[test]
fn test_e2e_relay_fallback_handshake_and_encrypted_exchange() {
    let stop_relay = Arc::new(AtomicBool::new(false));
    let relay_addr = spawn_test_relay(stop_relay.clone());

    let (relay_ip, relay_port) = match relay_addr {
        SocketAddr::V4(v4) => (*v4.ip(), v4.port()),
        _ => unreachable!(),
    };

    let psk = crypto::generate_random();
    let room_id = rendezvous::generate_room_id();

    // Verify InviteCode round-trip
    let invite = invite::InviteCode::relay(relay_ip, relay_port, room_id, psk);
    let token = invite.encode();
    let decoded_invite = invite::InviteCode::decode(&token).expect("decode invite token");
    assert_eq!(decoded_invite, invite);

    let host_sock = UdpSocket::bind("127.0.0.1:0").expect("bind host socket");
    let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");

    let expected_tunnel_config = protocol::TunnelConfig {
        client_ip: [10, 13, 13, 2],
        server_ip: [10, 13, 13, 1],
        netmask: [255, 255, 255, 0],
        mtu: 1380,
    };

    let host_handle = thread::spawn(move || -> Result<(), String> {
        let options = RendezvousOptions {
            register_timeout: Some(Duration::from_secs(3)),
            punch_timeout: Duration::from_millis(500),
            force_relay: true,
        };

        let tunnel = rendezvous::establish_via_relay(
            host_sock,
            relay_addr,
            room_id,
            PeerRole::Host,
            options,
        )
        .map_err(|e| format!("host establish_via_relay failed: {e}"))?;

        if tunnel.mode() != (LinkMode::Relayed { relay_addr, room_id }) {
            return Err(format!("expected LinkMode::Relayed, got {:?}", tunnel.mode()));
        }

        let auth_server = server::wait_for_client_and_authenticate_tunnel(
            tunnel,
            psk,
            expected_tunnel_config,
        )
        .map_err(|e| format!("host authenticate failed: {e}"))?;

        auth_server
            .tunnel()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;

        // 1. Recv encrypted frame from client
        let mut buf = [0u8; 512];
        let deadline = Instant::now() + Duration::from_secs(5);
        let body = loop {
            if Instant::now() > deadline {
                return Err("host timed out waiting for client encrypted data".to_string());
            }
            match auth_server.tunnel().recv_vpn_packet(&mut buf) {
                Ok((n, _)) => {
                    if let Ok(protocol::UdpMessage::EncryptedData(b)) = protocol::UdpMessage::decode(&buf[..n]) {
                        break b;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => return Err(format!("host recv_vpn_packet error: {e}")),
            }
        };

        let plaintext = auth_server
            .ciphers
            .client_to_server
            .decrypt(crypto::Direction::ClientToServer, body)
            .map_err(|e| format!("host decrypt error: {e}"))?;
        let frame = protocol::Frame::decode(&plaintext)
            .map_err(|e| format!("host decode Frame error: {e}"))?;
        if frame.payload != b"CLIENT_TO_HOST_RELAYED_DATA" {
            return Err("host received wrong payload".to_string());
        }

        // 2. Send encrypted frame to client
        let host_frame = protocol::Frame::data(b"HOST_TO_CLIENT_RELAYED_DATA".to_vec())
            .unwrap()
            .encode();
        let envelope = auth_server
            .ciphers
            .server_to_client
            .encrypt(crypto::Direction::ServerToClient, &host_frame);
        let datagram = protocol::encode_encrypted_data(&envelope);
        auth_server
            .tunnel()
            .send_vpn_packet(&datagram)
            .map_err(|e| format!("host send_vpn_packet error: {e}"))?;

        Ok(())
    });

    let client_handle = thread::spawn(move || -> Result<(), String> {
        let options = RendezvousOptions {
            register_timeout: Some(Duration::from_secs(3)),
            punch_timeout: Duration::from_millis(500),
            force_relay: true,
        };

        let tunnel = rendezvous::establish_via_relay(
            client_sock,
            relay_addr,
            room_id,
            PeerRole::Client,
            options,
        )
        .map_err(|e| format!("client establish_via_relay failed: {e}"))?;

        if tunnel.mode() != (LinkMode::Relayed { relay_addr, room_id }) {
            return Err(format!("expected LinkMode::Relayed, got {:?}", tunnel.mode()));
        }

        let (ciphers, negotiated_config) = client::perform_handshake_tunnel(&tunnel, &psk)
            .map_err(|e| format!("client handshake failed: {e}"))?;

        if negotiated_config != expected_tunnel_config {
            return Err(format!(
                "client negotiated config mismatch: expected {:?}, got {:?}",
                expected_tunnel_config, negotiated_config
            ));
        }

        tunnel
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;

        // 1. Send encrypted frame to host
        let client_frame = protocol::Frame::data(b"CLIENT_TO_HOST_RELAYED_DATA".to_vec())
            .unwrap()
            .encode();
        let envelope = ciphers
            .client_to_server
            .encrypt(crypto::Direction::ClientToServer, &client_frame);
        let datagram = protocol::encode_encrypted_data(&envelope);
        tunnel
            .send_vpn_packet(&datagram)
            .map_err(|e| format!("client send_vpn_packet error: {e}"))?;

        // 2. Recv encrypted frame from host
        let mut buf = [0u8; 512];
        let deadline = Instant::now() + Duration::from_secs(5);
        let body = loop {
            if Instant::now() > deadline {
                return Err("client timed out waiting for host encrypted data".to_string());
            }
            match tunnel.recv_vpn_packet(&mut buf) {
                Ok((n, _)) => {
                    if let Ok(protocol::UdpMessage::EncryptedData(b)) = protocol::UdpMessage::decode(&buf[..n]) {
                        break b;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => return Err(format!("client recv_vpn_packet error: {e}")),
            }
        };

        let plaintext = ciphers
            .server_to_client
            .decrypt(crypto::Direction::ServerToClient, body)
            .map_err(|e| format!("client decrypt error: {e}"))?;
        let frame = protocol::Frame::decode(&plaintext)
            .map_err(|e| format!("client decode Frame error: {e}"))?;
        if frame.payload != b"HOST_TO_CLIENT_RELAYED_DATA" {
            return Err("client received wrong payload".to_string());
        }

        Ok(())
    });

    let host_res = host_handle.join().expect("host thread join");
    let client_res = client_handle.join().expect("client thread join");

    stop_relay.store(true, Ordering::Relaxed);

    assert!(host_res.is_ok(), "Host error: {:?}", host_res.err());
    assert!(client_res.is_ok(), "Client error: {:?}", client_res.err());
}
