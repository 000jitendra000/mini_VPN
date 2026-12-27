//! TCP byte-tunnel server (v0.1) and VPN server (v0.3, extended in v0.4
//! with UDP transport, in v0.6 with encryption, and in v0.7 with a
//! PSK-authenticated handshake and per-session keys).
//!
//! `run()` is the original v0.1 mode: it accepts one client connection at
//! a time and relays raw bytes between the tunnel and the client itself,
//! since there's no second endpoint yet in v0.1.
//!
//! `run_vpn()` is v0.3: it accepts one client, creates a TUN interface,
//! and relays raw IP packets between the TUN device and a TCP connection,
//! in both directions, concurrently.
//!
//! `run_udp_vpn()` is v0.4/v0.6/v0.7/v0.8: UDP transport, encrypted, and
//! (as of v0.7) session-based: the server no longer trusts a peer just
//! because a packet from them decrypted correctly under a static key.
//! Instead, a peer must first complete a PSK-authenticated handshake
//! (`HandshakeInit` -> `HandshakeResponse` -> `HandshakeConfirm`; see
//! `protocol.rs`/`crypto.rs`) that derives fresh, per-session encryption
//! keys before any `EncryptedData` from them is accepted. Only one
//! session (in progress or established) is tracked at a time -- there is
//! still no client table.
//!
//! As of v0.8, once a session is established (and the TUN interface is
//! up), the server also configures the host to act as a gateway for the
//! VPN subnet -- IP forwarding and NAT/MASQUERADE, via `routing.rs` --
//! before it starts relaying data. That configuration is held behind an
//! RAII guard, so it's automatically undone (forwarding sysctl restored,
//! NAT/forward rules removed) when the server shuts down, whether that's
//! because of an error or a clean Ctrl+C (SIGINT is specifically handled
//! so this cleanup runs -- see `routing::install_shutdown_handler`).
//!
//! The handshake/session state machine (`ServerSession`,
//! `handle_incoming_datagram`) is written as a pure function with no
//! socket or TUN I/O, specifically so it can be unit tested directly (see
//! the tests below) without needing a real network or a root-owned TUN
//! device.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::config;
use crate::crypto::{self, Cipher};
use crate::protocol;
use crate::routing;
use crate::transport;
use crate::tun;

/// Load and parse the pre-shared key from `config_path`. Wraps config/key
/// errors as `io::Error` so callers can use `?` alongside the rest of
/// this module's I/O.
pub fn load_psk(config_path: &str) -> io::Result<[u8; crypto::KEY_SIZE]> {
    let key_hex = config::load_crypto_key_hex(config_path)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    crypto::parse_key_hex(&key_hex).map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
}

/// Bind to `address` and serve one client connection at a time, forever.
pub fn run(address: &str) -> io::Result<()> {
    let listener = TcpListener::bind(address)?;
    println!("Listening on {address}");

    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                println!("Client connected: {peer}");
                if let Err(e) = handle_client(stream) {
                    eprintln!("Connection error ({peer}): {e}");
                }
                println!("Client disconnected: {peer}");
            }
            Err(e) => {
                eprintln!("Failed to accept connection: {e}");
                // Keep the server alive; try to accept the next connection.
            }
        }
    }
}

/// Relay bytes read from `stream` back to the same `stream`.
fn handle_client(mut stream: TcpStream) -> io::Result<()> {
    let mut read_stream = stream.try_clone()?;
    let mut buf = [0u8; 4096];

    loop {
        let n = read_stream.read(&mut buf)?;
        if n == 0 {
            // Client closed the connection.
            return Ok(());
        }
        stream.write_all(&buf[..n])?;
    }
}

/// Listen on `address`, accept a single VPN client, create the server TUN
/// interface, and relay raw IP packets between the TUN device and the TCP
/// connection in both directions, concurrently.
///
/// See `tun::relay_tun_to_writer` / `tun::relay_reader_to_tun` for the
/// important caveat that v0.3 does not yet frame packets on the wire.
pub fn run_vpn(address: &str) -> io::Result<()> {
    let listener = TcpListener::bind(address)?;
    println!("VPN server listening on {address}");

    let (stream, peer) = listener.accept()?;
    println!("Client connected: {peer}");

    // For the basic TCP v0.3 server, just default the topology
    let address_plan = tun::TunnelAddressPlan::default_topology();
    let tun_device = tun::create_device(
        tun::SERVER_TUN_NAME,
        address_plan.server_address,
        tun::VPN_TUN_NETMASK,
        protocol::DEFAULT_TUN_MTU,
    )?;
    let (a, b, c, d) = address_plan.server_address;
    println!(
        "Server TUN '{}' is up at {a}.{b}.{c}.{d}/24",
        tun::SERVER_TUN_NAME
    );

    let (tun_reader, tun_writer) = tun_device.split();
    let tcp_upload = stream.try_clone()?;
    let tcp_download = stream;

    // Thread: TUN -> TCP (packets captured from the server's TUN device
    // are sent to the client).
    let upload_thread = thread::spawn(move || {
        tun::relay_tun_to_writer(tun_reader, tcp_upload, "Server")
    });

    // Main thread: TCP -> TUN (packets arriving from the client are
    // written into the server's TUN device).
    let download_result = tun::relay_reader_to_tun(tcp_download, tun_writer, "Server");

    match upload_thread.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("Server TUN->TCP error: {e}"),
        Err(_) => eprintln!("Server TUN->TCP thread panicked"),
    }

    download_result
}

/// Bind a UDP socket on `bind_address`, load the pre-shared key from
/// `config_path`, and wait for a peer to complete the PSK-authenticated
/// handshake (see the module docs and `handle_incoming_datagram`) before
/// creating the server TUN interface or relaying anything.
///
/// UDP is connectionless, so there's no "accept" step in the TCP sense;
/// instead, the server's receive loop doubles as the handshake responder.
/// Only one client (in progress or established) is supported at a time.
/// The TUN interface and the TUN->UDP upload thread are created only
/// once `handle_incoming_datagram` reports `ServerAction::EstablishSession`
/// -- see `run_server_receive_loop`.
pub struct AuthenticatedServer {
    socket: UdpSocket,
    session: ServerSession,
    #[allow(dead_code)] // Retained for logging/future multi-client tracking
    peer: SocketAddr,
    established_peer_and_rx_cipher: Option<(SocketAddr, Arc<Cipher>)>,
    psk: [u8; crypto::KEY_SIZE],
    pub tunnel_config: protocol::TunnelConfig,
}

pub struct AuthenticatedTunnelServer {
    pub tunnel: crate::rendezvous::TunnelSocket,
    pub ciphers: crypto::SessionCiphers,
    pub tunnel_config: protocol::TunnelConfig,
}

impl AuthenticatedTunnelServer {
    pub fn tunnel_config(&self) -> protocol::TunnelConfig {
        self.tunnel_config
    }

    pub fn tunnel(&self) -> &crate::rendezvous::TunnelSocket {
        &self.tunnel
    }

    pub fn start_relay(self, tun_device: tun::PacketDevice) -> io::Result<()> {
        let (mut tun_reader, mut tun_writer) = tun_device.split();
        let upload_tunnel = self.tunnel.try_clone()?;
        let server_to_client = self.ciphers.server_to_client;
        let upload_thread = thread::spawn(move || {
            transport::relay_tun_to_tunnel_session(
                &mut tun_reader,
                &upload_tunnel,
                &server_to_client,
                crypto::Direction::ServerToClient,
            )
        });

        let download_result = transport::relay_tunnel_to_tun_session(
            &self.tunnel,
            &mut tun_writer,
            &self.ciphers.client_to_server,
            crypto::Direction::ClientToServer,
        );

        let download_result = match download_result {
            Err(e) if e.kind() == io::ErrorKind::Interrupted && routing::shutdown_requested() => {
                println!("Server: shutdown requested, cleaning up");
                Ok(())
            }
            other => other,
        };

        if download_result.is_ok() {
            drop(upload_thread);
        } else {
            match upload_thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("Server TUN->Tunnel error: {e}"),
                Err(_) => eprintln!("Server TUN->Tunnel thread panicked"),
            }
        }

        download_result
    }
}

pub fn wait_for_client_and_authenticate_tunnel(
    tunnel: crate::rendezvous::TunnelSocket,
    psk: [u8; crypto::KEY_SIZE],
    tunnel_config: protocol::TunnelConfig,
) -> io::Result<AuthenticatedTunnelServer> {
    routing::install_shutdown_handler();

    tunnel.set_read_timeout(Some(std::time::Duration::from_millis(250)))?;
    let mut session = ServerSession::NoSession;
    let mut buf = [0u8; transport::UDP_RECV_BUFFER_SIZE];

    loop {
        let (n, sender) = match tunnel.recv_vpn_packet(&mut buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted
                    || e.kind() == io::ErrorKind::ConnectionReset =>
            {
                if routing::shutdown_requested() {
                    println!("Server: shutdown requested during authentication");
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown requested"));
                }
                continue;
            }
            Err(e) => return Err(e),
        };

        let in_progress_randoms = match &session {
            ServerSession::HandshakeInProgress { client_random, server_random, .. } => {
                Some((*client_random, *server_random))
            }
            _ => None,
        };

        let action = handle_incoming_datagram(&mut session, sender, &buf[..n], &psk, &tunnel_config);

        match action {
            ServerAction::Reply(_addr, bytes) => {
                tunnel.send_vpn_packet(&bytes)?;
            }
            ServerAction::EstablishSession(_peer, _server_to_client) => {
                let (client_random, server_random) = in_progress_randoms.expect("session must have been in progress");
                let ciphers = crypto::derive_session_ciphers(&psk, &client_random, &server_random);
                return Ok(AuthenticatedTunnelServer {
                    tunnel,
                    ciphers,
                    tunnel_config,
                });
            }
            ServerAction::WriteToTun(_) => {}
            ServerAction::Drop => {}
        }
    }
}

pub fn wait_for_client_and_authenticate(
    bind_address: &str,
    psk: [u8; crypto::KEY_SIZE],
    tunnel_config: protocol::TunnelConfig,
) -> io::Result<AuthenticatedServer> {
    // Safe to install unconditionally: this only affects process signal
    // handling (letting a blocking recv return with Interrupted on
    // Ctrl+C so our RAII cleanup runs).
    routing::install_shutdown_handler();

    let socket = UdpSocket::bind(bind_address)?;
    transport::configure_udp_socket_buffers(&socket);
    socket.set_read_timeout(Some(std::time::Duration::from_millis(250)))?;
    println!("VPN UDP server listening on {bind_address}");

    let mut session = ServerSession::NoSession;
    let mut buf = [0u8; transport::UDP_RECV_BUFFER_SIZE];
    
    loop {
        let (n, sender) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted
                    || e.kind() == io::ErrorKind::ConnectionReset =>
            {
                if routing::shutdown_requested() {
                    println!("Server: shutdown requested during authentication");
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown requested"));
                }
                continue;
            }
            Err(e) => return Err(e),
        };

        let action = handle_incoming_datagram(&mut session, sender, &buf[..n], &psk, &tunnel_config);

        match action {
            ServerAction::Reply(addr, bytes) => {
                socket.send_to(&bytes, addr)?;
            }
            ServerAction::EstablishSession(peer, server_to_client) => {
                return Ok(AuthenticatedServer {
                    socket,
                    session,
                    peer,
                    established_peer_and_rx_cipher: Some((peer, server_to_client)),
                    psk,
                    tunnel_config,
                });
            }
            ServerAction::WriteToTun(_) => unreachable!(),
            ServerAction::Drop => {}
        }
    }
}

impl AuthenticatedServer {
    /// Extract the authenticated direct `TunnelSocket`, directional session
    /// ciphers (`client_to_server`, `server_to_client`), and negotiated
    /// `TunnelConfig` for zero-TUN backends such as userspace NAT.
    pub fn into_userspace_parts(
        mut self,
    ) -> io::Result<(
        crate::rendezvous::TunnelSocket,
        Arc<Cipher>,
        Arc<Cipher>,
        protocol::TunnelConfig,
    )> {
        let (peer, server_to_client) = self
            .established_peer_and_rx_cipher
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "missing server cipher"))?;
        let client_to_server = match self.session {
            ServerSession::Established {
                client_to_server, ..
            } => client_to_server,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "server session is not established",
                ));
            }
        };
        let tunnel = crate::rendezvous::TunnelSocket::new_direct(self.socket, peer);
        Ok((tunnel, client_to_server, server_to_client, self.tunnel_config))
    }

    pub fn start_relay(mut self, tun_device: tun::PacketDevice) -> io::Result<()> {
        let established_val = self.established_peer_and_rx_cipher.take().unwrap();
        let established = Arc::new(Mutex::new(Some(established_val)));
        let session_gen = Arc::new(std::sync::atomic::AtomicU64::new(1));

        let (tun_reader, mut tun_writer) = tun_device.split();

        let upload_socket = self.socket.try_clone()?;
        let upload_established = Arc::clone(&established);
        let upload_gen = Arc::clone(&session_gen);
        let upload_thread = thread::spawn(move || {
            transport::relay_tun_to_udp_established_with_gen(
                tun_reader,
                &upload_socket,
                "Server",
                upload_established,
                upload_gen,
                crypto::Direction::ServerToClient,
            )
        });

        let verbose = transport::verbose_packet_logging();
        let handle_one_packet = |session: &mut ServerSession,
                                 socket: &UdpSocket,
                                 tun_writer: &mut tun::PacketWriter,
                                 buf: &mut [u8],
                                 sender: SocketAddr|
         -> io::Result<()> {
            let n = buf.len();
            if n > 1 && buf[0] == protocol::MSG_TYPE_ENCRYPTED_DATA {
                if let ServerSession::Established {
                    peer,
                    client_to_server,
                } = session
                {
                    if *peer == sender {
                        if verbose {
                            println!("Server: UDP -> DECRYPT: {n} bytes");
                        }
                        let plaintext_len = match client_to_server
                            .decrypt_in_place(crypto::Direction::ClientToServer, &mut buf[1..n])
                        {
                            Ok(plaintext) => plaintext.len(),
                            Err(e) => {
                                println!("Server: dropped packet: {e}");
                                return Ok(());
                            }
                        };
                        if verbose {
                            println!("Server: DECRYPT -> FRAME: {plaintext_len} bytes");
                        }
                        let pt_start = 1 + crypto::COUNTER_SIZE;
                        match protocol::decode_frame_payload_mut(
                            &mut buf[pt_start..pt_start + plaintext_len],
                        ) {
                            Ok(payload) => {
                                crate::mss::clamp_tcp_mss_ipv4(
                                    payload,
                                    crate::mss::DEFAULT_MAX_TCP_MSS,
                                );
                                if verbose {
                                    println!("Server: FRAME -> TUN: {} byte payload", payload.len());
                                }
                                tun_writer.write_packet(payload)?;
                            }
                            Err(e) => {
                                eprintln!(
                                    "Server: dropping malformed frame ({plaintext_len} bytes): {e}"
                                );
                            }
                        }
                        return Ok(());
                    }
                }
            }

            let action = handle_incoming_datagram(session, sender, buf, &self.psk, &self.tunnel_config);

            match action {
                ServerAction::Reply(addr, bytes) => {
                    socket.send_to(&bytes, addr)?;
                }
                ServerAction::EstablishSession(peer, server_to_client) => {
                    *established.lock().unwrap() = Some((peer, server_to_client));
                    session_gen.fetch_add(1, std::sync::atomic::Ordering::Release);
                }
                ServerAction::WriteToTun(mut payload) => {
                    crate::mss::clamp_tcp_mss_ipv4(&mut payload, crate::mss::DEFAULT_MAX_TCP_MSS);
                    tun_writer.write_packet(&payload)?;
                }
                ServerAction::Drop => {}
            }
            Ok(())
        };

        let loop_result: io::Result<()> = (|| {
            #[cfg(target_os = "linux")]
            {
                let mut batch_rx = crate::udp_batch::UdpBatchReceiver::new();
                loop {
                    let count = match batch_rx.recv_batch(&self.socket) {
                        Ok(v) => v,
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::TimedOut
                                || e.kind() == io::ErrorKind::Interrupted
                                || e.kind() == io::ErrorKind::ConnectionReset =>
                        {
                            if routing::shutdown_requested() {
                                println!("Server: shutdown requested, cleaning up");
                                return Ok(());
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    };

                    for idx in 0..count {
                        let (pkt, sender_opt) = batch_rx.packet_mut(idx);
                        if let Some(sender) = sender_opt {
                            handle_one_packet(
                                &mut self.session,
                                &self.socket,
                                &mut tun_writer,
                                pkt,
                                sender,
                            )?;
                        }
                    }
                }
            }

            #[cfg(not(target_os = "linux"))]
            {
                let mut buf = [0u8; transport::UDP_RECV_BUFFER_SIZE];
                loop {
                    let (n, sender) = match self.socket.recv_from(&mut buf) {
                        Ok(v) => v,
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::TimedOut
                                || e.kind() == io::ErrorKind::Interrupted
                                || e.kind() == io::ErrorKind::ConnectionReset =>
                        {
                            if routing::shutdown_requested() {
                                println!("Server: shutdown requested, cleaning up");
                                return Ok(());
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    };

                    handle_one_packet(
                        &mut self.session,
                        &self.socket,
                        &mut tun_writer,
                        &mut buf[..n],
                        sender,
                    )?;
                }
            }
        })();

        if loop_result.is_ok() {
            drop(upload_thread);
        } else {
            match upload_thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("Server TUN->UDP error: {e}"),
                Err(_) => eprintln!("Server TUN->UDP thread panicked"),
            }
        }

        loop_result
    }
}

/// The server's session state machine. Exactly one session (in progress
/// or established) is tracked at a time -- there is no per-peer table,
/// consistent with this project's one-client-only design through v0.7.
#[derive(Debug)]
enum ServerSession {
    /// No client has started a handshake yet (or the last attempt failed
    /// authentication and was reset -- see the `Confirm` handling below).
    NoSession,
    /// A `HandshakeInit` was received from `peer` and a `HandshakeResponse`
    /// was sent back; waiting for that same peer's `HandshakeConfirm`.
    HandshakeInProgress {
        peer: SocketAddr,
        client_random: [u8; crypto::RANDOM_SIZE],
        server_random: [u8; crypto::RANDOM_SIZE],
        tunnel_config: protocol::TunnelConfig,
    },
    /// Handshake completed and authenticated. Only `peer` may send
    /// `EncryptedData`, decrypted with `client_to_server`.
    Established {
        peer: SocketAddr,
        client_to_server: Arc<Cipher>,
    },
}

/// What the caller of `handle_incoming_datagram` should do in response to
/// one received UDP datagram. Kept free of any actual socket/TUN I/O so
/// the server's protocol/session logic is unit-testable without a real
/// network or TUN device.
#[derive(Debug)]
enum ServerAction {
    /// Send this already-encoded handshake message back to `SocketAddr`.
    Reply(SocketAddr, Vec<u8>),
    /// A session was just established: the upload side's shared
    /// `EstablishedPeer` cell should be set to this (peer, send cipher).
    EstablishSession(SocketAddr, Arc<Cipher>),
    /// Write this decrypted, decoded IP packet payload to the TUN device.
    WriteToTun(Vec<u8>),
    /// Nothing to do (message dropped; any logging already happened
    /// inside `handle_incoming_datagram`).
    Drop,
}

/// Decide what to do with one datagram (`bytes`, from `sender`) given the
/// server's current session state, mutating `session` as needed. This is
/// the entire v0.7/v2 server-side protocol: handshake responder, handshake
/// authentication, and the gate that decides whether `EncryptedData` is
/// accepted at all.
///
/// Deliberately pure (no I/O): easy to unit test, and keeps `run_server_
/// receive_loop` a thin wrapper that only performs the I/O this function
/// decides on.
fn handle_incoming_datagram(
    session: &mut ServerSession,
    sender: SocketAddr,
    bytes: &[u8],
    psk: &[u8; crypto::KEY_SIZE],
    tunnel_config: &protocol::TunnelConfig,
) -> ServerAction {
    let message = match protocol::UdpMessage::decode(bytes) {
        Ok(message) => message,
        Err(e) => {
            eprintln!("Server: dropping malformed datagram from {sender} ({} bytes): {e}", bytes.len());
            return ServerAction::Drop;
        }
    };

    match message {
        protocol::UdpMessage::Handshake(protocol::HandshakeMessage::Init {
            version,
            client_random,
        }) => {
            if version != protocol::HANDSHAKE_VERSION {
                println!("Server: dropping HandshakeInit from {sender}: unsupported version {version}");
                return ServerAction::Drop;
            }
            // Reject new handshake attempts while a session is already
            // Established -- see the module docs: one session at a time,
            // no multi-client support. The existing session must end
            // (currently: the server process must be restarted) before a
            // new client can connect.
            if matches!(session, ServerSession::Established { .. }) {
                println!("Server: dropping HandshakeInit from {sender}: a session is already established");
                return ServerAction::Drop;
            }

            println!("Server: handshake received from {sender}");
            let server_random = crypto::generate_random();
            let config_bytes = tunnel_config.encode();
            let tag = crypto::handshake_tag(
                protocol::MSG_TYPE_HANDSHAKE_RESPONSE,
                protocol::HANDSHAKE_VERSION,
                psk,
                &client_random,
                &server_random,
                &config_bytes,
            );
            let response = protocol::HandshakeMessage::Response {
                version: protocol::HANDSHAKE_VERSION,
                server_random,
                tunnel_config: *tunnel_config,
                tag,
            };

            *session = ServerSession::HandshakeInProgress {
                peer: sender,
                client_random,
                server_random,
                tunnel_config: *tunnel_config,
            };
            ServerAction::Reply(sender, response.encode())
        }

        protocol::UdpMessage::Handshake(protocol::HandshakeMessage::Confirm { tag }) => {
            let (peer, client_random, server_random, tunnel_config) = match session {
                ServerSession::HandshakeInProgress {
                    peer,
                    client_random,
                    server_random,
                    tunnel_config,
                } if *peer == sender => (*peer, *client_random, *server_random, *tunnel_config),
                _ => {
                    println!("Server: dropping HandshakeConfirm from {sender}: no matching in-progress handshake");
                    return ServerAction::Drop;
                }
            };

            let expected = crypto::handshake_tag(
                protocol::MSG_TYPE_HANDSHAKE_CONFIRM,
                protocol::HANDSHAKE_VERSION,
                psk,
                &client_random,
                &server_random,
                &tunnel_config.encode(),
            );
            if !crypto::verify_tag(&expected, &tag) {
                println!("Server: handshake authentication failed for {sender}");
                // Drop back to NoSession rather than leaving a
                // half-authenticated attempt around indefinitely.
                *session = ServerSession::NoSession;
                return ServerAction::Drop;
            }

            let session_ciphers = crypto::derive_session_ciphers(psk, &client_random, &server_random);
            println!("Server: handshake authenticated");
            println!(
                "Server: session established with {peer} (fingerprints c->s={} s->c={})",
                session_ciphers.client_to_server_fingerprint,
                session_ciphers.server_to_client_fingerprint
            );

            let client_to_server = Arc::new(session_ciphers.client_to_server);
            let server_to_client = Arc::new(session_ciphers.server_to_client);
            *session = ServerSession::Established {
                peer,
                client_to_server: Arc::clone(&client_to_server),
            };
            ServerAction::EstablishSession(peer, server_to_client)
        }

        protocol::UdpMessage::Handshake(protocol::HandshakeMessage::Response { .. }) => {
            // The server never receives its own message type.
            println!("Server: dropping unexpected HandshakeResponse from {sender}");
            ServerAction::Drop
        }

        protocol::UdpMessage::EncryptedData(body) => {
            let (established_peer, client_to_server) = match session {
                ServerSession::Established {
                    peer,
                    client_to_server,
                } if *peer == sender => (*peer, Arc::clone(client_to_server)),
                _ => {
                    println!(
                        "Server: dropped {} bytes from {sender}: no established session for this peer",
                        bytes.len()
                    );
                    return ServerAction::Drop;
                }
            };
            let _ = established_peer;

            let verbose = transport::verbose_packet_logging();
            if verbose {
                println!("Server: UDP -> DECRYPT: {} bytes", bytes.len());
            }
            let plaintext = match client_to_server.decrypt(crypto::Direction::ClientToServer, body) {
                Ok(plaintext) => plaintext,
                Err(e) => {
                    println!("Server: dropped packet: {e}");
                    return ServerAction::Drop;
                }
            };
            if verbose {
                println!("Server: DECRYPT -> FRAME: {} bytes", plaintext.len());
            }

            match protocol::Frame::decode(&plaintext) {
                Ok(frame) => {
                    if verbose {
                        println!("Server: FRAME -> TUN: {} byte payload", frame.payload.len());
                    }
                    ServerAction::WriteToTun(frame.payload)
                }
                Err(e) => {
                    eprintln!(
                        "Server: dropping malformed frame ({} bytes): {e}",
                        plaintext.len()
                    );
                    ServerAction::Drop
                }
            }
        }
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    fn test_psk(byte: u8) -> [u8; crypto::KEY_SIZE] {
        [byte; crypto::KEY_SIZE]
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn test_tunnel_config() -> protocol::TunnelConfig {
        protocol::TunnelConfig {
            client_ip: [10, 13, 13, 1],
            server_ip: [10, 13, 13, 2],
            netmask: [255, 255, 255, 0],
            mtu: protocol::DEFAULT_TUN_MTU,
        }
    }

    /// Drive a full, valid handshake against a fresh `ServerSession`,
    /// returning the session (now `Established`) and the derived
    /// `client_to_server`/`server_to_client` ciphers the "client side"
    /// would have computed for itself. Used as a helper by several tests
    /// below, and doubles as test #1: "valid handshake succeeds with
    /// matching PSK".
    fn run_valid_handshake(psk: &[u8; crypto::KEY_SIZE], peer: SocketAddr) -> (ServerSession, crypto::SessionCiphers) {
        let mut session = ServerSession::NoSession;
        let client_random = crypto::generate_random();
        let tunnel_config = test_tunnel_config();

        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random,
        }
        .encode();
        let action = handle_incoming_datagram(&mut session, peer, &init, psk, &tunnel_config);
        let server_random = match action {
            ServerAction::Reply(addr, bytes) => {
                assert_eq!(addr, peer);
                match protocol::HandshakeMessage::decode(&bytes).unwrap() {
                    protocol::HandshakeMessage::Response { server_random, .. } => server_random,
                    other => panic!("expected Response, got {other:?}"),
                }
            }
            other => panic!("expected Reply, got {other:?}"),
        };

        let client_tag = crypto::handshake_tag(
            protocol::MSG_TYPE_HANDSHAKE_CONFIRM,
            protocol::HANDSHAKE_VERSION,
            psk,
            &client_random,
            &server_random,
            &tunnel_config.encode(),
        );
        let confirm = protocol::HandshakeMessage::Confirm { tag: client_tag }.encode();
        let action = handle_incoming_datagram(&mut session, peer, &confirm, psk, &tunnel_config);
        assert!(matches!(action, ServerAction::EstablishSession(p, _) if p == peer));
        assert!(matches!(session, ServerSession::Established { .. }));

        let session_ciphers = crypto::derive_session_ciphers(psk, &client_random, &server_random);
        (session, session_ciphers)
    }

    #[test]
    fn valid_handshake_succeeds_with_matching_psk() {
        let psk = test_psk(0x01);
        let (session, _) = run_valid_handshake(&psk, addr(1));
        assert!(matches!(session, ServerSession::Established { .. }));
    }

    #[test]
    fn wrong_psk_fails_authentication() {
        let server_psk = test_psk(0x01);
        let client_psk = test_psk(0x02);
        let peer = addr(2);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let client_random = crypto::generate_random();
        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random,
        }
        .encode();
        let action = handle_incoming_datagram(&mut session, peer, &init, &server_psk, &tunnel_config);
        let server_random = match action {
            ServerAction::Reply(_, bytes) => match protocol::HandshakeMessage::decode(&bytes).unwrap() {
                protocol::HandshakeMessage::Response { server_random, .. } => server_random,
                other => panic!("expected Response, got {other:?}"),
            },
            other => panic!("expected Reply, got {other:?}"),
        };

        // Client (wrongly) uses its own, different PSK to compute the tag.
        let bad_tag = crypto::handshake_tag(
            protocol::MSG_TYPE_HANDSHAKE_CONFIRM,
            protocol::HANDSHAKE_VERSION,
            &client_psk,
            &client_random,
            &server_random,
            &tunnel_config.encode(),
        );
        let confirm = protocol::HandshakeMessage::Confirm { tag: bad_tag }.encode();
        let action = handle_incoming_datagram(&mut session, peer, &confirm, &server_psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
        assert!(matches!(session, ServerSession::NoSession));
    }

    #[test]
    fn modified_client_random_is_rejected() {
        // The server computed its Response tag over the client_random it
        // actually received; if an attacker changes the client_random
        // used to compute the Confirm tag, authentication must fail.
        let psk = test_psk(0x03);
        let peer = addr(3);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let real_client_random = crypto::generate_random();
        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random: real_client_random,
        }
        .encode();
        let server_random = match handle_incoming_datagram(&mut session, peer, &init, &psk, &tunnel_config) {
            ServerAction::Reply(_, bytes) => match protocol::HandshakeMessage::decode(&bytes).unwrap() {
                protocol::HandshakeMessage::Response { server_random, .. } => server_random,
                other => panic!("expected Response, got {other:?}"),
            },
            other => panic!("expected Reply, got {other:?}"),
        };

        let wrong_client_random = crypto::generate_random();
        let forged_tag = crypto::handshake_tag(
            protocol::MSG_TYPE_HANDSHAKE_CONFIRM,
            protocol::HANDSHAKE_VERSION,
            &psk,
            &wrong_client_random, // does not match what the server stored
            &server_random,
            &tunnel_config.encode(),
        );
        let confirm = protocol::HandshakeMessage::Confirm { tag: forged_tag }.encode();
        let action = handle_incoming_datagram(&mut session, peer, &confirm, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
    }

    #[test]
    fn modified_server_random_is_rejected() {
        let psk = test_psk(0x04);
        let peer = addr(4);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let client_random = crypto::generate_random();
        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random,
        }
        .encode();
        let _ = handle_incoming_datagram(&mut session, peer, &init, &psk, &tunnel_config);

        // Attacker guesses/uses a different server_random than the one
        // actually sent.
        let wrong_server_random = crypto::generate_random();
        let forged_tag = crypto::handshake_tag(
            protocol::MSG_TYPE_HANDSHAKE_CONFIRM,
            protocol::HANDSHAKE_VERSION,
            &psk,
            &client_random,
            &wrong_server_random,
            &tunnel_config.encode(),
        );
        let confirm = protocol::HandshakeMessage::Confirm { tag: forged_tag }.encode();
        let action = handle_incoming_datagram(&mut session, peer, &confirm, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
    }

    #[test]
    fn modified_authentication_data_is_rejected() {
        let psk = test_psk(0x05);
        let peer = addr(5);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let client_random = crypto::generate_random();
        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random,
        }
        .encode();
        let _ = handle_incoming_datagram(&mut session, peer, &init, &psk, &tunnel_config);

        let mut tag = [0u8; crypto::HANDSHAKE_TAG_SIZE];
        tag[0] ^= 0xFF; // garbage tag, definitely wrong
        let confirm = protocol::HandshakeMessage::Confirm { tag }.encode();
        let action = handle_incoming_datagram(&mut session, peer, &confirm, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
    }

    #[test]
    fn modified_protocol_version_is_rejected() {
        let psk = test_psk(0x06);
        let peer = addr(6);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION + 1, // unsupported
            client_random: crypto::generate_random(),
        }
        .encode();
        let action = handle_incoming_datagram(&mut session, peer, &init, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
        assert!(matches!(session, ServerSession::NoSession));
    }

    #[test]
    fn truncated_handshake_is_rejected() {
        let psk = test_psk(0x07);
        let peer = addr(7);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let full = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random: crypto::generate_random(),
        }
        .encode();
        let truncated = &full[..full.len() - 5];
        let action = handle_incoming_datagram(&mut session, peer, truncated, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
    }

    #[test]
    fn malformed_handshake_is_rejected_without_panic() {
        let psk = test_psk(0x08);
        let peer = addr(8);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        // Random garbage, including an empty message and an unknown type.
        assert!(matches!(
            handle_incoming_datagram(&mut session, peer, &[], &psk, &tunnel_config),
            ServerAction::Drop
        ));
        assert!(matches!(
            handle_incoming_datagram(&mut session, peer, &[0xFF, 0x01, 0x02], &psk, &tunnel_config),
            ServerAction::Drop
        ));
    }

    #[test]
    fn data_before_handshake_completion_is_rejected() {
        let psk = test_psk(0x09);
        let peer = addr(9);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        // Fabricate a plausible-looking EncryptedData datagram; its
        // contents don't matter because there's no session to decrypt it
        // under yet.
        let fake_envelope = vec![0u8; crypto::COUNTER_SIZE + 32];
        let datagram = protocol::encode_encrypted_data(&fake_envelope);
        let action = handle_incoming_datagram(&mut session, peer, &datagram, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));

        // Also rejected while a handshake is merely in progress (not yet
        // Established).
        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random: crypto::generate_random(),
        }
        .encode();
        let _ = handle_incoming_datagram(&mut session, peer, &init, &psk, &tunnel_config);
        assert!(matches!(session, ServerSession::HandshakeInProgress { .. }));
        let action = handle_incoming_datagram(&mut session, peer, &datagram, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
    }

    #[test]
    fn old_session_data_is_rejected_after_a_new_session_starts() {
        let psk = test_psk(0x0A);
        let peer_a = addr(10);
        let (_, session_a_ciphers) = run_valid_handshake(&psk, peer_a);
        let tunnel_config = test_tunnel_config();

        let old_envelope = session_a_ciphers
            .client_to_server
            .encrypt(crypto::Direction::ClientToServer, b"session A data");
        let old_datagram = protocol::encode_encrypted_data(&old_envelope);

        // Fresh session (as if the server restarted).
        let peer_b = addr(11);
        let (mut session_b, _) = run_valid_handshake(&psk, peer_b);

        let action = handle_incoming_datagram(&mut session_b, peer_a, &old_datagram, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
    }

    #[test]
    fn unauthenticated_udp_traffic_cannot_establish_the_peer() {
        let psk = test_psk(0x0B);
        let attacker = addr(12);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let fake_envelope = vec![0u8; crypto::COUNTER_SIZE + 32];
        let datagram = protocol::encode_encrypted_data(&fake_envelope);
        let _ = handle_incoming_datagram(&mut session, attacker, &datagram, &psk, &tunnel_config);
        assert!(matches!(session, ServerSession::NoSession));

        let random_tag = [0u8; crypto::HANDSHAKE_TAG_SIZE];
        let confirm = protocol::HandshakeMessage::Confirm { tag: random_tag }.encode();
        let _ = handle_incoming_datagram(&mut session, attacker, &confirm, &psk, &tunnel_config);
        assert!(matches!(session, ServerSession::NoSession));
    }

    #[test]
    fn confirm_from_different_address_than_init_is_rejected() {
        let psk = test_psk(0x0C);
        let real_peer = addr(13);
        let attacker = addr(14);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let client_random = crypto::generate_random();
        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random,
        }
        .encode();
        let server_random = match handle_incoming_datagram(&mut session, real_peer, &init, &psk, &tunnel_config) {
            ServerAction::Reply(_, bytes) => match protocol::HandshakeMessage::decode(&bytes).unwrap() {
                protocol::HandshakeMessage::Response { server_random, .. } => server_random,
                other => panic!("expected Response, got {other:?}"),
            },
            other => panic!("expected Reply, got {other:?}"),
        };

        let tag = crypto::handshake_tag(
            protocol::MSG_TYPE_HANDSHAKE_CONFIRM,
            protocol::HANDSHAKE_VERSION,
            &psk,
            &client_random,
            &server_random,
            &tunnel_config.encode(),
        );
        let confirm = protocol::HandshakeMessage::Confirm { tag }.encode();
        let action = handle_incoming_datagram(&mut session, attacker, &confirm, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
        assert!(matches!(session, ServerSession::HandshakeInProgress { .. }));
    }

    #[test]
    fn new_handshake_init_while_established_is_rejected() {
        let psk = test_psk(0x0D);
        let peer = addr(15);
        let (mut session, _) = run_valid_handshake(&psk, peer);
        let tunnel_config = test_tunnel_config();

        let new_peer = addr(16);
        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random: crypto::generate_random(),
        }
        .encode();
        let action = handle_incoming_datagram(&mut session, new_peer, &init, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::Drop));
        assert!(matches!(session, ServerSession::Established { peer: p, .. } if p == peer));
    }

    #[test]
    fn establish_session_action_precedes_any_write_to_tun_action() {
        let psk = test_psk(0x0E);
        let peer = addr(17);
        let mut session = ServerSession::NoSession;
        let tunnel_config = test_tunnel_config();

        let fake_envelope = vec![0u8; crypto::COUNTER_SIZE + 32];
        let datagram = protocol::encode_encrypted_data(&fake_envelope);
        assert!(!matches!(
            handle_incoming_datagram(&mut session, peer, &datagram, &psk, &tunnel_config),
            ServerAction::WriteToTun(_) | ServerAction::EstablishSession(..)
        ));

        // Drive Init -> Response.
        let client_random = crypto::generate_random();
        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random,
        }
        .encode();
        let server_random = match handle_incoming_datagram(&mut session, peer, &init, &psk, &tunnel_config) {
            ServerAction::Reply(_, bytes) => match protocol::HandshakeMessage::decode(&bytes).unwrap() {
                protocol::HandshakeMessage::Response { server_random, .. } => server_random,
                other => panic!("expected Response, got {other:?}"),
            },
            other => panic!("expected Reply, got {other:?}"),
        };

        // Still mid-handshake: still no WriteToTun/EstablishSession yet.
        assert!(!matches!(
            handle_incoming_datagram(&mut session, peer, &datagram, &psk, &tunnel_config),
            ServerAction::WriteToTun(_) | ServerAction::EstablishSession(..)
        ));

        let client_tag = crypto::handshake_tag(
            protocol::MSG_TYPE_HANDSHAKE_CONFIRM,
            protocol::HANDSHAKE_VERSION,
            &psk,
            &client_random,
            &server_random,
            &tunnel_config.encode(),
        );
        let confirm = protocol::HandshakeMessage::Confirm { tag: client_tag }.encode();
        let action = handle_incoming_datagram(&mut session, peer, &confirm, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::EstablishSession(p, _) if p == peer));

        let session_ciphers = crypto::derive_session_ciphers(&psk, &client_random, &server_random);
        let frame = protocol::Frame::data(vec![0xAB; 10]).unwrap();
        let envelope = session_ciphers
            .client_to_server
            .encrypt(crypto::Direction::ClientToServer, &frame.encode());
        let data_datagram = protocol::encode_encrypted_data(&envelope);
        let action = handle_incoming_datagram(&mut session, peer, &data_datagram, &psk, &tunnel_config);
        assert!(matches!(action, ServerAction::WriteToTun(ref payload) if *payload == vec![0xAB; 10]));
    }

    #[test]
    fn server_sends_exact_configured_topology_to_client() {
        let psk = test_psk(0x0F);
        let peer = addr(18);
        let mut session = ServerSession::NoSession;

        let ics_config = protocol::TunnelConfig {
            client_ip: [10, 13, 13, 2],
            server_ip: [10, 13, 13, 1],
            netmask: [255, 255, 255, 0],
            mtu: protocol::DEFAULT_TUN_MTU,
        };

        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random: crypto::generate_random(),
        }
        .encode();

        let action = handle_incoming_datagram(&mut session, peer, &init, &psk, &ics_config);
        match action {
            ServerAction::Reply(_, bytes) => {
                match protocol::HandshakeMessage::decode(&bytes).unwrap() {
                    protocol::HandshakeMessage::Response { tunnel_config, .. } => {
                        assert_eq!(tunnel_config, ics_config);
                        assert_eq!(tunnel_config.server_ip, [10, 13, 13, 1]);
                        assert_eq!(tunnel_config.client_ip, [10, 13, 13, 2]);
                        assert_eq!(tunnel_config.mtu, 1380);
                    }
                    other => panic!("expected Response, got {other:?}"),
                }
            }
            other => panic!("expected Reply, got {other:?}"),
        }
    }

    #[test]
    fn modified_tunnel_config_in_response_fails_client_verification() {
        let psk = test_psk(0x1F);
        let peer = addr(19);
        let mut session = ServerSession::NoSession;
        let server_cfg = test_tunnel_config();
        let client_random = crypto::generate_random();

        let init = protocol::HandshakeMessage::Init {
            version: protocol::HANDSHAKE_VERSION,
            client_random,
        }
        .encode();

        let resp_bytes = match handle_incoming_datagram(&mut session, peer, &init, &psk, &server_cfg) {
            ServerAction::Reply(_, bytes) => bytes,
            other => panic!("expected Reply, got {other:?}"),
        };

        let (version, server_random, mut tunnel_config, tag) = match protocol::HandshakeMessage::decode(&resp_bytes).unwrap() {
            protocol::HandshakeMessage::Response { version, server_random, tunnel_config, tag } => (version, server_random, tunnel_config, tag),
            other => panic!("expected Response, got {other:?}"),
        };

        // Tamper with tunnel_config: change client IP
        tunnel_config.client_ip[3] ^= 0x01;

        // Client verification with tampered tunnel_config
        let expected_tag = crypto::handshake_tag(
            protocol::MSG_TYPE_HANDSHAKE_RESPONSE,
            version,
            &psk,
            &client_random,
            &server_random,
            &tunnel_config.encode(),
        );

        assert!(!crypto::verify_tag(&expected_tag, &tag));
    }
}