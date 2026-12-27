//! Reusable VPN host/join session controller shared between the CLI (`main.rs`)
//! and desktop GUI (`tiny-vpn-gui`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{
    client, config, crypto, dns, firewall, invite, nat, p2p, protocol, rendezvous, routing,
    server, stun, transport, tun,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostNatMode {
    #[default]
    UserspaceNat,
    KernelNat,
    TunnelOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Discovering,
    WaitingForAnswer,
    Punching,
    Handshaking,
    Connected,
    Stopping,
}

impl std::fmt::Display for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionState::Idle => write!(f, "Idle"),
            SessionState::Discovering => write!(f, "Discovering"),
            SessionState::WaitingForAnswer => write!(f, "Waiting for Reply"),
            SessionState::Punching => write!(f, "Punching"),
            SessionState::Handshaking => write!(f, "Handshaking"),
            SessionState::Connected => write!(f, "Connected"),
            SessionState::Stopping => write!(f, "Stopping"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum SessionEvent {
    Log(String),
    StateChanged(SessionState),
    HostOfferReady {
        offer: String,
        lan_ip: String,
        stun_endpoint: Option<String>,
        nat_type: String,
    },
    ClientAnswerReady {
        answer: String,
        lan_ip: String,
        stun_endpoint: Option<String>,
        nat_type: String,
    },
    Connected {
        peer_addr: String,
        tunnel_ip: String,
        mode: String,
    },
    NatStats(nat::NatStatsSnapshot),
    Stopped(Option<String>),
}

pub fn collect_p2p_candidates(
    lan_ip: Option<Ipv4Addr>,
    stun_addr: Option<SocketAddrV4>,
    local_port: u16,
) -> Vec<SocketAddrV4> {
    let mut candidates = Vec::new();
    if let Some(ip) = lan_ip {
        let o = ip.octets();
        if !(o[0] == 10 && o[1] == 13 && o[2] == 13) {
            candidates.push(SocketAddrV4::new(ip, local_port));
        }
    }
    if let Some(addr) = stun_addr {
        if !candidates.contains(&addr) {
            candidates.push(addr);
        }
    }
    if candidates.is_empty() {
        candidates.push(SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_port));
    }
    candidates
}

pub fn default_host_topology() -> (tun::TunnelAddressPlan, protocol::TunnelConfig) {
    let address_plan = if cfg!(target_os = "windows") {
        tun::TunnelAddressPlan::windows_ics_topology()
    } else {
        tun::TunnelAddressPlan::default_topology()
    };
    let (ca, cb, cc, cd) = address_plan.client_address;
    let (sa, sb, sc, sd) = address_plan.server_address;
    let (ma, mb, mc, md) = tun::VPN_TUN_NETMASK;
    let tunnel_config = protocol::TunnelConfig {
        client_ip: [ca, cb, cc, cd],
        server_ip: [sa, sb, sc, sd],
        netmask: [ma, mb, mc, md],
        mtu: protocol::DEFAULT_TUN_MTU,
    };
    (address_plan, tunnel_config)
}

pub fn setup_host_tun_and_nat(
    address_plan: &tun::TunnelAddressPlan,
    tunnel_config: protocol::TunnelConfig,
    nat_enabled: bool,
) -> io::Result<(tun::PacketDevice, Option<routing::RoutingGuard>)> {
    let tun_device = tun::create_device(
        tun::SERVER_TUN_NAME,
        address_plan.server_address,
        tun::VPN_TUN_NETMASK,
        tunnel_config.mtu,
    )?;
    let (a, b, c, d) = address_plan.server_address;
    println!(
        "Server TUN '{}' is up at {a}.{b}.{c}.{d}/24 with MTU {}",
        tun::SERVER_TUN_NAME,
        tunnel_config.mtu
    );

    let routing_guard = if nat_enabled {
        let routing_config = routing::RoutingConfig {
            vpn_subnet: routing::cidr_from_address_and_netmask(
                address_plan.server_address,
                tun::VPN_TUN_NETMASK,
            ),
            tun_interface: tun::SERVER_TUN_NAME.to_string(),
            outbound_interface: None,
            address_plan: address_plan.clone(),
        };
        Some(routing::apply(&routing_config)?)
    } else {
        println!("Server: routing/NAT is disabled (tunnel-only mode; no Internet access via this server)");
        None
    };

    Ok((tun_device, routing_guard))
}

pub fn finish_tunnel_host(
    tunnel_socket: rendezvous::TunnelSocket,
    psk: [u8; crypto::KEY_SIZE],
    tunnel_config: protocol::TunnelConfig,
    address_plan: &tun::TunnelAddressPlan,
    nat_enabled: bool,
) -> io::Result<()> {
    let auth_server =
        server::wait_for_client_and_authenticate_tunnel(tunnel_socket, psk, tunnel_config)?;
    let (tun_device, _routing_guard) =
        setup_host_tun_and_nat(address_plan, tunnel_config, nat_enabled)?;
    auth_server.start_relay(tun_device)
}

pub fn setup_client_tun_routing_dns(
    server_cfg: &protocol::TunnelConfig,
    endpoint_ip: IpAddr,
    routing_settings: &config::ClientRoutingSettings,
    dns_enabled: bool,
    dns_servers: Vec<IpAddr>,
) -> io::Result<(
    tun::PacketDevice,
    Option<routing::ClientRouteGuard>,
    Option<dns::DnsGuard>,
)> {
    setup_client_tun_routing_dns_with_log(
        server_cfg,
        endpoint_ip,
        routing_settings,
        dns_enabled,
        dns_servers,
        |_| {},
    )
}

fn setup_client_tun_routing_dns_with_log<F>(
    server_cfg: &protocol::TunnelConfig,
    endpoint_ip: IpAddr,
    routing_settings: &config::ClientRoutingSettings,
    dns_enabled: bool,
    dns_servers: Vec<IpAddr>,
    log: F,
) -> io::Result<(
    tun::PacketDevice,
    Option<routing::ClientRouteGuard>,
    Option<dns::DnsGuard>,
)>
where
    F: FnMut(String),
{
    let client_ip_tuple = (
        server_cfg.client_ip[0],
        server_cfg.client_ip[1],
        server_cfg.client_ip[2],
        server_cfg.client_ip[3],
    );
    let netmask_tuple = (
        server_cfg.netmask[0],
        server_cfg.netmask[1],
        server_cfg.netmask[2],
        server_cfg.netmask[3],
    );

    let tun_device = tun::create_device(
        tun::CLIENT_TUN_NAME,
        client_ip_tuple,
        netmask_tuple,
        server_cfg.mtu,
    )?;
    println!(
        "Client TUN '{}' is up at {}.{}.{}.{}/24 with MTU {}",
        tun::CLIENT_TUN_NAME,
        client_ip_tuple.0,
        client_ip_tuple.1,
        client_ip_tuple.2,
        client_ip_tuple.3,
        server_cfg.mtu
    );

    let routing_guard =
        client::configure_client_routing_with_log(routing_settings, endpoint_ip, log)?;

    let dns_config = dns::DnsConfig {
        enabled: dns_enabled,
        servers: dns_servers,
    };
    let dns_guard = dns::apply(&dns_config, tun::CLIENT_TUN_NAME)?;

    Ok((tun_device, routing_guard, dns_guard))
}

pub fn finish_tunnel_client(
    tunnel_socket: rendezvous::TunnelSocket,
    psk: &[u8; crypto::KEY_SIZE],
    routing_settings: &config::ClientRoutingSettings,
    dns_enabled: bool,
    dns_servers: Vec<IpAddr>,
) -> io::Result<()> {
    let (ciphers, server_cfg) = client::perform_handshake_tunnel(&tunnel_socket, psk)?;
    println!(
        "Client: received server-assigned tunnel config: client IP {}.{}.{}.{}, server IP {}.{}.{}.{}, netmask {}.{}.{}.{}, MTU {}",
        server_cfg.client_ip[0], server_cfg.client_ip[1], server_cfg.client_ip[2], server_cfg.client_ip[3],
        server_cfg.server_ip[0], server_cfg.server_ip[1], server_cfg.server_ip[2], server_cfg.server_ip[3],
        server_cfg.netmask[0], server_cfg.netmask[1], server_cfg.netmask[2], server_cfg.netmask[3],
        server_cfg.mtu,
    );

    let endpoint_addr = tunnel_socket.remote_addr();
    let (tun_device, _routing_guard, _dns_guard) = setup_client_tun_routing_dns(
        &server_cfg,
        endpoint_addr.ip(),
        routing_settings,
        dns_enabled,
        dns_servers,
    )?;

    client::run_tunnel_client_relay(tunnel_socket, tun_device, ciphers)
}

fn emit_log(tx: &Sender<SessionEvent>, msg: impl Into<String>) {
    let _ = tx.send(SessionEvent::Log(msg.into()));
}

fn emit_state(tx: &Sender<SessionEvent>, state: SessionState) {
    let _ = tx.send(SessionEvent::StateChanged(state));
}

fn format_ipv4_octets(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

fn run_p2p_host_inner(
    tx: &Sender<SessionEvent>,
    answer_rx: &Receiver<String>,
    nat_mode: HostNatMode,
    cancel: Arc<AtomicBool>,
) -> io::Result<()> {
    routing::reset_shutdown_flag();
    routing::install_shutdown_handler();
    if let Err(e) = firewall::cleanup_stale_rules() {
        emit_log(tx, format!("[WARN] Stale rule cleanup warning: {e}"));
    }

    emit_state(tx, SessionState::Discovering);
    emit_log(tx, "Binding UDP socket and probing LAN / STUN endpoints...");

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    transport::configure_udp_socket_buffers(&socket);
    let local_port = socket.local_addr()?.port();

    let _firewall_guard = match firewall::allow_udp_port(local_port) {
        Ok(g) => {
            emit_log(tx, format!("Firewall rule added for UDP port {local_port}"));
            Some(g)
        }
        Err(e) => {
            emit_log(
                tx,
                format!("[WARN] Failed to add firewall rule for UDP {local_port}: {e}"),
            );
            None
        }
    };

    let lan_ip = invite::detect_local_ipv4().ok();
    let lan_str = lan_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let discovery = stun::discover_public_endpoint(
        &socket,
        stun::DEFAULT_STUN_SERVERS,
        Duration::from_millis(1200),
    );
    let stun_str = discovery.mapped_addr.map(|a| a.to_string());
    let nat_str = if discovery.mapped_addr.is_some() {
        discovery.nat_type.to_string()
    } else {
        "LAN-only (STUN unreachable)".to_string()
    };

    emit_log(
        tx,
        format!(
            "Bound 0.0.0.0:{local_port} | LAN IP: {lan_str} | STUN: {} | NAT: {nat_str}",
            stun_str.as_deref().unwrap_or("none")
        ),
    );

    let candidates = collect_p2p_candidates(lan_ip, discovery.mapped_addr, local_port);
    emit_log(
        tx,
        format!(
            "Local advertised candidates: {}",
            p2p::format_candidates(&candidates)
        ),
    );
    let psk = crypto::generate_random();
    let offer = p2p::encode_offer(&p2p::P2pOffer { psk, candidates });

    emit_state(tx, SessionState::WaitingForAnswer);
    let _ = tx.send(SessionEvent::HostOfferReady {
        offer,
        lan_ip: lan_str,
        stun_endpoint: stun_str,
        nat_type: nat_str,
    });
    emit_log(tx, "Offer ready. Share it with peer and wait for tvpn2a:... reply.");

    let mut last_keepalive = Instant::now();
    let answer = loop {
        if routing::shutdown_requested() || cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }
        match answer_rx.recv_timeout(Duration::from_millis(250)) {
            Ok(raw_token) => {
                let trimmed = raw_token.trim();
                match p2p::decode_answer(trimmed) {
                    Ok(ans) if p2p::verify_session_tag(&psk, &ans.session_tag) => break ans,
                    Ok(_) => {
                        emit_log(
                            tx,
                            "Reply code belongs to a different session (tag mismatch). Paste matching tvpn2a:... code.",
                        );
                    }
                    Err(e) => {
                        emit_log(tx, format!("Invalid reply code: {e}"));
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if discovery.mapped_addr.is_some()
                    && last_keepalive.elapsed() >= Duration::from_secs(5)
                {
                    stun::send_stun_keepalive(&socket, stun::DEFAULT_STUN_SERVERS[0]);
                    last_keepalive = Instant::now();
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "host session cancelled",
                ));
            }
        }
    };

    emit_state(tx, SessionState::Punching);
    emit_log(
        tx,
        format!(
            "Punching remote candidates: {} (timeout {}s)...",
            p2p::format_candidates(&answer.candidates),
            p2p::HOST_PUNCH_TIMEOUT.as_secs()
        ),
    );
    let tunnel_socket = p2p::establish_direct_p2p(
        socket,
        &psk,
        true,
        &answer.candidates,
        p2p::HOST_PUNCH_TIMEOUT,
    )?;
    let peer_addr = tunnel_socket.remote_addr().to_string();
    emit_log(tx, format!("Direct P2P socket verified with {peer_addr}"));

    let _keepalive_guard =
        p2p::KeepaliveGuard::start_for_tunnel(&tunnel_socket, p2p::compute_session_tag(&psk))?;

    emit_state(tx, SessionState::Handshaking);
    emit_log(tx, "Running Handshake v2 authentication...");
    let (address_plan, tunnel_config) = default_host_topology();
    let auth_server =
        server::wait_for_client_and_authenticate_tunnel(tunnel_socket, psk, tunnel_config)?;

    if nat_mode == HostNatMode::UserspaceNat {
        emit_log(
            tx,
            "Host backend: Userspace NAT (zero Wintun / zero WinNAT — ICMP + UDP + TCP active).",
        );
        let nat_config = nat::NatConfig {
            gateway_ip: Ipv4Addr::from(tunnel_config.server_ip),
            client_ip: Ipv4Addr::from(tunnel_config.client_ip),
            mtu: tunnel_config.mtu,
            allow_private_lan: false,
        };
        emit_state(tx, SessionState::Connected);
        let _ = tx.send(SessionEvent::Connected {
            peer_addr,
            tunnel_ip: format_ipv4_octets(tunnel_config.server_ip),
            mode: "Direct P2P (Userspace NAT)".to_string(),
        });
        let stats_tx = tx.clone();
        let stats_cb: Box<dyn FnMut(nat::NatStatsSnapshot) + Send> = Box::new(move |snap| {
            let _ = stats_tx.send(SessionEvent::NatStats(snap));
        });
        nat::driver::run_userspace_host_session(
            &auth_server.tunnel,
            &auth_server.ciphers.client_to_server,
            &auth_server.ciphers.server_to_client,
            nat_config,
            Some(cancel),
            Some(stats_cb),
            |msg| emit_log(tx, msg),
        )?;
        return Ok(());
    }

    let enable_nat = nat_mode == HostNatMode::KernelNat;
    if !enable_nat {
        emit_log(
            tx,
            "NAT disabled: starting host in direct tunnel-only mode (10.13.13.x).",
        );
    }
    let (tun_device, _routing_guard) =
        setup_host_tun_and_nat(&address_plan, tunnel_config, enable_nat)?;

    emit_state(tx, SessionState::Connected);
    let _ = tx.send(SessionEvent::Connected {
        peer_addr,
        tunnel_ip: format_ipv4_octets(tunnel_config.server_ip),
        mode: if enable_nat {
            "Direct P2P (Kernel NAT)".to_string()
        } else {
            "Direct P2P (Tunnel Only)".to_string()
        },
    });
    emit_log(
        tx,
        format!(
            "Tunnel active at {} (MTU {})",
            format_ipv4_octets(tunnel_config.server_ip),
            tunnel_config.mtu
        ),
    );

    auth_server.start_relay(tun_device)
}

/// Spawn a serverless P2P host session in a background thread.
/// All RAII guards (firewall, NAT, Wintun, keepalive) are dropped before
/// emitting `SessionEvent::Stopped`.
pub fn spawn_p2p_host(
    nat_mode: HostNatMode,
    cancel: Arc<AtomicBool>,
    event_tx: Sender<SessionEvent>,
    answer_rx: Receiver<String>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let res = run_p2p_host_inner(&event_tx, &answer_rx, nat_mode, cancel);
        emit_state(&event_tx, SessionState::Idle);
        match res {
            Ok(()) => {
                let _ = event_tx.send(SessionEvent::Stopped(None));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted && routing::shutdown_requested() => {
                let _ = event_tx.send(SessionEvent::Stopped(None));
            }
            Err(e) => {
                let _ = event_tx.send(SessionEvent::Stopped(Some(e.to_string())));
            }
        }
    })
}

fn run_p2p_join_inner(
    tx: &Sender<SessionEvent>,
    raw_token: &str,
    full_tunnel: bool,
) -> io::Result<()> {
    routing::reset_shutdown_flag();
    routing::install_shutdown_handler();
    if let Err(e) = firewall::cleanup_stale_rules() {
        emit_log(tx, format!("[WARN] Stale rule cleanup warning: {e}"));
    }

    let trimmed = raw_token.trim();
    let trimmed = trimmed.strip_prefix("tiny-vpn join ").unwrap_or(trimmed).trim();

    let (routing_mode, dns_enabled, dns_servers) = if full_tunnel {
        (
            config::RoutingMode::Full,
            true,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ],
        )
    } else {
        (config::RoutingMode::Disabled, false, Vec::new())
    };
    let routing_settings = config::ClientRoutingSettings {
        mode: routing_mode,
        routes: Vec::new(),
    };

    if trimmed.starts_with(p2p::OFFER_PREFIX) {
        let offer = p2p::decode_offer(trimmed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        emit_state(tx, SessionState::Discovering);
        emit_log(tx, "Binding P2P UDP socket and probing LAN / STUN...");

        let socket = UdpSocket::bind("0.0.0.0:0")?;
        transport::configure_udp_socket_buffers(&socket);
        let local_port = socket.local_addr()?.port();

        let _firewall_guard = match firewall::allow_udp_port(local_port) {
            Ok(g) => {
                emit_log(tx, format!("Firewall rule added for UDP port {local_port}"));
                Some(g)
            }
            Err(e) => {
                emit_log(
                    tx,
                    format!("[WARN] Failed to add firewall rule for UDP {local_port}: {e}"),
                );
                None
            }
        };

        let lan_ip = invite::detect_local_ipv4().ok();
        let lan_str = lan_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let discovery = stun::discover_public_endpoint(
            &socket,
            stun::DEFAULT_STUN_SERVERS,
            Duration::from_millis(1200),
        );
        let stun_str = discovery.mapped_addr.map(|a| a.to_string());
        let nat_str = if discovery.mapped_addr.is_some() {
            discovery.nat_type.to_string()
        } else {
            "LAN-only (STUN unreachable)".to_string()
        };

        let candidates = collect_p2p_candidates(lan_ip, discovery.mapped_addr, local_port);
        emit_log(
            tx,
            format!(
                "Local advertised candidates: {} (LAN: {lan_str}, STUN: {})",
                p2p::format_candidates(&candidates),
                stun_str.as_deref().unwrap_or("none")
            ),
        );
        let session_tag = p2p::compute_session_tag(&offer.psk);
        let answer = p2p::encode_answer(&p2p::P2pAnswer {
            session_tag,
            candidates,
        });

        let _ = tx.send(SessionEvent::ClientAnswerReady {
            answer,
            lan_ip: lan_str,
            stun_endpoint: stun_str,
            nat_type: nat_str,
        });
        emit_state(tx, SessionState::Punching);
        emit_log(
            tx,
            format!(
                "Reply code generated. Punching remote candidates: {} (waiting up to {}s for host)...",
                p2p::format_candidates(&offer.candidates),
                p2p::CLIENT_PUNCH_TIMEOUT.as_secs()
            ),
        );

        let tunnel_socket = p2p::establish_direct_p2p(
            socket,
            &offer.psk,
            false,
            &offer.candidates,
            p2p::CLIENT_PUNCH_TIMEOUT,
        )?;
        let peer_addr = tunnel_socket.remote_addr().to_string();
        emit_log(tx, format!("Direct P2P socket verified with {peer_addr}"));

        let _keepalive_guard =
            p2p::KeepaliveGuard::start_for_tunnel(&tunnel_socket, session_tag)?;

        emit_state(tx, SessionState::Handshaking);
        emit_log(tx, "Running Handshake v2 authentication...");
        let (ciphers, server_cfg) = client::perform_handshake_tunnel(&tunnel_socket, &offer.psk)?;
        let (tun_device, _routing_guard, _dns_guard) = setup_client_tun_routing_dns_with_log(
            &server_cfg,
            tunnel_socket.remote_addr().ip(),
            &routing_settings,
            dns_enabled,
            dns_servers,
            |msg| emit_log(tx, msg),
        )?;

        emit_state(tx, SessionState::Connected);
        let _ = tx.send(SessionEvent::Connected {
            peer_addr,
            tunnel_ip: format_ipv4_octets(server_cfg.client_ip),
            mode: "Direct P2P".to_string(),
        });
        emit_log(
            tx,
            format!(
                "Tunnel active at {} (MTU {})",
                format_ipv4_octets(server_cfg.client_ip),
                server_cfg.mtu
            ),
        );

        return client::run_tunnel_client_relay(tunnel_socket, tun_device, ciphers);
    }

    let invite = invite::InviteCode::decode(trimmed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    match invite.endpoint {
        invite::InviteEndpoint::Direct { host_ip, port } => {
            let server_addr = format!("{host_ip}:{port}");
            emit_state(tx, SessionState::Handshaking);
            emit_log(tx, format!("Connecting directly to {server_addr}..."));

            let auth_client = client::authenticate(&server_addr, &invite.psk)?;
            let server_cfg = *auth_client.tunnel_config();
            let endpoint_ip = auth_client.server_ip()?;
            let (tun_device, _routing_guard, _dns_guard) = setup_client_tun_routing_dns_with_log(
                &server_cfg,
                endpoint_ip,
                &routing_settings,
                dns_enabled,
                dns_servers,
                |msg| emit_log(tx, msg),
            )?;

            emit_state(tx, SessionState::Connected);
            let _ = tx.send(SessionEvent::Connected {
                peer_addr: server_addr,
                tunnel_ip: format_ipv4_octets(server_cfg.client_ip),
                mode: "Direct LAN/UDP".to_string(),
            });

            auth_client.start_relay(tun_device)
        }
        invite::InviteEndpoint::Relay {
            relay_ip,
            relay_port,
            room_id,
        } => {
            let relay_addr =
                std::net::SocketAddr::V4(SocketAddrV4::new(relay_ip, relay_port));
            emit_state(tx, SessionState::Punching);
            emit_log(tx, format!("Connecting via relay {relay_addr}..."));

            let socket = UdpSocket::bind("0.0.0.0:0")?;
            transport::configure_udp_socket_buffers(&socket);
            let options = rendezvous::RendezvousOptions {
                register_timeout: Some(Duration::from_secs(15)),
                punch_timeout: Duration::from_secs(3),
                force_relay: false,
            };
            let tunnel_socket = rendezvous::establish_via_relay(
                socket,
                relay_addr,
                room_id,
                rendezvous::PeerRole::Client,
                options,
            )?;
            let mode_str = match tunnel_socket.mode() {
                rendezvous::LinkMode::Direct => "Direct P2P".to_string(),
                rendezvous::LinkMode::Relayed { .. } => "Encrypted Relay".to_string(),
            };

            emit_state(tx, SessionState::Handshaking);
            let (ciphers, server_cfg) =
                client::perform_handshake_tunnel(&tunnel_socket, &invite.psk)?;
            let peer_addr = tunnel_socket.remote_addr().to_string();
            let (tun_device, _routing_guard, _dns_guard) = setup_client_tun_routing_dns_with_log(
                &server_cfg,
                tunnel_socket.remote_addr().ip(),
                &routing_settings,
                dns_enabled,
                dns_servers,
                |msg| emit_log(tx, msg),
            )?;

            emit_state(tx, SessionState::Connected);
            let _ = tx.send(SessionEvent::Connected {
                peer_addr,
                tunnel_ip: format_ipv4_octets(server_cfg.client_ip),
                mode: mode_str,
            });

            client::run_tunnel_client_relay(tunnel_socket, tun_device, ciphers)
        }
    }
}

/// Spawn a VPN join session (`tvpn2o:` or `tvpn1:`) in a background thread.
/// All RAII guards are dropped before emitting `SessionEvent::Stopped`.
pub fn spawn_p2p_join(
    token: String,
    full_tunnel: bool,
    event_tx: Sender<SessionEvent>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let res = run_p2p_join_inner(&event_tx, &token, full_tunnel);
        emit_state(&event_tx, SessionState::Idle);
        match res {
            Ok(()) => {
                let _ = event_tx.send(SessionEvent::Stopped(None));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted && routing::shutdown_requested() => {
                let _ = event_tx.send(SessionEvent::Stopped(None));
            }
            Err(e) => {
                let _ = event_tx.send(SessionEvent::Stopped(Some(e.to_string())));
            }
        }
    })
}
