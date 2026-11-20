use std::env;
use std::net::{IpAddr, Ipv4Addr};
use std::process;

use tinyvpn::{client, config, crypto, dns, firewall, invite, protocol, rendezvous, routing, server, tun};

fn main() {
    let args: Vec<String> = env::args().collect();
    let program = args.first().map(String::as_str).unwrap_or("tiny-vpn");

    let mode = match args.get(1) {
        Some(mode) => mode.as_str(),
        None => {
            print_usage(program);
            process::exit(1);
        }
    };

    let result = match mode {
        "server" => server::run(&require_address(program, &args, mode)),
        "client" => client::run(&require_address(program, &args, mode)),
        "tun" => {
            if args.len() != 2 {
                eprintln!("Usage: {program} tun");
                process::exit(1);
            }
            tun::run()
        }
        "vpn-server" => server::run_vpn(&require_address(program, &args, mode)),
        "vpn-client" => client::run_vpn(&require_address(program, &args, mode)),
        "udp-server" => run_udp_server(program, &args, mode),
        "udp-client" => run_udp_client(program, &args, mode),
        "host" => run_host(program, &args),
        "join" => run_join(program, &args),
        "relay" => run_relay(program, &args),
        other => {
            eprintln!(
                "Unknown mode '{other}'. Expected 'host', 'join', 'relay', 'udp-server', 'udp-client', 'server', 'client', 'tun', 'vpn-server', or 'vpn-client'."
            );
            print_usage(program);
            process::exit(1);
        }
    };

    if let Err(e) = result {
        eprintln!("Error: {e}");
        process::exit(1);
    }
}

// ----------------------------------------------------------------------------
// Host subcommand (Task 2D / 3B.4)
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostArgs {
    pub port: u16,
    pub nat_enabled: bool,
    pub advertised_ip: Option<Ipv4Addr>,
    pub relay: Option<String>,
    pub force_relay: bool,
}

pub fn parse_host_args(args: &[String]) -> Result<HostArgs, String> {
    let mut port: u16 = 9001;
    let mut nat_enabled: bool = true;
    let mut advertised_ip: Option<Ipv4Addr> = None;
    let mut relay: Option<String> = None;
    let mut force_relay: bool = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --port".to_string());
                }
                let p = args[i].parse::<u16>().map_err(|e| format!("Invalid --port: {e}"))?;
                if p == 0 {
                    return Err("Port cannot be 0".to_string());
                }
                port = p;
            }
            "--no-nat" => {
                nat_enabled = false;
            }
            "--ip" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --ip".to_string());
                }
                let ip = args[i].parse::<Ipv4Addr>().map_err(|e| format!("Invalid --ip: {e}"))?;
                advertised_ip = Some(ip);
            }
            "--relay" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --relay".to_string());
                }
                relay = Some(args[i].clone());
            }
            "--force-relay" => {
                force_relay = true;
            }
            other => {
                return Err(format!("Unknown option '{other}' for host"));
            }
        }
        i += 1;
    }

    if force_relay && relay.is_none() {
        return Err("--force-relay requires --relay <HOST[:PORT]>".to_string());
    }

    Ok(HostArgs {
        port,
        nat_enabled,
        advertised_ip,
        relay,
        force_relay,
    })
}

fn resolve_relay_addr(spec: &str) -> std::io::Result<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let full_spec = if spec.contains(':') {
        spec.to_string()
    } else {
        format!("{}:{}", spec, rendezvous::DEFAULT_RELAY_PORT)
    };

    let addrs = full_spec.to_socket_addrs().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("failed to resolve relay address '{spec}': {e}"),
        )
    })?;

    for addr in addrs {
        if let std::net::SocketAddr::V4(v4) = addr {
            return Ok(std::net::SocketAddr::V4(v4));
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        format!("no IPv4 address found for relay '{spec}'"),
    ))
}

fn run_host(program: &str, args: &[String]) -> std::io::Result<()> {
    let host_args = match parse_host_args(&args[2..]) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Usage: {program} host [--port <PORT>] [--no-nat] [--ip <ADVERTISED_IP>] [--relay <HOST[:PORT]>] [--force-relay]");
            process::exit(1);
        }
    };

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

    if let Some(relay_spec) = &host_args.relay {
        let relay_addr = resolve_relay_addr(relay_spec)?;
        let (relay_ip, relay_port) = match relay_addr {
            std::net::SocketAddr::V4(v4) => (*v4.ip(), v4.port()),
            _ => unreachable!(),
        };

        let psk = crypto::generate_random();
        let room_id = rendezvous::generate_room_id();

        let invite_code = invite::InviteCode::relay(relay_ip, relay_port, room_id, psk);
        let token = invite_code.encode();

        println!("============================================================");
        println!("tiny-vpn host (relay-assisted) connecting via {relay_addr}");
        println!("Share this command with the client (works across different networks):\n");
        println!("  tiny-vpn join {token}\n");
        println!("Waiting for client to join room... (Press Ctrl+C to stop)");
        println!("============================================================");

        routing::install_shutdown_handler();
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let options = rendezvous::RendezvousOptions {
            register_timeout: None,
            punch_timeout: std::time::Duration::from_secs(3),
            force_relay: host_args.force_relay,
        };
        let tunnel_socket = rendezvous::establish_via_relay(
            socket,
            relay_addr,
            room_id,
            rendezvous::PeerRole::Host,
            options,
        )?;

        match tunnel_socket.mode() {
            rendezvous::LinkMode::Direct => {
                println!("[tiny-vpn] Link established: DIRECT P2P (UDP hole-punched to {})", tunnel_socket.remote_addr());
            }
            rendezvous::LinkMode::Relayed { .. } => {
                println!("[tiny-vpn] Link established: ENCRYPTED RELAY FALLBACK via {relay_addr}");
            }
        }

        let auth_server = server::wait_for_client_and_authenticate_tunnel(
            tunnel_socket,
            psk,
            tunnel_config,
        )?;

        let tun_device = tun::create_device(
            tun::SERVER_TUN_NAME,
            address_plan.server_address,
            tun::VPN_TUN_NETMASK,
            tunnel_config.mtu,
        )?;
        let (a, b, c, d) = address_plan.server_address;
        println!("Server TUN '{}' is up at {a}.{b}.{c}.{d}/24 with MTU {}", tun::SERVER_TUN_NAME, tunnel_config.mtu);

        let mut _routing_guard = None;
        if host_args.nat_enabled {
            let routing_config = routing::RoutingConfig {
                vpn_subnet: routing::cidr_from_address_and_netmask(
                    address_plan.server_address,
                    tun::VPN_TUN_NETMASK,
                ),
                tun_interface: tun::SERVER_TUN_NAME.to_string(),
                outbound_interface: None,
                address_plan: address_plan.clone(),
            };
            _routing_guard = Some(routing::apply(&routing_config)?);
        } else {
            println!("Server: routing/NAT is disabled (tunnel-only mode; no Internet access via this server)");
        }

        return auth_server.start_relay(tun_device);
    }

    let psk = crypto::generate_random();

    let host_ip = match host_args.advertised_ip {
        Some(ip) => ip,
        None => match invite::detect_local_ipv4() {
            Ok(ip) => ip,
            Err(e) => {
                eprintln!("[WARN] Failed to auto-detect local LAN IPv4: {e}. Falling back to 127.0.0.1");
                Ipv4Addr::new(127, 0, 0, 1)
            }
        },
    };

    let invite_code = invite::InviteCode::direct(host_ip, host_args.port, psk);
    let token = invite_code.encode();

    println!("============================================================");
    println!("tiny-vpn host ready on 0.0.0.0:{}", host_args.port);
    println!("Share this command with the client (no config file needed):\n");
    println!("  tiny-vpn join {token}\n");
    println!("Press Ctrl+C to stop and restore firewall/routing settings.");
    println!("============================================================");

    let _firewall_guard = match firewall::allow_udp_port(host_args.port) {
        Ok(g) => Some(g),
        Err(e) => {
            eprintln!("[WARN] Failed to configure firewall for UDP port {}: {e}", host_args.port);
            eprintln!("[WARN] You may need to manually allow inbound UDP port {} in your firewall.", host_args.port);
            None
        }
    };

    let bind_addr = format!("0.0.0.0:{}", host_args.port);
    let auth_server = server::wait_for_client_and_authenticate(&bind_addr, psk, tunnel_config)?;

    let tun_device = tun::create_device(
        tun::SERVER_TUN_NAME,
        address_plan.server_address,
        tun::VPN_TUN_NETMASK,
        tunnel_config.mtu,
    )?;
    let (a, b, c, d) = address_plan.server_address;
    println!("Server TUN '{}' is up at {a}.{b}.{c}.{d}/24 with MTU {}", tun::SERVER_TUN_NAME, tunnel_config.mtu);

    let mut _routing_guard = None;
    if host_args.nat_enabled {
        let routing_config = routing::RoutingConfig {
            vpn_subnet: routing::cidr_from_address_and_netmask(
                address_plan.server_address,
                tun::VPN_TUN_NETMASK,
            ),
            tun_interface: tun::SERVER_TUN_NAME.to_string(),
            outbound_interface: None,
            address_plan: address_plan.clone(),
        };
        _routing_guard = Some(routing::apply(&routing_config)?);
    } else {
        println!("Server: routing/NAT is disabled (tunnel-only mode; no Internet access via this server)");
    }

    auth_server.start_relay(tun_device)
}

// ----------------------------------------------------------------------------
// Join subcommand (Task 2D)
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinArgs {
    pub invite_token: String,
    pub routing_mode: config::RoutingMode,
    pub routes: Vec<String>,
    pub dns_enabled: bool,
    pub dns_servers: Vec<IpAddr>,
    pub force_relay: bool,
}

pub fn parse_join_args(args: &[String]) -> Result<JoinArgs, String> {
    let mut invite_token: Option<String> = None;
    let mut routing_mode: Option<config::RoutingMode> = None;
    let mut routes = Vec::new();
    let mut no_dns = false;
    let mut explicit_dns = Vec::new();
    let mut force_relay = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --mode".to_string());
                }
                let mode = match args[i].to_lowercase().as_str() {
                    "full" => config::RoutingMode::Full,
                    "split" => config::RoutingMode::Split,
                    "disabled" => config::RoutingMode::Disabled,
                    other => return Err(format!("Invalid --mode '{other}'. Expected 'full', 'split', or 'disabled'")),
                };
                routing_mode = Some(mode);
            }
            "--route" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --route".to_string());
                }
                routes.push(args[i].clone());
            }
            "--no-dns" => {
                no_dns = true;
            }
            "--dns" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --dns".to_string());
                }
                let ip = args[i].parse::<IpAddr>().map_err(|e| format!("Invalid --dns '{e}'"))?;
                explicit_dns.push(ip);
            }
            "--force-relay" => {
                force_relay = true;
            }
            other => {
                if other.starts_with('-') {
                    return Err(format!("Unknown option '{other}' for join"));
                }
                if invite_token.is_none() {
                    invite_token = Some(other.to_string());
                } else {
                    return Err(format!("Unexpected argument '{other}' for join"));
                }
            }
        }
        i += 1;
    }

    let token = invite_token.ok_or_else(|| "Missing invite token for join command".to_string())?;
    let mode = routing_mode.unwrap_or(config::RoutingMode::Full);

    let (dns_enabled, dns_servers) = if no_dns {
        (false, Vec::new())
    } else if !explicit_dns.is_empty() {
        (true, explicit_dns)
    } else {
        match mode {
            config::RoutingMode::Full => (
                true,
                vec![
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                ],
            ),
            config::RoutingMode::Split | config::RoutingMode::Disabled => (false, Vec::new()),
        }
    };

    Ok(JoinArgs {
        invite_token: token,
        routing_mode: mode,
        routes,
        dns_enabled,
        dns_servers,
        force_relay,
    })
}

fn run_join(program: &str, args: &[String]) -> std::io::Result<()> {
    let join_args = match parse_join_args(&args[2..]) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Usage: {program} join <INVITE_TOKEN> [--force-relay] [--mode full|split] [--route <CIDR>]... [--no-dns] [--dns <IP>]...");
            process::exit(1);
        }
    };

    let invite = invite::InviteCode::decode(&join_args.invite_token)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let mut routing_settings = config::ClientRoutingSettings {
        mode: join_args.routing_mode,
        routes: join_args.routes,
    };

    if join_args.dns_enabled && routing_settings.mode == config::RoutingMode::Split {
        for ip in &join_args.dns_servers {
            let cidr = format!("{}/32", ip);
            if !routing_settings.routes.contains(&cidr) {
                routing_settings.routes.push(cidr);
            }
        }
    }

    match invite.endpoint {
        invite::InviteEndpoint::Direct { host_ip, port } => {
            let server_addr = format!("{host_ip}:{port}");
            println!("Connecting to {server_addr} via invite token...");

            let auth_client = client::authenticate(&server_addr, &invite.psk)?;
            let server_cfg = *auth_client.tunnel_config();
            println!(
                "Client: received server-assigned tunnel config: client IP {}.{}.{}.{}, server IP {}.{}.{}.{}, netmask {}.{}.{}.{}, MTU {}",
                server_cfg.client_ip[0], server_cfg.client_ip[1], server_cfg.client_ip[2], server_cfg.client_ip[3],
                server_cfg.server_ip[0], server_cfg.server_ip[1], server_cfg.server_ip[2], server_cfg.server_ip[3],
                server_cfg.netmask[0], server_cfg.netmask[1], server_cfg.netmask[2], server_cfg.netmask[3],
                server_cfg.mtu,
            );

            let client_ip_tuple = (server_cfg.client_ip[0], server_cfg.client_ip[1], server_cfg.client_ip[2], server_cfg.client_ip[3]);
            let netmask_tuple = (server_cfg.netmask[0], server_cfg.netmask[1], server_cfg.netmask[2], server_cfg.netmask[3]);

            let tun_device = tun::create_device(
                tun::CLIENT_TUN_NAME,
                client_ip_tuple,
                netmask_tuple,
                server_cfg.mtu,
            )?;
            println!(
                "Client TUN '{}' is up at {}.{}.{}.{}/24 with MTU {}",
                tun::CLIENT_TUN_NAME,
                client_ip_tuple.0, client_ip_tuple.1, client_ip_tuple.2, client_ip_tuple.3,
                server_cfg.mtu
            );

            let server_ip = auth_client.server_ip()?;
            let _routing_guard = client::configure_client_routing(&routing_settings, server_ip)?;

            let dns_config = dns::DnsConfig {
                enabled: join_args.dns_enabled,
                servers: join_args.dns_servers,
            };
            let _dns_guard = dns::apply(&dns_config, tun::CLIENT_TUN_NAME)?;

            auth_client.start_relay(tun_device)
        }
        invite::InviteEndpoint::Relay {
            relay_ip,
            relay_port,
            room_id,
        } => {
            let relay_addr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(relay_ip, relay_port));
            println!("Connecting via relay {relay_addr}...");

            routing::install_shutdown_handler();
            let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
            let options = rendezvous::RendezvousOptions {
                register_timeout: Some(std::time::Duration::from_secs(15)),
                punch_timeout: std::time::Duration::from_secs(3),
                force_relay: join_args.force_relay,
            };
            let tunnel_socket = rendezvous::establish_via_relay(
                socket,
                relay_addr,
                room_id,
                rendezvous::PeerRole::Client,
                options,
            )?;

            match tunnel_socket.mode() {
                rendezvous::LinkMode::Direct => {
                    println!("[tiny-vpn] Link established: DIRECT P2P (UDP hole-punched to {})", tunnel_socket.remote_addr());
                }
                rendezvous::LinkMode::Relayed { .. } => {
                    println!("[tiny-vpn] Link established: ENCRYPTED RELAY FALLBACK via {relay_addr}");
                }
            }

            let (ciphers, server_cfg) = client::perform_handshake_tunnel(&tunnel_socket, &invite.psk)?;
            println!(
                "Client: received server-assigned tunnel config: client IP {}.{}.{}.{}, server IP {}.{}.{}.{}, netmask {}.{}.{}.{}, MTU {}",
                server_cfg.client_ip[0], server_cfg.client_ip[1], server_cfg.client_ip[2], server_cfg.client_ip[3],
                server_cfg.server_ip[0], server_cfg.server_ip[1], server_cfg.server_ip[2], server_cfg.server_ip[3],
                server_cfg.netmask[0], server_cfg.netmask[1], server_cfg.netmask[2], server_cfg.netmask[3],
                server_cfg.mtu,
            );

            let client_ip_tuple = (server_cfg.client_ip[0], server_cfg.client_ip[1], server_cfg.client_ip[2], server_cfg.client_ip[3]);
            let netmask_tuple = (server_cfg.netmask[0], server_cfg.netmask[1], server_cfg.netmask[2], server_cfg.netmask[3]);

            let tun_device = tun::create_device(
                tun::CLIENT_TUN_NAME,
                client_ip_tuple,
                netmask_tuple,
                server_cfg.mtu,
            )?;
            println!(
                "Client TUN '{}' is up at {}.{}.{}.{}/24 with MTU {}",
                tun::CLIENT_TUN_NAME,
                client_ip_tuple.0, client_ip_tuple.1, client_ip_tuple.2, client_ip_tuple.3,
                server_cfg.mtu
            );

            let endpoint_addr = tunnel_socket.remote_addr();
            let _routing_guard = client::configure_client_routing(&routing_settings, endpoint_addr.ip())?;

            let dns_config = dns::DnsConfig {
                enabled: join_args.dns_enabled,
                servers: join_args.dns_servers,
            };
            let _dns_guard = dns::apply(&dns_config, tun::CLIENT_TUN_NAME)?;

            client::run_tunnel_client_relay(tunnel_socket, tun_device, ciphers)
        }
    }
}

// ----------------------------------------------------------------------------
// Relay subcommand (Task 3A.3)
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayCliOptions {
    pub port: u16,
    pub bind_ip: IpAddr,
}

pub fn parse_relay_args(args: &[String]) -> Result<RelayCliOptions, String> {
    let mut port = rendezvous::DEFAULT_RELAY_PORT;
    let mut bind_ip = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0));

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --port".to_string());
                }
                let p = args[i].parse::<u16>().map_err(|e| format!("Invalid --port: {e}"))?;
                if p == 0 {
                    return Err("Port cannot be 0".to_string());
                }
                port = p;
            }
            "--bind" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --bind".to_string());
                }
                let ip = args[i].parse::<IpAddr>().map_err(|e| format!("Invalid --bind: {e}"))?;
                bind_ip = ip;
            }
            other => {
                return Err(format!("Unknown option '{other}' for relay"));
            }
        }
        i += 1;
    }

    Ok(RelayCliOptions { port, bind_ip })
}

fn run_relay(program: &str, args: &[String]) -> std::io::Result<()> {
    let options = match parse_relay_args(&args[2..]) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Usage: {program} relay [--port <PORT>] [--bind <IP>]");
            process::exit(1);
        }
    };

    let bind_addr = format!("{}:{}", options.bind_ip, options.port);
    println!("============================================================");
    println!("tiny-vpn blind relay server running on {bind_addr}");
    println!("Zero-knowledge forwarding: no crypto keys, no root required.");
    println!("Press Ctrl+C to stop.");
    println!("============================================================");

    rendezvous::run_relay_server(&bind_addr)
}

// ----------------------------------------------------------------------------
// Existing UDP server and client runners
// ----------------------------------------------------------------------------

fn run_udp_server(program: &str, args: &[String], mode: &str) -> std::io::Result<()> {
    let address = require_udp_address(program, args, mode);
    let config_path = optional_config_path(args, "config/server.toml");
    
    let psk = server::load_psk(&config_path)?;
    let routing_settings = config::load_routing_settings(&config_path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

    let tunnel_settings = config::load_tunnel_settings(&config_path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let address_plan = tun::TunnelAddressPlan::from_topology(&tunnel_settings.topology);
    let (ca, cb, cc, cd) = address_plan.client_address;
    let (sa, sb, sc, sd) = address_plan.server_address;
    let (ma, mb, mc, md) = tun::VPN_TUN_NETMASK;
    let tunnel_config = protocol::TunnelConfig {
        client_ip: [ca, cb, cc, cd],
        server_ip: [sa, sb, sc, sd],
        netmask: [ma, mb, mc, md],
        mtu: protocol::DEFAULT_TUN_MTU,
    };

    let auth_server = server::wait_for_client_and_authenticate(&address, psk, tunnel_config)?;
    
    let tun_device = tun::create_device(
        tun::SERVER_TUN_NAME,
        address_plan.server_address,
        tun::VPN_TUN_NETMASK,
        tunnel_config.mtu,
    )?;
    let (a, b, c, d) = address_plan.server_address;
    println!("Server TUN '{}' is up at {a}.{b}.{c}.{d}/24 with MTU {}", tun::SERVER_TUN_NAME, tunnel_config.mtu);

    let mut _routing_guard = None;
    if routing_settings.nat_enabled {
        let routing_config = routing::RoutingConfig {
            vpn_subnet: routing::cidr_from_address_and_netmask(
                address_plan.server_address,
                tun::VPN_TUN_NETMASK,
            ),
            tun_interface: tun::SERVER_TUN_NAME.to_string(),
            outbound_interface: routing_settings.outbound_interface.clone(),
            address_plan: address_plan.clone(),
        };
        _routing_guard = Some(routing::apply(&routing_config)?);
    } else {
        println!("Server: routing/NAT is disabled (tunnel-only mode; no Internet access via this server)");
    }

    auth_server.start_relay(tun_device)
}

fn run_udp_client(program: &str, args: &[String], mode: &str) -> std::io::Result<()> {
    let address = require_udp_address(program, args, mode);
    let config_path = optional_config_path(args, "config/client.toml");
    
    let psk = client::load_psk(&config_path)?;
    let mut routing_settings = config::load_client_routing_settings(&config_path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let dns_settings = config::load_dns_settings(&config_path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

    // Application-level enforcement: If VPN DNS is enabled and we are in Split mode,
    // the DNS servers MUST be actively routed through the VPN to be queryable securely.
    if dns_settings.enabled && routing_settings.mode == config::RoutingMode::Split {
        for ip in &dns_settings.servers {
            let cidr = format!("{}/32", ip);
            if !routing_settings.routes.contains(&cidr) {
                routing_settings.routes.push(cidr);
            }
        }
    }

    // Keep parsing [tunnel] topology for backwards compatibility with existing config files
    let _tunnel_settings = config::load_tunnel_settings(&config_path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

    // Authenticate FIRST so server can assign tunnel configuration (IPs, netmask, MTU)
    let auth_client = client::authenticate(&address, &psk)?;
    let server_cfg = *auth_client.tunnel_config();
    println!(
        "Client: received server-assigned tunnel config: client IP {}.{}.{}.{}, server IP {}.{}.{}.{}, netmask {}.{}.{}.{}, MTU {}",
        server_cfg.client_ip[0], server_cfg.client_ip[1], server_cfg.client_ip[2], server_cfg.client_ip[3],
        server_cfg.server_ip[0], server_cfg.server_ip[1], server_cfg.server_ip[2], server_cfg.server_ip[3],
        server_cfg.netmask[0], server_cfg.netmask[1], server_cfg.netmask[2], server_cfg.netmask[3],
        server_cfg.mtu,
    );

    let client_ip_tuple = (server_cfg.client_ip[0], server_cfg.client_ip[1], server_cfg.client_ip[2], server_cfg.client_ip[3]);
    let netmask_tuple = (server_cfg.netmask[0], server_cfg.netmask[1], server_cfg.netmask[2], server_cfg.netmask[3]);

    let tun_device = tun::create_device(
        tun::CLIENT_TUN_NAME,
        client_ip_tuple,
        netmask_tuple,
        server_cfg.mtu,
    )?;
    println!(
        "Client TUN '{}' is up at {}.{}.{}.{}/24 with MTU {}",
        tun::CLIENT_TUN_NAME,
        client_ip_tuple.0, client_ip_tuple.1, client_ip_tuple.2, client_ip_tuple.3,
        server_cfg.mtu
    );

    let server_ip = auth_client.server_ip()?;
    let _routing_guard = client::configure_client_routing(&routing_settings, server_ip)?;

    let dns_config = dns::DnsConfig {
        enabled: dns_settings.enabled,
        servers: dns_settings.servers,
    };
    
    let _dns_guard = dns::apply(&dns_config, tun::CLIENT_TUN_NAME)?;
    
    auth_client.start_relay(tun_device)
}

/// Extract the `<address>` argument for `server`/`client` mode, or print
/// usage and exit if it's missing/extra.
fn require_address(program: &str, args: &[String], mode: &str) -> String {
    match args.get(2) {
        Some(address) if args.len() == 3 => address.clone(),
        _ => {
            eprintln!("Usage: {program} {mode} <address>");
            process::exit(1);
        }
    }
}

/// Like `require_address`, but also allows one optional trailing
/// `<config-path>` argument (used by `udp-server`/`udp-client` to load the
/// pre-shared encryption key from a non-default config file).
fn require_udp_address(program: &str, args: &[String], mode: &str) -> String {
    match args.get(2) {
        Some(address) if args.len() == 3 || args.len() == 4 => address.clone(),
        _ => {
            eprintln!("Usage: {program} {mode} <address> [config-path]");
            process::exit(1);
        }
    }
}

/// Extract the optional `<config-path>` argument (position 3), falling
/// back to `default` if it wasn't given.
fn optional_config_path(args: &[String], default: &str) -> String {
    args.get(3).cloned().unwrap_or_else(|| default.to_string())
}

fn print_usage(program: &str) {
    eprintln!("Usage:");
    eprintln!("  {program} host [--port <PORT>] [--no-nat] [--ip <ADVERTISED_IP>] [--relay <HOST[:PORT]>] [--force-relay]  (Zero-config VPN server with invite token)");
    eprintln!("  {program} join <INVITE_TOKEN> [--force-relay] [--mode full|split] [--no-dns]       (Zero-config VPN client)");
    eprintln!("  {program} relay [--port <PORT>] [--bind <IP>]                     (Zero-knowledge blind relay & rendezvous server)");
    eprintln!("  {program} udp-server <address> [config-path]                      (Handshake-authenticated, encrypted TUN <-> UDP server)");
    eprintln!("  {program} udp-client <address> [config-path]                      (Handshake-authenticated, encrypted TUN <-> UDP client)");
    eprintln!("  {program} server <address>                                        (v0.1: raw TCP byte tunnel server)");
    eprintln!("  {program} client <address>                                        (v0.1: raw TCP byte tunnel client)");
    eprintln!("  {program} tun                                                     (v0.2: standalone TUN packet dump)");
    eprintln!("  {program} vpn-server <address>                                    (v0.3: TUN <-> TCP server)");
    eprintln!("  {program} vpn-client <address>                                    (v0.3: TUN <-> TCP client)");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_host_args_defaults() {
        let args: Vec<String> = vec![];
        let host_args = parse_host_args(&args).unwrap();
        assert_eq!(host_args.port, 9001);
        assert!(host_args.nat_enabled);
        assert_eq!(host_args.advertised_ip, None);
    }

    #[test]
    fn test_parse_host_args_custom() {
        let args: Vec<String> = vec![
            "--port".to_string(),
            "12345".to_string(),
            "--no-nat".to_string(),
            "--ip".to_string(),
            "192.168.1.50".to_string(),
        ];
        let host_args = parse_host_args(&args).unwrap();
        assert_eq!(host_args.port, 12345);
        assert!(!host_args.nat_enabled);
        assert_eq!(
            host_args.advertised_ip,
            Some(Ipv4Addr::new(192, 168, 1, 50))
        );
    }

    #[test]
    fn test_parse_host_args_errors() {
        assert!(parse_host_args(&["--port".to_string()]).is_err());
        assert!(parse_host_args(&["--port".to_string(), "0".to_string()]).is_err());
        assert!(parse_host_args(&["--port".to_string(), "invalid".to_string()]).is_err());
        assert!(parse_host_args(&["--ip".to_string()]).is_err());
        assert!(parse_host_args(&["--ip".to_string(), "999.999.999.999".to_string()]).is_err());
        assert!(parse_host_args(&["--unknown".to_string()]).is_err());
    }

    #[test]
    fn test_parse_join_args_defaults() {
        let args: Vec<String> = vec!["tvpn1:dummy_token".to_string()];
        let join_args = parse_join_args(&args).unwrap();
        assert_eq!(join_args.invite_token, "tvpn1:dummy_token");
        assert_eq!(join_args.routing_mode, config::RoutingMode::Full);
        assert!(join_args.routes.is_empty());
        assert!(join_args.dns_enabled);
        assert_eq!(
            join_args.dns_servers,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ]
        );
    }

    #[test]
    fn test_parse_join_args_custom_split_mode() {
        let args: Vec<String> = vec![
            "tvpn1:dummy_token".to_string(),
            "--mode".to_string(),
            "split".to_string(),
            "--route".to_string(),
            "10.0.0.0/8".to_string(),
            "--route".to_string(),
            "172.16.0.0/12".to_string(),
            "--dns".to_string(),
            "9.9.9.9".to_string(),
        ];
        let join_args = parse_join_args(&args).unwrap();
        assert_eq!(join_args.invite_token, "tvpn1:dummy_token");
        assert_eq!(join_args.routing_mode, config::RoutingMode::Split);
        assert_eq!(
            join_args.routes,
            vec!["10.0.0.0/8".to_string(), "172.16.0.0/12".to_string()]
        );
        assert!(join_args.dns_enabled);
        assert_eq!(
            join_args.dns_servers,
            vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
        );
    }

    #[test]
    fn test_parse_join_args_no_dns() {
        let args: Vec<String> = vec![
            "tvpn1:dummy_token".to_string(),
            "--no-dns".to_string(),
        ];
        let join_args = parse_join_args(&args).unwrap();
        assert!(!join_args.dns_enabled);
        assert!(join_args.dns_servers.is_empty());
    }

    #[test]
    fn test_parse_join_args_errors() {
        assert!(parse_join_args(&[]).is_err()); // missing token
        assert!(parse_join_args(&["tvpn1:tok".to_string(), "--mode".to_string()]).is_err()); // missing mode val
        assert!(parse_join_args(&["tvpn1:tok".to_string(), "--mode".to_string(), "invalid".to_string()]).is_err());
        assert!(parse_join_args(&["tvpn1:tok".to_string(), "--route".to_string()]).is_err()); // missing route val
        assert!(parse_join_args(&["tvpn1:tok".to_string(), "--dns".to_string(), "not_an_ip".to_string()]).is_err());
        assert!(parse_join_args(&["tvpn1:tok".to_string(), "--unknown".to_string()]).is_err());
        assert!(parse_join_args(&["tvpn1:tok1".to_string(), "tvpn1:tok2".to_string()]).is_err()); // duplicate non-flag token
    }

    #[test]
    fn test_parse_relay_args_defaults() {
        let args: Vec<String> = vec![];
        let options = parse_relay_args(&args).unwrap();
        assert_eq!(options.port, rendezvous::DEFAULT_RELAY_PORT);
        assert_eq!(options.bind_ip, IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)));
    }

    #[test]
    fn test_parse_relay_args_custom() {
        let args: Vec<String> = vec![
            "--port".to_string(),
            "9999".to_string(),
            "--bind".to_string(),
            "127.0.0.1".to_string(),
        ];
        let options = parse_relay_args(&args).unwrap();
        assert_eq!(options.port, 9999);
        assert_eq!(options.bind_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    }

    #[test]
    fn test_parse_relay_args_errors() {
        assert!(parse_relay_args(&["--port".to_string()]).is_err());
        assert!(parse_relay_args(&["--port".to_string(), "0".to_string()]).is_err());
        assert!(parse_relay_args(&["--port".to_string(), "abc".to_string()]).is_err());
        assert!(parse_relay_args(&["--bind".to_string()]).is_err());
        assert!(parse_relay_args(&["--bind".to_string(), "invalid_ip".to_string()]).is_err());
        assert!(parse_relay_args(&["--unknown".to_string()]).is_err());
    }

    #[test]
    fn test_parse_host_args_with_relay() {
        let args = vec![
            "--relay".to_string(),
            "1.2.3.4:9000".to_string(),
            "--force-relay".to_string(),
        ];
        let host_args = parse_host_args(&args).unwrap();
        assert_eq!(host_args.relay, Some("1.2.3.4:9000".to_string()));
        assert!(host_args.force_relay);

        // --force-relay without --relay should fail
        let args_err = vec!["--force-relay".to_string()];
        assert!(parse_host_args(&args_err).is_err());
    }

    #[test]
    fn test_parse_join_args_force_relay() {
        let args = vec![
            "tvpn1:dummy_token".to_string(),
            "--force-relay".to_string(),
        ];
        let join_args = parse_join_args(&args).unwrap();
        assert!(join_args.force_relay);
    }
}
