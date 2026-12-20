//! Rendezvous Protocol, Blind Relay Server, Hole-Punching Engine, and TunnelSocket (Task 3A.2).
//!
//! Provides NAT hole-punching coordination and fallback encrypted packet relaying
//! across symmetric/restricted NATs without decrypting or inspecting VPN traffic.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

pub const DEFAULT_RELAY_PORT: u16 = 9000;

pub const MSG_REGISTER: u8 = 0x10;
pub const MSG_PEER_INFO: u8 = 0x11;
pub const MSG_PUNCH_PROBE: u8 = 0x12;
pub const MSG_PUNCH_ACK: u8 = 0x13;
pub const MSG_RELAY_DATA: u8 = 0x14;
pub const MSG_REGISTER_ACK: u8 = 0x15;

pub const RELAY_HEADER_SIZE: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    Host = 1,
    Client = 2,
}

impl PeerRole {
    pub fn opposite(self) -> Self {
        match self {
            PeerRole::Host => PeerRole::Client,
            PeerRole::Client => PeerRole::Host,
        }
    }

    pub fn to_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(PeerRole::Host),
            2 => Some(PeerRole::Client),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RendezvousMessage {
    Register {
        room_id: [u8; 8],
        role: PeerRole,
    },
    PeerInfo {
        room_id: [u8; 8],
        peer_ip: Ipv4Addr,
        peer_port: u16,
    },
    PunchProbe {
        room_id: [u8; 8],
        role: PeerRole,
    },
    PunchAck {
        room_id: [u8; 8],
        role: PeerRole,
    },
    RelayData {
        room_id: [u8; 8],
        payload: Vec<u8>,
    },
    RegisterAck {
        room_id: [u8; 8],
    },
}

impl RendezvousMessage {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            RendezvousMessage::Register { room_id, role } => {
                let mut out = Vec::with_capacity(10);
                out.push(MSG_REGISTER);
                out.extend_from_slice(room_id);
                out.push(role.to_byte());
                out
            }
            RendezvousMessage::PeerInfo {
                room_id,
                peer_ip,
                peer_port,
            } => {
                let mut out = Vec::with_capacity(15);
                out.push(MSG_PEER_INFO);
                out.extend_from_slice(room_id);
                out.extend_from_slice(&peer_ip.octets());
                out.extend_from_slice(&peer_port.to_be_bytes());
                out
            }
            RendezvousMessage::PunchProbe { room_id, role } => {
                let mut out = Vec::with_capacity(10);
                out.push(MSG_PUNCH_PROBE);
                out.extend_from_slice(room_id);
                out.push(role.to_byte());
                out
            }
            RendezvousMessage::PunchAck { room_id, role } => {
                let mut out = Vec::with_capacity(10);
                out.push(MSG_PUNCH_ACK);
                out.extend_from_slice(room_id);
                out.push(role.to_byte());
                out
            }
            RendezvousMessage::RelayData { room_id, payload } => {
                let mut out = Vec::with_capacity(RELAY_HEADER_SIZE + payload.len());
                out.push(MSG_RELAY_DATA);
                out.extend_from_slice(room_id);
                out.extend_from_slice(payload);
                out
            }
            RendezvousMessage::RegisterAck { room_id } => {
                let mut out = Vec::with_capacity(9);
                out.push(MSG_REGISTER_ACK);
                out.extend_from_slice(room_id);
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("Empty datagram".to_string());
        }

        match bytes[0] {
            MSG_REGISTER => {
                if bytes.len() != 10 {
                    return Err(format!("Invalid Register length: {}", bytes.len()));
                }
                let mut room_id = [0u8; 8];
                room_id.copy_from_slice(&bytes[1..9]);
                let role = PeerRole::from_byte(bytes[9])
                    .ok_or_else(|| format!("Invalid role byte: {}", bytes[9]))?;
                Ok(RendezvousMessage::Register { room_id, role })
            }
            MSG_PEER_INFO => {
                if bytes.len() != 15 {
                    return Err(format!("Invalid PeerInfo length: {}", bytes.len()));
                }
                let mut room_id = [0u8; 8];
                room_id.copy_from_slice(&bytes[1..9]);
                let peer_ip = Ipv4Addr::new(bytes[9], bytes[10], bytes[11], bytes[12]);
                let peer_port = u16::from_be_bytes([bytes[13], bytes[14]]);
                Ok(RendezvousMessage::PeerInfo {
                    room_id,
                    peer_ip,
                    peer_port,
                })
            }
            MSG_PUNCH_PROBE => {
                if bytes.len() != 10 {
                    return Err(format!("Invalid PunchProbe length: {}", bytes.len()));
                }
                let mut room_id = [0u8; 8];
                room_id.copy_from_slice(&bytes[1..9]);
                let role = PeerRole::from_byte(bytes[9])
                    .ok_or_else(|| format!("Invalid role byte: {}", bytes[9]))?;
                Ok(RendezvousMessage::PunchProbe { room_id, role })
            }
            MSG_PUNCH_ACK => {
                if bytes.len() != 10 {
                    return Err(format!("Invalid PunchAck length: {}", bytes.len()));
                }
                let mut room_id = [0u8; 8];
                room_id.copy_from_slice(&bytes[1..9]);
                let role = PeerRole::from_byte(bytes[9])
                    .ok_or_else(|| format!("Invalid role byte: {}", bytes[9]))?;
                Ok(RendezvousMessage::PunchAck { room_id, role })
            }
            MSG_RELAY_DATA => {
                if bytes.len() <= RELAY_HEADER_SIZE {
                    return Err(format!("Truncated RelayData length: {}", bytes.len()));
                }
                let mut room_id = [0u8; 8];
                room_id.copy_from_slice(&bytes[1..9]);
                let payload = bytes[9..].to_vec();
                Ok(RendezvousMessage::RelayData { room_id, payload })
            }
            MSG_REGISTER_ACK => {
                if bytes.len() != 9 {
                    return Err(format!("Invalid RegisterAck length: {}", bytes.len()));
                }
                let mut room_id = [0u8; 8];
                room_id.copy_from_slice(&bytes[1..9]);
                Ok(RendezvousMessage::RegisterAck { room_id })
            }
            other => Err(format!("Unknown rendezvous message type: {other:#04x}")),
        }
    }
}

pub fn generate_room_id() -> [u8; 8] {
    loop {
        let rand = crate::crypto::generate_random();
        let mut room = [0u8; 8];
        room.copy_from_slice(&rand[0..8]);
        if room != [0u8; 8] {
            return room;
        }
    }
}

// ----------------------------------------------------------------------------
// Pure Relay Server State Machine
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayAction {
    Send { to: SocketAddr, data: Vec<u8> },
}

struct RoomEntry {
    host: Option<SocketAddr>,
    client: Option<SocketAddr>,
    last_active: Instant,
}

pub struct RelayState {
    rooms: HashMap<[u8; 8], RoomEntry>,
}

impl Default for RelayState {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayState {
    pub fn new() -> Self {
        RelayState {
            rooms: HashMap::new(),
        }
    }

    pub fn handle_datagram(
        &mut self,
        sender: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Vec<RelayAction> {
        let mut actions = Vec::new();

        let msg = match RendezvousMessage::decode(datagram) {
            Ok(m) => m,
            Err(_) => return actions,
        };

        match msg {
            RendezvousMessage::Register { room_id, role } => {
                if room_id == [0u8; 8] {
                    return actions;
                }

                let room = self.rooms.entry(room_id).or_insert_with(|| RoomEntry {
                    host: None,
                    client: None,
                    last_active: now,
                });
                room.last_active = now;

                match role {
                    PeerRole::Host => room.host = Some(sender),
                    PeerRole::Client => room.client = Some(sender),
                }

                // Send RegisterAck to sender
                actions.push(RelayAction::Send {
                    to: sender,
                    data: RendezvousMessage::RegisterAck { room_id }.encode(),
                });

                // If both host and client are registered, exchange PeerInfo
                if let (Some(h_addr), Some(c_addr)) = (room.host, room.client) {
                    if let (Some(h_v4), Some(c_v4)) = (extract_ipv4(h_addr), extract_ipv4(c_addr)) {
                        actions.push(RelayAction::Send {
                            to: h_addr,
                            data: RendezvousMessage::PeerInfo {
                                room_id,
                                peer_ip: h_v4.0,
                                peer_port: c_v4.1, // Send client's port & ip to host
                            }.encode_with_target(c_v4.0, c_v4.1),
                        });
                        actions.push(RelayAction::Send {
                            to: c_addr,
                            data: RendezvousMessage::PeerInfo {
                                room_id,
                                peer_ip: c_v4.0,
                                peer_port: h_v4.1, // Send host's port & ip to client
                            }.encode_with_target(h_v4.0, h_v4.1),
                        });
                    }
                }
            }
            RendezvousMessage::RelayData { room_id, .. } => {
                if let Some(room) = self.rooms.get_mut(&room_id) {
                    if Some(sender) == room.host {
                        room.last_active = now;
                        if let Some(client_addr) = room.client {
                            actions.push(RelayAction::Send {
                                to: client_addr,
                                data: datagram.to_vec(),
                            });
                        }
                    } else if Some(sender) == room.client {
                        room.last_active = now;
                        if let Some(host_addr) = room.host {
                            actions.push(RelayAction::Send {
                                to: host_addr,
                                data: datagram.to_vec(),
                            });
                        }
                    }
                }
            }
            _ => {
                // Ignore all other messages at the relay server (probes/acks are between peers directly)
            }
        }

        actions
    }

    pub fn evict_expired(&mut self, now: Instant, ttl: Duration) -> usize {
        let initial_len = self.rooms.len();
        self.rooms
            .retain(|_, entry| now.saturating_duration_since(entry.last_active) <= ttl);
        initial_len - self.rooms.len()
    }

    /// Zero-allocation fast path for forwarding `MSG_RELAY_DATA` packets.
    /// Validates header, updates room activity if sender matches host or client,
    /// and returns the opposite peer's `SocketAddr`.
    pub fn lookup_relay_target(
        &mut self,
        sender: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Option<SocketAddr> {
        if datagram.len() <= RELAY_HEADER_SIZE || datagram[0] != MSG_RELAY_DATA {
            return None;
        }
        let mut room_id = [0u8; 8];
        room_id.copy_from_slice(&datagram[1..9]);
        let room = self.rooms.get_mut(&room_id)?;
        if Some(sender) == room.host {
            room.last_active = now;
            room.client
        } else if Some(sender) == room.client {
            room.last_active = now;
            room.host
        } else {
            None
        }
    }
}

impl RendezvousMessage {
    fn encode_with_target(&self, ip: Ipv4Addr, port: u16) -> Vec<u8> {
        match self {
            RendezvousMessage::PeerInfo { room_id, .. } => {
                let mut out = Vec::with_capacity(15);
                out.push(MSG_PEER_INFO);
                out.extend_from_slice(room_id);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
                out
            }
            _ => self.encode(),
        }
    }
}

fn extract_ipv4(addr: SocketAddr) -> Option<(Ipv4Addr, u16)> {
    match addr {
        SocketAddr::V4(v4) => Some((*v4.ip(), v4.port())),
        SocketAddr::V6(v6) => v6.ip().to_ipv4().map(|ip| (ip, v6.port())),
    }
}

pub fn run_relay_server(bind_addr: &str) -> io::Result<()> {
    crate::routing::install_shutdown_handler();

    let socket = UdpSocket::bind(bind_addr)?;
    crate::transport::configure_udp_socket_buffers(&socket);
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    println!("Relay server bound to {}", socket.local_addr()?);

    let mut state = RelayState::new();
    let mut last_evict = Instant::now();

    #[cfg(target_os = "linux")]
    {
        let mut receiver = crate::udp_batch::UdpBatchReceiver::new();
        let mut sender = crate::udp_batch::UdpBatchSender::new();
        let dummy_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

        while !crate::routing::shutdown_requested() {
            match receiver.recv_batch(&socket) {
                Ok(count) => {
                    let now = Instant::now();
                    let mut targets: [(usize, SocketAddr); crate::udp_batch::BATCH_SIZE] =
                        [(0, dummy_addr); crate::udp_batch::BATCH_SIZE];
                    let mut forward_count = 0usize;

                    for idx in 0..count {
                        let (pkt, src_opt) = receiver.packet_mut(idx);
                        let Some(src) = src_opt else { continue };
                        if pkt.len() > RELAY_HEADER_SIZE && pkt[0] == MSG_RELAY_DATA {
                            if let Some(target) = state.lookup_relay_target(src, pkt, now) {
                                targets[forward_count] = (idx, target);
                                forward_count += 1;
                            }
                        } else {
                            let actions = state.handle_datagram(src, pkt, now);
                            for action in actions {
                                match action {
                                    RelayAction::Send { to, data } => {
                                        if let Err(e) = socket.send_to(&data, to) {
                                            eprintln!("Relay forwarding error to {to}: {e}");
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if forward_count > 0 {
                        let mut entries: [(&[u8], SocketAddr); crate::udp_batch::BATCH_SIZE] =
                            [(&[][..], dummy_addr); crate::udp_batch::BATCH_SIZE];
                        for i in 0..forward_count {
                            let (idx, target) = targets[i];
                            entries[i] = (receiver.packet_bytes(idx), target);
                        }
                        if let Err(e) = sender.flush(&socket, &entries[..forward_count]) {
                            eprintln!("Relay batch forwarding error: {e}");
                        }
                    }
                }
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(e) => eprintln!("Relay server socket error: {e}"),
            }

            if last_evict.elapsed() >= Duration::from_secs(10) {
                let evicted = state.evict_expired(Instant::now(), Duration::from_secs(120));
                if evicted > 0 {
                    println!("Relay: evicted {evicted} expired room(s)");
                }
                last_evict = Instant::now();
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut buf = [0u8; 2048];
        let mut now = Instant::now();
        let mut pkt_counter: u32 = 0;

        while !crate::routing::shutdown_requested() {
            match socket.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if (pkt_counter & 63) == 0 {
                        now = Instant::now();
                    }
                    pkt_counter = pkt_counter.wrapping_add(1);
                    if n > RELAY_HEADER_SIZE && buf[0] == MSG_RELAY_DATA {
                        if let Some(target) = state.lookup_relay_target(src, &buf[..n], now) {
                            if let Err(e) = socket.send_to(&buf[..n], target) {
                                eprintln!("Relay forwarding error to {target}: {e}");
                            }
                        }
                    } else {
                        let actions = state.handle_datagram(src, &buf[..n], now);
                        for action in actions {
                            match action {
                                RelayAction::Send { to, data } => {
                                    if let Err(e) = socket.send_to(&data, to) {
                                        eprintln!("Relay forwarding error to {to}: {e}");
                                    }
                                }
                            }
                        }
                    }
                }
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::ConnectionReset =>
                {
                    now = Instant::now();
                }
                Err(e) => eprintln!("Relay server socket error: {e}"),
            }

            if last_evict.elapsed() >= Duration::from_secs(10) {
                now = Instant::now();
                let evicted = state.evict_expired(now, Duration::from_secs(120));
                if evicted > 0 {
                    println!("Relay: evicted {evicted} expired room(s)");
                }
                last_evict = now;
            }
        }
    }

    println!("Relay server shut down cleanly.");
    Ok(())
}

// ----------------------------------------------------------------------------
// TunnelSocket abstraction
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMode {
    Direct,
    Relayed {
        relay_addr: SocketAddr,
        room_id: [u8; 8],
    },
}

pub struct TunnelSocket {
    socket: UdpSocket,
    mode: LinkMode,
    remote_addr: SocketAddr,
}

impl TunnelSocket {
    pub fn new_direct(socket: UdpSocket, peer_addr: SocketAddr) -> Self {
        TunnelSocket {
            socket,
            mode: LinkMode::Direct,
            remote_addr: peer_addr,
        }
    }

    pub fn new_relayed(socket: UdpSocket, relay_addr: SocketAddr, room_id: [u8; 8]) -> Self {
        TunnelSocket {
            socket,
            mode: LinkMode::Relayed {
                relay_addr,
                room_id,
            },
            remote_addr: relay_addr,
        }
    }

    pub fn mode(&self) -> LinkMode {
        self.mode
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(TunnelSocket {
            socket: self.socket.try_clone()?,
            mode: self.mode,
            remote_addr: self.remote_addr,
        })
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(dur)
    }

    pub(crate) fn as_udp_socket(&self) -> &UdpSocket {
        &self.socket
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn unwrap_batch_packet<'a>(
        &self,
        buf: &'a mut [u8],
        src: Option<SocketAddr>,
    ) -> Option<&'a mut [u8]> {
        match self.mode {
            LinkMode::Direct => {
                if !buf.is_empty() && (0x10..=0x18).contains(&buf[0]) {
                    None
                } else {
                    Some(buf)
                }
            }
            LinkMode::Relayed {
                relay_addr,
                room_id,
            } => {
                if src != Some(relay_addr)
                    || buf.len() <= RELAY_HEADER_SIZE
                    || buf[0] != MSG_RELAY_DATA
                    || buf[1..9] != room_id
                {
                    None
                } else {
                    Some(&mut buf[RELAY_HEADER_SIZE..])
                }
            }
        }
    }

    pub fn send_vpn_packet(&self, vpn_payload: &[u8]) -> io::Result<usize> {
        match self.mode {
            LinkMode::Direct => self.socket.send_to(vpn_payload, self.remote_addr),
            LinkMode::Relayed {
                relay_addr,
                room_id,
            } => {
                let mut buf = Vec::with_capacity(RELAY_HEADER_SIZE + vpn_payload.len());
                buf.push(MSG_RELAY_DATA);
                buf.extend_from_slice(&room_id);
                buf.extend_from_slice(vpn_payload);
                self.socket.send_to(&buf, relay_addr)?;
                Ok(vpn_payload.len())
            }
        }
    }

    /// Zero-allocation send helper. Expects `buf` to reserve the first
    /// `RELAY_HEADER_SIZE` (9) bytes as headroom, with `vpn_payload_len` bytes
    /// already written at `buf[RELAY_HEADER_SIZE..RELAY_HEADER_SIZE + vpn_payload_len]`.
    pub fn send_prepared_packet(&self, buf: &mut [u8], vpn_payload_len: usize) -> io::Result<usize> {
        let total_len = RELAY_HEADER_SIZE + vpn_payload_len;
        assert!(
            buf.len() >= total_len,
            "send_prepared_packet buffer too small: have {}, need {}",
            buf.len(),
            total_len
        );
        match self.mode {
            LinkMode::Direct => self
                .socket
                .send_to(&buf[RELAY_HEADER_SIZE..total_len], self.remote_addr),
            LinkMode::Relayed {
                relay_addr,
                room_id,
            } => {
                buf[0] = MSG_RELAY_DATA;
                buf[1..RELAY_HEADER_SIZE].copy_from_slice(&room_id);
                self.socket.send_to(&buf[..total_len], relay_addr)?;
                Ok(vpn_payload_len)
            }
        }
    }

    /// Zero-copy receive helper that reads directly into `buf` and returns a
    /// mutable slice pointing past any relay header.
    pub fn recv_vpn_packet_in_place<'a>(
        &self,
        buf: &'a mut [u8],
    ) -> io::Result<(&'a mut [u8], SocketAddr)> {
        match self.mode {
            LinkMode::Direct => {
                let (n, src) = match self.socket.recv_from(buf) {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "ignored connection reset",
                        ));
                    }
                    Err(e) => return Err(e),
                };
                if n > 0 && (0x10..=0x18).contains(&buf[0]) {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "ignored control packet",
                    ));
                }
                Ok((&mut buf[..n], src))
            }
            LinkMode::Relayed {
                relay_addr,
                room_id,
            } => {
                let (n, src) = match self.socket.recv_from(buf) {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "ignored connection reset",
                        ));
                    }
                    Err(e) => return Err(e),
                };
                if src != relay_addr
                    || n <= RELAY_HEADER_SIZE
                    || buf[0] != MSG_RELAY_DATA
                    || buf[1..9] != room_id
                {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "ignored non-relay or mismatched datagram",
                    ));
                }
                Ok((&mut buf[RELAY_HEADER_SIZE..n], relay_addr))
            }
        }
    }

    pub fn recv_vpn_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self.mode {
            LinkMode::Direct => {
                let (n, src) = match self.socket.recv_from(buf) {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "ignored connection reset",
                        ));
                    }
                    Err(e) => return Err(e),
                };
                // Filter out any lingering rendezvous, punch, or keepalive control packets
                if n > 0 && (0x10..=0x18).contains(&buf[0]) {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "ignored control packet",
                    ));
                }
                Ok((n, src))
            }
            LinkMode::Relayed {
                relay_addr,
                room_id,
            } => {
                let mut tmp = [0u8; 2048];
                let (n, src) = match self.socket.recv_from(&mut tmp) {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "ignored connection reset",
                        ));
                    }
                    Err(e) => return Err(e),
                };
                if src != relay_addr
                    || n <= RELAY_HEADER_SIZE
                    || tmp[0] != MSG_RELAY_DATA
                    || tmp[1..9] != room_id
                {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "ignored non-relay or mismatched datagram",
                    ));
                }
                let payload_len = n - RELAY_HEADER_SIZE;
                if buf.len() < payload_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "buffer too small for relay payload",
                    ));
                }
                buf[..payload_len].copy_from_slice(&tmp[RELAY_HEADER_SIZE..n]);
                Ok((payload_len, relay_addr))
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Rendezvous & Hole-Punching Establishment
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct RendezvousOptions {
    pub register_timeout: Option<Duration>,
    pub punch_timeout: Duration,
    pub force_relay: bool,
}

impl Default for RendezvousOptions {
    fn default() -> Self {
        RendezvousOptions {
            register_timeout: Some(Duration::from_secs(15)),
            punch_timeout: Duration::from_millis(2500),
            force_relay: false,
        }
    }
}

pub fn establish_via_relay(
    socket: UdpSocket,
    relay_addr: SocketAddr,
    room_id: [u8; 8],
    role: PeerRole,
    options: RendezvousOptions,
) -> io::Result<TunnelSocket> {
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;

    // Phase 1 — Register & Wait for PeerInfo
    let start = Instant::now();
    let mut last_register = Instant::now() - Duration::from_secs(1);
    let mut peer_addr: Option<SocketAddr> = None;
    let mut registered_acked = false;
    let mut buf = [0u8; 512];

    while peer_addr.is_none() {
        if crate::routing::shutdown_requested() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }

        if let Some(timeout) = options.register_timeout {
            if start.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for peer via relay",
                ));
            }
        }

        if last_register.elapsed() >= Duration::from_millis(500) {
            let reg_msg = RendezvousMessage::Register { room_id, role }.encode();
            let _ = socket.send_to(&reg_msg, relay_addr);
            last_register = Instant::now();
        }

        match socket.recv_from(&mut buf) {
            Ok((n, src)) if src == relay_addr => {
                if let Ok(msg) = RendezvousMessage::decode(&buf[..n]) {
                    match msg {
                        RendezvousMessage::RegisterAck { room_id: r } if r == room_id => {
                            if !registered_acked {
                                registered_acked = true;
                                println!("{role:?}: registered with relay at {relay_addr}");
                            }
                        }
                        RendezvousMessage::PeerInfo {
                            room_id: r,
                            peer_ip,
                            peer_port,
                        } if r == room_id => {
                            let addr = SocketAddr::V4(SocketAddrV4::new(peer_ip, peer_port));
                            println!("{role:?}: received peer endpoint from relay: {addr}");
                            peer_addr = Some(addr);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let peer_addr = peer_addr.unwrap();

    // Phase 2 — Direct Hole Punching
    if options.force_relay {
        println!("{role:?}: force_relay option set, operating in Relayed mode via {relay_addr}");
        return Ok(TunnelSocket::new_relayed(socket, relay_addr, room_id));
    }

    let mut received_probe = false;
    let mut received_ack = false;
    let mut confirmed_peer = peer_addr;
    let punch_start = Instant::now();
    let mut last_probe = Instant::now() - Duration::from_secs(1);

    while punch_start.elapsed() < options.punch_timeout {
        if crate::routing::shutdown_requested() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }

        if last_probe.elapsed() >= Duration::from_millis(150) {
            let probe_msg = RendezvousMessage::PunchProbe { room_id, role }.encode();
            let _ = socket.send_to(&probe_msg, confirmed_peer);
            last_probe = Instant::now();
        }

        match socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Ok(msg) = RendezvousMessage::decode(&buf[..n]) {
                    match msg {
                        RendezvousMessage::PunchProbe {
                            room_id: r,
                            role: r_role,
                        } if r == room_id && r_role == role.opposite() => {
                            received_probe = true;
                            confirmed_peer = src;
                            let ack_msg = RendezvousMessage::PunchAck { room_id, role }.encode();
                            let _ = socket.send_to(&ack_msg, src);
                        }
                        RendezvousMessage::PunchAck {
                            room_id: r,
                            role: r_role,
                        } if r == room_id && r_role == role.opposite() => {
                            received_ack = true;
                            confirmed_peer = src;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }

        if received_probe && received_ack {
            let ack_msg = RendezvousMessage::PunchAck { room_id, role }.encode();
            for _ in 0..3 {
                let _ = socket.send_to(&ack_msg, confirmed_peer);
                std::thread::sleep(Duration::from_millis(20));
            }
            println!("{role:?}: direct P2P hole punch succeeded with {confirmed_peer}");
            return Ok(TunnelSocket::new_direct(socket, confirmed_peer));
        }
    }

    println!(
        "{role:?}: hole punch timed out after {:?}, falling back to Relayed mode via {relay_addr}",
        options.punch_timeout
    );
    Ok(TunnelSocket::new_relayed(socket, relay_addr, room_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn test_message_codecs_round_trip() {
        let room_id = [1, 2, 3, 4, 5, 6, 7, 8];

        // Register
        let msg = RendezvousMessage::Register {
            room_id,
            role: PeerRole::Host,
        };
        let encoded = msg.encode();
        assert_eq!(encoded.len(), 10);
        assert_eq!(RendezvousMessage::decode(&encoded).unwrap(), msg);

        // PeerInfo
        let msg = RendezvousMessage::PeerInfo {
            room_id,
            peer_ip: Ipv4Addr::new(192, 168, 1, 55),
            peer_port: 8080,
        };
        let encoded = msg.encode();
        assert_eq!(encoded.len(), 15);
        assert_eq!(RendezvousMessage::decode(&encoded).unwrap(), msg);

        // PunchProbe
        let msg = RendezvousMessage::PunchProbe {
            room_id,
            role: PeerRole::Client,
        };
        let encoded = msg.encode();
        assert_eq!(encoded.len(), 10);
        assert_eq!(RendezvousMessage::decode(&encoded).unwrap(), msg);

        // PunchAck
        let msg = RendezvousMessage::PunchAck {
            room_id,
            role: PeerRole::Host,
        };
        let encoded = msg.encode();
        assert_eq!(encoded.len(), 10);
        assert_eq!(RendezvousMessage::decode(&encoded).unwrap(), msg);

        // RelayData
        let msg = RendezvousMessage::RelayData {
            room_id,
            payload: vec![10, 20, 30, 40],
        };
        let encoded = msg.encode();
        assert_eq!(encoded.len(), 9 + 4);
        assert_eq!(RendezvousMessage::decode(&encoded).unwrap(), msg);

        // RegisterAck
        let msg = RendezvousMessage::RegisterAck { room_id };
        let encoded = msg.encode();
        assert_eq!(encoded.len(), 9);
        assert_eq!(RendezvousMessage::decode(&encoded).unwrap(), msg);
    }

    #[test]
    fn test_message_decode_errors() {
        assert!(RendezvousMessage::decode(&[]).is_err());
        assert!(RendezvousMessage::decode(&[0x10, 1, 2, 3]).is_err()); // Truncated Register
        assert!(RendezvousMessage::decode(&[0x11, 1, 2, 3, 4]).is_err()); // Truncated PeerInfo
        assert!(RendezvousMessage::decode(&[0x14, 1, 2, 3, 4, 5, 6, 7, 8]).is_err()); // Empty RelayData payload
        assert!(RendezvousMessage::decode(&[0x99, 1, 2]).is_err()); // Unknown type
    }

    #[test]
    fn test_relay_state_machine() {
        let mut state = RelayState::new();
        let now = Instant::now();
        let room_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let host_addr: SocketAddr = "192.168.1.10:9001".parse().unwrap();
        let client_addr: SocketAddr = "192.168.1.20:9002".parse().unwrap();

        // 1. Host registers -> should get RegisterAck
        let reg_host = RendezvousMessage::Register {
            room_id,
            role: PeerRole::Host,
        }
        .encode();
        let actions = state.handle_datagram(host_addr, &reg_host, now);
        assert_eq!(actions.len(), 1);
        assert_eq!(
            actions[0],
            RelayAction::Send {
                to: host_addr,
                data: RendezvousMessage::RegisterAck { room_id }.encode()
            }
        );

        // 2. Client registers -> should get RegisterAck AND both peers get PeerInfo
        let reg_client = RendezvousMessage::Register {
            room_id,
            role: PeerRole::Client,
        }
        .encode();
        let actions = state.handle_datagram(client_addr, &reg_client, now);
        assert_eq!(actions.len(), 3);
        assert_eq!(
            actions[0],
            RelayAction::Send {
                to: client_addr,
                data: RendezvousMessage::RegisterAck { room_id }.encode()
            }
        );
        // host gets client info
        assert_eq!(
            actions[1],
            RelayAction::Send {
                to: host_addr,
                data: RendezvousMessage::PeerInfo {
                    room_id,
                    peer_ip: Ipv4Addr::new(192, 168, 1, 20),
                    peer_port: 9002,
                }
                .encode()
            }
        );
        // client gets host info
        assert_eq!(
            actions[2],
            RelayAction::Send {
                to: client_addr,
                data: RendezvousMessage::PeerInfo {
                    room_id,
                    peer_ip: Ipv4Addr::new(192, 168, 1, 10),
                    peer_port: 9001,
                }
                .encode()
            }
        );

        // 3. Relay data from host to client
        let data_msg = RendezvousMessage::RelayData {
            room_id,
            payload: vec![1, 2, 3, 4],
        }
        .encode();
        let actions = state.handle_datagram(host_addr, &data_msg, now);
        assert_eq!(actions.len(), 1);
        assert_eq!(
            actions[0],
            RelayAction::Send {
                to: client_addr,
                data: data_msg.clone()
            }
        );

        // 4. Relay data from client to host
        let actions = state.handle_datagram(client_addr, &data_msg, now);
        assert_eq!(actions.len(), 1);
        assert_eq!(
            actions[0],
            RelayAction::Send {
                to: host_addr,
                data: data_msg.clone()
            }
        );

        // 5. Unknown sender relay data dropped
        let stranger: SocketAddr = "10.0.0.1:1234".parse().unwrap();
        let actions = state.handle_datagram(stranger, &data_msg, now);
        assert!(actions.is_empty());

        // 6. Evict expired
        assert_eq!(state.evict_expired(now, Duration::from_secs(60)), 0);
        assert_eq!(
            state.evict_expired(now + Duration::from_secs(100), Duration::from_secs(60)),
            1
        );
    }

    #[test]
    fn test_establish_via_relay_direct_hole_punch() {
        // Spawn relay server
        let relay_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        relay_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = stop.clone();

        let relay_thread = thread::spawn(move || {
            let mut state = RelayState::new();
            let mut buf = [0u8; 1024];
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok((n, src)) = relay_sock.recv_from(&mut buf) {
                    let actions = state.handle_datagram(src, &buf[..n], Instant::now());
                    for action in actions {
                        match action {
                            RelayAction::Send { to, data } => {
                                let _ = relay_sock.send_to(&data, to);
                            }
                        }
                    }
                }
            }
        });

        let room_id = generate_room_id();

        let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();

        let host_options = RendezvousOptions {
            register_timeout: Some(Duration::from_secs(2)),
            punch_timeout: Duration::from_millis(1500),
            force_relay: false,
        };
        let client_options = RendezvousOptions {
            register_timeout: Some(Duration::from_secs(2)),
            punch_timeout: Duration::from_millis(1500),
            force_relay: false,
        };

        let room_id_h = room_id;
        let host_handle = thread::spawn(move || {
            establish_via_relay(
                host_sock,
                relay_addr,
                room_id_h,
                PeerRole::Host,
                host_options,
            )
        });

        let room_id_c = room_id;
        let client_handle = thread::spawn(move || {
            establish_via_relay(
                client_sock,
                relay_addr,
                room_id_c,
                PeerRole::Client,
                client_options,
            )
        });

        let host_tunnel = host_handle.join().unwrap().unwrap();
        let client_tunnel = client_handle.join().unwrap().unwrap();

        assert_eq!(host_tunnel.mode(), LinkMode::Direct);
        assert_eq!(client_tunnel.mode(), LinkMode::Direct);

        // Exchange test packet
        host_tunnel.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        client_tunnel.set_read_timeout(Some(Duration::from_secs(1))).unwrap();

        let test_payload = b"DIRECT_VPN_PACKET";
        host_tunnel.send_vpn_packet(test_payload).unwrap();

        let mut recv_buf = [0u8; 100];
        let n = loop {
            match client_tunnel.recv_vpn_packet(&mut recv_buf) {
                Ok((n, _)) => break n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => panic!("recv_vpn_packet error: {e}"),
            }
        };
        assert_eq!(&recv_buf[..n], test_payload);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = relay_thread.join();
    }

    #[test]
    fn test_establish_via_relay_forced_relay_fallback() {
        // Spawn relay server
        let relay_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        relay_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = stop.clone();

        let relay_thread = thread::spawn(move || {
            let mut state = RelayState::new();
            let mut buf = [0u8; 1024];
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok((n, src)) = relay_sock.recv_from(&mut buf) {
                    let actions = state.handle_datagram(src, &buf[..n], Instant::now());
                    for action in actions {
                        match action {
                            RelayAction::Send { to, data } => {
                                let _ = relay_sock.send_to(&data, to);
                            }
                        }
                    }
                }
            }
        });

        let room_id = generate_room_id();

        let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();

        let host_options = RendezvousOptions {
            register_timeout: Some(Duration::from_secs(2)),
            punch_timeout: Duration::from_millis(500),
            force_relay: true,
        };
        let client_options = RendezvousOptions {
            register_timeout: Some(Duration::from_secs(2)),
            punch_timeout: Duration::from_millis(500),
            force_relay: true,
        };

        let room_id_h = room_id;
        let host_handle = thread::spawn(move || {
            establish_via_relay(
                host_sock,
                relay_addr,
                room_id_h,
                PeerRole::Host,
                host_options,
            )
        });

        let room_id_c = room_id;
        let client_handle = thread::spawn(move || {
            establish_via_relay(
                client_sock,
                relay_addr,
                room_id_c,
                PeerRole::Client,
                client_options,
            )
        });

        let host_tunnel = host_handle.join().unwrap().unwrap();
        let client_tunnel = client_handle.join().unwrap().unwrap();

        assert_eq!(
            host_tunnel.mode(),
            LinkMode::Relayed {
                relay_addr,
                room_id
            }
        );
        assert_eq!(
            client_tunnel.mode(),
            LinkMode::Relayed {
                relay_addr,
                room_id
            }
        );

        // Exchange test packet end-to-end via relay
        host_tunnel.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        client_tunnel.set_read_timeout(Some(Duration::from_secs(1))).unwrap();

        let test_payload = b"RELAYED_VPN_PACKET";
        host_tunnel.send_vpn_packet(test_payload).unwrap();

        let mut recv_buf = [0u8; 100];
        let (n, src) = client_tunnel.recv_vpn_packet(&mut recv_buf).unwrap();
        assert_eq!(&recv_buf[..n], test_payload);
        assert_eq!(src, relay_addr);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = relay_thread.join();
    }

    #[test]
    fn test_relay_lookup_relay_target() {
        let mut state = RelayState::new();
        let now = Instant::now();
        let room_id = [9, 8, 7, 6, 5, 4, 3, 2];
        let host_addr: SocketAddr = "192.168.10.1:5000".parse().unwrap();
        let client_addr: SocketAddr = "192.168.10.2:6000".parse().unwrap();
        let stranger_addr: SocketAddr = "10.0.0.99:7000".parse().unwrap();

        state.handle_datagram(
            host_addr,
            &RendezvousMessage::Register {
                room_id,
                role: PeerRole::Host,
            }
            .encode(),
            now,
        );
        state.handle_datagram(
            client_addr,
            &RendezvousMessage::Register {
                room_id,
                role: PeerRole::Client,
            }
            .encode(),
            now,
        );

        let relay_pkt = RendezvousMessage::RelayData {
            room_id,
            payload: vec![1, 2, 3, 4],
        }
        .encode();

        assert_eq!(
            state.lookup_relay_target(host_addr, &relay_pkt, now),
            Some(client_addr)
        );
        assert_eq!(
            state.lookup_relay_target(client_addr, &relay_pkt, now),
            Some(host_addr)
        );
        assert_eq!(
            state.lookup_relay_target(stranger_addr, &relay_pkt, now),
            None
        );

        // Non-relay packet or truncated relay packet ignored
        let empty_relay = [MSG_RELAY_DATA, 9, 8, 7, 6, 5, 4, 3, 2];
        assert_eq!(
            state.lookup_relay_target(host_addr, &empty_relay, now),
            None
        );
        let ctrl_pkt = RendezvousMessage::RegisterAck { room_id }.encode();
        assert_eq!(state.lookup_relay_target(host_addr, &ctrl_pkt, now), None);
    }
}
