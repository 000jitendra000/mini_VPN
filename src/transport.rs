//! UDP transport (v0.4), extended with packet framing (v0.5), AEAD
//! encryption (v0.6), and handshake-derived session encryption (v0.7).
//!
//! Bridges a TUN device to a `std::net::UdpSocket`. Each raw IP packet
//! travels through three steps before it hits the wire, and the same
//! three steps in reverse on the way back in:
//!
//! ```text
//! TUN read -> Frame::data()+encode() -> Cipher::encrypt() -> wrap as EncryptedData -> UDP send
//! UDP recv -> unwrap EncryptedData -> Cipher::decrypt() -> Frame::decode() -> TUN write
//! ```
//!
//! One TUN read still becomes exactly one UDP datagram -- UDP's own
//! datagram boundary is what makes that reliable. Framing adds a small,
//! explicit, versioned header around the raw packet; encryption then
//! wraps the *entire* encoded frame (header included) in a
//! ChaCha20-Poly1305 AEAD envelope, so nothing about the frame -- not
//! even its type or declared length -- is visible on the wire. As of
//! v0.7, that envelope is itself wrapped in one more byte (see
//! `protocol::encode_encrypted_data`) so a receiver can tell encrypted
//! VPN data apart from handshake traffic on the same socket. The TUN side
//! of this module still only ever sees raw, unframed, unencrypted IP
//! packets; only the UDP side is framed, encrypted, and tagged.
//!
//! **What moved to v0.7 and what didn't:** the functions here now only
//! handle the *established-session data path* -- encrypting/decrypting
//! with a per-session `Cipher` and a shared "is there a session yet"
//! cell. The v0.7 handshake state machine itself (who's allowed to
//! establish a session, when, and how) is NOT here: the server's
//! handshake responder logic lives in `server.rs` (see
//! `server::handle_incoming_datagram`), and the client's handshake
//! sequence lives in `client.rs` (see `client::perform_handshake`), per
//! this project's file responsibilities. This module deliberately does no
//! cryptographic work of its own -- it only calls `crypto::Cipher::
//! encrypt`/`decrypt` and `protocol::Frame`/`UdpMessage` encode/decode.
//!
//! This module still knows nothing about how the virtual network
//! interface was created (`src/tun/`; only `tun::PacketReader`/
//! `PacketWriter` are named here, never a platform-specific type), and
//! nothing about what's inside the IP packet (`protocol.rs` treats the
//! payload as opaque bytes). Session encryption gives us confidentiality,
//! authenticity, and (via fresh per-session keys) safety against the v0.6
//! restart/nonce-reuse problem; it does not give us replay protection
//! against messages replayed *within* a session, multi-client support, or
//! forward secrecy beyond one session's lifetime -- see `crypto.rs` and
//! the v0.7 final report for exactly what is and isn't guaranteed.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::crypto::{self, Cipher, Direction};
use crate::protocol;
use crate::tun::{PacketReader, PacketWriter};

/// Buffer size for one UDP datagram: large enough for the largest possible
/// `EncryptedData` message -- one leading message-type byte, plus one
/// fully encoded frame, plus the encryption envelope's counter prefix and
/// auth tag (see `protocol::MAX_FRAME_SIZE`, `crypto::COUNTER_SIZE`,
/// `crypto::TAG_SIZE`). Handshake messages are much smaller than this, so
/// the same buffer covers both. A well-behaved sender never produces
/// anything bigger than this, so a datagram never needs more.
pub const UDP_RECV_BUFFER_SIZE: usize =
    1 + crypto::COUNTER_SIZE + protocol::MAX_FRAME_SIZE + crypto::TAG_SIZE;

const MSG_TYPE_OFFSET: usize = 0;
const ENVELOPE_OFFSET: usize = 1;
const FRAME_OFFSET: usize = ENVELOPE_OFFSET + crypto::COUNTER_SIZE;
const PAYLOAD_OFFSET: usize = FRAME_OFFSET + protocol::HEADER_SIZE;

pub(crate) fn verbose_packet_logging() -> bool {
    static VERBOSE: OnceLock<bool> = OnceLock::new();
    *VERBOSE.get_or_init(|| {
        matches!(
            std::env::var("TINY_VPN_VERBOSE").as_deref(),
            Ok("1") | Ok("true") | Ok("yes")
        )
    })
}

/// Best-effort UDP socket receive/send buffer tuning (`SO_RCVBUF` / `SO_SNDBUF`).
/// Tries 4 MiB, then 1 MiB, then 512 KiB; ignores OS permission/limit errors.
pub fn configure_udp_socket_buffers(socket: &UdpSocket) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            for &size in &[4 * 1024 * 1024i32, 1024 * 1024, 512 * 1024] {
                let val = size as libc::c_int;
                let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let res = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        opt,
                        (&val as *const libc::c_int).cast::<libc::c_void>(),
                        len,
                    )
                };
                if res == 0 {
                    break;
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, SIO_UDP_CONNRESET, SOCKET, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF,
        };
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn WSAIoctl(
                s: SOCKET,
                dw_io_control_code: u32,
                lpv_in_buffer: *const core::ffi::c_void,
                cb_in_buffer: u32,
                lpv_out_buffer: *mut core::ffi::c_void,
                cb_out_buffer: u32,
                lpcb_bytes_returned: *mut u32,
                lp_overlapped: *mut core::ffi::c_void,
                lp_completion_routine: *const core::ffi::c_void,
            ) -> i32;
        }
        let raw = socket.as_raw_socket() as SOCKET;
        for opt in [SO_RCVBUF, SO_SNDBUF] {
            for &size in &[4 * 1024 * 1024i32, 1024 * 1024, 512 * 1024] {
                let val: i32 = size;
                let res = unsafe {
                    setsockopt(
                        raw,
                        SOL_SOCKET as i32,
                        opt as i32,
                        (&val as *const i32).cast::<u8>(),
                        std::mem::size_of::<i32>() as i32,
                    )
                };
                if res == 0 {
                    break;
                }
            }
        }
        // Best-effort: prevent ICMP Port Unreachable from triggering WSAECONNRESET (10054) on recv/recv_from.
        let mut new_behavior: u32 = 0;
        let mut bytes_returned: u32 = 0;
        let _ = unsafe {
            WSAIoctl(
                raw,
                SIO_UDP_CONNRESET,
                (&mut new_behavior as *mut u32).cast::<core::ffi::c_void>(),
                std::mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
    {
        let _ = socket;
    }
}

/// The server's currently-established (peer address, send cipher), shared
/// between its receive loop (which learns/updates this once a handshake
/// completes) and its TUN-reading upload thread (which polls it before
/// every send). `None` means "no established session yet" -- see
/// `relay_tun_to_udp_established`.
pub type EstablishedPeer = Option<(SocketAddr, Arc<Cipher>)>;

/// Relay raw packets over an established v0.7 session, for the CLIENT:
/// TUN read -> frame -> encrypt -> wrap as `EncryptedData` ->
/// `socket.send()`. Uses a single reusable stack buffer and in-place AEAD.
pub fn relay_tun_to_udp_session(
    mut tun_reader: PacketReader,
    socket: &UdpSocket,
    role: &str,
    cipher: &Cipher,
    direction: Direction,
) -> io::Result<()> {
    let verbose = verbose_packet_logging();
    let mut pkt = [0u8; UDP_RECV_BUFFER_SIZE];
    loop {
        let n = match tun_reader.read_packet(&mut pkt[PAYLOAD_OFFSET..PAYLOAD_OFFSET + protocol::MAX_PAYLOAD_SIZE]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::Interrupted => {
                if crate::routing::shutdown_requested() {
                    return Ok(());
                }
                continue;
            }
            Err(e) => return Err(e),
        };

        if n == 0 {
            continue;
        }

        crate::mss::clamp_tcp_mss_ipv4(
            &mut pkt[PAYLOAD_OFFSET..PAYLOAD_OFFSET + n],
            crate::mss::DEFAULT_MAX_TCP_MSS,
        );

        let frame_len = match protocol::write_data_frame_header(&mut pkt[FRAME_OFFSET..PAYLOAD_OFFSET], n) {
            Ok(len) => len,
            Err(e) => {
                eprintln!("{role}: dropping oversized TUN packet ({n} bytes): {e}");
                continue;
            }
        };
        if verbose {
            println!("{role}: TUN -> FRAME: {n} byte payload, {frame_len} byte frame");
        }

        pkt[MSG_TYPE_OFFSET] = protocol::MSG_TYPE_ENCRYPTED_DATA;
        let env_len = cipher.encrypt_in_place(direction, &mut pkt[ENVELOPE_OFFSET..], frame_len);
        let total_len = ENVELOPE_OFFSET + env_len;
        if verbose {
            println!("{role}: FRAME -> ENCRYPT: {frame_len} bytes");
            println!("{role}: ENCRYPT -> UDP: {total_len} bytes");
        }
        socket.send(&pkt[..total_len])?;
    }
}

fn process_rx_vpn_datagram(
    buf: &mut [u8],
    tun_writer: &mut PacketWriter,
    role: &str,
    cipher: &Cipher,
    direction: Direction,
    verbose: bool,
) -> io::Result<()> {
    let n = buf.len();
    if n == 0 {
        return Ok(());
    }

    if verbose {
        println!("{role}: UDP -> DECRYPT: {n} bytes");
    }

    if buf[0] != protocol::MSG_TYPE_ENCRYPTED_DATA {
        match protocol::UdpMessage::decode(buf) {
            Ok(protocol::UdpMessage::Handshake(_)) => {
                println!("{role}: dropping unexpected handshake message after session establishment");
            }
            Ok(protocol::UdpMessage::EncryptedData(_)) => unreachable!(),
            Err(e) => {
                eprintln!("{role}: dropping malformed datagram ({n} bytes): {e}");
            }
        }
        return Ok(());
    }

    let plaintext_len = match cipher.decrypt_in_place(direction, &mut buf[1..n]) {
        Ok(plaintext) => plaintext.len(),
        Err(e) => {
            println!("{role}: dropped packet: {e}");
            return Ok(());
        }
    };
    if verbose {
        println!("{role}: DECRYPT -> FRAME: {plaintext_len} bytes");
    }

    let pt_start = 1 + crypto::COUNTER_SIZE;
    let payload = match protocol::decode_frame_payload_mut(&mut buf[pt_start..pt_start + plaintext_len]) {
        Ok(payload) => payload,
        Err(e) => {
            eprintln!("{role}: dropping malformed frame ({plaintext_len} bytes): {e}");
            return Ok(());
        }
    };

    crate::mss::clamp_tcp_mss_ipv4(payload, crate::mss::DEFAULT_MAX_TCP_MSS);
    if verbose {
        println!("{role}: FRAME -> TUN: {} byte payload", payload.len());
    }
    tun_writer.write_packet(payload)
}

/// Relay raw packets over an established v0.7 session, for the CLIENT:
/// `socket.recv()` -> unwrap `EncryptedData` -> decrypt -> decode frame ->
/// TUN write. Uses a single reusable stack buffer (or Linux `recvmmsg` batching)
/// and in-place AEAD + TCP MSS clamping.
pub fn relay_udp_to_tun_session(
    socket: &UdpSocket,
    mut tun_writer: PacketWriter,
    role: &str,
    cipher: &Cipher,
    direction: Direction,
) -> io::Result<()> {
    let verbose = verbose_packet_logging();

    #[cfg(target_os = "linux")]
    {
        let mut batch_rx = crate::udp_batch::UdpBatchReceiver::new();
        loop {
            let count = match batch_rx.recv_batch(socket) {
                Ok(n) => n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::ConnectionReset =>
                {
                    if crate::routing::shutdown_requested() {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "shutdown requested",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };

            for idx in 0..count {
                let (pkt, _src) = batch_rx.packet_mut(idx);
                process_rx_vpn_datagram(pkt, &mut tun_writer, role, cipher, direction, verbose)?;
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut buf = [0u8; UDP_RECV_BUFFER_SIZE];
        loop {
            let n = match socket.recv(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::ConnectionReset =>
                {
                    if crate::routing::shutdown_requested() {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "shutdown requested",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };

            process_rx_vpn_datagram(
                &mut buf[..n],
                &mut tun_writer,
                role,
                cipher,
                direction,
                verbose,
            )?;
        }
    }
}

/// Relay raw packets over an established v0.7 session, for the SERVER:
/// TUN read -> frame -> encrypt -> wrap as `EncryptedData` ->
/// `socket.send_to(established_peer)`.
pub fn relay_tun_to_udp_established(
    tun_reader: PacketReader,
    socket: &UdpSocket,
    role: &str,
    established: Arc<Mutex<EstablishedPeer>>,
    direction: Direction,
) -> io::Result<()> {
    let session_gen = Arc::new(AtomicU64::new(1));
    relay_tun_to_udp_established_with_gen(
        tun_reader,
        socket,
        role,
        established,
        session_gen,
        direction,
    )
}

/// Relay raw packets from TUN to UDP using a lock-free generation check so the
/// upload thread avoids locking `established` on every packet.
pub fn relay_tun_to_udp_established_with_gen(
    mut tun_reader: PacketReader,
    socket: &UdpSocket,
    role: &str,
    established: Arc<Mutex<EstablishedPeer>>,
    session_gen: Arc<AtomicU64>,
    direction: Direction,
) -> io::Result<()> {
    let verbose = verbose_packet_logging();
    let mut pkt = [0u8; UDP_RECV_BUFFER_SIZE];
    let mut local_gen: u64 = 0;
    let mut local_peer: EstablishedPeer = None;

    loop {
        let n = match tun_reader.read_packet(&mut pkt[PAYLOAD_OFFSET..PAYLOAD_OFFSET + protocol::MAX_PAYLOAD_SIZE]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::Interrupted => {
                if crate::routing::shutdown_requested() {
                    return Ok(());
                }
                continue;
            }
            Err(e) => return Err(e),
        };

        if n == 0 {
            continue;
        }

        let current_gen = session_gen.load(Ordering::Acquire);
        if current_gen != local_gen {
            local_peer = established.lock().unwrap().clone();
            local_gen = current_gen;
        }

        let (peer, cipher) = match &local_peer {
            Some((peer, cipher)) => (*peer, cipher),
            None => {
                println!("{role}: TUN -> FRAME: dropped {n} bytes (no established session yet)");
                continue;
            }
        };

        crate::mss::clamp_tcp_mss_ipv4(
            &mut pkt[PAYLOAD_OFFSET..PAYLOAD_OFFSET + n],
            crate::mss::DEFAULT_MAX_TCP_MSS,
        );

        let frame_len = match protocol::write_data_frame_header(&mut pkt[FRAME_OFFSET..PAYLOAD_OFFSET], n) {
            Ok(len) => len,
            Err(e) => {
                eprintln!("{role}: dropping oversized TUN packet ({n} bytes): {e}");
                continue;
            }
        };
        if verbose {
            println!("{role}: TUN -> FRAME: {n} byte payload, {frame_len} byte frame");
        }

        pkt[MSG_TYPE_OFFSET] = protocol::MSG_TYPE_ENCRYPTED_DATA;
        let env_len = cipher.encrypt_in_place(direction, &mut pkt[ENVELOPE_OFFSET..], frame_len);
        let total_len = ENVELOPE_OFFSET + env_len;
        if verbose {
            println!("{role}: FRAME -> ENCRYPT: {frame_len} bytes");
            println!("{role}: ENCRYPT -> UDP: {total_len} bytes");
        }
        socket.send_to(&pkt[..total_len], peer)?;
    }
}

/// Relay raw packets from TUN to TunnelSocket over an established session.
pub fn relay_tun_to_tunnel_session(
    tun_reader: &mut PacketReader,
    tunnel: &crate::rendezvous::TunnelSocket,
    cipher: &Cipher,
    direction: Direction,
) -> io::Result<()> {
    const RELAY_OFF: usize = crate::rendezvous::RELAY_HEADER_SIZE;
    let verbose = verbose_packet_logging();
    let mut pkt = [0u8; RELAY_OFF + UDP_RECV_BUFFER_SIZE];

    loop {
        let n = match tun_reader.read_packet(
            &mut pkt[RELAY_OFF + PAYLOAD_OFFSET..RELAY_OFF + PAYLOAD_OFFSET + protocol::MAX_PAYLOAD_SIZE],
        ) {
            Ok(n) => n,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                if crate::routing::shutdown_requested() {
                    return Ok(());
                }
                continue;
            }
            Err(e) => return Err(e),
        };

        if n == 0 {
            continue;
        }

        crate::mss::clamp_tcp_mss_ipv4(
            &mut pkt[RELAY_OFF + PAYLOAD_OFFSET..RELAY_OFF + PAYLOAD_OFFSET + n],
            crate::mss::DEFAULT_MAX_TCP_MSS,
        );

        let frame_len = match protocol::write_data_frame_header(
            &mut pkt[RELAY_OFF + FRAME_OFFSET..RELAY_OFF + PAYLOAD_OFFSET],
            n,
        ) {
            Ok(len) => len,
            Err(e) => {
                eprintln!("Tunnel: dropping oversized TUN packet ({n} bytes): {e}");
                continue;
            }
        };
        if verbose {
            println!("Tunnel: TUN -> FRAME: {n} byte payload, {frame_len} byte frame");
        }

        pkt[RELAY_OFF + MSG_TYPE_OFFSET] = protocol::MSG_TYPE_ENCRYPTED_DATA;
        let env_len = cipher.encrypt_in_place(
            direction,
            &mut pkt[RELAY_OFF + ENVELOPE_OFFSET..],
            frame_len,
        );
        let vpn_len = ENVELOPE_OFFSET + env_len;
        if verbose {
            println!("Tunnel: FRAME -> ENCRYPT: {frame_len} bytes");
            println!("Tunnel: ENCRYPT -> UDP: {vpn_len} bytes");
        }
        tunnel.send_prepared_packet(&mut pkt, vpn_len)?;
    }
}

/// Relay raw packets from TunnelSocket to TUN over an established session.
pub fn relay_tunnel_to_tun_session(
    tunnel: &crate::rendezvous::TunnelSocket,
    tun_writer: &mut PacketWriter,
    cipher: &Cipher,
    direction: Direction,
) -> io::Result<()> {
    let verbose = verbose_packet_logging();
    tunnel.set_read_timeout(Some(std::time::Duration::from_millis(250)))?;

    #[cfg(target_os = "linux")]
    {
        let mut batch_rx = crate::udp_batch::UdpBatchReceiver::new();
        loop {
            let count = match batch_rx.recv_batch(tunnel.as_udp_socket()) {
                Ok(n) => n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::ConnectionReset =>
                {
                    if crate::routing::shutdown_requested() {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "shutdown requested",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };

            for idx in 0..count {
                let (raw_pkt, src) = batch_rx.packet_mut(idx);
                if let Some(pkt) = tunnel.unwrap_batch_packet(raw_pkt, src) {
                    process_rx_vpn_datagram(
                        pkt,
                        tun_writer,
                        "Tunnel",
                        cipher,
                        direction,
                        verbose,
                    )?;
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut buf = [0u8; crate::rendezvous::RELAY_HEADER_SIZE + UDP_RECV_BUFFER_SIZE];

        loop {
            let (pkt, _src) = match tunnel.recv_vpn_packet_in_place(&mut buf) {
                Ok(v) => v,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::ConnectionReset =>
                {
                    if crate::routing::shutdown_requested() {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "shutdown requested",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };

            process_rx_vpn_datagram(pkt, tun_writer, "Tunnel", cipher, direction, verbose)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn bench_dataplane_in_place_throughput() {
        const PACKETS: usize = 20_000;
        const PAYLOAD_LEN: usize = 1340;
        const UDP_PACKETS: usize = 5_000;

        let key = [0x42; crypto::KEY_SIZE];
        let tx_cipher = Cipher::new(key);
        let rx_cipher = Cipher::new(key);

        let mut pkt = [0u8; UDP_RECV_BUFFER_SIZE];
        let payload_sample = [0xABu8; PAYLOAD_LEN];

        let start = Instant::now();
        for i in 0..PACKETS {
            pkt[PAYLOAD_OFFSET..PAYLOAD_OFFSET + PAYLOAD_LEN].copy_from_slice(&payload_sample);
            pkt[PAYLOAD_OFFSET] = (i & 0xFF) as u8;

            let frame_len = protocol::write_data_frame_header(
                &mut pkt[FRAME_OFFSET..PAYLOAD_OFFSET],
                PAYLOAD_LEN,
            )
            .unwrap();
            pkt[MSG_TYPE_OFFSET] = protocol::MSG_TYPE_ENCRYPTED_DATA;
            let env_len = tx_cipher.encrypt_in_place(
                Direction::ClientToServer,
                &mut pkt[ENVELOPE_OFFSET..],
                frame_len,
            );
            let total_len = ENVELOPE_OFFSET + env_len;

            assert_eq!(pkt[MSG_TYPE_OFFSET], protocol::MSG_TYPE_ENCRYPTED_DATA);
            let plaintext = rx_cipher
                .decrypt_in_place(Direction::ClientToServer, &mut pkt[1..total_len])
                .unwrap();
            let decoded = protocol::decode_frame_payload(plaintext).unwrap();
            assert_eq!(decoded.len(), PAYLOAD_LEN);
            assert_eq!(decoded[0], (i & 0xFF) as u8);
        }
        let elapsed = start.elapsed();
        let secs = elapsed.as_secs_f64();
        let pps = PACKETS as f64 / secs;
        let mbps = (PACKETS as f64 * PAYLOAD_LEN as f64 * 8.0) / (secs * 1_000_000.0);
        println!(
            "bench_dataplane_in_place_throughput (crypto+frame): {PACKETS} pkts x {PAYLOAD_LEN} B in {:.3} ms => {:.0} pkt/s ({:.2} Mbps)",
            secs * 1000.0,
            pps,
            mbps
        );

        // Localhost UDP round-trip throughput test
        let tx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        configure_udp_socket_buffers(&tx_sock);
        configure_udp_socket_buffers(&rx_sock);
        rx_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();
        tx_sock.connect(rx_addr).unwrap();

        let tx_udp_cipher = Cipher::new(key);
        let rx_udp_cipher = Cipher::new(key);
        let start_barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let tx_barrier = std::sync::Arc::clone(&start_barrier);

        let sender_thread = std::thread::spawn(move || {
            let mut tx_pkt = [0u8; UDP_RECV_BUFFER_SIZE];
            tx_barrier.wait();
            for i in 0..UDP_PACKETS {
                tx_pkt[PAYLOAD_OFFSET..PAYLOAD_OFFSET + PAYLOAD_LEN]
                    .copy_from_slice(&payload_sample);
                tx_pkt[PAYLOAD_OFFSET] = (i & 0xFF) as u8;
                let frame_len = protocol::write_data_frame_header(
                    &mut tx_pkt[FRAME_OFFSET..PAYLOAD_OFFSET],
                    PAYLOAD_LEN,
                )
                .unwrap();
                tx_pkt[MSG_TYPE_OFFSET] = protocol::MSG_TYPE_ENCRYPTED_DATA;
                let env_len = tx_udp_cipher.encrypt_in_place(
                    Direction::ClientToServer,
                    &mut tx_pkt[ENVELOPE_OFFSET..],
                    frame_len,
                );
                let total_len = ENVELOPE_OFFSET + env_len;
                tx_sock.send(&tx_pkt[..total_len]).unwrap();
            }
        });

        start_barrier.wait();
        let udp_start = Instant::now();
        let mut last_rx = udp_start;
        let mut rx_buf = [0u8; UDP_RECV_BUFFER_SIZE];
        let mut received = 0usize;
        while received < UDP_PACKETS {
            match rx_sock.recv(&mut rx_buf) {
                Ok(n) => {
                    assert_eq!(rx_buf[0], protocol::MSG_TYPE_ENCRYPTED_DATA);
                    let pt = rx_udp_cipher
                        .decrypt_in_place(Direction::ClientToServer, &mut rx_buf[1..n])
                        .unwrap();
                    let pl = protocol::decode_frame_payload(pt).unwrap();
                    assert_eq!(pl.len(), PAYLOAD_LEN);
                    received += 1;
                    last_rx = Instant::now();
                }
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) => panic!("UDP recv error: {e}"),
            }
        }
        sender_thread.join().unwrap();
        let udp_secs = last_rx.duration_since(udp_start).as_secs_f64().max(1e-6);
        let udp_pps = received as f64 / udp_secs;
        let udp_mbps = (received as f64 * PAYLOAD_LEN as f64 * 8.0) / (udp_secs * 1_000_000.0);
        println!(
            "bench_dataplane_in_place_throughput (localhost UDP): {received}/{UDP_PACKETS} pkts x {PAYLOAD_LEN} B in {:.3} ms => {:.0} pkt/s ({:.2} Mbps)",
            udp_secs * 1000.0,
            udp_pps,
            udp_mbps
        );
        assert!(received > 0);
    }
}
