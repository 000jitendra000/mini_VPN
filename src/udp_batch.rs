//! Linux UDP syscall batching (`recvmmsg` / `sendmmsg`) for high-throughput
//! packet forwarding (Phase 2).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;

pub const BATCH_SIZE: usize = 32;
pub const BATCH_BUF_SIZE: usize = 2048;

fn boxed_array<T: Clone, const N: usize>(val: T) -> Box<[T; N]> {
    vec![val; N]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!("vec length matches fixed array length"))
}

fn sockaddr_to_socket_addr(
    storage: &libc::sockaddr_storage,
    namelen: libc::socklen_t,
) -> Option<SocketAddr> {
    if (namelen as usize) < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            if (namelen as usize) < std::mem::size_of::<libc::sockaddr_in>() {
                return None;
            }
            let sin = unsafe {
                std::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                )
            };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            if (namelen as usize) < std::mem::size_of::<libc::sockaddr_in6>() {
                return None;
            }
            let sin6 = unsafe {
                std::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                )
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

fn write_socket_addr(storage: &mut libc::sockaddr_storage, addr: SocketAddr) -> libc::socklen_t {
    *storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = unsafe {
                &mut *(storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
            };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let sin6 = unsafe {
                &mut *(storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

/// Pre-allocated batch UDP receiver backed by `libc::recvmmsg`.
pub struct UdpBatchReceiver {
    buffers: Box<[[u8; BATCH_BUF_SIZE]; BATCH_SIZE]>,
    addrs: Box<[libc::sockaddr_storage; BATCH_SIZE]>,
    iovecs: Box<[libc::iovec; BATCH_SIZE]>,
    headers: Box<[libc::mmsghdr; BATCH_SIZE]>,
}

impl Default for UdpBatchReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpBatchReceiver {
    pub fn new() -> Self {
        let zero_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let zero_iov: libc::iovec = unsafe { std::mem::zeroed() };
        let zero_hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
        Self {
            buffers: boxed_array([0u8; BATCH_BUF_SIZE]),
            addrs: boxed_array(zero_storage),
            iovecs: boxed_array(zero_iov),
            headers: boxed_array(zero_hdr),
        }
    }

    /// Receive up to `BATCH_SIZE` datagrams using `recvmmsg` with
    /// `MSG_WAITFORONE` and `timeout = NULL` so the socket's `SO_RCVTIMEO`
    /// applies to the first datagram while queued packets drain immediately.
    pub fn recv_batch(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        let fd = socket.as_raw_fd();
        for i in 0..BATCH_SIZE {
            self.iovecs[i].iov_base = self.buffers[i].as_mut_ptr().cast::<libc::c_void>();
            self.iovecs[i].iov_len = BATCH_BUF_SIZE;

            let hdr = &mut self.headers[i];
            hdr.msg_len = 0;
            hdr.msg_hdr.msg_name =
                (&mut self.addrs[i] as *mut libc::sockaddr_storage).cast::<libc::c_void>();
            hdr.msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdr.msg_hdr.msg_iov = &mut self.iovecs[i];
            hdr.msg_hdr.msg_iovlen = 1 as _;
            hdr.msg_hdr.msg_control = std::ptr::null_mut();
            hdr.msg_hdr.msg_controllen = 0;
            hdr.msg_hdr.msg_flags = 0;
        }

        let res = unsafe {
            libc::recvmmsg(
                fd,
                self.headers.as_mut_ptr(),
                BATCH_SIZE as libc::c_uint,
                libc::MSG_WAITFORONE,
                std::ptr::null_mut(),
            )
        };
        if res < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(res as usize)
    }

    pub fn packet_mut(&mut self, idx: usize) -> (&mut [u8], Option<SocketAddr>) {
        assert!(idx < BATCH_SIZE, "batch index {idx} out of range");
        let len = (self.headers[idx].msg_len as usize).min(BATCH_BUF_SIZE);
        let addr = sockaddr_to_socket_addr(&self.addrs[idx], self.headers[idx].msg_hdr.msg_namelen);
        (&mut self.buffers[idx][..len], addr)
    }

    pub fn packet_bytes(&self, idx: usize) -> &[u8] {
        assert!(idx < BATCH_SIZE, "batch index {idx} out of range");
        let len = (self.headers[idx].msg_len as usize).min(BATCH_BUF_SIZE);
        &self.buffers[idx][..len]
    }
}

/// Pre-allocated batch UDP sender backed by `libc::sendmmsg`.
pub struct UdpBatchSender {
    addrs: Box<[libc::sockaddr_storage; BATCH_SIZE]>,
    iovecs: Box<[libc::iovec; BATCH_SIZE]>,
    headers: Box<[libc::mmsghdr; BATCH_SIZE]>,
}

impl Default for UdpBatchSender {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpBatchSender {
    pub fn new() -> Self {
        let zero_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let zero_iov: libc::iovec = unsafe { std::mem::zeroed() };
        let zero_hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
        Self {
            addrs: boxed_array(zero_storage),
            iovecs: boxed_array(zero_iov),
            headers: boxed_array(zero_hdr),
        }
    }

    /// Zero-copy flush of `(slice, destination)` pairs via `sendmmsg`.
    pub fn flush(&mut self, socket: &UdpSocket, entries: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let fd = socket.as_raw_fd();
        let mut total_sent = 0usize;

        for chunk in entries.chunks(BATCH_SIZE) {
            for (i, &(slice, addr)) in chunk.iter().enumerate() {
                let namelen = write_socket_addr(&mut self.addrs[i], addr);
                self.iovecs[i].iov_base = slice.as_ptr() as *mut libc::c_void;
                self.iovecs[i].iov_len = slice.len();

                let hdr = &mut self.headers[i];
                hdr.msg_len = 0;
                hdr.msg_hdr.msg_name =
                    (&mut self.addrs[i] as *mut libc::sockaddr_storage).cast::<libc::c_void>();
                hdr.msg_hdr.msg_namelen = namelen;
                hdr.msg_hdr.msg_iov = &mut self.iovecs[i];
                hdr.msg_hdr.msg_iovlen = 1 as _;
                hdr.msg_hdr.msg_control = std::ptr::null_mut();
                hdr.msg_hdr.msg_controllen = 0;
                hdr.msg_hdr.msg_flags = 0;
            }

            let mut offset = 0usize;
            while offset < chunk.len() {
                let remaining = (chunk.len() - offset) as libc::c_uint;
                let res = unsafe {
                    libc::sendmmsg(fd, self.headers[offset..].as_mut_ptr(), remaining, 0)
                };
                if res < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                if res == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sendmmsg sent 0 datagrams",
                    ));
                }
                offset += res as usize;
            }
            total_sent += offset;
        }

        Ok(total_sent)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::crypto::{self, Cipher, Direction};
    use crate::mss;
    use crate::protocol;
    use crate::transport::{self, UDP_RECV_BUFFER_SIZE};
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    #[test]
    fn test_udp_batch_round_trip_64() {
        let tx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        transport::configure_udp_socket_buffers(&tx_sock);
        transport::configure_udp_socket_buffers(&rx_sock);
        rx_sock
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let tx_addr = tx_sock.local_addr().unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();

        let payloads: Vec<Vec<u8>> = (0..64u8)
            .map(|i| vec![i; 32 + (i as usize % 50)])
            .collect();
        let entries: Vec<(&[u8], SocketAddr)> =
            payloads.iter().map(|p| (p.as_slice(), rx_addr)).collect();

        let mut sender = UdpBatchSender::new();
        let sent = sender.flush(&tx_sock, &entries).unwrap();
        assert_eq!(sent, 64);

        let mut receiver = UdpBatchReceiver::new();
        let mut received = Vec::with_capacity(64);
        while received.len() < 64 {
            let count = receiver.recv_batch(&rx_sock).unwrap();
            assert!(count > 0);
            for idx in 0..count {
                let (bytes, src) = receiver.packet_mut(idx);
                assert_eq!(src, Some(tx_addr));
                received.push(bytes.to_vec());
            }
        }
        assert_eq!(received, payloads);
    }

    #[test]
    fn bench_dataplane_phase2_batch_udp() {
        const TOTAL_PACKETS: usize = 20_000;
        const PAYLOAD_LEN: usize = 1340;
        const MSG_TYPE_OFFSET: usize = 0;
        const ENVELOPE_OFFSET: usize = 1;
        const FRAME_OFFSET: usize = ENVELOPE_OFFSET + crypto::COUNTER_SIZE;
        const PAYLOAD_OFFSET: usize = FRAME_OFFSET + protocol::HEADER_SIZE;

        let tx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        transport::configure_udp_socket_buffers(&tx_sock);
        transport::configure_udp_socket_buffers(&rx_sock);
        rx_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();

        let key = [0x24; crypto::KEY_SIZE];
        let tx_cipher = Cipher::new(key);
        let rx_cipher = Cipher::new(key);
        let barrier = Arc::new(Barrier::new(2));
        let tx_barrier = Arc::clone(&barrier);

        let sender_thread = std::thread::spawn(move || {
            let mut sender = UdpBatchSender::new();
            let mut batch_bufs = vec![[0u8; UDP_RECV_BUFFER_SIZE]; BATCH_SIZE];
            let payload_sample = [0x5Au8; PAYLOAD_LEN];
            let mut total_lens = [0usize; BATCH_SIZE];

            tx_barrier.wait();
            let mut sent_total = 0usize;
            while sent_total < TOTAL_PACKETS {
                let chunk_len = (TOTAL_PACKETS - sent_total).min(BATCH_SIZE);
                for idx in 0..chunk_len {
                    let pkt = &mut batch_bufs[idx];
                    pkt[PAYLOAD_OFFSET..PAYLOAD_OFFSET + PAYLOAD_LEN]
                        .copy_from_slice(&payload_sample);
                    pkt[PAYLOAD_OFFSET] = ((sent_total + idx) & 0xFF) as u8;
                    mss::clamp_tcp_mss_ipv4(
                        &mut pkt[PAYLOAD_OFFSET..PAYLOAD_OFFSET + PAYLOAD_LEN],
                        mss::DEFAULT_MAX_TCP_MSS,
                    );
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
                    total_lens[idx] = ENVELOPE_OFFSET + env_len;
                }

                let mut entries: [(&[u8], SocketAddr); BATCH_SIZE] = [(&[][..], rx_addr); BATCH_SIZE];
                for idx in 0..chunk_len {
                    entries[idx] = (&batch_bufs[idx][..total_lens[idx]], rx_addr);
                }
                sender.flush(&tx_sock, &entries[..chunk_len]).unwrap();
                sent_total += chunk_len;
            }
        });

        let mut receiver = UdpBatchReceiver::new();
        barrier.wait();
        let start = Instant::now();
        let mut last_rx = start;
        let mut received = 0usize;

        while received < TOTAL_PACKETS {
            match receiver.recv_batch(&rx_sock) {
                Ok(count) => {
                    for idx in 0..count {
                        let (pkt, _src) = receiver.packet_mut(idx);
                        assert_eq!(pkt[0], protocol::MSG_TYPE_ENCRYPTED_DATA);
                        let pt_len = rx_cipher
                            .decrypt_in_place(Direction::ClientToServer, &mut pkt[1..])
                            .unwrap()
                            .len();
                        let pt_end = 1 + crypto::COUNTER_SIZE + pt_len;
                        let payload = protocol::decode_frame_payload_mut(
                            &mut pkt[1 + crypto::COUNTER_SIZE..pt_end],
                        )
                        .unwrap();
                        mss::clamp_tcp_mss_ipv4(payload, mss::DEFAULT_MAX_TCP_MSS);
                        assert_eq!(payload.len(), PAYLOAD_LEN);
                        received += 1;
                    }
                    last_rx = Instant::now();
                }
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) => panic!("batch recv error: {e}"),
            }
        }

        sender_thread.join().unwrap();
        let secs = last_rx.duration_since(start).as_secs_f64().max(1e-6);
        let pps = received as f64 / secs;
        let mbps = (received as f64 * PAYLOAD_LEN as f64 * 8.0) / (secs * 1_000_000.0);
        println!(
            "bench_dataplane_phase2_batch_udp (recvmmsg/sendmmsg): {received}/{TOTAL_PACKETS} pkts x {PAYLOAD_LEN} B in {:.3} ms => {:.0} pkt/s ({:.2} Mbps)",
            secs * 1000.0,
            pps,
            mbps
        );
        assert!(received > 0);
    }
}
