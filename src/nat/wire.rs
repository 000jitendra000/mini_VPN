//! Pure-Rust IPv4, ICMP, UDP, and TCP wire codecs with RFC 1071 checksums.
//!
//! Zero external dependencies, zero OS-specific APIs, and zero `unsafe`.

use std::fmt;
use std::net::Ipv4Addr;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_DEST_UNREACHABLE: u8 = 3;
pub const ICMP_ECHO_REQUEST: u8 = 8;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV4_DF_FLAG: u16 = 0x4000;
const ICMP_MIN_LEN: usize = 8;
const UDP_HEADER_LEN: usize = 8;
const TCP_MIN_HEADER_LEN: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Truncated(&'static str),
    InvalidVersion(u8),
    InvalidHeaderLength(&'static str),
    InvalidTotalLength { total_len: usize, buf_len: usize },
    FragmentedPacket,
    BadChecksum(&'static str),
    InvalidTcpOption,
    PayloadTooLarge,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Truncated(what) => write!(f, "truncated {what}"),
            WireError::InvalidVersion(v) => write!(f, "invalid IP version {v} (expected 4)"),
            WireError::InvalidHeaderLength(what) => write!(f, "invalid header length in {what}"),
            WireError::InvalidTotalLength { total_len, buf_len } => {
                write!(f, "invalid total length {total_len} for buffer of {buf_len} bytes")
            }
            WireError::FragmentedPacket => write!(f, "fragmented IPv4 packets are not supported"),
            WireError::BadChecksum(what) => write!(f, "invalid {what} checksum"),
            WireError::InvalidTcpOption => write!(f, "malformed TCP option"),
            WireError::PayloadTooLarge => write!(f, "payload exceeds 16-bit protocol length limit"),
        }
    }
}

impl std::error::Error for WireError {}

// ============================================================================
// RFC 1071 Internet Checksums
// ============================================================================

/// Compute the RFC 1071 one's-complement 16-bit Internet checksum across
/// arbitrary slice boundaries, including odd-length slices.
pub fn internet_checksum(slices: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut pending: Option<u8> = None;

    for slice in slices {
        let mut iter = slice.iter().copied();
        if let Some(hi) = pending.take() {
            if let Some(lo) = iter.next() {
                sum = sum.wrapping_add(u16::from_be_bytes([hi, lo]) as u32);
            } else {
                pending = Some(hi);
                continue;
            }
        }
        while let Some(hi) = iter.next() {
            if let Some(lo) = iter.next() {
                sum = sum.wrapping_add(u16::from_be_bytes([hi, lo]) as u32);
            } else {
                pending = Some(hi);
            }
        }
    }

    if let Some(hi) = pending {
        sum = sum.wrapping_add(u16::from_be_bytes([hi, 0]) as u32);
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    !(sum as u16)
}

/// Returns `true` when the RFC 1071 checksum over `slices` (which includes the
/// checksum field itself) folds to `0x0000`.
pub fn verify_checksum(slices: &[&[u8]]) -> bool {
    internet_checksum(slices) == 0
}

/// Build the 12-byte IPv4 pseudo-header used for TCP and UDP checksums.
pub fn ipv4_pseudo_header(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    payload_len: u16,
) -> [u8; 12] {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[8] = 0;
    pseudo[9] = protocol;
    pseudo[10..12].copy_from_slice(&payload_len.to_be_bytes());
    pseudo
}

/// Compute an IPv4 transport-layer (TCP/UDP) checksum over the pseudo-header
/// and serialized `segment` (whose checksum field should already be zeroed).
///
/// For UDP, callers must convert a returned `0x0000` to `0xFFFF`.
pub fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
    let pseudo = ipv4_pseudo_header(src, dst, protocol, segment.len() as u16);
    internet_checksum(&[&pseudo, segment])
}

// ============================================================================
// IPv4
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    pub ihl: u8,
    pub dscp_ecn: u8,
    pub total_len: u16,
    pub identification: u16,
    pub flags_frag: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    /// Serialize a minimal 20-byte IPv4 header (`IHL = 5`, `DF = 1`) followed by
    /// `payload`, computing the header checksum automatically.
    pub fn write_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
        identification: u16,
        ttl: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        let total_len = IPV4_MIN_HEADER_LEN
            .checked_add(payload.len())
            .ok_or(WireError::PayloadTooLarge)?;
        if total_len > u16::MAX as usize {
            return Err(WireError::PayloadTooLarge);
        }

        let mut buf = Vec::with_capacity(total_len);
        buf.resize(IPV4_MIN_HEADER_LEN, 0);
        buf[0] = 0x45; // version 4, IHL 5 (20 bytes)
        buf[1] = 0; // DSCP/ECN
        buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        buf[4..6].copy_from_slice(&identification.to_be_bytes());
        buf[6..8].copy_from_slice(&IPV4_DF_FLAG.to_be_bytes());
        buf[8] = ttl;
        buf[9] = protocol;
        buf[10..12].copy_from_slice(&0u16.to_be_bytes());
        buf[12..16].copy_from_slice(&src.octets());
        buf[16..20].copy_from_slice(&dst.octets());

        let csum = internet_checksum(&[&buf[..IPV4_MIN_HEADER_LEN]]);
        buf[10..12].copy_from_slice(&csum.to_be_bytes());
        buf.extend_from_slice(payload);
        Ok(buf)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Packet<'a> {
    pub header: Ipv4Header,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    pub ttl: u8,
    pub raw_header: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> Ipv4Packet<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, WireError> {
        if buf.len() < IPV4_MIN_HEADER_LEN {
            return Err(WireError::Truncated("IPv4 header"));
        }

        let version = buf[0] >> 4;
        if version != 4 {
            return Err(WireError::InvalidVersion(version));
        }

        let ihl = buf[0] & 0x0F;
        if ihl < 5 {
            return Err(WireError::InvalidHeaderLength("IPv4"));
        }
        let header_len = (ihl as usize) * 4;
        if header_len > buf.len() {
            return Err(WireError::Truncated("IPv4 header options"));
        }

        let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if total_len < header_len || total_len > buf.len() {
            return Err(WireError::InvalidTotalLength {
                total_len,
                buf_len: buf.len(),
            });
        }

        let flags_frag = u16::from_be_bytes([buf[6], buf[7]]);
        // Reject MF (0x2000) or non-zero fragment offset (0x1FFF).
        if (flags_frag & 0x3FFF) != 0 {
            return Err(WireError::FragmentedPacket);
        }

        let raw_header = &buf[..header_len];
        if !verify_checksum(&[raw_header]) {
            return Err(WireError::BadChecksum("IPv4"));
        }

        let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
        let header = Ipv4Header {
            ihl,
            dscp_ecn: buf[1],
            total_len: total_len as u16,
            identification: u16::from_be_bytes([buf[4], buf[5]]),
            flags_frag,
            ttl: buf[8],
            protocol: buf[9],
            checksum: u16::from_be_bytes([buf[10], buf[11]]),
            src,
            dst,
        };

        Ok(Ipv4Packet {
            header,
            src,
            dst,
            protocol: header.protocol,
            ttl: header.ttl,
            raw_header,
            payload: &buf[header_len..total_len],
        })
    }
}

// ============================================================================
// ICMP
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpEcho<'a> {
    pub identifier: u16,
    pub sequence: u16,
    pub data: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpPacket<'a> {
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    pub rest_of_header: [u8; 4],
    pub data: &'a [u8],
}

impl<'a> IcmpPacket<'a> {
    pub fn parse(payload: &'a [u8]) -> Result<Self, WireError> {
        if payload.len() < ICMP_MIN_LEN {
            return Err(WireError::Truncated("ICMP packet"));
        }
        if !verify_checksum(&[payload]) {
            return Err(WireError::BadChecksum("ICMP"));
        }
        let mut rest_of_header = [0u8; 4];
        rest_of_header.copy_from_slice(&payload[4..8]);
        Ok(IcmpPacket {
            icmp_type: payload[0],
            code: payload[1],
            checksum: u16::from_be_bytes([payload[2], payload[3]]),
            rest_of_header,
            data: &payload[8..],
        })
    }

    pub fn as_echo(&self) -> IcmpEcho<'a> {
        IcmpEcho {
            identifier: u16::from_be_bytes([self.rest_of_header[0], self.rest_of_header[1]]),
            sequence: u16::from_be_bytes([self.rest_of_header[2], self.rest_of_header[3]]),
            data: self.data,
        }
    }
}

pub fn build_icmp_echo_reply(identifier: u16, sequence: u16, data: &[u8]) -> Vec<u8> {
    build_icmp_echo(ICMP_ECHO_REPLY, identifier, sequence, data)
}

pub fn build_icmp_echo_request(identifier: u16, sequence: u16, data: &[u8]) -> Vec<u8> {
    build_icmp_echo(ICMP_ECHO_REQUEST, identifier, sequence, data)
}

fn build_icmp_echo(icmp_type: u8, identifier: u16, sequence: u16, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ICMP_MIN_LEN + data.len());
    buf.push(icmp_type);
    buf.push(0); // code
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&identifier.to_be_bytes());
    buf.extend_from_slice(&sequence.to_be_bytes());
    buf.extend_from_slice(data);

    let csum = internet_checksum(&[&buf]);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Build an RFC 792 ICMP Destination Unreachable packet carrying the original
/// IPv4 header plus up to 8 bytes of its payload.
pub fn build_icmp_dest_unreachable(code: u8, original_ipv4_packet: &[u8]) -> Vec<u8> {
    let quote_len = if original_ipv4_packet.len() >= IPV4_MIN_HEADER_LEN
        && (original_ipv4_packet[0] >> 4) == 4
    {
        let ihl = ((original_ipv4_packet[0] & 0x0F) as usize) * 4;
        if ihl >= IPV4_MIN_HEADER_LEN {
            original_ipv4_packet.len().min(ihl + 8)
        } else {
            original_ipv4_packet.len().min(IPV4_MIN_HEADER_LEN + 8)
        }
    } else {
        original_ipv4_packet.len().min(IPV4_MIN_HEADER_LEN + 8)
    };

    let quote = &original_ipv4_packet[..quote_len];
    let mut buf = Vec::with_capacity(ICMP_MIN_LEN + quote.len());
    buf.push(ICMP_DEST_UNREACHABLE);
    buf.push(code);
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    buf.extend_from_slice(&[0u8; 4]); // unused
    buf.extend_from_slice(quote);

    let csum = internet_checksum(&[&buf]);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf
}

// ============================================================================
// UDP
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacket<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
    pub data: &'a [u8],
}

impl<'a> UdpPacket<'a> {
    pub fn parse(src: Ipv4Addr, dst: Ipv4Addr, payload: &'a [u8]) -> Result<Self, WireError> {
        if payload.len() < UDP_HEADER_LEN {
            return Err(WireError::Truncated("UDP header"));
        }

        let src_port = u16::from_be_bytes([payload[0], payload[1]]);
        let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
        let length = u16::from_be_bytes([payload[4], payload[5]]);
        let checksum = u16::from_be_bytes([payload[6], payload[7]]);

        let udp_len = length as usize;
        if udp_len < UDP_HEADER_LEN || udp_len > payload.len() {
            return Err(WireError::InvalidTotalLength {
                total_len: udp_len,
                buf_len: payload.len(),
            });
        }

        let seg = &payload[..udp_len];
        // In IPv4, UDP checksum 0 means "checksum not computed".
        if checksum != 0 {
            let pseudo = ipv4_pseudo_header(src, dst, PROTO_UDP, length);
            if !verify_checksum(&[&pseudo, seg]) {
                return Err(WireError::BadChecksum("UDP"));
            }
        }

        Ok(UdpPacket {
            src_port,
            dst_port,
            length,
            checksum,
            data: &seg[UDP_HEADER_LEN..],
        })
    }
}

/// Build a serialized UDP segment with IPv4 pseudo-header checksum.
/// Converts a computed `0x0000` checksum to `0xFFFF` per RFC 768.
pub fn build_udp_segment(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    data: &[u8],
) -> Result<Vec<u8>, WireError> {
    let udp_len = UDP_HEADER_LEN
        .checked_add(data.len())
        .ok_or(WireError::PayloadTooLarge)?;
    if udp_len > u16::MAX as usize {
        return Err(WireError::PayloadTooLarge);
    }

    let mut buf = Vec::with_capacity(udp_len);
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf.extend_from_slice(&(udp_len as u16).to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(data);

    let mut csum = transport_checksum(src, dst, PROTO_UDP, &buf);
    if csum == 0 {
        csum = 0xFFFF;
    }
    buf[6..8].copy_from_slice(&csum.to_be_bytes());
    Ok(buf)
}

// ============================================================================
// TCP
// ============================================================================

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
}

impl TcpOptions {
    fn encode(&self) -> Vec<u8> {
        let mut opts = Vec::new();
        if let Some(mss) = self.mss {
            opts.extend_from_slice(&[2, 4]);
            opts.extend_from_slice(&mss.to_be_bytes());
        }
        if let Some(ws) = self.window_scale {
            opts.extend_from_slice(&[3, 3, ws.min(14)]);
        }
        if self.sack_permitted {
            opts.extend_from_slice(&[4, 2]);
        }
        while opts.len() % 4 != 0 {
            opts.push(0); // EOL padding to 4-byte boundary
        }
        opts
    }

    fn parse(raw: &[u8]) -> Result<Self, WireError> {
        let mut out = TcpOptions::default();
        let mut i = 0usize;
        while i < raw.len() {
            match raw[i] {
                0 => break, // End of Option List
                1 => {
                    i += 1; // NOP
                }
                kind => {
                    if i + 1 >= raw.len() {
                        return Err(WireError::InvalidTcpOption);
                    }
                    let len = raw[i + 1] as usize;
                    if len < 2 || i + len > raw.len() {
                        return Err(WireError::InvalidTcpOption);
                    }
                    match (kind, len) {
                        (2, 4) => {
                            out.mss = Some(u16::from_be_bytes([raw[i + 2], raw[i + 3]]));
                        }
                        (3, 3) => {
                            out.window_scale = Some(raw[i + 2].min(14));
                        }
                        (4, 2) => {
                            out.sack_permitted = true;
                        }
                        _ => {
                            // Safely skip unrecognized options.
                        }
                    }
                    i += len;
                }
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq_num: u32,
    pub ack_num: u32,
    pub flags: u8,
    pub window_size: u16,
    pub urgent_ptr: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpPacket<'a> {
    pub header: TcpHeader,
    pub options: TcpOptions,
    pub data: &'a [u8],
}

impl<'a> TcpPacket<'a> {
    pub fn parse(src: Ipv4Addr, dst: Ipv4Addr, payload: &'a [u8]) -> Result<Self, WireError> {
        if payload.len() < TCP_MIN_HEADER_LEN {
            return Err(WireError::Truncated("TCP header"));
        }

        let data_offset = payload[12] >> 4;
        if data_offset < 5 {
            return Err(WireError::InvalidHeaderLength("TCP"));
        }
        let header_len = (data_offset as usize) * 4;
        if header_len > payload.len() {
            return Err(WireError::Truncated("TCP options"));
        }

        let pseudo = ipv4_pseudo_header(src, dst, PROTO_TCP, payload.len() as u16);
        if !verify_checksum(&[&pseudo, payload]) {
            return Err(WireError::BadChecksum("TCP"));
        }

        let options = TcpOptions::parse(&payload[TCP_MIN_HEADER_LEN..header_len])?;
        let header = TcpHeader {
            src_port: u16::from_be_bytes([payload[0], payload[1]]),
            dst_port: u16::from_be_bytes([payload[2], payload[3]]),
            seq_num: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
            ack_num: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
            flags: payload[13],
            window_size: u16::from_be_bytes([payload[14], payload[15]]),
            urgent_ptr: u16::from_be_bytes([payload[18], payload[19]]),
        };

        Ok(TcpPacket {
            header,
            options,
            data: &payload[header_len..],
        })
    }
}

pub fn build_tcp_segment(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    hdr: &TcpHeader,
    options: &TcpOptions,
    data: &[u8],
) -> Result<Vec<u8>, WireError> {
    let opt_bytes = options.encode();
    let header_len = TCP_MIN_HEADER_LEN + opt_bytes.len();
    let total_len = header_len
        .checked_add(data.len())
        .ok_or(WireError::PayloadTooLarge)?;
    if total_len > u16::MAX as usize {
        return Err(WireError::PayloadTooLarge);
    }

    let data_offset = (header_len / 4) as u8;
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&hdr.src_port.to_be_bytes());
    buf.extend_from_slice(&hdr.dst_port.to_be_bytes());
    buf.extend_from_slice(&hdr.seq_num.to_be_bytes());
    buf.extend_from_slice(&hdr.ack_num.to_be_bytes());
    buf.push(data_offset << 4);
    buf.push(hdr.flags);
    buf.extend_from_slice(&hdr.window_size.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    buf.extend_from_slice(&hdr.urgent_ptr.to_be_bytes());
    buf.extend_from_slice(&opt_bytes);
    buf.extend_from_slice(data);

    let csum = transport_checksum(src, dst, PROTO_TCP, &buf);
    buf[16..18].copy_from_slice(&csum.to_be_bytes());
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_checksum_vectors_and_odd_multi_slice() {
        // Classic RFC 1071 Section 3 example
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        let csum = internet_checksum(&[&data]);
        assert_eq!(csum, 0x220d);
        assert!(verify_checksum(&[&data, &csum.to_be_bytes()]));

        // Splitting across odd boundaries must yield the exact same checksum.
        let split_csum = internet_checksum(&[&data[..3], &data[3..4], &data[4..]]);
        assert_eq!(split_csum, csum);

        // Odd total length payload
        let odd = [0x45, 0x00, 0x01, 0x02, 0x03];
        let odd_csum = internet_checksum(&[&odd]);
        let odd_split = internet_checksum(&[&odd[..2], &odd[2..3], &odd[3..]]);
        assert_eq!(odd_split, odd_csum);
    }

    #[test]
    fn ipv4_round_trip_options_padding_bad_csum_and_fragment_rejection() {
        let src = Ipv4Addr::new(10, 13, 13, 2);
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let payload = b"hello world";
        let mut pkt = Ipv4Header::write_packet(src, dst, PROTO_UDP, 0x1234, 64, payload).unwrap();

        // Append trailing L2 padding; parser must trim strictly to total_len.
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        let parsed = Ipv4Packet::parse(&pkt).unwrap();
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.protocol, PROTO_UDP);
        assert_eq!(parsed.ttl, 64);
        assert_eq!(parsed.payload, payload);

        // IHL > 5 (24-byte header with 4 bytes of IPv4 options)
        let mut opt_pkt = Vec::new();
        opt_pkt.extend_from_slice(&[
            0x46, 0x00, 0x00, 0x1D, // version=4, IHL=6 (24B), total_len=29
            0x00, 0x01, 0x40, 0x00, // id=1, DF=1
            0x40, PROTO_ICMP, 0x00, 0x00, // ttl=64, ICMP, csum placeholder
            10, 13, 13, 2, // src
            10, 13, 13, 1, // dst
            0x01, 0x01, 0x01, 0x00, // 4 bytes of NOP/EOL IPv4 options
        ]);
        let opt_csum = internet_checksum(&[&opt_pkt]);
        opt_pkt[10..12].copy_from_slice(&opt_csum.to_be_bytes());
        opt_pkt.extend_from_slice(b"abcde");
        let parsed_opt = Ipv4Packet::parse(&opt_pkt).unwrap();
        assert_eq!(parsed_opt.header.ihl, 6);
        assert_eq!(parsed_opt.payload, b"abcde");

        // Bad checksum rejected
        let mut bad_csum = pkt.clone();
        bad_csum[8] ^= 0x01;
        assert_eq!(Ipv4Packet::parse(&bad_csum), Err(WireError::BadChecksum("IPv4")));

        // Fragmented packet rejected (non-zero offset and MF flag)
        let mut frag = Ipv4Header::write_packet(src, dst, PROTO_UDP, 1, 64, b"xy").unwrap();
        frag[6] = 0x20; // More Fragments
        frag[10..12].fill(0);
        let fcsum = internet_checksum(&[&frag[..20]]);
        frag[10..12].copy_from_slice(&fcsum.to_be_bytes());
        assert_eq!(Ipv4Packet::parse(&frag), Err(WireError::FragmentedPacket));
    }

    #[test]
    fn icmp_echo_round_trip_and_dest_unreachable() {
        let req = build_icmp_echo_request(0x1337, 7, b"ping-payload-123");
        let parsed_req = IcmpPacket::parse(&req).unwrap();
        assert_eq!(parsed_req.icmp_type, ICMP_ECHO_REQUEST);
        assert_eq!(parsed_req.code, 0);
        let echo = parsed_req.as_echo();
        assert_eq!(echo.identifier, 0x1337);
        assert_eq!(echo.sequence, 7);
        assert_eq!(echo.data, b"ping-payload-123");

        let reply = build_icmp_echo_reply(echo.identifier, echo.sequence, echo.data);
        let parsed_reply = IcmpPacket::parse(&reply).unwrap();
        assert_eq!(parsed_reply.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(parsed_reply.as_echo(), echo);

        // Destination unreachable quotes IPv4 header + up to 8 bytes
        let orig = Ipv4Header::write_packet(
            Ipv4Addr::new(10, 13, 13, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            PROTO_UDP,
            1,
            64,
            b"0123456789abcdef",
        )
        .unwrap();
        let unreach = build_icmp_dest_unreachable(3, &orig);
        let parsed_unreach = IcmpPacket::parse(&unreach).unwrap();
        assert_eq!(parsed_unreach.icmp_type, ICMP_DEST_UNREACHABLE);
        assert_eq!(parsed_unreach.code, 3);
        assert_eq!(parsed_unreach.data.len(), 28);
        assert_eq!(parsed_unreach.data, &orig[..28]);
    }

    #[test]
    fn udp_round_trip_zero_checksum_parse_and_ffff_encode() {
        let src = Ipv4Addr::new(10, 13, 13, 2);
        let dst = Ipv4Addr::new(8, 8, 8, 8);
        let seg = build_udp_segment(src, dst, 50000, 53, b"dns-query").unwrap();
        let parsed = UdpPacket::parse(src, dst, &seg).unwrap();
        assert_eq!(parsed.src_port, 50000);
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.data, b"dns-query");

        // Checksum == 0 is accepted on IPv4 parse
        let mut zero_csum = seg.clone();
        zero_csum[6] = 0;
        zero_csum[7] = 0;
        let parsed_zero = UdpPacket::parse(src, dst, &zero_csum).unwrap();
        assert_eq!(parsed_zero.checksum, 0);
        assert_eq!(parsed_zero.data, b"dns-query");

        // Construct a payload whose raw UDP checksum evaluates to 0x0000 and verify encoder writes 0xFFFF.
        let mut raw_no_csum = vec![0u8; 10];
        let src_port = 1234u16;
        let dst_port = 5678u16;
        raw_no_csum[0..2].copy_from_slice(&src_port.to_be_bytes());
        raw_no_csum[2..4].copy_from_slice(&dst_port.to_be_bytes());
        raw_no_csum[4..6].copy_from_slice(&10u16.to_be_bytes());
        let adjust = transport_checksum(src, dst, PROTO_UDP, &raw_no_csum);
        let encoded = build_udp_segment(src, dst, src_port, dst_port, &adjust.to_be_bytes()).unwrap();
        assert_eq!(u16::from_be_bytes([encoded[6], encoded[7]]), 0xFFFF);
        assert!(UdpPacket::parse(src, dst, &encoded).is_ok());
    }

    #[test]
    fn tcp_round_trip_options_unknown_skip_and_bad_checksum() {
        let src = Ipv4Addr::new(10, 13, 13, 2);
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let hdr = TcpHeader {
            src_port: 54321,
            dst_port: 443,
            seq_num: 0x0102_0304,
            ack_num: 0x0506_0708,
            flags: TCP_FLAG_SYN,
            window_size: 64240,
            urgent_ptr: 0,
        };
        let opts = TcpOptions {
            mss: Some(1340),
            window_scale: Some(4),
            sack_permitted: true,
        };
        let seg = build_tcp_segment(src, dst, &hdr, &opts, b"").unwrap();
        let parsed = TcpPacket::parse(src, dst, &seg).unwrap();
        assert_eq!(parsed.header, hdr);
        assert_eq!(parsed.options, opts);
        assert!(parsed.data.is_empty());

        // Window scale > 14 clamped to 14 on parse and encode.
        let mut clamped_opts = opts;
        clamped_opts.window_scale = Some(20);
        let seg_clamped = build_tcp_segment(src, dst, &hdr, &clamped_opts, b"").unwrap();
        assert_eq!(
            TcpPacket::parse(src, dst, &seg_clamped).unwrap().options.window_scale,
            Some(14)
        );

        // Build TCP segment with an unknown option (kind=253, len=4) + MSS (kind=2, len=4)
        let mut raw = Vec::new();
        raw.extend_from_slice(&hdr.src_port.to_be_bytes());
        raw.extend_from_slice(&hdr.dst_port.to_be_bytes());
        raw.extend_from_slice(&hdr.seq_num.to_be_bytes());
        raw.extend_from_slice(&hdr.ack_num.to_be_bytes());
        raw.push(7 << 4); // data_offset = 7 (28 bytes: 20 header + 8 options)
        raw.push(hdr.flags);
        raw.extend_from_slice(&hdr.window_size.to_be_bytes());
        raw.extend_from_slice(&0u16.to_be_bytes());
        raw.extend_from_slice(&hdr.urgent_ptr.to_be_bytes());
        raw.extend_from_slice(&[253, 4, 0xDE, 0xAD]); // unknown option
        raw.extend_from_slice(&[2, 4, 0x05, 0x3C]); // MSS 1340
        let csum = transport_checksum(src, dst, PROTO_TCP, &raw);
        raw[16..18].copy_from_slice(&csum.to_be_bytes());
        let parsed_unknown = TcpPacket::parse(src, dst, &raw).unwrap();
        assert_eq!(parsed_unknown.options.mss, Some(1340));

        // Bad checksum rejected
        let mut bad = seg;
        bad[14] ^= 0x01;
        assert_eq!(TcpPacket::parse(src, dst, &bad), Err(WireError::BadChecksum("TCP")));
    }
}
