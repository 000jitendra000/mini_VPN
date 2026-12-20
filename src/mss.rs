//! IPv4 TCP Maximum Segment Size (MSS) clamping (Phase 2).
//!
//! Clamps oversized TCP MSS options inside SYN / SYN-ACK segments in both
//! directions of the tunnel so path MTU stays within the 1380-byte tunnel MTU,
//! preventing silent HTTPS/TLS stalls over Wi-Fi, mobile hotspots, and CGNAT.

/// Default maximum TCP MSS for a 1380-byte tunnel MTU:
/// 1380 (tunnel MTU) - 20 (IPv4 header) - 20 (TCP header) = 1340 bytes.
pub const DEFAULT_MAX_TCP_MSS: u16 = 1340;

/// RFC 1624 incremental 16-bit one's-complement checksum update:
/// `HC' = ~(~HC + ~m + m')`.
#[inline]
fn rfc1624_update(old_checksum: u16, old_word: u16, new_word: u16) -> u16 {
    let sum = (!old_checksum as u32)
        .wrapping_add((!old_word) as u32)
        .wrapping_add(new_word as u32);
    let folded = (sum & 0xFFFF) + (sum >> 16);
    let folded = (folded & 0xFFFF) + (folded >> 16);
    !(folded as u16)
}

/// Inspect a raw IP packet and, if it is an unfragmented IPv4 TCP SYN (or
/// SYN-ACK) packet with a TCP MSS option exceeding `max_mss`, clamp the MSS
/// option in place and incrementally update the TCP checksum (RFC 1624).
///
/// Returns `true` if the packet was modified, or `false` if no clamping was
/// performed. Never panics on malformed or truncated inputs.
pub fn clamp_tcp_mss_ipv4(packet: &mut [u8], max_mss: u16) -> bool {
    if packet.len() < 40 {
        return false;
    }
    // IPv4 only
    if (packet[0] >> 4) != 4 {
        return false;
    }
    // TCP protocol (6) only
    if packet[9] != 6 {
        return false;
    }
    // Only clamp the initial unfragmented fragment (offset == 0)
    if (u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF) != 0 {
        return false;
    }

    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return false;
    }

    let tcp = &mut packet[ihl..];
    // Fast exit unless SYN flag (bit 1) is set
    if (tcp[13] & 0x02) == 0 {
        return false;
    }

    let tcp_hdr_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_hdr_len <= 20 || tcp.len() < tcp_hdr_len {
        return false;
    }

    let opts_len = tcp_hdr_len - 20;
    let mut i = 0usize;
    while i < opts_len {
        let kind = tcp[20 + i];
        if kind == 0 {
            // End of Option List
            break;
        }
        if kind == 1 {
            // NOP
            i += 1;
            continue;
        }
        if i + 1 >= opts_len {
            break;
        }
        let opt_len = tcp[20 + i + 1] as usize;
        if opt_len < 2 || i + opt_len > opts_len {
            break;
        }

        if kind == 2 && opt_len == 4 {
            let val_offset = 20 + i + 2;
            let old_mss = u16::from_be_bytes([tcp[val_offset], tcp[val_offset + 1]]);
            if old_mss <= max_mss {
                return false;
            }

            let mut csum = u16::from_be_bytes([tcp[16], tcp[17]]);
            if val_offset % 2 == 0 {
                tcp[val_offset..val_offset + 2].copy_from_slice(&max_mss.to_be_bytes());
                csum = rfc1624_update(csum, old_mss, max_mss);
            } else {
                // val_offset is odd, so the 2-byte MSS value straddles two
                // 16-bit aligned words at val_offset - 1 and val_offset + 1.
                // Both are guaranteed within tcp[..tcp_hdr_len] because
                // tcp_hdr_len is a multiple of 4 and val_offset >= 22.
                let w1_idx = val_offset - 1;
                let w2_idx = val_offset + 1;
                let old_w1 = u16::from_be_bytes([tcp[w1_idx], tcp[w1_idx + 1]]);
                let old_w2 = u16::from_be_bytes([tcp[w2_idx], tcp[w2_idx + 1]]);

                tcp[val_offset..val_offset + 2].copy_from_slice(&max_mss.to_be_bytes());

                let new_w1 = u16::from_be_bytes([tcp[w1_idx], tcp[w1_idx + 1]]);
                let new_w2 = u16::from_be_bytes([tcp[w2_idx], tcp[w2_idx + 1]]);
                csum = rfc1624_update(csum, old_w1, new_w1);
                csum = rfc1624_update(csum, old_w2, new_w2);
            }

            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
            return true;
        }

        i += opt_len;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compute_tcp_checksum(ipv4_packet: &[u8]) -> u16 {
        let ihl = ((ipv4_packet[0] & 0x0F) as usize) * 4;
        let tcp = &ipv4_packet[ihl..];
        let mut sum: u32 = 0;

        // IPv4 pseudo-header: src IP (4B), dst IP (4B), zero + proto (2B), TCP len (2B)
        for chunk in ipv4_packet[12..20].chunks_exact(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        sum += 6u32; // IPPROTO_TCP
        sum += tcp.len() as u32;

        // TCP header + payload (treating checksum field at 16..18 as zero)
        let mut idx = 0usize;
        while idx + 1 < tcp.len() {
            let word = if idx == 16 {
                0
            } else {
                u16::from_be_bytes([tcp[idx], tcp[idx + 1]])
            };
            sum += word as u32;
            idx += 2;
        }
        if idx < tcp.len() {
            sum += ((tcp[idx] as u16) << 8) as u32;
        }

        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_ipv4_tcp_syn(flags: u8, options: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let tcp_len = 20 + options.len();
        let total_len = 20 + tcp_len;
        let mut pkt = vec![0u8; total_len];

        // IPv4 header
        pkt[0] = 0x45; // v4, IHL=5 (20B)
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 13, 13, 2]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);

        // TCP header
        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&54321u16.to_be_bytes()); // src port
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes()); // dst port
        tcp[4..8].copy_from_slice(&0x11223344u32.to_be_bytes()); // seq
        tcp[12] = ((tcp_len / 4) as u8) << 4; // data offset
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes()); // window
        tcp[20..20 + options.len()].copy_from_slice(options);

        let csum = compute_tcp_checksum(&pkt);
        pkt[20 + 16..20 + 18].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    #[test]
    fn clamps_even_aligned_syn_mss_and_preserves_checksum() {
        // Option offset 0 in options => tcp offset 20, val_offset 22 (even)
        let opts = [2, 4, 0x05, 0xB4]; // MSS = 1460
        let mut pkt = build_ipv4_tcp_syn(0x02, &opts);

        assert!(clamp_tcp_mss_ipv4(&mut pkt, DEFAULT_MAX_TCP_MSS));
        assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), DEFAULT_MAX_TCP_MSS);

        let stored_csum = u16::from_be_bytes([pkt[36], pkt[37]]);
        let expected_csum = compute_tcp_checksum(&pkt);
        assert_eq!(stored_csum, expected_csum);
    }

    #[test]
    fn clamps_odd_aligned_syn_ack_mss_and_preserves_checksum() {
        // NOP-padded option => val_offset 23 (odd)
        let opts = [1, 2, 4, 0x05, 0xB4, 0, 0, 0];
        let mut pkt = build_ipv4_tcp_syn(0x12, &opts); // SYN + ACK

        assert!(clamp_tcp_mss_ipv4(&mut pkt, DEFAULT_MAX_TCP_MSS));
        assert_eq!(u16::from_be_bytes([pkt[43], pkt[44]]), DEFAULT_MAX_TCP_MSS);

        let stored_csum = u16::from_be_bytes([pkt[36], pkt[37]]);
        let expected_csum = compute_tcp_checksum(&pkt);
        assert_eq!(stored_csum, expected_csum);
    }

    #[test]
    fn smaller_or_equal_mss_is_unchanged() {
        let opts = [2, 4, 0x04, 0xB0]; // MSS = 1200
        let orig = build_ipv4_tcp_syn(0x02, &opts);
        let mut pkt = orig.clone();

        assert!(!clamp_tcp_mss_ipv4(&mut pkt, DEFAULT_MAX_TCP_MSS));
        assert_eq!(pkt, orig);
    }

    #[test]
    fn ignores_non_syn_udp_ipv6_fragmented_and_malformed_packets() {
        // Non-SYN TCP packet (ACK only)
        let opts = [2, 4, 0x05, 0xB4];
        let mut ack_pkt = build_ipv4_tcp_syn(0x10, &opts);
        assert!(!clamp_tcp_mss_ipv4(&mut ack_pkt, DEFAULT_MAX_TCP_MSS));

        // UDP packet (protocol = 17)
        let mut udp_pkt = build_ipv4_tcp_syn(0x02, &opts);
        udp_pkt[9] = 17;
        assert!(!clamp_tcp_mss_ipv4(&mut udp_pkt, DEFAULT_MAX_TCP_MSS));

        // IPv6 packet
        let mut v6_pkt = build_ipv4_tcp_syn(0x02, &opts);
        v6_pkt[0] = 0x60;
        assert!(!clamp_tcp_mss_ipv4(&mut v6_pkt, DEFAULT_MAX_TCP_MSS));

        // Fragmented IPv4 packet (non-zero fragment offset)
        let mut frag_pkt = build_ipv4_tcp_syn(0x02, &opts);
        frag_pkt[6] = 0x00;
        frag_pkt[7] = 0x01;
        assert!(!clamp_tcp_mss_ipv4(&mut frag_pkt, DEFAULT_MAX_TCP_MSS));

        // Truncated / too short inputs
        for len in [0, 1, 20, 39] {
            let mut short = vec![0x45; len];
            assert!(!clamp_tcp_mss_ipv4(&mut short, DEFAULT_MAX_TCP_MSS));
        }

        // Malformed TCP option length = 0 (must not infinite loop)
        let bad_opts = [2, 0, 0x05, 0xB4];
        let mut bad_opt_pkt = build_ipv4_tcp_syn(0x02, &bad_opts);
        assert!(!clamp_tcp_mss_ipv4(&mut bad_opt_pkt, DEFAULT_MAX_TCP_MSS));

        // Malformed option length extending past tcp_hdr_len
        let over_opts = [2, 8, 0x05, 0xB4];
        let mut over_opt_pkt = build_ipv4_tcp_syn(0x02, &over_opts);
        assert!(!clamp_tcp_mss_ipv4(&mut over_opt_pkt, DEFAULT_MAX_TCP_MSS));
    }
}
