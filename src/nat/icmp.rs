//! Local virtual-gateway ICMP Echo responder.

use super::wire::{
    build_icmp_echo_reply, IcmpPacket, Ipv4Header, Ipv4Packet, ICMP_ECHO_REQUEST, PROTO_ICMP,
};

/// Respond to an ICMP Echo Request targeting the virtual gateway.
/// Returns `None` for non-echo ICMP packets or malformed checksums.
pub fn handle_local_icmp(ip: &Ipv4Packet<'_>, ip_id: u16) -> Option<Vec<u8>> {
    let icmp = IcmpPacket::parse(ip.payload).ok()?;
    if icmp.icmp_type != ICMP_ECHO_REQUEST || icmp.code != 0 {
        return None;
    }
    let echo = icmp.as_echo();
    let reply_icmp = build_icmp_echo_reply(echo.identifier, echo.sequence, echo.data);
    Ipv4Header::write_packet(ip.dst, ip.src, PROTO_ICMP, ip_id, 64, &reply_icmp).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::wire::{build_icmp_echo_request, ICMP_ECHO_REPLY};
    use std::net::Ipv4Addr;

    #[test]
    fn responds_to_gateway_echo_request_with_valid_reply() {
        let client_ip = Ipv4Addr::new(10, 13, 13, 2);
        let gateway_ip = Ipv4Addr::new(10, 13, 13, 1);
        let payload = b"tiny-vpn-userspace-ping";
        let req_icmp = build_icmp_echo_request(0x4242, 3, payload);
        let req_ip = Ipv4Header::write_packet(client_ip, gateway_ip, PROTO_ICMP, 10, 64, &req_icmp).unwrap();
        let parsed_req = Ipv4Packet::parse(&req_ip).unwrap();

        let reply_raw = handle_local_icmp(&parsed_req, 77).expect("expected echo reply");
        let parsed_reply_ip = Ipv4Packet::parse(&reply_raw).unwrap();
        assert_eq!(parsed_reply_ip.src, gateway_ip);
        assert_eq!(parsed_reply_ip.dst, client_ip);
        assert_eq!(parsed_reply_ip.protocol, PROTO_ICMP);
        assert_eq!(parsed_reply_ip.ttl, 64);

        let parsed_reply_icmp = IcmpPacket::parse(parsed_reply_ip.payload).unwrap();
        assert_eq!(parsed_reply_icmp.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(parsed_reply_icmp.code, 0);
        let echo = parsed_reply_icmp.as_echo();
        assert_eq!(echo.identifier, 0x4242);
        assert_eq!(echo.sequence, 3);
        assert_eq!(echo.data, payload);
    }

    #[test]
    fn ignores_bad_checksum_and_non_echo_icmp() {
        let client_ip = Ipv4Addr::new(10, 13, 13, 2);
        let gateway_ip = Ipv4Addr::new(10, 13, 13, 1);
        let mut req_icmp = build_icmp_echo_request(1, 1, b"abc");
        req_icmp[8] ^= 0xFF; // corrupt ICMP checksum
        let req_ip = Ipv4Header::write_packet(client_ip, gateway_ip, PROTO_ICMP, 1, 64, &req_icmp).unwrap();
        let parsed = Ipv4Packet::parse(&req_ip).unwrap();
        assert!(handle_local_icmp(&parsed, 2).is_none());

        let reply_icmp = build_icmp_echo_reply(1, 1, b"abc");
        let reply_ip = Ipv4Header::write_packet(client_ip, gateway_ip, PROTO_ICMP, 3, 64, &reply_icmp).unwrap();
        let parsed_reply = Ipv4Packet::parse(&reply_ip).unwrap();
        assert!(handle_local_icmp(&parsed_reply, 4).is_none());
    }
}
