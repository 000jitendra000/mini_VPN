//! Destination security policy for the userspace NAT engine.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatPolicy {
    pub gateway_ip: Ipv4Addr,
    pub client_ip: Ipv4Addr,
    pub allow_private_lan: bool,
}

impl Default for NatPolicy {
    fn default() -> Self {
        Self {
            gateway_ip: Ipv4Addr::new(10, 13, 13, 1),
            client_ip: Ipv4Addr::new(10, 13, 13, 2),
            allow_private_lan: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketAction {
    LocalGateway,
    ForwardPublic,
    Drop(&'static str),
}

impl NatPolicy {
    pub fn classify_destination(&self, dst: Ipv4Addr) -> PacketAction {
        if dst == self.gateway_ip {
            return PacketAction::LocalGateway;
        }
        if dst == self.client_ip {
            return PacketAction::Drop("client IP");
        }

        let o = dst.octets();
        // Always blocked non-routable / special-purpose ranges
        if o[0] == 0 {
            return PacketAction::Drop("unspecified 0.0.0.0/8");
        }
        if o[0] == 127 {
            return PacketAction::Drop("loopback 127.0.0.0/8");
        }
        if o[0] == 169 && o[1] == 254 {
            return PacketAction::Drop("link-local 169.254.0.0/16");
        }
        if (o[0] & 0xF0) == 224 {
            return PacketAction::Drop("multicast 224.0.0.0/4");
        }
        if (o[0] & 0xF0) == 240 {
            return PacketAction::Drop("reserved/broadcast 240.0.0.0/4");
        }

        if !self.allow_private_lan {
            // CGNAT 100.64.0.0/10
            if o[0] == 100 && (64..=127).contains(&o[1]) {
                return PacketAction::Drop("CGNAT 100.64.0.0/10");
            }
            // RFC 1918 private ranges
            if o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
            {
                return PacketAction::Drop("RFC1918 private network");
            }
        }

        PacketAction::ForwardPublic
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_gateway_public_and_blocked_destinations() {
        let policy = NatPolicy::default();
        assert_eq!(
            policy.classify_destination(Ipv4Addr::new(10, 13, 13, 1)),
            PacketAction::LocalGateway
        );
        assert_eq!(
            policy.classify_destination(Ipv4Addr::new(1, 1, 1, 1)),
            PacketAction::ForwardPublic
        );
        assert_eq!(
            policy.classify_destination(Ipv4Addr::new(8, 8, 8, 8)),
            PacketAction::ForwardPublic
        );

        for blocked in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(10, 13, 13, 2),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(172, 16, 0, 1),
        ] {
            assert!(
                matches!(policy.classify_destination(blocked), PacketAction::Drop(_)),
                "expected {blocked} to be dropped"
            );
        }
    }

    #[test]
    fn allow_private_lan_permits_rfc1918_and_still_blocks_loopback() {
        let policy = NatPolicy {
            allow_private_lan: true,
            ..NatPolicy::default()
        };
        assert_eq!(
            policy.classify_destination(Ipv4Addr::new(192, 168, 1, 1)),
            PacketAction::ForwardPublic
        );
        assert_eq!(
            policy.classify_destination(Ipv4Addr::new(10, 0, 0, 5)),
            PacketAction::ForwardPublic
        );
        assert_eq!(
            policy.classify_destination(Ipv4Addr::new(100, 64, 0, 1)),
            PacketAction::ForwardPublic
        );
        assert!(matches!(
            policy.classify_destination(Ipv4Addr::new(127, 0, 0, 1)),
            PacketAction::Drop(_)
        ));
    }
}
