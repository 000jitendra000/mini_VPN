//! Unsupported platform firewall fallback (no-op).

use std::io;

pub struct Guard;

pub fn allow_udp_port(_port: u16) -> io::Result<Guard> {
    Ok(Guard)
}
