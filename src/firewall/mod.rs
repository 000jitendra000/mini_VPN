//! Firewall management for tiny-vpn host server (Task 2B).
//!
//! Exposes an RAII guard that opens the inbound UDP port on server start
//! and automatically restores the firewall state when dropped.

use std::io;

#[cfg(any(target_os = "windows", test))]
pub mod windows;

#[cfg(any(target_os = "linux", test))]
pub mod linux;

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod unsupported;

#[cfg(target_os = "linux")]
use linux::Guard as PlatformFirewallGuard;

#[cfg(target_os = "windows")]
use windows::Guard as PlatformFirewallGuard;

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
use unsupported::Guard as PlatformFirewallGuard;

/// RAII handle: removes the added firewall rule when dropped.
pub struct FirewallGuard {
    _inner: PlatformFirewallGuard,
}

#[cfg(target_os = "linux")]
pub fn allow_udp_port(port: u16) -> io::Result<FirewallGuard> {
    let _inner = linux::allow_udp_port(port)?;
    Ok(FirewallGuard { _inner })
}

#[cfg(target_os = "windows")]
pub fn allow_udp_port(port: u16) -> io::Result<FirewallGuard> {
    let _inner = windows::allow_udp_port(port)?;
    Ok(FirewallGuard { _inner })
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn allow_udp_port(port: u16) -> io::Result<FirewallGuard> {
    let _inner = unsupported::allow_udp_port(port)?;
    Ok(FirewallGuard { _inner })
}

#[cfg(target_os = "windows")]
pub fn cleanup_stale_rules() -> io::Result<()> {
    windows::cleanup_stale_rules()
}

#[cfg(not(target_os = "windows"))]
pub fn cleanup_stale_rules() -> io::Result<()> {
    Ok(())
}
