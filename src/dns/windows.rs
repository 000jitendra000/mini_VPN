//! Windows DNS integration via PowerShell Set-DnsClientServerAddress.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::io;
use std::net::IpAddr;
use std::process::Command;

pub struct Guard {
    tun_interface: String,
}

impl Drop for Guard {
    fn drop(&mut self) {
        println!("DNS: Reverting Windows DNS server settings for {}...", self.tun_interface);
        let revert_cmd = match build_revert_command(&self.tun_interface) {
            Ok(cmd) => cmd,
            Err(e) => {
                eprintln!("DNS: Failed to build revert command during cleanup: {e}");
                return;
            }
        };

        if let Err(e) = run_powershell(&revert_cmd) {
            eprintln!("DNS: Failed to revert Windows DNS settings for {}: {e}", self.tun_interface);
        } else {
            println!("DNS: Successfully reverted Windows DNS settings for {}", self.tun_interface);
        }
    }
}

/// Validate interface alias name against dangerous shell injection characters.
pub fn validate_interface_name(name: &str) -> io::Result<()> {
    if name.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name cannot be empty"));
    }
    // Reject quotes, semicolons, backticks, newlines, dollar signs, null bytes, etc.
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ' ') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface name '{name}' contains invalid characters"),
        ));
    }
    Ok(())
}

/// Validate that DNS server list is non-empty.
pub fn validate_dns_servers(servers: &[IpAddr]) -> io::Result<()> {
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS servers list cannot be empty",
        ));
    }
    Ok(())
}

/// Build the PowerShell command to apply DNS servers on the specified interface.
/// Format: `Set-DnsClientServerAddress -InterfaceAlias '<iface>' -ServerAddresses @('<ip1>','<ip2>')`
pub fn build_apply_command(interface: &str, servers: &[IpAddr]) -> io::Result<String> {
    validate_interface_name(interface)?;
    validate_dns_servers(servers)?;

    let server_entries: Vec<String> = servers
        .iter()
        .map(|ip| format!("'{ip}'"))
        .collect();
    let server_array = server_entries.join(",");

    Ok(format!(
        "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses @({})",
        interface, server_array
    ))
}

/// Build the PowerShell command to revert DNS servers on the specified interface.
/// Format: `Set-DnsClientServerAddress -InterfaceAlias '<iface>' -ResetServerAddresses`
pub fn build_revert_command(interface: &str) -> io::Result<String> {
    validate_interface_name(interface)?;
    Ok(format!(
        "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses",
        interface
    ))
}

fn run_powershell(command: &str) -> io::Result<String> {
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("failed to launch powershell: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "powershell command failed (status {}). Requires Administrator privileges? stderr: {}, stdout: {}",
                output.status,
                stderr.trim(),
                stdout.trim()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn apply(config: &super::DnsConfig, tun_interface: &str) -> io::Result<Guard> {
    if !config.enabled {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Cannot apply DNS configuration when enabled is false",
        ));
    }

    let cmd = build_apply_command(tun_interface, &config.servers)?;
    println!("DNS: Applying Windows DNS server settings for {}...", tun_interface);
    run_powershell(&cmd)?;
    println!("DNS: Successfully configured Windows DNS settings for {}", tun_interface);

    Ok(Guard {
        tun_interface: tun_interface.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_validate_interface_name() {
        assert!(validate_interface_name("Ethernet").is_ok());
        assert!(validate_interface_name("Wi-Fi").is_ok());
        assert!(validate_interface_name("tiny-tun-client").is_ok());
        assert!(validate_interface_name("Local Area Connection").is_ok());

        assert!(validate_interface_name("").is_err());
        assert!(validate_interface_name("tun;calc").is_err());
        assert!(validate_interface_name("tun'calc").is_err());
        assert!(validate_interface_name("tun\"calc").is_err());
        assert!(validate_interface_name("tun`calc").is_err());
        assert!(validate_interface_name("tun$calc").is_err());
        assert!(validate_interface_name("tun\ncalc").is_err());
    }

    #[test]
    fn test_validate_dns_servers() {
        assert!(validate_dns_servers(&[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]).is_ok());
        assert!(validate_dns_servers(&[]).is_err());
    }

    #[test]
    fn test_build_apply_command() {
        let servers = vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        ];
        let cmd = build_apply_command("tiny-tun-client", &servers).unwrap();
        assert_eq!(
            cmd,
            "Set-DnsClientServerAddress -InterfaceAlias 'tiny-tun-client' -ServerAddresses @('1.1.1.1','8.8.8.8','2606:4700:4700::1111')"
        );
    }

    #[test]
    fn test_build_revert_command() {
        let cmd = build_revert_command("tiny-tun-client").unwrap();
        assert_eq!(
            cmd,
            "Set-DnsClientServerAddress -InterfaceAlias 'tiny-tun-client' -ResetServerAddresses"
        );
    }

    #[test]
    fn test_build_command_rejects_invalid_inputs() {
        let servers = vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))];
        assert!(build_apply_command("bad;name", &servers).is_err());
        assert!(build_apply_command("good_name", &[]).is_err());
        assert!(build_revert_command("bad;name").is_err());
    }
}
