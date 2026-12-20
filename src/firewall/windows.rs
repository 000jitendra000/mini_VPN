//! Windows firewall management via PowerShell New-NetFirewallRule.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::io;

pub struct Guard {
    rule_name: String,
}

impl Drop for Guard {
    fn drop(&mut self) {
        println!("Firewall: Removing Windows firewall rule '{}'...", self.rule_name);
        let cmd = build_remove_rule_command(&self.rule_name);
        if let Err(e) = run_powershell(&cmd) {
            eprintln!("Firewall: Failed to remove Windows firewall rule '{}': {e}", self.rule_name);
        } else {
            println!("Firewall: Successfully removed Windows firewall rule '{}'", self.rule_name);
        }
    }
}

pub fn rule_name(port: u16, pid: u32) -> String {
    format!("tiny-vpn-udp-{port}-{pid}")
}

pub fn build_add_rule_command(rule_name: &str, port: u16) -> String {
    format!(
        "New-NetFirewallRule -DisplayName '{rule_name}' -Direction Inbound -Protocol UDP -LocalPort {port} -Action Allow -Profile Any -ErrorAction Stop"
    )
}

pub fn build_remove_rule_command(rule_name: &str) -> String {
    format!(
        "Remove-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue"
    )
}

#[cfg(target_os = "windows")]
fn run_powershell(command: &str) -> io::Result<String> {
    crate::win_cmd::run_powershell(command)
}

#[cfg(not(target_os = "windows"))]
fn run_powershell(_command: &str) -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "PowerShell is only available on Windows",
    ))
}

pub fn cleanup_stale_rules() -> io::Result<()> {
    run_powershell(
        "Get-NetFirewallRule -DisplayName 'tiny-vpn-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; \
         Get-NetNat -Name 'tiny-vpn-nat-*' -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false -ErrorAction SilentlyContinue; \
         Get-WmiObject -Namespace root\\Microsoft\\HomeNet -Class HNet_ConnectionProperties -ErrorAction SilentlyContinue | Where-Object { $_.IsIcsPublic -or $_.IsIcsPrivate } | ForEach-Object { $_.IsIcsPublic = $false; $_.IsIcsPrivate = $false; try { [void]$_.Put() } catch {} }",
    )
    .map(|_| ())
}

pub fn allow_udp_port(port: u16) -> io::Result<Guard> {
    let pid = std::process::id();
    let name = rule_name(port, pid);
    let cmd = build_add_rule_command(&name, port);
    println!("Firewall: Adding Windows firewall rule for UDP port {port}...");
    run_powershell(&cmd)?;
    println!("Firewall: Inbound UDP port {port} allowed via rule '{name}'");
    Ok(Guard { rule_name: name })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_firewall_rule_helpers() {
        let name = rule_name(9001, 12345);
        assert_eq!(name, "tiny-vpn-udp-9001-12345");

        let add_cmd = build_add_rule_command(&name, 9001);
        assert_eq!(
            add_cmd,
            "New-NetFirewallRule -DisplayName 'tiny-vpn-udp-9001-12345' -Direction Inbound -Protocol UDP -LocalPort 9001 -Action Allow -Profile Any -ErrorAction Stop"
        );

        let rm_cmd = build_remove_rule_command(&name);
        assert_eq!(
            rm_cmd,
            "Remove-NetFirewallRule -DisplayName 'tiny-vpn-udp-9001-12345' -ErrorAction SilentlyContinue"
        );
    }
}
