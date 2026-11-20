//! Windows firewall management via PowerShell New-NetFirewallRule.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::io;
use std::process::Command;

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
