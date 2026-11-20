//! Linux firewall management via iptables.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io;
use std::process::Command;

pub struct Guard {
    port: u16,
    comment: String,
}

impl Drop for Guard {
    fn drop(&mut self) {
        println!("Firewall: Removing iptables rule for UDP port {}...", self.port);
        let args = build_remove_args(self.port, &self.comment);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        if let Err(e) = run_iptables(&arg_refs) {
            eprintln!("Firewall: Failed to remove iptables rule for UDP port {}: {e}", self.port);
        } else {
            println!("Firewall: Successfully removed iptables rule for UDP port {}", self.port);
        }
    }
}

pub fn rule_comment(pid: u32) -> String {
    format!("tiny-vpn-fw-{pid}")
}

pub fn build_add_args(port: u16, comment: &str) -> Vec<String> {
    vec![
        "-I".to_string(),
        "INPUT".to_string(),
        "1".to_string(),
        "-p".to_string(),
        "udp".to_string(),
        "--dport".to_string(),
        port.to_string(),
        "-m".to_string(),
        "comment".to_string(),
        "--comment".to_string(),
        comment.to_string(),
        "-j".to_string(),
        "ACCEPT".to_string(),
    ]
}

pub fn build_remove_args(port: u16, comment: &str) -> Vec<String> {
    vec![
        "-D".to_string(),
        "INPUT".to_string(),
        "-p".to_string(),
        "udp".to_string(),
        "--dport".to_string(),
        port.to_string(),
        "-m".to_string(),
        "comment".to_string(),
        "--comment".to_string(),
        comment.to_string(),
        "-j".to_string(),
        "ACCEPT".to_string(),
    ]
}

fn run_iptables(args: &[&str]) -> io::Result<()> {
    let output = Command::new("iptables").args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("iptables {:?} failed: {}", args, stderr.trim()),
        ));
    }
    Ok(())
}

pub fn allow_udp_port(port: u16) -> io::Result<Guard> {
    let pid = std::process::id();
    let comment = rule_comment(pid);
    let args = build_add_args(port, &comment);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    println!("Firewall: Adding iptables rule to allow inbound UDP port {port}...");
    run_iptables(&arg_refs)?;
    println!("Firewall: Inbound UDP port {port} allowed (comment '{comment}')");
    Ok(Guard { port, comment })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linux_firewall_args_helpers() {
        let comment = rule_comment(4321);
        assert_eq!(comment, "tiny-vpn-fw-4321");

        let add_args = build_add_args(9001, &comment);
        assert_eq!(
            add_args,
            vec![
                "-I", "INPUT", "1",
                "-p", "udp",
                "--dport", "9001",
                "-m", "comment",
                "--comment", "tiny-vpn-fw-4321",
                "-j", "ACCEPT",
            ]
        );

        let rm_args = build_remove_args(9001, &comment);
        assert_eq!(
            rm_args,
            vec![
                "-D", "INPUT",
                "-p", "udp",
                "--dport", "9001",
                "-m", "comment",
                "--comment", "tiny-vpn-fw-4321",
                "-j", "ACCEPT",
            ]
        );
    }
}
