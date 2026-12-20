//! Windows routing/NAT fallback + shutdown handler

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "system" fn ctrl_handler(_ctrl_type: u32) -> windows_sys::Win32::Foundation::BOOL {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    crate::tun::windows::shutdown_active_sessions();
    windows_sys::Win32::Foundation::TRUE
}

pub fn install_shutdown_handler() {
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
            Some(ctrl_handler),
            windows_sys::Win32::Foundation::TRUE,
        );
    }
}

pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

pub fn request_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    crate::tun::windows::shutdown_active_sessions();
}

pub fn reset_shutdown_flag() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
}

/// Helper to run powershell commands safely and surface clear errors.
fn run_powershell(command: &str) -> io::Result<String> {
    crate::win_cmd::run_powershell(command)
}

// ----------------------------------------------------------------------------
// Client Routing
// ----------------------------------------------------------------------------

pub struct ClientRouteGuard {
    added_route_deletions: Vec<String>,
}

impl Drop for ClientRouteGuard {
    fn drop(&mut self) {
        for remove_cmd in self.added_route_deletions.iter().rev() {
            if let Err(e) = run_powershell(remove_cmd) {
                eprintln!("Client: failed to remove route during cleanup: {e}");
            }
        }
        if !self.added_route_deletions.is_empty() {
            println!("Client: routing table restored to its pre-VPN state");
        }
    }
}

fn escape_ps(s: &str) -> String {
    s.replace('\'', "''")
}

/// Returns true if `err` indicates `New-NetRoute` rejected a `/32` bypass route
/// because an equivalent route or local interface address already exists
/// (including Windows System Error 87 / ObjectExists).
fn is_route_already_exists_error(err: &io::Error) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("already exists")
        || lower.contains("objectexists")
        || lower.contains("instance msft_netroute already")
        || lower.contains("(87)")
        || lower.contains("win32error 87")
        || lower.contains("parameter is incorrect")
}

fn check_slash32_route_or_local_ip_exists(destination: &str) -> bool {
    let Some(host_ip) = destination.strip_suffix("/32") else {
        return false;
    };
    let dest_esc = escape_ps(destination);
    let ip_esc = escape_ps(host_ip);
    let check_cmd = format!(
        "$r = Get-NetRoute -DestinationPrefix '{dest_esc}' -ErrorAction SilentlyContinue; \
         $a = Get-NetIPAddress -IPAddress '{ip_esc}' -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
         if ($r -or $a) {{ Write-Output 'EXISTS' }}"
    );
    match run_powershell(&check_cmd) {
        Ok(out) => out.lines().any(|line| line.trim() == "EXISTS"),
        Err(_) => false,
    }
}

pub fn apply_client_routes(plan: &super::ClientRoutingPlan) -> io::Result<ClientRouteGuard> {
    let mut added_route_deletions: Vec<String> = Vec::new();

    for route in &plan.routes {
        let is_bypass_slash32 = route.destination.ends_with("/32");

        let add_cmd: String;
        let del_cmd: String;

        match &route.via {
            super::RouteVia::Device(device) => {
                let dev_esc = escape_ps(device);
                let dest_esc = escape_ps(&route.destination);
                add_cmd = format!(
                    "New-NetRoute -DestinationPrefix '{dest_esc}' -InterfaceAlias '{dev_esc}' -PolicyStore ActiveStore -ErrorAction Stop"
                );
                del_cmd = format!(
                    "Remove-NetRoute -DestinationPrefix '{dest_esc}' -InterfaceAlias '{dev_esc}' -Confirm:$false -ErrorAction Continue"
                );
            }
            super::RouteVia::Gateway { gateway, device } => {
                let dev_esc = escape_ps(device);
                let gw_esc = escape_ps(gateway);
                let dest_esc = escape_ps(&route.destination);
                add_cmd = format!(
                    "New-NetRoute -DestinationPrefix '{dest_esc}' -NextHop '{gw_esc}' -InterfaceAlias '{dev_esc}' -PolicyStore ActiveStore -ErrorAction Stop"
                );
                del_cmd = format!(
                    "Remove-NetRoute -DestinationPrefix '{dest_esc}' -NextHop '{gw_esc}' -InterfaceAlias '{dev_esc}' -Confirm:$false -ErrorAction Continue"
                );
            }
        }

        let added_bypass_route = if is_bypass_slash32 && check_slash32_route_or_local_ip_exists(&route.destination) {
            println!(
                "Client: reusing existing route for {} (system/local route preserved on exit)",
                route.destination
            );
            false
        } else {
            match run_powershell(&add_cmd) {
                Ok(_) => true,
                Err(e) if is_bypass_slash32 && is_route_already_exists_error(&e) => {
                    println!(
                        "Client: route {} already exists on Windows (reusing existing route; preserved on exit)",
                        route.destination
                    );
                    false
                }
                Err(e) => {
                    for already_added_del in added_route_deletions.iter().rev() {
                        let _ = run_powershell(already_added_del);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!("Failed to add route {}: {}", route.destination, e),
                    ));
                }
            }
        };

        if added_bypass_route {
            println!("Client: route added: {}", route.destination);
            added_route_deletions.push(del_cmd);
        }
    }

    Ok(ClientRouteGuard {
        added_route_deletions,
    })
}

pub fn current_route_to(ip: &str) -> io::Result<super::RouteVia> {
    let ip_esc = escape_ps(ip);
    let find_cmd = format!(
        "Find-NetRoute -RemoteIPAddress '{ip_esc}' -ErrorAction Stop | Where-Object {{ $_.CimClass.CimClassName -eq 'MSFT_NetRoute' }} | Select-Object -First 1 | ForEach-Object {{ $_.NextHop + '|' + $_.InterfaceAlias }}"
    );
    let out = run_powershell(&find_cmd)?;
    super::parse_find_net_route_output(ip, &out)
}

// ----------------------------------------------------------------------------
// Server Forwarding & NAT
// ----------------------------------------------------------------------------

enum NatBackend {
    NetNat(String),
    Ics {
        public_interface: String,
        private_interface: String,
        original_scope_address: Option<String>,
        original_scope_address_backup: Option<String>,
        original_standalone_dhcp_address: Option<String>,
    },
}

pub struct Guard {
    previous_forwarding_enabled: bool,
    tun_interface: String,
    outbound_interface: String,
    enabled_outbound_forwarding: bool,
    tun_firewall_rule_name: Option<String>,
    nat_backend: Option<NatBackend>,
}

fn disable_ics_and_restore_registry(
    public_interface: &str,
    private_interface: &str,
    original_scope_address: &Option<String>,
    original_scope_address_backup: &Option<String>,
    original_standalone_dhcp_address: &Option<String>,
    log_errors: bool,
) {
    let pub_esc = escape_ps(public_interface);
    let priv_esc = escape_ps(private_interface);
    let script = format!(
        r#"
$netShare = New-Object -ComObject HNetCfg.HNetShare -ErrorAction SilentlyContinue
if ($netShare) {{
    foreach ($c in $netShare.EnumEveryConnection) {{
        $name = $netShare.NetConnectionProps($c).Name
        if ($name -eq '{pub_esc}' -or $name -eq '{priv_esc}') {{
            try {{ $netShare.INetSharingConfigurationForINetConnection($c).DisableSharing() }} catch {{}}
        }}
    }}
}}
Get-WmiObject -Namespace root\Microsoft\HomeNet -Class HNet_ConnectionProperties -ErrorAction SilentlyContinue |
    Where-Object {{ $_.IsIcsPublic -or $_.IsIcsPrivate }} |
    ForEach-Object {{ $_.IsIcsPublic = $false; $_.IsIcsPrivate = $false; try {{ [void]$_.Put() }} catch {{}} }}
Stop-Service -Name SharedAccess -Force -ErrorAction SilentlyContinue
"#
    );
    if let Err(e) = run_powershell(&script) {
        if log_errors {
            eprintln!("Server: failed to disable ICS during cleanup: {}", e);
        }
    } else if log_errors {
        println!("Server: ICS sharing disabled");
    }

    let restore_reg = |name: &str, val: &Option<String>| {
        let name_esc = escape_ps(name);
        let inner_cmd = match val {
            Some(v) => format!(
                "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Services\\SharedAccess\\Parameters' -Name '{}' -Value '{}' -ErrorAction Continue",
                name_esc,
                escape_ps(v)
            ),
            None => format!(
                "Remove-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Services\\SharedAccess\\Parameters' -Name '{}' -ErrorAction SilentlyContinue",
                name_esc
            ),
        };
        if let Err(e) = run_powershell(&inner_cmd) {
            if log_errors {
                eprintln!("Server: failed to restore registry key {} during cleanup: {}", name, e);
                eprintln!("  Manual recovery: Run PowerShell: {}", inner_cmd);
            }
        }
    };
    restore_reg("ScopeAddress", original_scope_address);
    restore_reg("ScopeAddressBackup", original_scope_address_backup);
    restore_reg("StandaloneDhcpAddress", original_standalone_dhcp_address);
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(backend) = &self.nat_backend {
            match backend {
                NatBackend::NetNat(name) => {
                    let del_nat = format!(
                        "Remove-NetNat -Name '{}' -Confirm:$false -ErrorAction Continue",
                        escape_ps(name)
                    );
                    if let Err(e) = run_powershell(&del_nat) {
                        eprintln!("Server: failed to remove NAT {}: {}", name, e);
                        eprintln!("  Manual recovery: Remove-NetNat -Name '{}' -Confirm:$false", name);
                    } else {
                        println!("Server: removed NAT {}", name);
                    }
                }
                NatBackend::Ics {
                    public_interface,
                    private_interface,
                    original_scope_address,
                    original_scope_address_backup,
                    original_standalone_dhcp_address,
                } => {
                    disable_ics_and_restore_registry(
                        public_interface,
                        private_interface,
                        original_scope_address,
                        original_scope_address_backup,
                        original_standalone_dhcp_address,
                        true,
                    );
                }
            }
        }

        if let Some(rule_name) = &self.tun_firewall_rule_name {
            let del_fw = format!(
                "Remove-NetFirewallRule -DisplayName '{}' -ErrorAction SilentlyContinue",
                escape_ps(rule_name)
            );
            if let Err(e) = run_powershell(&del_fw) {
                eprintln!(
                    "Server: failed to remove tunnel firewall rule '{}': {}",
                    rule_name, e
                );
            } else {
                println!("Server: removed tunnel firewall rule '{}'", rule_name);
            }
        }

        if self.enabled_outbound_forwarding {
            let restore_out_fwd = format!(
                "Set-NetIPInterface -InterfaceAlias '{}' -AddressFamily IPv4 -Forwarding Disabled -ErrorAction Continue",
                escape_ps(&self.outbound_interface)
            );
            if let Err(e) = run_powershell(&restore_out_fwd) {
                eprintln!(
                    "Server: failed to disable IPv4 forwarding on outbound interface '{}': {}",
                    self.outbound_interface, e
                );
            } else {
                println!(
                    "Server: IPv4 forwarding restored to disabled on {}",
                    self.outbound_interface
                );
            }
        }

        if !self.previous_forwarding_enabled {
            let restore_fwd = format!(
                "Set-NetIPInterface -InterfaceAlias '{}' -AddressFamily IPv4 -Forwarding Disabled -ErrorAction Continue",
                escape_ps(&self.tun_interface)
            );
            if let Err(e) = run_powershell(&restore_fwd) {
                eprintln!(
                    "Server: failed to disable IPv4 forwarding on tun interface: {}",
                    e
                );
            } else {
                println!(
                    "Server: IPv4 forwarding restored to disabled on {}",
                    self.tun_interface
                );
            }
        }
    }
}

fn detect_outbound_interface() -> io::Result<String> {
    let cmd = "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty InterfaceAlias";
    let iface = run_powershell(cmd)?;
    if iface.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Could not find default outbound interface",
        ))
    } else {
        Ok(iface)
    }
}

fn apply_ics_fallback(config: &super::RoutingConfig, outbound_interface: &str) -> io::Result<NatBackend> {
    println!("Server: attempting ICS fallback configuration...");

    let read_reg = |name: &str| -> io::Result<Option<String>> {
        let cmd = format!("Get-ItemPropertyValue -Path 'HKLM:\\System\\CurrentControlSet\\Services\\SharedAccess\\Parameters' -Name '{}' -ErrorAction SilentlyContinue", name);
        match run_powershell(&cmd) {
            Ok(v) if !v.is_empty() => Ok(Some(v)),
            _ => Ok(None),
        }
    };

    let original_scope_address = read_reg("ScopeAddress")?;
    let original_scope_address_backup = read_reg("ScopeAddressBackup")?;
    let original_standalone_dhcp_address = read_reg("StandaloneDhcpAddress")?;

    // Create a temporary Drop guard in case enabling fails part-way
    struct TempIcsGuard {
        public_interface: String,
        private_interface: String,
        original_scope_address: Option<String>,
        original_scope_address_backup: Option<String>,
        original_standalone_dhcp_address: Option<String>,
        sharing_enabled: bool,
    }

    impl Drop for TempIcsGuard {
        fn drop(&mut self) {
            if self.sharing_enabled {
                disable_ics_and_restore_registry(
                    &self.public_interface,
                    &self.private_interface,
                    &self.original_scope_address,
                    &self.original_scope_address_backup,
                    &self.original_standalone_dhcp_address,
                    false,
                );
            } else {
                disable_ics_and_restore_registry(
                    "",
                    "",
                    &self.original_scope_address,
                    &self.original_scope_address_backup,
                    &self.original_standalone_dhcp_address,
                    false,
                );
            }
        }
    }

    let mut temp_guard = TempIcsGuard {
        public_interface: outbound_interface.to_string(),
        private_interface: config.tun_interface.clone(),
        original_scope_address: original_scope_address.clone(),
        original_scope_address_backup: original_scope_address_backup.clone(),
        original_standalone_dhcp_address: original_standalone_dhcp_address.clone(),
        sharing_enabled: false,
    };

    let pub_esc = escape_ps(outbound_interface);
    let priv_esc = escape_ps(&config.tun_interface);

    // 1. Ensure SharedAccess startup type is not Disabled, then stop it BEFORE writing ICS registry keys
    let _ = run_powershell(
        "$sa = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue; \
         if ($sa -and $sa.StartType -eq 'Disabled') { Set-Service -Name SharedAccess -StartupType Manual -ErrorAction SilentlyContinue }; \
         Stop-Service -Name SharedAccess -Force -ErrorAction SilentlyContinue",
    );

    // 2. Override the registry for ICS Subnet Assignment while SharedAccess is stopped
    let expected_server_ip = format!(
        "{}.{}.{}.{}",
        config.address_plan.server_address.0,
        config.address_plan.server_address.1,
        config.address_plan.server_address.2,
        config.address_plan.server_address.3
    );
    let set_reg = |name: &str, val: &str| -> io::Result<()> {
        let cmd = format!(
            "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Services\\SharedAccess\\Parameters' -Name '{}' -Value '{}' -ErrorAction Stop",
            escape_ps(name),
            escape_ps(val)
        );
        run_powershell(&cmd).map(|_| ())
    };

    set_reg("ScopeAddress", &expected_server_ip)?;
    set_reg("ScopeAddressBackup", &expected_server_ip)?;
    set_reg("StandaloneDhcpAddress", &expected_server_ip)?;

    // 3. Start SharedAccess, settle 300ms, then purge ghost WMI ICS bindings and active COM sharing
    let _ = run_powershell(
        "Start-Service -Name SharedAccess -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 300",
    );
    let purge_script = r#"
Get-WmiObject -Namespace root\Microsoft\HomeNet -Class HNet_ConnectionProperties -ErrorAction SilentlyContinue |
    Where-Object { $_.IsIcsPublic -or $_.IsIcsPrivate } |
    ForEach-Object { $_.IsIcsPublic = $false; $_.IsIcsPrivate = $false; try { [void]$_.Put() } catch {} }
$m = New-Object -ComObject HNetCfg.HNetShare -ErrorAction SilentlyContinue
if ($m) {
    foreach ($c in $m.EnumEveryConnection) {
        try {
            $cfg = $m.INetSharingConfigurationForINetConnection($c)
            if ($cfg -and $cfg.SharingEnabled) {
                $cfg.DisableSharing()
            }
        } catch {}
    }
}
Start-Sleep -Milliseconds 300
"#;
    let _ = run_powershell(purge_script);

    // 4. Enable Sharing (public first, settle 200ms, then private) with 0x80040201 retry + clean rollback
    temp_guard.sharing_enabled = true;
    let enable_script = format!(
        r#"
$ErrorActionPreference = 'Stop'

function Clear-IcsState {{
    Get-WmiObject -Namespace root\Microsoft\HomeNet -Class HNet_ConnectionProperties -ErrorAction SilentlyContinue |
        Where-Object {{ $_.IsIcsPublic -or $_.IsIcsPrivate }} |
        ForEach-Object {{ $_.IsIcsPublic = $false; $_.IsIcsPrivate = $false; try {{ [void]$_.Put() }} catch {{}} }}
    $mClean = New-Object -ComObject HNetCfg.HNetShare -ErrorAction SilentlyContinue
    if ($mClean) {{
        foreach ($c in $mClean.EnumEveryConnection) {{
            try {{
                $cfg = $mClean.INetSharingConfigurationForINetConnection($c)
                if ($cfg -and $cfg.SharingEnabled) {{
                    $cfg.DisableSharing()
                }}
            }} catch {{}}
        }}
    }}
}}

function Invoke-EnableIcsPair {{
    $m = New-Object -ComObject HNetCfg.HNetShare
    $pubConf = $null
    $privConf = $null
    foreach ($c in $m.EnumEveryConnection) {{
        $name = $m.NetConnectionProps($c).Name
        $conf = $m.INetSharingConfigurationForINetConnection($c)
        if ($name -eq '{pub_esc}') {{ $pubConf = $conf }}
        if ($name -eq '{priv_esc}') {{ $privConf = $conf }}
    }}
    if ($null -eq $pubConf -or $null -eq $privConf) {{
        throw "Required interfaces not found for ICS ('{pub_esc}' -> '{priv_esc}')."
    }}
    try {{
        $pubConf.EnableSharing(0)
        Start-Sleep -Milliseconds 200
        $privConf.EnableSharing(1)
    }} catch {{
        try {{ if ($pubConf) {{ $pubConf.DisableSharing() }} }} catch {{}}
        throw
    }}
}}

try {{
    Invoke-EnableIcsPair
}} catch {{
    $firstErr = $_
    $errText = $firstErr | Out-String
    if ($errText -match '80040201|subscribers|unable to invoke') {{
        Restart-Service -Name SharedAccess -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        Clear-IcsState
        Start-Sleep -Milliseconds 300
        try {{
            Invoke-EnableIcsPair
        }} catch {{
            $retryErr = $_ | Out-String
            $sa = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue
            $mps = Get-Service -Name MpsSvc -ErrorAction SilentlyContinue
            $saState = if ($sa) {{ "$($sa.Status)/$($sa.StartType)" }} else {{ "missing" }}
            $mpsState = if ($mps) {{ "$($mps.Status)/$($mps.StartType)" }} else {{ "missing" }}
            throw "ICS EnableSharing failed after SharedAccess restart retry (SharedAccess=$saState, MpsSvc=$mpsState): $($retryErr.Trim())"
        }}
    }} else {{
        $sa = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue
        $mps = Get-Service -Name MpsSvc -ErrorAction SilentlyContinue
        $saState = if ($sa) {{ "$($sa.Status)/$($sa.StartType)" }} else {{ "missing" }}
        $mpsState = if ($mps) {{ "$($mps.Status)/$($mps.StartType)" }} else {{ "missing" }}
        throw "ICS EnableSharing failed (SharedAccess=$saState, MpsSvc=$mpsState): $($errText.Trim())"
    }}
}}
"#
    );
    run_powershell(&enable_script)?;

    // 5. Wait 300ms and inspect which IPv4 address Windows ICS actually bound to the TUN adapter
    let ip_esc = escape_ps(&expected_server_ip);
    let inspect_script = format!(
        "Start-Sleep -Milliseconds 300; \
         $ips = @(Get-NetIPAddress -InterfaceAlias '{priv_esc}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress); \
         if ($ips.Count -gt 0) {{ $ips -join ',' }} else {{ 'NONE' }}"
    );
    let ics_bound_ips = run_powershell(&inspect_script).unwrap_or_else(|_| "UNKNOWN".to_string());
    let bound_list: Vec<&str> = ics_bound_ips
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if bound_list.iter().any(|ip| *ip == expected_server_ip) && !bound_list.iter().any(|ip| *ip == "192.168.137.1") {
        println!(
            "Server (ICS): Windows ICS honored ScopeAddress ({expected_server_ip}) on '{}'",
            config.tun_interface
        );
    } else if bound_list.iter().any(|ip| *ip == "192.168.137.1") {
        eprintln!(
            "Warning: Windows ICS ignored ScopeAddress and bound 192.168.137.1; re-applying {expected_server_ip}/24 (internet NAT may require matching ICS's 192.168.137.0/24 subnet on this Windows build)."
        );
    } else {
        println!(
            "Server (ICS): Windows ICS assigned IP(s) [{}] on '{}' (expected {expected_server_ip}); re-applying {expected_server_ip}/24",
            ics_bound_ips.trim(),
            config.tun_interface
        );
    }

    // 6. Re-apply expected server IP/24, MTU, and Forwarding on the TUN adapter
    let reapply_ip_script = format!(
        r#"
$ErrorActionPreference = 'Stop'
$existing = Get-NetIPAddress -InterfaceAlias '{priv_esc}' -AddressFamily IPv4 -ErrorAction SilentlyContinue
$hasExpected = $false
foreach ($addr in $existing) {{
    if ($addr.IPAddress -eq '{ip_esc}' -and $addr.PrefixLength -eq 24) {{
        $hasExpected = $true
    }} else {{
        Remove-NetIPAddress -InterfaceAlias '{priv_esc}' -IPAddress $addr.IPAddress -Confirm:$false -ErrorAction SilentlyContinue
    }}
}}
if (-not $hasExpected) {{
    New-NetIPAddress -InterfaceAlias '{priv_esc}' -IPAddress '{ip_esc}' -PrefixLength 24 -ErrorAction Stop | Out-Null
}}
Set-NetIPInterface -InterfaceAlias '{priv_esc}' -AddressFamily IPv4 -NlMtuBytes {} -Forwarding Enabled -ErrorAction SilentlyContinue
"#,
        crate::protocol::DEFAULT_TUN_MTU
    );
    run_powershell(&reapply_ip_script)?;

    // 7. Poll and confirm the expected IPv4 address is active on the TUN interface
    let poll_script = format!(
        "for ($i=0; $i -lt 10; $i++) {{ $ip = Get-NetIPAddress -InterfaceAlias '{priv_esc}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress; if ($ip -contains '{ip_esc}') {{ Write-Output '{ip_esc}'; exit }}; Start-Sleep -Milliseconds 300 }}; Write-Output 'NONE'"
    );
    let assigned_ip = run_powershell(&poll_script)?;

    if assigned_ip.contains("NONE") || assigned_ip.trim() != expected_server_ip {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "Windows ICS failed to keep expected tunnel IP {} on '{}'",
                expected_server_ip, config.tun_interface
            ),
        ));
    }

    // Success! Forget the temp_guard (avoid running Drop) and return NatBackend::Ics
    let _ = std::mem::ManuallyDrop::new(temp_guard);

    println!("Server NAT backend: ICS fallback");
    println!(
        "Server (ICS) active IP on '{}': {}/24",
        config.tun_interface, expected_server_ip
    );

    Ok(NatBackend::Ics {
        public_interface: outbound_interface.to_string(),
        private_interface: config.tun_interface.clone(),
        original_scope_address,
        original_scope_address_backup,
        original_standalone_dhcp_address,
    })
}

pub fn apply(config: &super::RoutingConfig) -> io::Result<Guard> {
    let outbound_interface = match &config.outbound_interface {
        Some(iface) => iface.clone(),
        None => detect_outbound_interface()?,
    };

    println!(
        "Server (Windows backend): NAT outbound interface is {}",
        outbound_interface
    );

    // 1. Check and enable IPv4 forwarding on the TUN interface
    let tun_esc = escape_ps(&config.tun_interface);
    let out_esc = escape_ps(&outbound_interface);
    let fwd_cmd = format!(
        "Get-NetIPInterface -InterfaceAlias '{tun_esc}' -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1 -ExpandProperty Forwarding"
    );
    let fwd_status = run_powershell(&fwd_cmd)?;
    let previous_forwarding_enabled = fwd_status.trim().eq_ignore_ascii_case("Enabled");

    if previous_forwarding_enabled {
        println!(
            "Server: IPv4 forwarding was already enabled on {}",
            config.tun_interface
        );
    } else {
        let enable_cmd = format!(
            "Set-NetIPInterface -InterfaceAlias '{tun_esc}' -AddressFamily IPv4 -Forwarding Enabled -ErrorAction Stop"
        );
        if let Err(e) = run_powershell(&enable_cmd) {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "Failed to enable IPv4 forwarding on {}: {}",
                    config.tun_interface, e
                ),
            ));
        }
        println!(
            "Server: IPv4 forwarding enabled on {}",
            config.tun_interface
        );
    }

    // 1b. Check and enable IPv4 forwarding on the outbound interface (Wi-Fi/Ethernet)
    let out_fwd_cmd = format!(
        "Get-NetIPInterface -InterfaceAlias '{out_esc}' -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1 -ExpandProperty Forwarding"
    );
    let mut enabled_outbound_forwarding = false;
    match run_powershell(&out_fwd_cmd) {
        Ok(out_status) => {
            if out_status.trim().eq_ignore_ascii_case("Enabled") {
                println!(
                    "Server: IPv4 forwarding was already enabled on outbound interface {}",
                    outbound_interface
                );
            } else {
                let enable_out_cmd = format!(
                    "Set-NetIPInterface -InterfaceAlias '{out_esc}' -AddressFamily IPv4 -Forwarding Enabled -ErrorAction Stop"
                );
                if let Err(e) = run_powershell(&enable_out_cmd) {
                    if !previous_forwarding_enabled {
                        let _ = run_powershell(&format!(
                            "Set-NetIPInterface -InterfaceAlias '{tun_esc}' -AddressFamily IPv4 -Forwarding Disabled -ErrorAction SilentlyContinue"
                        ));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!(
                            "Failed to enable IPv4 forwarding on outbound interface '{}': {}",
                            outbound_interface, e
                        ),
                    ));
                }
                enabled_outbound_forwarding = true;
                println!(
                    "Server: IPv4 forwarding enabled on outbound interface {}",
                    outbound_interface
                );
            }
        }
        Err(e) => {
            eprintln!(
                "[WARN] Could not inspect IPv4 forwarding state on outbound interface '{}': {}",
                outbound_interface, e
            );
        }
    }

    // 1c. Best-effort allow inbound VPN subnet traffic on the TUN adapter and mark it Private
    let _ = run_powershell(&format!(
        "Set-NetConnectionProfile -InterfaceAlias '{tun_esc}' -NetworkCategory Private -ErrorAction SilentlyContinue"
    ));
    let tun_fw_name = format!("tiny-vpn-tun-{}", std::process::id());
    let subnet_esc = escape_ps(&config.vpn_subnet);
    let add_tun_fw_cmd = format!(
        "New-NetFirewallRule -DisplayName '{}' -Direction Inbound -InterfaceAlias '{tun_esc}' -RemoteAddress '{subnet_esc}' -Profile Any -Action Allow -ErrorAction Stop",
        escape_ps(&tun_fw_name)
    );
    let tun_firewall_rule_name = match run_powershell(&add_tun_fw_cmd) {
        Ok(_) => {
            println!(
                "Server: added tunnel firewall rule '{}' allowing {} on '{}'",
                tun_fw_name, config.vpn_subnet, config.tun_interface
            );
            Some(tun_fw_name)
        }
        Err(e) => {
            eprintln!(
                "[WARN] Could not add tunnel firewall rule '{}' on '{}': {}",
                tun_fw_name, config.tun_interface, e
            );
            None
        }
    };

    // 2. Clean up any stale tiny-vpn NAT rules from prior runs before creating a new one
    let _ = run_powershell(
        "Get-NetNat -Name 'tiny-vpn-nat-*' -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false -ErrorAction SilentlyContinue",
    );

    let nat_name = format!("tiny-vpn-nat-{}", std::process::id());
    let nat_cmd = format!(
        "New-NetNat -Name '{}' -InternalIPInterfaceAddressPrefix '{}' -ErrorAction Stop",
        escape_ps(&nat_name),
        escape_ps(&config.vpn_subnet)
    );
    let backend_res = match run_powershell(&nat_cmd) {
        Ok(_) => {
            println!("Server NAT backend: NetNat");
            println!(
                "Server: NAT rule created: {} for subnet {}",
                nat_name, config.vpn_subnet
            );
            Ok(NatBackend::NetNat(nat_name))
        }
        Err(netnat_err) => {
            let existing_nat = run_powershell(
                "Get-NetNat -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + '(' + $_.InternalIPInterfaceAddressPrefix + ')' } | Out-String",
            )
            .unwrap_or_default();
            let existing_nat_trimmed = existing_nat.trim();
            if existing_nat_trimmed.is_empty() {
                eprintln!(
                    "[WARN] New-NetNat failed ({}); trying Windows ICS fallback...",
                    netnat_err
                );
            } else {
                eprintln!(
                    "[WARN] New-NetNat failed because another NetNat instance is active ({}); trying Windows ICS fallback...",
                    existing_nat_trimmed.replace('\n', ", ")
                );
            }

            match apply_ics_fallback(config, &outbound_interface) {
                Ok(ics_backend) => Ok(ics_backend),
                Err(ics_err) => {
                    let netnat_hint = if existing_nat_trimmed.is_empty() {
                        "WinNAT may be unsupported on this Windows edition or blocked by Hyper-V/WSL2".to_string()
                    } else {
                        format!(
                            "an existing Get-NetNat entry ({}) occupies Windows's single WinNAT slot",
                            existing_nat_trimmed.replace('\n', ", ")
                        )
                    };
                    Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!(
                            "NAT setup failed on both WinNAT and Windows ICS.\n  \
                             - WinNAT (New-NetNat): {netnat_hint} ({netnat_err})\n  \
                             - ICS fallback (HNetCfg.HNetShare): {ics_err}\n  \
                             Fix: verify the 'Internet Connection Sharing (SharedAccess)' service is not disabled, \
                             remove conflicting NetNat rules (`Get-NetNat | Remove-NetNat`), or run with `--no-nat` for LAN/tunnel-only access."
                        ),
                    ))
                }
            }
        }
    };

    match backend_res {
        Ok(backend) => Ok(Guard {
            previous_forwarding_enabled,
            tun_interface: config.tun_interface.clone(),
            outbound_interface,
            enabled_outbound_forwarding,
            tun_firewall_rule_name,
            nat_backend: Some(backend),
        }),
        Err(e) => {
            if let Some(rule_name) = tun_firewall_rule_name {
                let _ = run_powershell(&format!(
                    "Remove-NetFirewallRule -DisplayName '{}' -ErrorAction SilentlyContinue",
                    escape_ps(&rule_name)
                ));
            }
            if enabled_outbound_forwarding {
                let _ = run_powershell(&format!(
                    "Set-NetIPInterface -InterfaceAlias '{out_esc}' -AddressFamily IPv4 -Forwarding Disabled -ErrorAction SilentlyContinue"
                ));
            }
            if !previous_forwarding_enabled {
                let _ = run_powershell(&format!(
                    "Set-NetIPInterface -InterfaceAlias '{tun_esc}' -AddressFamily IPv4 -Forwarding Disabled -ErrorAction SilentlyContinue"
                ));
            }
            Err(io::Error::new(
                io::ErrorKind::Other,
                format!("Failed to configure NAT backend: {}", e),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_construction_device_route() {
        let route = super::super::ClientRoute {
            destination: "10.20.0.0/24".to_string(),
            via: super::super::RouteVia::Device("tun0".to_string()),
        };
        assert_eq!(route.destination, "10.20.0.0/24");
        if let super::super::RouteVia::Device(dev) = route.via {
            assert_eq!(dev, "tun0");
        } else {
            panic!("Expected Device route");
        }
    }

    #[test]
    fn detects_route_already_exists_and_error_87() {
        let e1 = io::Error::new(io::ErrorKind::Other, "New-NetRoute : The object already exists. (87)");
        let e2 = io::Error::new(io::ErrorKind::Other, "Instance MSFT_NetRoute already exists");
        let e3 = io::Error::new(io::ErrorKind::Other, "The parameter is incorrect (Win32Error 87)");
        let e_other = io::Error::new(io::ErrorKind::Other, "Access is denied");

        assert!(is_route_already_exists_error(&e1));
        assert!(is_route_already_exists_error(&e2));
        assert!(is_route_already_exists_error(&e3));
        assert!(!is_route_already_exists_error(&e_other));
        assert_eq!(escape_ps("Wi-Fi's"), "Wi-Fi''s");
    }
}
