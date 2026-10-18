# tiny-vpn

A small VPN implementation in Rust, built as a learning project. The main data path is an authenticated, encrypted UDP tunnel between TUN interfaces. It also retains earlier raw TCP and TCP-over-TUN demonstration modes.

The current implementation includes Linux and Windows TUN backends, Linux and experimental Windows server routing/NAT backends, and Windows/Linux client route management. Android contains a `VpnService`/JNI prototype. This is experimental software: it has not had a security audit and should not be used to protect sensitive traffic.

## How the UDP VPN works

`udp-client` and `udp-server` use a PSK-authenticated handshake, derive fresh per-session ChaCha20-Poly1305 keys, then relay framed IP packets over UDP. The server supports one client session at a time. Packets only reach the Internet or another network if server routing/NAT is configured and working.

The normal tunnel subnet is `10.13.13.0/24`:

| Role | Default address |
| --- | --- |
| Client | `10.13.13.1` |
| Server | `10.13.13.2` |

The Windows Internet Connection Sharing (ICS) topology swaps these addresses because ICS expects its private interface at `.1`:

| Role | `windows-ics` address |
| --- | --- |
| Client | `10.13.13.2` |
| Server | `10.13.13.1` |

## Build

Install Rust and Cargo, then build for the host platform:

```sh
cargo build --release
```

This project declares Rust edition 2024, so use a Rust toolchain that supports edition 2024 (Rust 1.85 or newer). Windows builds use the `wintun` crate and need the Wintun runtime DLL available. The backend first checks `WINTUN_DLL_PATH`; otherwise it looks for `wintun.dll` through the normal Windows DLL search path. Obtain Wintun from the [official Wintun project](https://www.wintun.net/), and follow its distribution guidance.

## Configuration and key

The default config files are `config/server.toml` and `config/client.toml`. Both sides must use the same 32-byte (64 hex character) PSK under `[crypto] key`. The key currently checked into the example configs is public and **must not be used** outside a local demo. Generate a private key, for example with OpenSSL:

```sh
openssl rand -hex 32
```

Put the generated value in both config files and keep it secret. You can pass an alternate config path as the fourth command-line argument.

Server config options:

```toml
[crypto]
key = "<same 64-character secret on both machines>"

[routing]
nat_enabled = true
# outbound_interface = "Ethernet"

[tunnel]
topology = "default"
```

`nat_enabled` defaults to `true`. On Linux, routing/NAT uses `iptables` and `ip_forward`. On Windows, the server backend first tries Windows `NetNat` and falls back to Internet Connection Sharing (ICS) when `NetNat` is unavailable. The Windows backend is experimental and requires an elevated terminal. If the ICS fallback is used, set `topology = "windows-ics"` on **both** machines so the configured addresses agree with ICS; check server output for the actual result. `outbound_interface`, when set, must be the system's network-interface alias/name used for Internet access.

Client config options:

```toml
[crypto]
key = "<same 64-character secret on both machines>"

[routing]
mode = "disabled" # disabled, split, or full
routes = ["10.20.0.0/24"] # only used by split

[dns]
enabled = false
servers = ["1.1.1.1"]
```

Client routing modes:

- `disabled` (default): do not add routes beyond the TUN interface's connected VPN-subnet route.
- `split`: send the listed IPv4 CIDRs through the tunnel.
- `full`: send all IPv4 traffic through the tunnel while pinning the VPN server endpoint to its pre-VPN route to avoid a routing loop. IPv6 full-tunnel routing is not implemented.

Linux and Windows client route changes are removed on normal shutdown and caught shutdown signals. DNS settings are currently implemented only on Linux through `resolvectl`; enabling `[dns]` on Windows returns an unsupported-platform error. In split mode, configured DNS server IPs are automatically added as `/32` routes.

## Run on Linux

Install `ip` and `iptables`. The server needs permission to create a TUN device, enable forwarding, and install NAT rules; running the processes with `sudo` is the simplest setup:

```sh
sudo ./target/release/tiny-vpn udp-server 0.0.0.0:9001
sudo ./target/release/tiny-vpn udp-client <server-ip>:9001
```

Run these in separate terminals on their respective machines. Ensure UDP port 9001 is allowed through the server firewall. For a tunnel-only server, set `nat_enabled = false` in its config. Server NAT detects the outbound interface from the default route unless `outbound_interface` is set.

For split routing, set the client's config, e.g.:

```toml
[routing]
mode = "split"
routes = ["10.20.0.0/24"]
```

For full IPv4 routing, use `mode = "full"`. Verify the server endpoint still uses the physical network route and that general IPv4 traffic uses the TUN interface.

Linux DNS configuration uses `resolvectl` link DNS and the `~.` routing domain. It requires `systemd-resolved`/`resolvectl`; the guard attempts to revert link settings when the client exits.

## Run Windows to Windows (experimental)

The Windows TUN and routing paths exist in the code, but Windows server NAT is experimental. Use this first as a point-to-point learning/demo tunnel; validate the routing and ICS behavior on your Windows version before relying on it. The server needs an elevated PowerShell/Terminal. The client also needs elevation to create the interface and install routes.

1. Build the project on each Windows machine using Rust 1.85 or newer. Ensure the architecture-matching `wintun.dll` can be loaded. For example, in PowerShell for the current terminal:

   ```powershell
   $env:WINTUN_DLL_PATH = "C:\path\to\wintun.dll"
   cargo build --release
   ```

2. Put the same private PSK in both config files. On the server, set `outbound_interface` to the Windows interface alias used for Internet access if automatic detection does not choose the right one. For example, the alias may be `Ethernet` or `Wi-Fi`.

3. Start the server from an elevated PowerShell window. The address must be reachable by the client, and Windows Firewall must allow inbound UDP on the selected port:

   ```powershell
   .\target\release\tiny-vpn.exe udp-server 0.0.0.0:9001
   ```

4. Start the client from an elevated PowerShell window on the other machine:

   ```powershell
   .\target\release\tiny-vpn.exe udp-client <server-ip>:9001
   ```

5. Keep both processes running. Confirm that both report an established session. With routing disabled, only traffic addressed to the VPN subnet is routed through the tunnel. To route selected or all IPv4 traffic from the client, configure `split` or `full` as described above. For server Internet sharing, the server must successfully configure `NetNat` or ICS; check its output for errors and the selected backend.

If server output recommends `topology = "windows-ics"`, set that in both the server and client config files and restart both processes. This uses `.1` on the server and `.2` on the client. ICS may change network settings while enabled; the code attempts to restore the state it records when the VPN exits, but this path needs testing on the target Windows configuration. If setup fails or leaves ICS/NAT enabled, inspect Windows network sharing and NAT state and restore it through Windows settings/PowerShell.

Windows DNS integration is not implemented. Do not enable `[dns]` on the Windows client.

## Android status

The repository includes a Kotlin `VpnService` and a Rust JNI entry point, but it is a prototype, not a complete end-user Android app. The Kotlin service currently hardcodes the VPN address and full IPv4 routes, and the Android Rust routing backend does not configure server NAT. Android DNS is unsupported. The Rust library must be built for Android ABIs and placed under `android/app/src/main/jniLibs`; the repository does not include a complete automated Android build/integration workflow.

## Other command modes

The CLI also retains earlier learning/demo modes:

```text
tiny-vpn server <address>                     # raw TCP byte tunnel server
tiny-vpn client <address>                     # raw TCP byte tunnel client
tiny-vpn tun                                  # standalone TUN packet dump (Linux)
tiny-vpn vpn-server <address>                 # raw TUN-over-TCP server
tiny-vpn vpn-client <address>                 # raw TUN-over-TCP client
tiny-vpn udp-server <address> [config-path]   # authenticated encrypted UDP VPN server
tiny-vpn udp-client <address> [config-path]   # authenticated encrypted UDP VPN client
```

## Known limitations

- One client session per server process; no automatic reconnect or multi-client session table.
- No replay window within an established session. AEAD authenticates packets but does not reject an otherwise valid packet replayed within that session.
- Client route management supports IPv4 only. IPv6 endpoint resolution makes split/full routing fail.
- Windows routing/NAT is experimental; Windows DNS is unsupported. Android has a client prototype but no server NAT backend or DNS integration.
- Linux DNS depends on `resolvectl`. DNS-over-HTTPS/DoT implemented inside an application may bypass OS resolver settings.
- Cleanup uses process guards and handles normal shutdown, but forced termination or a crash can leave OS routing/NAT/DNS state behind. Verify system state if a process is forcibly killed.
- This project is for learning and experimentation, has not been security audited, and is not production-ready.

## Tests

Most tests are unit tests in the Rust modules. The files under `tests/` are currently placeholders, so there is not yet comprehensive end-to-end coverage of real TUN devices, Windows NAT/ICS, or Linux routing/DNS behavior.
