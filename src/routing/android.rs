use crate::routing::RoutingConfig;
use std::io;
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};

// On Android, kernel VPN routing is managed natively via Kotlin `Builder.addRoute()`
// before FD establishment. The Rust side does not execute OS route side-effects.
// For CLI / Termux hosts using `--userspace-nat`, we still install a real `SIGINT`
// handler so Ctrl+C exits cleanly and prints final NAT statistics.

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigint(_signal: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// No-op server route guard. Server kernel NAT is not used on Android.
pub struct Guard;
pub struct ClientRouteGuard;

impl Drop for Guard {
    fn drop(&mut self) {}
}

impl Drop for ClientRouteGuard {
    fn drop(&mut self) {}
}

pub fn apply(_config: &RoutingConfig) -> io::Result<Guard> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Cannot apply server NAT routes internally on Android.",
    ))
}

pub fn current_route_to(_endpoint_ip: &str) -> io::Result<crate::routing::RouteVia> {
    // Under VpnService.protect() boundaries, this isn't actually invoked for routing rules locally in Rust.
    Ok(crate::routing::RouteVia::Gateway {
        gateway: "Android-VpnService".to_string(),
        device: "rmnet".to_string(),
    })
}

pub fn apply_client_routes(_plan: &crate::routing::ClientRoutingPlan) -> io::Result<ClientRouteGuard> {
    // Return functionally successful guard to allow loops to proceed uninhibited (Kotlin natively manages routing).
    Ok(ClientRouteGuard)
}

pub fn install_shutdown_handler() {
    unsafe {
        let mut action: libc::sigaction = mem::zeroed();
        action.sa_sigaction = handle_sigint as *const () as usize;
        action.sa_flags = 0; // deliberately not SA_RESTART
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
    }
}

pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

pub fn request_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

pub fn reset_shutdown_flag() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
}
