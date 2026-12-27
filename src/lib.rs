pub mod auth;
pub mod client;
pub mod config;
pub mod crypto;
pub mod dns;
pub mod firewall;
pub mod invite;
pub mod mss;
pub mod nat;
pub mod p2p;
pub mod protocol;
pub mod rendezvous;
pub mod routing;
pub mod server;
pub mod session_api;
pub mod stun;
pub mod transport;
pub mod tun;

#[cfg(any(target_os = "windows", test))]
pub(crate) mod win_cmd;

#[cfg(target_os = "linux")]
pub(crate) mod udp_batch;

#[cfg(target_os = "android")]
pub mod android;

#[cfg(any(target_os = "android", test))]
pub mod android_jni;
