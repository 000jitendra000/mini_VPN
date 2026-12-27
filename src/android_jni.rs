//! Minimal 4-function JNI polling bridge for Kotlin class
//! `com.tinyvpn.app.NativeBridge`.
//!
//! All JNI exports are strictly gated behind `#[cfg(target_os = "android")]`.
//! The event-to-line formatter is pure Rust so its exact wire format is
//! unit-tested on host Linux with `cargo test`.

use crate::session_api::{SessionEvent, SessionState};

/// Replaces embedded CR/LF sequences with single spaces so each event occupies
/// exactly one line in the newline-delimited string returned by `pollEvents`.
pub(crate) fn sanitize_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn state_wire_name(state: SessionState) -> &'static str {
    match state {
        SessionState::Idle => "Idle",
        SessionState::Discovering => "Discovering",
        SessionState::WaitingForAnswer => "WaitingForAnswer",
        SessionState::Punching => "Punching",
        SessionState::Handshaking => "Handshaking",
        SessionState::Connected => "Connected",
        SessionState::Stopping => "Stopping",
    }
}

/// Converts a single `SessionEvent` into one or more single-line tagged strings
/// for Kotlin parsing:
/// - `STATE|<state_name>`
/// - `OFFER|<tvpn2o:...>`
/// - `STATS|<active_tcp>|<active_udp>|<rx_bytes>|<tx_bytes>|<tcp_retransmits>`
/// - `ERROR|<message>`
/// - `LOG|<message>`
pub(crate) fn format_event_lines(event: &SessionEvent) -> Vec<String> {
    match event {
        SessionEvent::StateChanged(state) => {
            vec![format!("STATE|{}", state_wire_name(*state))]
        }
        SessionEvent::HostOfferReady {
            offer,
            lan_ip,
            stun_endpoint,
            nat_type,
        } => {
            let stun = stun_endpoint.as_deref().unwrap_or("none");
            vec![
                format!("OFFER|{}", sanitize_line(offer)),
                format!(
                    "LOG|Offer ready (LAN: {}, STUN: {}, NAT: {})",
                    sanitize_line(lan_ip),
                    sanitize_line(stun),
                    sanitize_line(nat_type)
                ),
            ]
        }
        SessionEvent::ClientAnswerReady {
            answer,
            lan_ip,
            stun_endpoint,
            nat_type,
        } => {
            let stun = stun_endpoint.as_deref().unwrap_or("none");
            vec![format!(
                "LOG|Answer ready (LAN: {}, STUN: {}, NAT: {}): {}",
                sanitize_line(lan_ip),
                sanitize_line(stun),
                sanitize_line(nat_type),
                sanitize_line(answer)
            )]
        }
        SessionEvent::Connected {
            peer_addr,
            tunnel_ip,
            mode,
        } => vec![format!(
            "LOG|Connected to {} (tunnel {}, {})",
            sanitize_line(peer_addr),
            sanitize_line(tunnel_ip),
            sanitize_line(mode)
        )],
        SessionEvent::NatStats(stats) => vec![format!(
            "STATS|{}|{}|{}|{}|{}",
            stats.active_tcp_flows,
            stats.active_udp_flows,
            stats.rx_bytes,
            stats.tx_bytes,
            stats.tcp_retransmits
        )],
        SessionEvent::Stopped(Some(err)) => vec![
            "STATE|Error".to_string(),
            format!("ERROR|{}", sanitize_line(err)),
        ],
        SessionEvent::Stopped(None) => vec!["LOG|Host session stopped".to_string()],
        SessionEvent::Log(msg) => vec![format!("LOG|{}", sanitize_line(msg))],
    }
}

pub(crate) fn format_events_batch(events: &[SessionEvent]) -> String {
    let mut lines = Vec::new();
    for event in events {
        lines.extend(format_event_lines(event));
    }
    lines.join("\n")
}

#[cfg(target_os = "android")]
mod jni_bridge {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread::JoinHandle;

    use jni::objects::{JClass, JString};
    use jni::sys::{jboolean, jstring, JNI_FALSE, JNI_TRUE};
    use jni::JNIEnv;

    use super::format_events_batch;
    use crate::session_api::{self, HostNatMode, SessionEvent};

    struct AndroidHostHandle {
        cancel: Arc<AtomicBool>,
        answer_tx: Option<Sender<String>>,
        event_rx: Receiver<SessionEvent>,
        _join_handle: JoinHandle<()>,
    }

    impl AndroidHostHandle {
        fn stop(&mut self) {
            self.cancel.store(true, Ordering::SeqCst);
            self.answer_tx.take();
        }
    }

    fn host_slot() -> &'static Mutex<Option<AndroidHostHandle>> {
        static SLOT: OnceLock<Mutex<Option<AndroidHostHandle>>> = OnceLock::new();
        SLOT.get_or_init(|| Mutex::new(None))
    }

    fn string_to_jstring(env: &JNIEnv, value: &str) -> jstring {
        match env.new_string(value) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_tinyvpn_app_NativeBridge_startHost(
        _env: JNIEnv,
        _class: JClass,
    ) -> jboolean {
        let result = catch_unwind(AssertUnwindSafe(|| {
            // Stop and detach any previous active session before starting a new one.
            let previous = {
                let mut guard = host_slot().lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            if let Some(mut old) = previous {
                old.stop();
                drop(old);
            }

            let cancel = Arc::new(AtomicBool::new(false));
            let (event_tx, event_rx) = mpsc::channel();
            let (answer_tx, answer_rx) = mpsc::channel();
            let join_handle = session_api::spawn_p2p_host(
                HostNatMode::UserspaceNat,
                Arc::clone(&cancel),
                event_tx,
                answer_rx,
            );

            let mut guard = host_slot().lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(AndroidHostHandle {
                cancel,
                answer_tx: Some(answer_tx),
                event_rx,
                _join_handle: join_handle,
            });
            JNI_TRUE
        }));

        result.unwrap_or(JNI_FALSE)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_tinyvpn_app_NativeBridge_submitAnswer(
        mut env: JNIEnv,
        _class: JClass,
        answer: JString,
    ) -> jboolean {
        let result = catch_unwind(AssertUnwindSafe(|| {
            let rust_answer: String = match env.get_string(&answer) {
                Ok(s) => s.into(),
                Err(_) => return JNI_FALSE,
            };
            let trimmed = rust_answer.trim().to_string();
            if trimmed.is_empty() {
                return JNI_FALSE;
            }

            let mut guard = host_slot().lock().unwrap_or_else(|e| e.into_inner());
            let Some(handle) = guard.as_mut() else {
                return JNI_FALSE;
            };
            let Some(tx) = handle.answer_tx.as_ref() else {
                return JNI_FALSE;
            };
            match tx.send(trimmed) {
                Ok(()) => JNI_TRUE,
                Err(_) => {
                    handle.answer_tx.take();
                    JNI_FALSE
                }
            }
        }));

        result.unwrap_or(JNI_FALSE)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_tinyvpn_app_NativeBridge_pollEvents(
        env: JNIEnv,
        _class: JClass,
    ) -> jstring {
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut events = Vec::new();
            {
                let mut guard = host_slot().lock().unwrap_or_else(|e| e.into_inner());
                if let Some(handle) = guard.as_mut() {
                    loop {
                        match handle.event_rx.try_recv() {
                            Ok(event) => events.push(event),
                            Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
                        }
                    }
                }
            }

            let payload = format_events_batch(&events);
            string_to_jstring(&env, &payload)
        }));

        result.unwrap_or_else(|_| string_to_jstring(&env, ""))
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_tinyvpn_app_NativeBridge_stopHost(
        _env: JNIEnv,
        _class: JClass,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let previous = {
                let mut guard = host_slot().lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            if let Some(mut handle) = previous {
                handle.stop();
                drop(handle);
            }
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::NatStatsSnapshot;

    #[test]
    fn sanitize_line_collapses_crlf_and_newlines() {
        assert_eq!(sanitize_line("hello\nworld\r\nfoo\rbar"), "hello world foo bar");
        assert_eq!(sanitize_line("clean"), "clean");
    }

    #[test]
    fn formats_state_offer_stats_error_and_log_lines() {
        let events = vec![
            SessionEvent::StateChanged(SessionState::WaitingForAnswer),
            SessionEvent::HostOfferReady {
                offer: "tvpn2o:abc123".to_string(),
                lan_ip: "192.168.1.50".to_string(),
                stun_endpoint: Some("203.0.113.10:54321".to_string()),
                nat_type: "Cone".to_string(),
            },
            SessionEvent::StateChanged(SessionState::Connected),
            SessionEvent::NatStats(NatStatsSnapshot {
                active_tcp_flows: 3,
                active_udp_flows: 2,
                rx_bytes: 1024,
                tx_bytes: 4096,
                tcp_retransmits: 1,
                ..NatStatsSnapshot::default()
            }),
            SessionEvent::Log("line1\nline2\r\nline3".to_string()),
            SessionEvent::Stopped(Some("boom\nreason".to_string())),
        ];

        let batch = format_events_batch(&events);
        let lines: Vec<&str> = batch.split('\n').collect();
        assert_eq!(
            lines,
            vec![
                "STATE|WaitingForAnswer",
                "OFFER|tvpn2o:abc123",
                "LOG|Offer ready (LAN: 192.168.1.50, STUN: 203.0.113.10:54321, NAT: Cone)",
                "STATE|Connected",
                "STATS|3|2|1024|4096|1",
                "LOG|line1 line2 line3",
                "STATE|Error",
                "ERROR|boom reason",
            ]
        );
    }

    #[test]
    fn empty_events_batch_is_empty_string() {
        assert_eq!(format_events_batch(&[]), "");
    }
}
