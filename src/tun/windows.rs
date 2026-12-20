//! Windows Wintun packet device backend (Stage 4).
use std::io;
use std::sync::{Arc, Mutex, Weak};
use wintun::{Adapter, Session};

pub struct Device {
    #[allow(dead_code)] // Retained to keep the Wintun adapter alive
    adapter: Arc<Adapter>,
    session: Arc<Session>,
}

pub struct Reader {
    session: Arc<Session>,
}

pub struct Writer {
    session: Arc<Session>,
}

fn validate_interface_name(name: &str) -> io::Result<()> {
    if name.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name cannot be empty"));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ' ') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface name '{name}' contains invalid characters"),
        ));
    }
    Ok(())
}

fn run_powershell(command: &str) -> io::Result<String> {
    crate::win_cmd::run_powershell(command)
}

#[cfg(has_embedded_wintun)]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../../assets/wintun/amd64/wintun.dll");

#[cfg(has_embedded_wintun)]
fn load_embedded_wintun() -> io::Result<wintun::Wintun> {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join("tiny-vpn");
    std::fs::create_dir_all(&dir)?;
    let dll_path = dir.join("wintun-0.14.dll");

    let need_write = match std::fs::read(&dll_path) {
        Ok(existing) => {
            if existing.len() != EMBEDDED_WINTUN_DLL.len() {
                true
            } else {
                let existing_hash = Sha256::digest(&existing);
                let embedded_hash = Sha256::digest(EMBEDDED_WINTUN_DLL);
                existing_hash != embedded_hash
            }
        }
        Err(_) => true,
    };

    if need_write {
        std::fs::write(&dll_path, EMBEDDED_WINTUN_DLL)?;
    }

    unsafe { wintun::load_from_path(&dll_path) }.map_err(|e| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("Failed to load embedded wintun.dll from {}: {e}", dll_path.display()),
        )
    })
}

fn load_wintun() -> io::Result<wintun::Wintun> {
    // 1. Explicit WINTUN_DLL_PATH env var (if set)
    if let Ok(path) = std::env::var("WINTUN_DLL_PATH") {
        return unsafe { wintun::load_from_path(&path) }.map_err(|e| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Failed to load WINTUN_DLL_PATH='{path}': {e}"),
            )
        });
    }

    // 2. Embedded wintun.dll (if compiled with has_embedded_wintun)
    #[cfg(has_embedded_wintun)]
    {
        match load_embedded_wintun() {
            Ok(w) => return Ok(w),
            Err(e) => eprintln!("Warning: Failed to load embedded wintun.dll: {e}. Falling back to system path..."),
        }
    }

    // 3. Existing fallback (wintun.dll next to exe / current dir / system PATH via wintun::load())
    unsafe { wintun::load() }.map_err(|e| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("Failed to load wintun.dll (try setting WINTUN_DLL_PATH): {e}"),
        )
    })
}

pub fn create_raw_device(
    name: &str,
    address: (u8, u8, u8, u8),
    netmask: (u8, u8, u8, u8),
    mtu: u16,
) -> io::Result<Device> {
    validate_interface_name(name)?;
    let wintun = load_wintun()?;
    
    let adapter = match wintun::Adapter::open(&wintun, name) {
        Ok(a) => a,
        Err(_) => wintun::Adapter::create(&wintun, name, "TinyVPN", None).map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to create Wintun adapter: {e}")))?
    };

    adapter.set_network_addresses_tuple(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(address.0, address.1, address.2, address.3)),
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(netmask.0, netmask.1, netmask.2, netmask.3)),
        None
    ).map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to configure Wintun IP/Netmask: {e}")))?;

    let mtu_cmd = format!(
        "Set-NetIPInterface -InterfaceAlias '{}' -AddressFamily IPv4 -NlMtuBytes {} -ErrorAction Stop",
        name, mtu
    );
    run_powershell(&mtu_cmd)?;

    let session = adapter.start_session(wintun::MAX_RING_CAPACITY).map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to start Wintun session: {e}")))?;
    let session = Arc::new(session);

    if let Ok(mut guard) = ACTIVE_SESSION.lock() {
        *guard = Some(Arc::downgrade(&session));
    }

    Ok(Device { adapter, session })
}

impl Device {
    pub fn split(self) -> (Reader, Writer) {
        (Reader { session: Arc::clone(&self.session) }, Writer { session: self.session })
    }
}

fn copy_wintun_packet(packet: wintun::Packet, buf: &mut [u8]) -> io::Result<usize> {
    let bytes = packet.bytes();
    let len = bytes.len();
    if len > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "packet larger than buffer",
        ));
    }
    buf[..len].copy_from_slice(bytes);
    Ok(len)
}

fn map_wintun_receive_error(err: wintun::Error) -> io::Error {
    match err {
        wintun::Error::ShuttingDown => {
            io::Error::new(io::ErrorKind::Interrupted, "session shutting down")
        }
        e => io::Error::new(io::ErrorKind::Other, format!("Wintun receive error: {e}")),
    }
}

impl Reader {
    pub fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Lock-free fast path: drain already-queued packets from the Wintun ring
        // without blocking on kernel event handles.
        match self.session.try_receive() {
            Ok(Some(packet)) => return copy_wintun_packet(packet, buf),
            Ok(None) => {}
            Err(err) => return Err(map_wintun_receive_error(err)),
        }

        match self.session.receive_blocking() {
            Ok(packet) => copy_wintun_packet(packet, buf),
            Err(err) => Err(map_wintun_receive_error(err)),
        }
    }
}

impl Writer {
    pub fn write_packet(&mut self, buf: &[u8]) -> io::Result<()> {
        let size = buf.len();
        if size > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet too big for wintun",
            ));
        }
        match self.session.allocate_send_packet(size as u16) {
            Ok(mut packet) => {
                packet.bytes_mut().copy_from_slice(buf);
                self.session.send_packet(packet);
                Ok(())
            }
            // Ring buffer temporarily full under download burst: drop this packet
            // cleanly like a standard NIC TX queue so TCP congestion control backs off.
            Err(wintun::Error::Io(ref io_err))
                if io_err.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW as i32) =>
            {
                Ok(())
            }
            Err(e) => Err(io::Error::new(
                io::ErrorKind::Other,
                format!("Wintun alloc error: {e}"),
            )),
        }
    }
}

static ACTIVE_SESSION: Mutex<Option<Weak<Session>>> = Mutex::new(None);

pub fn shutdown_active_sessions() {
    if let Ok(guard) = ACTIVE_SESSION.lock() {
        if let Some(weak) = guard.as_ref() {
            if let Some(session) = weak.upgrade() {
                let _ = session.shutdown();
            }
        }
    }
}

pub fn run() -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Standalone tun test not implemented for Windows"))
}
