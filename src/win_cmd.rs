//! Windows PowerShell command helpers with resilient PATH augmentation and
//! `CREATE_NO_WINDOW` child-process suppression for GUI builds.

#[cfg(target_os = "windows")]
use std::io;
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const DEFAULT_SYSTEM_ROOT: &str = "C:\\Windows";

fn normalize_system_root(system_root: &str) -> &str {
    let trimmed = system_root.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        DEFAULT_SYSTEM_ROOT
    } else {
        trimmed
    }
}

/// Build the full `powershell.exe` executable path from `SystemRoot`.
pub fn build_powershell_path(system_root: &str) -> String {
    let root = normalize_system_root(system_root);
    format!("{root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
}

/// Ensure critical Windows system directories precede existing `PATH` entries
/// (case-insensitive deduplication).
pub fn build_augmented_path(current_path: Option<&str>, system_root: &str) -> String {
    let root = normalize_system_root(system_root);
    let required = [
        format!("{root}\\System32"),
        root.to_string(),
        format!("{root}\\System32\\Wbem"),
        format!("{root}\\System32\\WindowsPowerShell\\v1.0"),
    ];

    let existing: Vec<&str> = current_path
        .unwrap_or("")
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let mut out: Vec<String> = Vec::with_capacity(required.len() + existing.len());
    for req in required {
        let req_norm = req.trim_end_matches(['\\', '/']);
        if !out
            .iter()
            .any(|e| e.trim_end_matches(['\\', '/']).eq_ignore_ascii_case(req_norm))
        {
            out.push(req);
        }
    }

    for entry in existing {
        let entry_norm = entry.trim_end_matches(['\\', '/']);
        if !out
            .iter()
            .any(|e| e.trim_end_matches(['\\', '/']).eq_ignore_ascii_case(entry_norm))
        {
            out.push(entry.to_string());
        }
    }

    out.join(";")
}

/// Create a `powershell.exe` `Command` using the resolved `SystemRoot` path,
/// augmented `PATH`, and `CREATE_NO_WINDOW` (`0x08000000`).
#[cfg(target_os = "windows")]
pub fn powershell_command() -> Command {
    let root_opt = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let (exe, root_for_path) = match root_opt {
        Some(ref r) => (build_powershell_path(r), r.as_str()),
        None => ("powershell.exe".to_string(), DEFAULT_SYSTEM_ROOT),
    };

    let current_path = std::env::var("PATH").ok();
    let augmented_path = build_augmented_path(current_path.as_deref(), root_for_path);

    let mut cmd = Command::new(exe);
    cmd.env("PATH", augmented_path);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Execute a PowerShell command non-interactively with no window flash.
#[cfg(target_os = "windows")]
pub fn run_powershell(command: &str) -> io::Result<String> {
    let output = powershell_command()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_powershell_path() {
        assert_eq!(
            build_powershell_path("C:\\Windows"),
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        );
        assert_eq!(
            build_powershell_path("D:\\WINNT\\"),
            "D:\\WINNT\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        );
        assert_eq!(
            build_powershell_path("  "),
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        );
    }

    #[test]
    fn test_build_augmented_path() {
        let path = build_augmented_path(
            Some("c:\\windows\\system32;C:\\Tools\\bin;"),
            "C:\\Windows\\",
        );
        assert_eq!(
            path,
            "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0;C:\\Tools\\bin"
        );

        let empty_path = build_augmented_path(None, "C:\\Windows");
        assert_eq!(
            empty_path,
            "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0"
        );
    }
}
