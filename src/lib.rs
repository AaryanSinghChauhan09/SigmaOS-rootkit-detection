//! rootkit-detection — chkrootkit/rkhunter-style integrity checks plus
//! backend dispatch.
//!
//! Checks (dependency-free, read-only):
//! - processes running deleted/unlinked executables (`/proc/*/exe`)
//! - processes hiding via empty cmdline without kernel-thread markers
//! - executable files in world-writable dirs (/tmp, /dev/shm, /var/tmp)
//! - suspicious hidden entries (`.`-prefixed non-`.`/`..` in /tmp, /dev)
//! - `LD_PRELOAD`/`LD_LIBRARY_PATH` injection in process environments
//! - unexpected entries in /etc/ld.so.preload
#![forbid(unsafe_code)]
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

/// Locate a backend binary on PATH or in sbin dirs.
pub fn find_backend(name: &str) -> Option<String> {
    let mut cands = vec![name.to_string()];
    for d in [
        "/usr/sbin",
        "/sbin",
        "/usr/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
    ] {
        cands.push(format!("{d}/{name}"));
    }
    cands.into_iter().find(|c| PathBuf::from(c).exists())
}

/// Run backend with args.
pub fn run_backend(name: &str, args: &[OsString]) -> std::io::Result<Option<ExitStatus>> {
    match find_backend(name) {
        Some(b) => Ok(Some(Command::new(b).args(args).status()?)),
        None => Ok(None),
    }
}

// ---------- findings ----------

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Suspicious,
    High,
}

/// A single detection finding.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub check: &'static str,
    pub severity: Severity,
    pub detail: String,
}

impl Finding {
    fn new(check: &'static str, severity: Severity, detail: impl Into<String>) -> Self {
        Self {
            check,
            severity,
            detail: detail.into(),
        }
    }
}

// ---------- /proc-based checks ----------

/// Numeric pid directories under `proc_root`.
fn pids(proc_root: &Path) -> Vec<u32> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(proc_root) {
        for e in rd.flatten() {
            if let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() {
                out.push(pid);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Processes whose `exe` symlink points to a deleted file.
/// (`read_link` succeeds but target has " (deleted)" suffix, or the
/// link dangles entirely.)
pub fn deleted_exe_processes(proc_root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    for pid in pids(proc_root) {
        let exe = proc_root.join(pid.to_string()).join("exe");
        match std::fs::read_link(&exe) {
            Ok(target) => {
                let s = target.to_string_lossy();
                if s.contains(" (deleted)") || !target.exists() {
                    out.push(Finding::new(
                        "deleted-exe",
                        Severity::High,
                        format!("pid {pid} running deleted binary: {s}"),
                    ));
                }
            }
            Err(_) => {
                // kernel threads have no exe — expected; a userspace
                // process that vanished mid-scan also errors, so only
                // flag when cmdline is non-empty (real process)
                let cmdline =
                    std::fs::read_to_string(proc_root.join(pid.to_string()).join("cmdline"))
                        .unwrap_or_default();
                if cmdline.contains('\0') && !cmdline.trim_matches('\0').is_empty() {
                    out.push(Finding::new(
                        "deleted-exe",
                        Severity::Suspicious,
                        format!("pid {pid}: exe unreadable but cmdline present"),
                    ));
                }
            }
        }
    }
    out
}

/// Processes with empty cmdline that are NOT kernel threads
/// (kernel threads have `[name]` comm). A userspace process with no
/// cmdline is a classic hiding technique.
pub fn hidden_processes(proc_root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    for pid in pids(proc_root) {
        let dir = proc_root.join(pid.to_string());
        let cmdline = std::fs::read_to_string(dir.join("cmdline")).unwrap_or_default();
        if !cmdline.trim_matches('\0').trim().is_empty() {
            continue;
        }
        let comm = std::fs::read_to_string(dir.join("comm")).unwrap_or_default();
        let comm = comm.trim();
        if comm.is_empty() || comm.starts_with('[') {
            continue; // kernel thread or gone
        }
        // kernel threads have an empty maps file; a userspace process
        // hiding its cmdline still has a populated maps. Missing maps
        // (vanished proc, or fake test tree) → still flag.
        if let Ok(maps) = std::fs::metadata(dir.join("maps")) {
            if maps.len() == 0 {
                continue; // kernel thread
            }
        }
        out.push(Finding::new(
            "hidden-process",
            Severity::Suspicious,
            format!("pid {pid} ({comm}) has empty cmdline"),
        ));
    }
    out
}

/// `LD_PRELOAD`/`LD_LIBRARY_PATH`/`LD_AUDIT` set in a process's
/// environment — classic injection vector.
pub fn env_injection_processes(proc_root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    for pid in pids(proc_root) {
        let env_path = proc_root.join(pid.to_string()).join("environ");
        let Ok(env) = std::fs::read(&env_path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&env);
        for var in ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"] {
            if text.contains(&format!("{var}=")) {
                out.push(Finding::new(
                    "env-injection",
                    Severity::Suspicious,
                    format!("pid {pid} has {var} set"),
                ));
            }
        }
    }
    out
}

// ---------- filesystem checks ----------

/// Executable regular files in world-writable dirs.
pub fn suspicious_execs(dirs: &[&Path]) -> Vec<Finding> {
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if p.metadata()
                    .map(|m| m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
                {
                    out.push(Finding::new(
                        "suspicious-exec",
                        Severity::Suspicious,
                        format!("executable in {}: {}", dir.display(), p.display()),
                    ));
                }
            }
        }
    }
    out
}

/// Hidden (`.`-prefixed, not `.`/`..`) entries directly inside `dir`.
/// chkrootkit flags these in /tmp and /dev.
pub fn hidden_entries(dir: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') && name != "." && name != ".." {
            out.push(Finding::new(
                "hidden-entry",
                Severity::Info,
                format!("{} in {}", name, dir.display()),
            ));
        }
    }
    out
}

/// Contents of `/etc/ld.so.preload` — any entry here forces a library
/// into every process; should normally be empty/absent.
pub fn ld_so_preload(path: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    match std::fs::read_to_string(path) {
        Ok(text) => {
            for line in text.lines() {
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') {
                    out.push(Finding::new(
                        "ld-preload",
                        Severity::High,
                        format!("ld.so.preload entry: {line}"),
                    ));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {}
    }
    out
}

/// World-writable files in sensitive config dirs that shouldn't be.
pub fn world_writable_configs(dir: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    #[cfg(unix)]
    for e in rd.flatten() {
        use std::os::unix::fs::PermissionsExt;
        let p = e.path();
        if p.is_file()
            && p.metadata()
                .map(|m| m.permissions().mode() & 0o002 != 0)
                .unwrap_or(false)
        {
            out.push(Finding::new(
                "world-writable",
                Severity::High,
                format!("{} is world-writable", p.display()),
            ));
        }
    }
    out
}

/// Run all checks against live system paths.
pub fn run_all() -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(deleted_exe_processes(Path::new("/proc")));
    out.extend(hidden_processes(Path::new("/proc")));
    out.extend(env_injection_processes(Path::new("/proc")));
    out.extend(suspicious_execs(&[
        Path::new("/tmp"),
        Path::new("/dev/shm"),
        Path::new("/var/tmp"),
    ]));
    out.extend(hidden_entries(Path::new("/tmp")));
    out.extend(hidden_entries(Path::new("/dev")));
    out.extend(ld_so_preload(Path::new("/etc/ld.so.preload")));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleted_exe_flags_dangling() {
        // fake /proc tree: pid dir with exe symlink to nonexistent path
        let root = std::env::temp_dir().join(format!("rkh-proc-{}", std::process::id()));
        let pid_dir = root.join("1234");
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(pid_dir.join("cmdline"), "evil\0").unwrap();
        std::os::unix::fs::symlink("/nonexistent/binary", pid_dir.join("exe")).unwrap();
        let findings = deleted_exe_processes(&root);
        assert!(findings.iter().any(|f| f.detail.contains("1234")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hidden_process_needs_empty_cmdline() {
        let root = std::env::temp_dir().join(format!("rkh-proc2-{}", std::process::id()));
        let pid_dir = root.join("77");
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(pid_dir.join("cmdline"), "").unwrap();
        std::fs::write(pid_dir.join("comm"), "mysvc\n").unwrap();
        let findings = hidden_processes(&root);
        assert!(findings.iter().any(|f| f.detail.contains("mysvc")));
        // kernel thread: [bracketed] comm → not flagged
        let kt = root.join("88");
        std::fs::create_dir_all(&kt).unwrap();
        std::fs::write(kt.join("cmdline"), "").unwrap();
        std::fs::write(kt.join("comm"), "[kworker]\n").unwrap();
        assert!(!hidden_processes(&root)
            .iter()
            .any(|f| f.detail.contains("88")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ld_preload_flags_entries() {
        let dir = std::env::temp_dir().join(format!("rkh-pre-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("ld.so.preload");
        std::fs::write(&p, "/evil/libhack.so\n# comment\n").unwrap();
        let f = ld_so_preload(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        // missing file → no findings
        assert!(ld_so_preload(&dir.join("nope")).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hidden_entries_skips_normal() {
        let dir = std::env::temp_dir().join(format!("rkh-hid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        std::fs::write(dir.join("visible"), b"x").unwrap();
        let f = hidden_entries(&dir);
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains(".hidden"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
