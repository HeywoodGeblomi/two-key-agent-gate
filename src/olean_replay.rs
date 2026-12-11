//! Replay of `.olean` files through the Lean kernel shipped with the toolchain.
//!
//! The binary is `leanchecker --fresh`, from `leanprover/lean4` tag `v4.36.0`
//! (commit `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`). The separate
//! `leanprover/lean4checker` repository is deprecated; this is the in-toolchain
//! program. `--fresh` asks that same kernel to accept every constant in the
//! environment loaded from the `.olean` files. It is not a second kernel.
//!
//! [`PIN`] is the line recorded in `lean/olean-replay-pin.txt` and in the
//! admit verdict.

use crate::crypto::{hex, sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Toolchain commit `leanchecker --fresh` is taken from.
pub const PIN: &str = "leanprover/lean4@v4.36.0 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9";

/// Status of olean replay. These three words are the only ones this type emits.
/// A crash, timeout, or unreadable checker result is not a value of this enum;
/// the caller stores `None` and holds the patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OleanReplayStatus {
    /// `leanchecker --fresh` exited 0 and the `.olean` bytes were unchanged.
    Passed,
    /// The checker rejected a declaration, or the `.olean` bytes changed.
    Failed,
    /// Replay did not run.
    NotReached,
}

impl OleanReplayStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            OleanReplayStatus::Passed => "passed",
            OleanReplayStatus::Failed => "failed",
            OleanReplayStatus::NotReached => "not_reached",
        }
    }
}

/// How the build process was placed on the network.
///
/// `unshare -n` is used when that call succeeds and the new namespace has no
/// interface except `lo`. On this agent's container that call returns
/// `Operation not permitted`. `unshare --user --map-root-user --net` is then
/// used when it succeeds and `/proc/net/dev` lists only `lo`. Otherwise the
/// build keeps the ambient network and the verdict says `ambient`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildNetwork {
    UnshareNet,
    UnshareUserNet,
    Ambient,
}

impl BuildNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            BuildNetwork::UnshareNet => "unshare_net",
            BuildNetwork::UnshareUserNet => "unshare_user_net",
            BuildNetwork::Ambient => "ambient",
        }
    }
}

/// Result of the once-per-process namespace probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Isolation {
    pub network: BuildNetwork,
    /// True only when the chosen `unshare` form ran and `/proc/net/dev`
    /// listed `lo` and no other interface. False for `ambient`.
    pub loopback_only: bool,
}

pub fn isolation() -> Isolation {
    *PROBE.get_or_init(probe_isolation)
}

static PROBE: OnceLock<Isolation> = OnceLock::new();

fn probe_isolation() -> Isolation {
    if let Some(ok) = namespace_is_loopback_only(&["-n", "--"]) {
        if ok {
            return Isolation {
                network: BuildNetwork::UnshareNet,
                loopback_only: true,
            };
        }
    }
    if let Some(ok) = namespace_is_loopback_only(&["--user", "--map-root-user", "--net", "--"]) {
        if ok {
            return Isolation {
                network: BuildNetwork::UnshareUserNet,
                loopback_only: true,
            };
        }
    }
    Isolation {
        network: BuildNetwork::Ambient,
        loopback_only: false,
    }
}

/// `Some(true)` when unshare ran and the namespace has only `lo`.
/// `Some(false)` when unshare ran but another interface was present, or the
/// listing did not contain `lo`. `None` when unshare itself failed.
fn namespace_is_loopback_only(prefix: &[&str]) -> Option<bool> {
    let mut cmd = Command::new("unshare");
    cmd.args(prefix).arg("cat").arg("/proc/net/dev");
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let ifaces = netdev_ifaces(&text);
    if ifaces.iter().any(|name| name == "lo") && ifaces.iter().all(|name| name == "lo") {
        Some(true)
    } else {
        Some(false)
    }
}

fn netdev_ifaces(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines() {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if !name.is_empty() {
            names.push(name.to_string());
        }
    }
    names
}

/// Start `bin` in the network namespace selected by [`isolation`], when one
/// was available. The returned command has no arguments yet; the caller adds
/// the program's own arguments.
pub fn wrap_command(bin: &Path, network: BuildNetwork) -> Command {
    match network {
        BuildNetwork::Ambient => Command::new(bin),
        BuildNetwork::UnshareNet => {
            let mut cmd = Command::new("unshare");
            cmd.arg("-n").arg("--").arg(bin);
            cmd
        }
        BuildNetwork::UnshareUserNet => {
            let mut cmd = Command::new("unshare");
            cmd.args(["--user", "--map-root-user", "--net", "--"])
                .arg(bin);
            cmd
        }
    }
}

/// The `.olean` files under `dir`, hashed in path order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OleanSnapshot {
    pub paths: Vec<PathBuf>,
    pub hash: String,
}

pub fn snapshot_oleans(dir: &Path) -> Result<OleanSnapshot, ()> {
    let mut paths = Vec::new();
    collect_oleans(dir, &mut paths)?;
    paths.sort();
    let hash = hash_oleans(dir, &paths)?;
    Ok(OleanSnapshot { paths, hash })
}

pub fn rehash_oleans(dir: &Path, paths: &[PathBuf]) -> Result<String, ()> {
    hash_oleans(dir, paths)
}

fn hash_oleans(dir: &Path, paths: &[PathBuf]) -> Result<String, ()> {
    let mut buf = Vec::new();
    for path in paths {
        let rel = path.strip_prefix(dir).map_err(|_| ())?;
        let rel = rel.to_string_lossy().replace('\\', "/");
        let bytes = fs::read(path).map_err(|_| ())?;
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(&sha256(&bytes));
    }
    Ok(hex(&sha256(&buf)))
}

fn collect_oleans(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ()> {
    let read = fs::read_dir(dir).map_err(|_| ())?;
    for entry in read {
        let entry = entry.map_err(|_| ())?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            collect_oleans(&path, out)?;
        } else if is_olean_name(&name) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_olean_name(name: &str) -> bool {
    name.ends_with(".olean") || name.contains(".olean.")
}

/// Clear write bits on the snapshotted files. A later `chmod` by the same
/// user still succeeds; the hash taken after replay is what detects a write.
pub fn set_readonly(paths: &[PathBuf]) -> Result<(), ()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in paths {
            let meta = fs::metadata(path).map_err(|_| ())?;
            let mut perm = meta.permissions();
            perm.set_mode(perm.mode() & !0o222);
            fs::set_permissions(path, perm).map_err(|_| ())?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = paths;
    }
    Ok(())
}

/// What a finished `leanchecker` process printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayClass {
    /// Exit 0 and no kernel-rejection text.
    Passed,
    /// Non-zero exit and a kernel or replay rejection.
    Failed,
    /// Non-zero exit whose text is not a rejection, or exit 0 that also
    /// prints a rejection. Not a pass.
    Unreadable,
    /// The checker could not be pointed at the module. Not a rejection of a
    /// declaration.
    Setup,
}

pub fn classify_replay(exit_ok: bool, stdout: &str, stderr: &str) -> ReplayClass {
    let text = format!("{stdout}\n{stderr}");
    if is_setup_failure(&text) && !exit_ok {
        return ReplayClass::Setup;
    }
    let rejection = is_kernel_rejection(&text);
    if exit_ok && !rejection && !is_setup_failure(&text) {
        return ReplayClass::Passed;
    }
    if exit_ok {
        return ReplayClass::Unreadable;
    }
    if rejection {
        ReplayClass::Failed
    } else {
        ReplayClass::Unreadable
    }
}

fn is_kernel_rejection(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("(kernel)")
        || lower.contains("while replaying declaration")
        || lower.contains("declaration type mismatch")
        || lower.contains("application type mismatch")
}

fn is_setup_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("could not find any oleans")
        || lower.contains("could not resolve module")
        || lower.contains("no default toolchain")
        || lower.contains("binary not found")
        || lower.contains("no such file")
        || lower.contains("does not exist")
        || lower.contains("failed to read module")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn pin_file_matches_the_constant() {
        let text = include_str!("../lean/olean-replay-pin.txt");
        let line = text.lines().next().unwrap();
        assert_eq!(line, PIN);
        assert!(PIN.contains("611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"));
        assert!(PIN.contains("v4.36.0"));
    }

    #[test]
    fn status_words_are_the_three_log_spellings() {
        assert_eq!(OleanReplayStatus::Passed.as_str(), "passed");
        assert_eq!(OleanReplayStatus::Failed.as_str(), "failed");
        assert_eq!(OleanReplayStatus::NotReached.as_str(), "not_reached");
    }

    #[test]
    fn classify_passes_only_a_quiet_zero_exit() {
        assert_eq!(classify_replay(true, "", ""), ReplayClass::Passed);
        assert_eq!(
            classify_replay(true, "replaying\n", ""),
            ReplayClass::Passed
        );
        assert_eq!(
            classify_replay(
                false,
                "",
                "uncaught exception: while replaying declaration 'Unchecked.bad':\n(kernel) declaration type mismatch"
            ),
            ReplayClass::Failed
        );
        assert_eq!(classify_replay(false, "", ""), ReplayClass::Unreadable);
        assert_eq!(classify_replay(false, "", "boom"), ReplayClass::Unreadable);
        assert_eq!(
            classify_replay(true, "", "(kernel) declaration type mismatch"),
            ReplayClass::Unreadable
        );
        assert_eq!(
            classify_replay(false, "", "Could not find any oleans for: Clean"),
            ReplayClass::Setup
        );
        assert_eq!(
            classify_replay(false, "", "error: no default toolchain configured"),
            ReplayClass::Setup
        );
    }

    #[test]
    fn snapshot_ignores_lean_sources_and_sees_olean_edits() {
        let dir = std::env::temp_dir().join(format!(
            "pcg-olean-hash-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("A.lean"), b"theorem t : True := trivial\n").unwrap();
        fs::write(dir.join("A.olean"), b"one").unwrap();
        let snap = snapshot_oleans(&dir).unwrap();
        assert_eq!(snap.paths.len(), 1);
        assert_eq!(rehash_oleans(&dir, &snap.paths).unwrap(), snap.hash);
        fs::write(dir.join("A.olean.server"), b"srv").unwrap();
        let with_server = snapshot_oleans(&dir).unwrap();
        assert_eq!(with_server.paths.len(), 2);
        assert_ne!(with_server.hash, snap.hash);
        fs::write(dir.join("A.olean"), b"two").unwrap();
        assert_ne!(rehash_oleans(&dir, &snap.paths).unwrap(), snap.hash);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn isolation_matches_what_unshare_can_do() {
        let iso = isolation();
        let plain = Command::new("unshare")
            .args(["-n", "--", "true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let user_net = Command::new("unshare")
            .args(["--user", "--map-root-user", "--net", "--", "true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if plain && namespace_is_loopback_only(&["-n", "--"]) == Some(true) {
            assert_eq!(iso.network, BuildNetwork::UnshareNet);
            assert!(iso.loopback_only);
        } else if user_net
            && namespace_is_loopback_only(&["--user", "--map-root-user", "--net", "--"])
                == Some(true)
        {
            assert_eq!(iso.network, BuildNetwork::UnshareUserNet);
            assert!(iso.loopback_only);
            assert_ne!(iso.network.as_str(), "unshare_net");
        } else {
            assert_eq!(iso.network, BuildNetwork::Ambient);
            assert!(!iso.loopback_only);
            assert_eq!(iso.network.as_str(), "ambient");
        }
    }
}
