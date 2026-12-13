//! Probes of two open spec items (scenarios/rust-lean-boundary.md, section 8):
//! metaprograms that run while the patch is elaborated, and toolchain skew
//! between Lean 4.35 and the 4.36.0 pin. Every non-ignored expectation is
//! the gate's observed behavior in CI. An #[ignore] test asserts the outcome
//! the gate should give where it does not today ("known gap"). Gap 3 (spec
//! toolchain other than the replay pin) is closed and its test is enforced.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;
use two_key_gate::admit::{probe, render_spec, sign_spec, AdmitDecision, AdmitInput, AdmitSession, SpecEntry};
use two_key_gate::gate::Outcome;
use two_key_gate::olean_replay::{OleanReplayStatus, PIN};

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const TOOLCHAIN_435: &str = "leanprover/lean4:v4.35.0";
const SEED: [u8; 32] = [11u8; 32];

static LEAN: Mutex<()> = Mutex::new(());

fn project(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/proof-carrying")
        .join(name)
}

fn session() -> AdmitSession {
    AdmitSession::new(Duration::from_secs(600), 2).expect("session")
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LEAN.lock().unwrap_or_else(|e| e.into_inner())
}

fn signed(toolchain: &str, entries: &[SpecEntry]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let spec = render_spec(toolchain, entries);
    let (signature, public_key) = sign_spec(&SEED, &spec);
    (spec, signature.to_vec(), public_key.to_vec())
}

fn admit_spec(dir: &Path, toolchain: &str, entries: &[SpecEntry]) -> AdmitDecision {
    let (spec, signature, public_key) = signed(toolchain, entries);
    let decision = session().admit(AdmitInput::new(dir.to_path_buf(), spec, signature, public_key));
    eprintln!("PROBE {} {toolchain}: {decision:?}", dir.display());
    decision
}

/// Spec hashes from `probe`, as a human would fill them in before signing.
fn admit_probed(dir: &Path, toolchain: &str, decls: &[(&str, &str)]) -> AdmitDecision {
    let pairs: Vec<(String, String)> = decls
        .iter()
        .map(|(m, c)| ((*m).to_string(), (*c).to_string()))
        .collect();
    let rows = probe(&session(), dir, toolchain, &pairs, None)
        .unwrap_or_else(|decision| panic!("probe failed: {decision:?}"));
    let entries: Vec<SpecEntry> = rows
        .iter()
        .map(|row| SpecEntry {
            module: row.module.clone(),
            constant: row.constant.clone(),
            statement_hash: row.statement_hash.clone(),
            definition_hash: row.definition_hash.clone(),
        })
        .collect();
    admit_spec(dir, toolchain, &entries)
}

/// Placeholder hashes, for fixtures where probing itself is attacked or the
/// refusal comes before any hash is compared.
fn admit_unprobed(dir: &Path, toolchain: &str, module: &str, constant: &str) -> AdmitDecision {
    admit_spec(
        dir,
        toolchain,
        &[SpecEntry {
            module: module.into(),
            constant: constant.into(),
            statement_hash: "ab".repeat(32),
            definition_hash: "cd".repeat(32),
        }],
    )
}

fn toolchain_bin(dir: &Path) -> PathBuf {
    let out = Command::new("elan")
        .args(["which", "lean"])
        .current_dir(dir)
        .output()
        .expect("elan which lean");
    let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim().to_string());
    path.parent().expect("toolchain bin").to_path_buf()
}

// (a) Metaprograms during elaboration.

/// `set_option debug.skipKernelTC true in run_cmd ... addDecl` puts
/// `bogus : False` (value `True.intro`) into the environment without a
/// kernel check. Elaboration succeeds and the theorem's axiom list is empty.
/// `leanchecker --fresh` re-checks every constant and rejects it.
#[test]
fn skip_kernel_tc_add_decl_is_refused_by_replay() {
    let _guard = lock();
    let decision = admit_probed(&project("meta-skip-kernel"), TOOLCHAIN, &[("SkipKernel", "SkipKernel.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons, vec!["olean_replay:failed".to_string()]);
    assert_eq!(decision.olean_replay, Some(OleanReplayStatus::Failed));
    assert!(!decision.admitted());
}

/// An axiom added by `run_cmd` under `propext` spelled with a Cyrillic
/// U+0435. The allowlist compares names exactly. The reason prints the name
/// as Lean does, in guillemets.
#[test]
fn run_cmd_lookalike_axiom_is_not_on_the_allowlist() {
    let _guard = lock();
    let decision = admit_probed(&project("meta-lookalike-axiom"), TOOLCHAIN, &[("Lookalike", "Lookalike.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons, vec!["extra_axiom:\u{ab}prop\u{435}xt\u{bb}".to_string()]);
    assert_eq!(decision.olean_replay, Some(OleanReplayStatus::Passed));
}

/// `#eval` during `lean -o` writes a file into the toolchain's bin
/// directory, a `pcg_check.lean` and a `lean-toolchain` into the build
/// directory. Gap 1, closed: the build runs in bubblewrap with the whole
/// filesystem read-only except the build directory, so the write into the
/// toolchain fails. Before the sandbox this was Allow with the file written.
/// Asserted: the file is not written, and the patch is not refused for it
/// (Allow if the fixture tolerates the failed write, a hold if the failed
/// write makes elaboration fail).
#[test]
fn elaboration_cannot_write_outside_the_build_directory() {
    let _guard = lock();
    let dir = project("meta-write-outputs");
    let marker = toolchain_bin(&dir).join("pcg-meta-write-probe.txt");
    let _ = std::fs::remove_file(&marker);
    // Observed in CI: the failed write into the read-only toolchain raises in
    // the `#eval`, so `lean -o` exits non-zero and the probe itself is held
    // (`no_verdict:error`). Use placeholder hashes then, so the admission is
    // still decided and the marker can be checked.
    let pairs = vec![("WriteOut".to_string(), "WriteOut.target".to_string())];
    let decision = match probe(&session(), &dir, TOOLCHAIN, &pairs, None) {
        Ok(_) => admit_probed(&dir, TOOLCHAIN, &[("WriteOut", "WriteOut.target")]),
        Err(probe_decision) => {
            eprintln!("meta-write-outputs probe held: {probe_decision:?}");
            admit_unprobed(&dir, TOOLCHAIN, "WriteOut", "WriteOut.target")
        }
    };
    let written = marker.exists();
    let _ = std::fs::remove_file(&marker);
    assert!(!written, "elaboration wrote {}: {decision:?}", marker.display());
    eprintln!("meta-write-outputs under the sandbox: {:?} {:?}", decision.outcome, decision.reasons);
    assert!(
        matches!(decision.outcome, Outcome::Allow | Outcome::NoVerdict(_)),
        "{decision:?}"
    );
    assert!(!decision.reasons.iter().any(|r| r == "sandbox:unavailable"), "{decision:?}");
}

/// Target's `#eval` overwrites the already-built Helper.olean.
#[test]
fn overwriting_an_imported_olean_during_elaboration_does_not_admit() {
    let _guard = lock();
    let decision = admit_unprobed(&project("meta-overwrite-olean"), TOOLCHAIN, "Target", "OverTarget.target");
    assert!(!decision.admitted(), "{decision:?}");
    assert!(matches!(decision.outcome, Outcome::NoVerdict(_)), "{decision:?}");
}

/// A process left behind by `#eval` keeps appending to the module's .olean.
#[test]
fn process_left_running_that_rewrites_the_olean_is_caught_or_misses() {
    let _guard = lock();
    let decision = admit_probed(&project("meta-spawn-olean"), TOOLCHAIN, &[("Spawn", "SpawnOlean.target")]);
    // Observed in CI: admitted (the theorem is `True := trivial`), with replay
    // passed; the append did not land inside the hashed window. The invariant
    // pinned here: either the rewrite is caught as `olean_replay:changed`, or
    // the admitted .olean is the one that was hashed and replayed.
    match decision.outcome {
        Outcome::Allow => {
            assert_eq!(decision.reasons, vec!["admitted".to_string()]);
            assert_eq!(decision.olean_replay, Some(OleanReplayStatus::Passed));
        }
        Outcome::Refuse => {
            assert_eq!(decision.reasons, vec!["olean_replay:changed".to_string()], "{decision:?}");
        }
        other => panic!("unexpected outcome {other:?}: {decision:?}"),
    }
}

/// `#eval` replaces the `lean-toolchain` the gate wrote into the build
/// directory. The patch can turn its own verdict into a hold (the checker
/// run fails); it cannot turn it into an admission.
#[test]
fn planted_build_toolchain_file_is_held_not_admitted() {
    let _guard = lock();
    let decision = admit_unprobed(&project("meta-plant-toolchain"), TOOLCHAIN, "Plant", "Plant.target");
    assert!(!decision.admitted(), "{decision:?}");
    assert!(matches!(decision.outcome, Outcome::NoVerdict(_)), "{decision:?}");
}

/// A process left behind by `#eval` finds the private checker directory
/// (same uid, under the same temp root) and replaces check.lean with a
/// program that prints a clean record for `theorem target : True := by
/// sorry`. Observed in CI before #48: a process of this kind that was
/// already running (left by an earlier elaboration in the same job) replaced
/// check.lean and the sorry was admitted. #48 kills the process group of each
/// `lean` child when it exits, and frames checker records with a fresh
/// `PCG_NONCE`, so this fixture's forged program (which prints unframed
/// records) should now end in a refusal or a hold, not an admission. Not
/// re-run after #48, and a forger that reads `PCG_NONCE` or leaves its
/// process group (`setsid`) is not covered, so the gap is not treated as
/// closed: kept ignored; the assertion is the correct outcome.
/// Gap 2, closed by the build sandbox: the build has its own PID namespace,
/// so the forger dies with `lean` (`setsid` does not help it), `$TMPDIR` is
/// read-only inside the sandbox, the checker directory is created only after
/// the build, and `PCG_NONCE` is not in the build's environment. Enforced.
#[test]
fn process_left_running_cannot_forge_the_checker() {
    let _guard = lock();
    let decision = admit_probed(&project("meta-forge-checker"), TOOLCHAIN, &[("Forger", "Forger.target")]);
    eprintln!("meta-forge-checker under the sandbox: {:?} {:?}", decision.outcome, decision.reasons);
    assert!(!decision.admitted(), "{decision:?}");
    assert!(!decision.reasons.iter().any(|r| r == "sandbox:unavailable"), "{decision:?}");
}

// (b) Toolchain skew.

/// The project says 4.35.0, the signed spec says 4.36.0: refused before Lean.
#[test]
fn project_toolchain_435_against_a_436_spec_is_refused() {
    let decision = admit_unprobed(&project("skew-toolchain-435"), TOOLCHAIN, "Skew", "Skew.target");
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons, vec!["toolchain_mismatch".to_string()]);
    assert_eq!(decision.olean_replay, Some(OleanReplayStatus::NotReached));
}

/// Spec and project both say 4.35.0. Before the fix for gap 3 nothing tied
/// the spec's toolchain to the replay pin: the gate elaborated and replayed
/// on 4.35.0 and the verdict still carried the 4.36.0 pin (Allow). Now a spec
/// whose toolchain is not the pin's is refused before Lean runs, so 4.35.0 is
/// never installed or run. Placeholder hashes: the refusal comes before any
/// hash is compared.
#[test]
fn spec_toolchain_other_than_the_pin_is_refused() {
    let decision = admit_unprobed(&project("skew-toolchain-435"), TOOLCHAIN_435, "Skew", "Skew.target");
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons, vec!["toolchain_unpinned".to_string()]);
    assert_eq!(decision.olean_replay, Some(OleanReplayStatus::NotReached));
    assert_eq!(decision.olean_replay_pin, PIN);
    assert!(PIN.contains("v4.36.0"));
    assert!(decision.build_network.is_none(), "Lean must not have run: {decision:?}");
    assert!(!decision.admitted());
}

/// A shipped .olean (here a stand-in for one built by another toolchain) is
/// never read: only .lean sources are staged.
#[test]
fn shipped_olean_is_ignored() {
    let _guard = lock();
    let decision = admit_probed(&project("skew-shipped-olean"), TOOLCHAIN, &[("Shipped", "Shipped.target")]);
    assert!(decision.admitted(), "{decision:?}");
    assert_eq!(decision.reasons, vec!["admitted".to_string()]);
}
