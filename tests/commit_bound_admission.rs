//! Commit-bound signed approval wired into admission.
//!
//! `AdmitSession::admit_commit_bound` admits only when the human's signature
//! is a commit-bound approval over the spec and the commit, and the
//! attestation carries a sorry-detect lean-integrity pass whose `git_sha` is
//! that same commit.
//!
//! The admitted case uses the `clean` proof-carrying fixture and needs
//! `elan` on `PATH`, like `tests/proof_carrying.rs`. The integrity inputs are
//! saved `lean_integrity.py --json` outputs under
//! `tests/fixtures/sorry_detect_results/`, with `git_sha` set here.

use std::path::{Path, PathBuf};
use std::time::Duration;
use two_key_gate::admit::{
    probe, render_spec, sign_commit_bound_approval, sign_spec, AdmitInput, AdmitSession, SpecEntry,
};
use two_key_gate::gate::Outcome;
use two_key_gate::json::{self, Value};
use two_key_gate::second_key_attestation::IntegrityResult;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const SEED: [u8; 32] = [11u8; 32];
const COMMIT_A: &str = "1111111111111111111111111111111111111111";
const COMMIT_B: &str = "2222222222222222222222222222222222222222";

fn clean_project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/proof-carrying/clean")
}

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sorry_detect_results")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn with_commit(name: &str, commit: &str) -> String {
    let mut doc = json::parse(&fixture(name)).unwrap();
    if let Value::Object(kv) = &mut doc {
        for (k, v) in kv.iter_mut() {
            if k == "git_sha" {
                *v = Value::String(commit.into());
            }
        }
    }
    doc.to_compact()
}

fn session() -> AdmitSession {
    AdmitSession::new(Duration::from_secs(600), 2).expect("session")
}

/// The spec for `Clean.target` in the clean fixture, as the human fills it in.
fn clean_spec(dir: &Path) -> Vec<u8> {
    let pairs = vec![("Clean".to_string(), "Clean.target".to_string())];
    let rows = probe(&session(), dir, TOOLCHAIN, &pairs, None)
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
    render_spec(TOOLCHAIN, &entries)
}

fn input(dir: &Path, spec: Vec<u8>, signature: [u8; 64], public_key: [u8; 32]) -> AdmitInput {
    AdmitInput::new(dir.to_path_buf(), spec, signature.to_vec(), public_key.to_vec())
}

fn assert_refused(decision: &two_key_gate::admit::AdmitDecision, reason: &str) {
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert!(!decision.admitted(), "{decision:?}");
    assert!(
        decision.reasons.iter().any(|r| r == reason),
        "missing {reason}: {decision:?}"
    );
    // Refused before any project check ran.
    assert!(decision.theorems.is_empty(), "{decision:?}");
}

#[test]
fn signature_over_a_different_commit_is_rejected() {
    let dir = clean_project();
    let spec = clean_spec(&dir);
    // The human approved this spec for commit B; it is presented for commit A.
    let (signature, public_key) = sign_commit_bound_approval(&SEED, &spec, COMMIT_B);
    let text = with_commit("pass_V0_real.json", COMMIT_A);
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let decision = session().admit_commit_bound(
        input(&dir, spec, signature, public_key),
        COMMIT_A,
        Some(&result),
    );
    assert_refused(&decision, "second_key:bad_signature");
}

#[test]
fn signature_over_the_bare_spec_hash_is_rejected() {
    let dir = clean_project();
    let spec = clean_spec(&dir);
    // The older approval, a signature over the spec hash alone, names no commit.
    let (signature, public_key) = sign_spec(&SEED, &spec);
    let text = with_commit("pass_V0_real.json", COMMIT_A);
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let decision = session().admit_commit_bound(
        input(&dir, spec, signature, public_key),
        COMMIT_A,
        Some(&result),
    );
    assert_refused(&decision, "second_key:bad_signature");
}

#[test]
fn integrity_pass_on_a_different_commit_is_rejected() {
    let dir = clean_project();
    let spec = clean_spec(&dir);
    let (signature, public_key) = sign_commit_bound_approval(&SEED, &spec, COMMIT_A);
    let text = with_commit("pass_V0_real.json", COMMIT_B);
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let decision = session().admit_commit_bound(
        input(&dir, spec, signature, public_key),
        COMMIT_A,
        Some(&result),
    );
    assert_refused(&decision, "second_key:integrity_commit_mismatch");
}

#[test]
fn missing_integrity_result_is_rejected() {
    let dir = clean_project();
    let spec = clean_spec(&dir);
    let (signature, public_key) = sign_commit_bound_approval(&SEED, &spec, COMMIT_A);
    let decision =
        session().admit_commit_bound(input(&dir, spec, signature, public_key), COMMIT_A, None);
    assert_refused(&decision, "second_key:integrity_missing");
}

#[test]
fn matching_signature_and_pass_is_admitted() {
    let dir = clean_project();
    let spec = clean_spec(&dir);
    let (signature, public_key) = sign_commit_bound_approval(&SEED, &spec, COMMIT_A);
    let text = with_commit("pass_V0_real.json", COMMIT_A);
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let decision = session().admit_commit_bound(
        input(&dir, spec, signature, public_key),
        COMMIT_A,
        Some(&result),
    );
    assert_eq!(decision.outcome, Outcome::Allow, "{decision:?}");
    assert!(decision.admitted(), "{decision:?}");
    assert_eq!(decision.reasons, vec!["admitted".to_string()]);
}
