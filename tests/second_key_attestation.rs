//! Second-key attestation check: accepted only with a sorry-detect
//! lean-integrity pass that names the same commit.
//!
//! The integrity inputs are saved `lean_integrity.py --json` outputs under
//! `tests/fixtures/sorry_detect_results/`. Those files carry `git_sha: null`
//! (the checked package was not a git checkout), so each case sets `git_sha`
//! here; the rest of the document is the saved output.

use std::path::PathBuf;
use two_key_gate::admit::{render_spec, sign_spec, SpecEntry};
use two_key_gate::gate::Outcome;
use two_key_gate::json::{self, Value};
use two_key_gate::second_key_attestation::{
    check_second_key_attestation, IntegrityResult, SecondKeyAttestation,
};

const SEED: [u8; 32] = [7u8; 32];
const COMMIT_A: &str = "1111111111111111111111111111111111111111";
const COMMIT_B: &str = "2222222222222222222222222222222222222222";

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sorry_detect_results")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The saved result with `git_sha` set (`None`: left as saved, null).
fn with_commit(name: &str, commit: Option<&str>) -> String {
    let mut doc = json::parse(&fixture(name)).unwrap();
    if let (Some(c), Value::Object(kv)) = (commit, &mut doc) {
        for (k, v) in kv.iter_mut() {
            if k == "git_sha" {
                *v = Value::String(c.into());
            }
        }
    }
    doc.to_compact()
}

fn spec() -> Vec<u8> {
    render_spec(
        "leanprover/lean4:v4.36.0",
        &[SpecEntry {
            module: "Clean".into(),
            constant: "Clean.t".into(),
            statement_hash: "00".repeat(32),
            definition_hash: "11".repeat(32),
        }],
    )
}

struct Signed {
    spec: Vec<u8>,
    signature: Vec<u8>,
    public_key: Vec<u8>,
}

fn signed() -> Signed {
    let spec = spec();
    let (signature, public_key) = sign_spec(&SEED, &spec);
    Signed {
        spec,
        signature: signature.to_vec(),
        public_key: public_key.to_vec(),
    }
}

fn attestation<'a>(s: &'a Signed, commit: &'a str) -> SecondKeyAttestation<'a> {
    SecondKeyAttestation {
        commit,
        spec: &s.spec,
        signature: &s.signature,
        public_key: &s.public_key,
    }
}

fn assert_rejected(check: &two_key_gate::second_key_attestation::SecondKeyCheck, reason: &str) {
    assert_eq!(check.outcome, Outcome::Refuse, "{check:?}");
    assert!(!check.accepted(), "{check:?}");
    assert!(!check.mints_capability(), "{check:?}");
    assert!(
        check.reasons.iter().any(|r| r == reason),
        "expected {reason} in {:?}",
        check.reasons
    );
}

#[test]
fn attestation_with_matching_integrity_pass_is_accepted() {
    let s = signed();
    let text = with_commit("pass_V0_real.json", Some(COMMIT_A));
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let check = check_second_key_attestation(&attestation(&s, COMMIT_A), Some(&result));
    assert_eq!(check.outcome, Outcome::Allow, "{check:?}");
    assert!(check.accepted(), "{check:?}");
    assert!(check.reasons.is_empty(), "{check:?}");
    assert_eq!(check.integrity_commit.as_deref(), Some(COMMIT_A));
    assert!(!check.mints_capability());
}

#[test]
fn attestation_without_integrity_result_is_rejected() {
    let s = signed();
    let check = check_second_key_attestation(&attestation(&s, COMMIT_A), None);
    assert_rejected(&check, "second_key:integrity_missing");
}

#[test]
fn attestation_with_failing_integrity_result_is_rejected() {
    let s = signed();
    let text = with_commit("flag_V1_sorryAx.json", Some(COMMIT_A));
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(1),
    };
    let check = check_second_key_attestation(&attestation(&s, COMMIT_A), Some(&result));
    assert_rejected(&check, "second_key:integrity_not_pass");
}

#[test]
fn attestation_with_pass_for_another_commit_is_rejected() {
    let s = signed();
    let text = with_commit("pass_V0_real.json", Some(COMMIT_B));
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let check = check_second_key_attestation(&attestation(&s, COMMIT_A), Some(&result));
    assert_rejected(&check, "second_key:integrity_commit_mismatch");
    assert_eq!(check.integrity_commit.as_deref(), Some(COMMIT_B));
}

#[test]
fn attestation_with_pass_naming_no_commit_is_rejected() {
    let s = signed();
    let text = with_commit("pass_V0_real.json", None);
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let check = check_second_key_attestation(&attestation(&s, COMMIT_A), Some(&result));
    assert_rejected(&check, "second_key:integrity_commit_missing");
}

#[test]
fn attestation_with_bad_signature_is_rejected_even_with_matching_pass() {
    let mut s = signed();
    s.signature[0] ^= 1;
    let text = with_commit("pass_V0_real.json", Some(COMMIT_A));
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let check = check_second_key_attestation(&attestation(&s, COMMIT_A), Some(&result));
    assert_rejected(&check, "second_key:bad_signature");
}

#[test]
fn attestation_with_malformed_commit_is_rejected() {
    let s = signed();
    let text = with_commit("pass_V0_real.json", Some("abc"));
    let result = IntegrityResult {
        json_text: Some(&text),
        exit_code: Some(0),
    };
    let check = check_second_key_attestation(&attestation(&s, "abc"), Some(&result));
    assert_rejected(&check, "second_key:bad_commit");
}
