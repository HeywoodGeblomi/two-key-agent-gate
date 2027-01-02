//! Second-key attestation check: a sorry-detect lean-integrity pass for the
//! same commit.
//!
//! The second key of this gate is the human's: the ed25519 signature over the
//! spec bytes that `admit` checks. A [`SecondKeyAttestation`] is that signed
//! spec together with the commit SHA it attests. This check accepts it only
//! when it also carries a sorry-detect `lean_integrity.py --json` result that
//!
//! * is a clean pass under the existing rules in
//!   [`crate::sorry_detect_verdict::judge`] (exit 0, `status` `pass`, no
//!   flags, valid C5 replay provenance), and
//! * names, in its `git_sha` field, exactly the commit the attestation names.
//!
//! A missing result, a result that is not a clean pass, a result with no
//! `git_sha`, and a result for a different commit are all rejected with
//! [`Outcome::Refuse`]. A rejected attestation authorizes nothing: the check
//! mints no capability and no pending confirm. An accepted attestation is
//! reported as [`Outcome::Allow`] and still mints no capability here; this
//! check is one input to admission, not an execution grant.
//!
//! The check is a separate entry point. It does not run inside `admit`,
//! `Gate::evaluate`, or the decision log, so existing outcomes and their log
//! hashes are unchanged.
//!
//! [`check_commit_bound_attestation`] is the same check with the commit bound
//! into the human's signature: the signature covers the spec hash and the
//! commit SHA together. [`crate::admit::AdmitSession::admit_commit_bound`]
//! runs it before the admission steps, so that admission needs a valid
//! commit-bound approval and an integrity pass for the same commit.

use crate::admit::{commit_bound_signature_checks, spec_signature_checks};
use crate::gate::Outcome;
use crate::json::{self, Value};
use crate::sorry_detect_verdict::judge;

/// The human's second key over a spec, plus the commit SHA it attests.
#[derive(Debug, Clone)]
pub struct SecondKeyAttestation<'a> {
    /// The 40-hex commit SHA the attestation is about.
    pub commit: &'a str,
    /// The spec bytes the human signed.
    pub spec: &'a [u8],
    /// The 64-byte ed25519 signature: over the spec hash for
    /// [`check_second_key_attestation`], or over the commit-bound approval
    /// message for [`check_commit_bound_attestation`].
    pub signature: &'a [u8],
    /// The 32-byte ed25519 public key the gate holds for the human.
    pub public_key: &'a [u8],
}

/// A sorry-detect lean-integrity result carried by the attestation.
#[derive(Debug, Clone, Copy)]
pub struct IntegrityResult<'a> {
    /// Contents of the `--json` file, or `None` when missing or unreadable.
    pub json_text: Option<&'a str>,
    /// The exit code of that run, or `None` when it did not exit normally.
    pub exit_code: Option<i32>,
}

/// The result of [`check_second_key_attestation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondKeyCheck {
    /// `Allow` only when the attestation is accepted; `Refuse` otherwise.
    pub outcome: Outcome,
    /// Rejection reasons, in check order. Empty exactly when accepted.
    pub reasons: Vec<String>,
    /// The commit the attestation names.
    pub commit: String,
    /// The `git_sha` field of the integrity result, when it was a string.
    pub integrity_commit: Option<String>,
}

impl SecondKeyCheck {
    pub fn accepted(&self) -> bool {
        self.outcome == Outcome::Allow && self.reasons.is_empty()
    }

    /// Always `false`. Neither an accepted nor a rejected check mints a
    /// capability; a rejection in particular authorizes nothing.
    pub fn mints_capability(&self) -> bool {
        false
    }
}

fn is_commit_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Check a second-key attestation against the lean-integrity result it
/// carries. `integrity` is `None` when the attestation carries no result.
pub fn check_second_key_attestation(
    attestation: &SecondKeyAttestation,
    integrity: Option<&IntegrityResult>,
) -> SecondKeyCheck {
    let signature_ok = spec_signature_checks(
        attestation.public_key,
        attestation.spec,
        attestation.signature,
    );
    check_with_signature(attestation, integrity, signature_ok)
}

/// As [`check_second_key_attestation`], except the signature must be the
/// human's commit-bound approval over the spec and the commit
/// ([`crate::admit::sign_commit_bound_approval`]). A signature over the bare
/// spec hash, or a commit-bound approval of the same spec for a different
/// commit, is rejected with `second_key:bad_signature`. The integrity rules
/// are the same: a clean sorry-detect lean-integrity pass whose `git_sha` is
/// exactly the attestation's commit. This is the check
/// [`crate::admit::AdmitSession::admit_commit_bound`] runs before admission.
pub fn check_commit_bound_attestation(
    attestation: &SecondKeyAttestation,
    integrity: Option<&IntegrityResult>,
) -> SecondKeyCheck {
    let signature_ok = commit_bound_signature_checks(
        attestation.public_key,
        attestation.spec,
        attestation.commit,
        attestation.signature,
    );
    check_with_signature(attestation, integrity, signature_ok)
}

fn check_with_signature(
    attestation: &SecondKeyAttestation,
    integrity: Option<&IntegrityResult>,
    signature_ok: bool,
) -> SecondKeyCheck {
    let mut reasons: Vec<String> = Vec::new();
    let mut integrity_commit = None;

    if !signature_ok {
        reasons.push("second_key:bad_signature".into());
    }
    if !is_commit_sha(attestation.commit) {
        reasons.push("second_key:bad_commit".into());
    }

    match integrity {
        None => reasons.push("second_key:integrity_missing".into()),
        Some(result) => {
            let verdict = judge(result.json_text, result.exit_code);
            if !verdict.pass {
                reasons.push("second_key:integrity_not_pass".into());
                reasons.extend(verdict.reasons.iter().cloned());
            }
            let named = result
                .json_text
                .and_then(|text| json::parse(text).ok())
                .and_then(|doc| doc.get("git_sha").and_then(Value::as_str).map(str::to_string));
            match &named {
                None => reasons.push("second_key:integrity_commit_missing".into()),
                Some(c) if c != attestation.commit => {
                    reasons.push("second_key:integrity_commit_mismatch".into())
                }
                Some(_) => {}
            }
            integrity_commit = named;
        }
    }

    let outcome = if reasons.is_empty() {
        Outcome::Allow
    } else {
        Outcome::Refuse
    };
    SecondKeyCheck {
        outcome,
        reasons,
        commit: attestation.commit.to_string(),
        integrity_commit,
    }
}
