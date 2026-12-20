//! Verdict on a sorry-detect `scripts/lean_integrity.py --json` result.
//!
//! The Proof-Carrying Agent Gate reads the JSON that the pinned sorry-detect
//! (`vendor/sorry-detect/PIN`) wrote, together with the exit code of that
//! run, and answers one question: may this result support an admission?
//! Only a clean `pass` may. Everything else refuses, and anything the gate
//! cannot read refuses too.
//!
//! sorry-detect exit codes: 0 is `pass`, 1 is `flag`, and 2 is shared by
//! `infra_error` (the sandbox or another part of the run failed, so nothing
//! was checked) and `gap-import-unchecked` (a C5 replay did not finish, so
//! some module was not kernel-replayed). The exit code alone cannot tell the
//! two exit-2 cases apart, so the gate reads the JSON `status`. The status
//! and the exit code must also agree; a disagreement refuses.
//!
//! Refusal rules, each recorded as its own reason:
//!
//! * `sorry_detect:sorryAx`: `sorryAx` is in an axiom closure (`histogram`,
//!   a C4 flag's `axioms` or `outside`), is named in `extra_axioms`, or is
//!   a `trusted_native` axiom. `--extra-axioms sorryAx` does not lift it.
//! * `sorry_detect:lean_of_reduce_bool`: the same places name
//!   `Lean.ofReduceBool` (the kernel-bypass axiom behind `native_decide` on
//!   older toolchains). `--extra-axioms Lean.ofReduceBool` makes
//!   sorry-detect itself report `pass`; the gate still refuses.
//! * `sorry_detect:infra_error`: `status` is `infra_error`, an
//!   `infra_error` message is present, or a checker reports `infra_error`.
//! * `sorry_detect:c4b_incompatible_allowed_axioms`: C4b found the
//!   `--extra-axioms` jointly incompatible (`INCOMPATIBLE_ALLOWED_AXIOMS`),
//!   or could not run that check.
//! * `sorry_detect:gap_import_unchecked`: `status` is
//!   `gap-import-unchecked`, `gap_import_unchecked` is true, `not_reached`
//!   is non-empty, or a checker reports `gap-import-unchecked`.
//! * `sorry_detect:flag`: `status` is `flag` (any checker flagged).
//! * `sorry_detect:flags_present`: `flags` is non-empty.
//! * `sorry_detect:exit_status_mismatch`: the exit code is not the one
//!   sorry-detect returns for that `status`.
//! * `sorry_detect:unknown_exit`: an exit code other than 0, 1, 2, or no
//!   exit code (killed by a signal).
//! * `sorry_detect:unknown_status`: a `status` outside `pass`, `flag`,
//!   `infra_error`, `gap-import-unchecked`.
//! * `sorry_detect:missing_json`, `sorry_detect:malformed_json`: no
//!   readable JSON object, a missing or non-string `status`, or a field of
//!   the wrong type.
//!
//! A pass needs all of: exit 0, `status` `pass`, an empty `flags` list,
//! no refusal rule above, and well-typed `flags`, `histogram`,
//! `extra_axioms`, `checkers`, and (when present) `not_reached`,
//! `gap_import_unchecked`, `infra_error`, `c4b`, `trusted_native`.

use crate::json::{self, Value};

/// The sorry-detect commit whose result format this verdict reads. Kept equal
/// to the commit in `vendor/sorry-detect/PIN` (checked by the tests).
pub const SORRY_DETECT_RESULT_PIN: &str = "0477ccc723d74e7de989f0561eabe9b8700f9efd";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SorryDetectVerdict {
    /// True only for a clean pass.
    pub pass: bool,
    /// The JSON `status`, when it was a string.
    pub status: Option<String>,
    /// The exit code the caller reported, when the process exited.
    pub exit_code: Option<i32>,
    /// Refusal reasons, sorted and deduplicated. Empty exactly when `pass`.
    pub reasons: Vec<String>,
}

impl SorryDetectVerdict {
    pub fn decision(&self) -> &'static str {
        if self.pass {
            "pass"
        } else {
            "refuse"
        }
    }

    pub fn to_value(&self) -> Value {
        Value::Object(vec![
            ("kind".into(), Value::String("sorry_detect_verdict".into())),
            ("decision".into(), Value::String(self.decision().into())),
            (
                "sorry_detect_status".into(),
                self.status.clone().map(Value::String).unwrap_or(Value::Null),
            ),
            (
                "sorry_detect_exit_code".into(),
                self.exit_code
                    .map(|c| Value::Number(c as f64))
                    .unwrap_or(Value::Null),
            ),
            (
                "reasons".into(),
                Value::Array(self.reasons.iter().cloned().map(Value::String).collect()),
            ),
            (
                "sorry_detect_pin".into(),
                Value::String(SORRY_DETECT_RESULT_PIN.into()),
            ),
        ])
    }
}

fn refuse_unreadable(reason: &str, exit_code: Option<i32>) -> SorryDetectVerdict {
    SorryDetectVerdict {
        pass: false,
        status: None,
        exit_code,
        reasons: vec![reason.to_string()],
    }
}

fn is_reduce_bool(name: &str) -> bool {
    name == "Lean.ofReduceBool" || name.ends_with(".Lean.ofReduceBool")
}

/// Judge one sorry-detect result. `json_text` is the `--json` file's
/// contents, or `None` when it is missing or unreadable. `exit_code` is
/// the process exit code, or `None` when it did not exit normally.
pub fn judge(json_text: Option<&str>, exit_code: Option<i32>) -> SorryDetectVerdict {
    let text = match json_text {
        Some(t) if !t.trim().is_empty() => t,
        _ => return refuse_unreadable("sorry_detect:missing_json", exit_code),
    };
    let doc = match json::parse(text) {
        Ok(v) => v,
        Err(_) => return refuse_unreadable("sorry_detect:malformed_json", exit_code),
    };
    if doc.as_object().is_none() {
        return refuse_unreadable("sorry_detect:malformed_json", exit_code);
    }
    let status = match doc.get("status").and_then(Value::as_str) {
        Some(s) => s.to_string(),
        None => return refuse_unreadable("sorry_detect:malformed_json", exit_code),
    };

    let mut reasons: Vec<String> = Vec::new();
    let mut malformed = false;
    let mut axioms: Vec<String> = Vec::new();

    // Exit code.
    match exit_code {
        Some(0) | Some(1) | Some(2) => {}
        _ => reasons.push("sorry_detect:unknown_exit".into()),
    }

    // Status, and whether the exit code is the one sorry-detect gives it.
    let expected_exit = match status.as_str() {
        "pass" => Some(0),
        "flag" => {
            reasons.push("sorry_detect:flag".into());
            Some(1)
        }
        "infra_error" => {
            reasons.push("sorry_detect:infra_error".into());
            Some(2)
        }
        "gap-import-unchecked" => {
            reasons.push("sorry_detect:gap_import_unchecked".into());
            Some(2)
        }
        _ => {
            reasons.push(format!("sorry_detect:unknown_status:{status}"));
            None
        }
    };
    if let (Some(want), Some(got)) = (expected_exit, exit_code) {
        if want != got {
            reasons.push(format!(
                "sorry_detect:exit_status_mismatch:exit_{got}_status_{status}"
            ));
        }
    }
    if expected_exit.is_none() && exit_code == Some(0) {
        // An unknown status with exit 0 is still not a pass.
        reasons.push("sorry_detect:exit_status_mismatch:exit_0_unknown_status".into());
    }

    // flags
    match doc.get("flags").and_then(Value::as_array) {
        Some(flags) => {
            if !flags.is_empty() {
                reasons.push("sorry_detect:flags_present".into());
            }
            for flag in flags {
                if flag.as_object().is_none() {
                    malformed = true;
                    continue;
                }
                if flag.get("checker").and_then(Value::as_str) == Some("C4b") {
                    reasons.push("sorry_detect:c4b_incompatible_allowed_axioms".into());
                }
                if let Some(detail) = flag.get("detail").and_then(Value::as_str) {
                    if detail.contains("INCOMPATIBLE_ALLOWED_AXIOMS") {
                        reasons.push("sorry_detect:c4b_incompatible_allowed_axioms".into());
                    }
                }
                for key in ["axioms", "outside"] {
                    if let Some(v) = flag.get(key) {
                        collect_strings(v, &mut axioms, &mut malformed);
                    }
                }
            }
        }
        None => malformed = true,
    }

    // histogram: keys are comma-separated axiom lists, or "(none)".
    match doc.get("histogram").and_then(Value::as_object) {
        Some(hist) => {
            for (key, _) in hist {
                if key == "(none)" {
                    continue;
                }
                for name in key.split(',') {
                    axioms.push(name.trim().to_string());
                }
            }
        }
        None => malformed = true,
    }

    // extra_axioms
    let mut extra_named = false;
    match doc.get("extra_axioms").and_then(Value::as_array) {
        Some(extra) => {
            extra_named = !extra.is_empty();
            for v in extra {
                match v.as_str() {
                    Some(s) => axioms.push(s.to_string()),
                    None => malformed = true,
                }
            }
        }
        None => malformed = true,
    }

    // trusted_native, when present
    if let Some(tn) = doc.get("trusted_native") {
        collect_axiom_fields(tn, &mut axioms);
    }

    // checkers
    match doc.get("checkers").and_then(Value::as_object) {
        Some(checkers) => {
            for (label, info) in checkers {
                let st = info.get("status").and_then(Value::as_str);
                match st {
                    Some("infra_error") => reasons.push("sorry_detect:infra_error".into()),
                    Some("gap-import-unchecked") => {
                        reasons.push("sorry_detect:gap_import_unchecked".into())
                    }
                    Some(_) => {}
                    None => malformed = true,
                }
                if label.starts_with("C4b") && st == Some("flag") {
                    reasons.push("sorry_detect:c4b_incompatible_allowed_axioms".into());
                }
            }
        }
        None => malformed = true,
    }

    // c4b block
    if let Some(c4b) = doc.get("c4b") {
        match c4b.get("status").and_then(Value::as_str) {
            Some("flag") => reasons.push("sorry_detect:c4b_incompatible_allowed_axioms".into()),
            Some("pass") => {}
            Some("not-run") if !extra_named => {}
            Some(_) => reasons.push("sorry_detect:c4b_incompatible_allowed_axioms".into()),
            None => malformed = true,
        }
    } else if extra_named && status == "pass" {
        // Extra axioms were allowed, but the C4b consistency result is absent.
        reasons.push("sorry_detect:c4b_missing".into());
    }

    // infra_error message
    match doc.get("infra_error") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => {
            if !s.is_empty() {
                reasons.push("sorry_detect:infra_error".into());
            }
        }
        Some(_) => malformed = true,
    }

    // not_reached / gap_import_unchecked
    match doc.get("not_reached") {
        None => {}
        Some(Value::Array(items)) => {
            if !items.is_empty() {
                reasons.push("sorry_detect:gap_import_unchecked".into());
            }
        }
        Some(_) => malformed = true,
    }
    match doc.get("gap_import_unchecked") {
        None => {}
        Some(Value::Bool(true)) => reasons.push("sorry_detect:gap_import_unchecked".into()),
        Some(Value::Bool(false)) => {}
        Some(_) => malformed = true,
    }

    for name in &axioms {
        if name == "sorryAx" {
            reasons.push("sorry_detect:sorryAx".into());
        }
        if is_reduce_bool(name) {
            reasons.push("sorry_detect:lean_of_reduce_bool".into());
        }
    }
    if malformed {
        reasons.push("sorry_detect:malformed_json".into());
    }
    // Exit 0 with a pass status must not carry any refusal; anything left
    // refuses. A non-pass status always has at least its own reason.
    if status != "pass" && reasons.is_empty() {
        reasons.push("sorry_detect:unknown_status".into());
    }
    reasons.sort();
    reasons.dedup();
    let pass = reasons.is_empty() && status == "pass" && exit_code == Some(0);
    if !pass && reasons.is_empty() {
        reasons.push("sorry_detect:not_pass".into());
    }
    SorryDetectVerdict {
        pass,
        status: Some(status),
        exit_code,
        reasons,
    }
}

fn collect_strings(v: &Value, out: &mut Vec<String>, malformed: &mut bool) {
    match v.as_array() {
        Some(items) => {
            for item in items {
                match item.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => *malformed = true,
                }
            }
        }
        None => *malformed = true,
    }
}

/// Collect axiom names from a `trusted_native` value: strings, or objects
/// with an `axiom`/`axioms` field.
fn collect_axiom_fields(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_axiom_fields(item, out);
            }
        }
        Value::Object(kv) => {
            for (k, val) in kv {
                if k == "axiom" || k == "axioms" || k == "allowed_extra_axioms" {
                    collect_axiom_fields(val, out);
                }
            }
        }
        _ => {}
    }
}

/// Apply a sorry-detect verdict to an admission decision. A clean pass leaves
/// the decision as it was. Any refusal turns an admission into a refusal and
/// adds the sorry-detect reasons; a patch the gate already refused or held
/// keeps its outcome and gains the reasons.
pub fn apply_to_admission(
    decision: &mut crate::admit::AdmitDecision,
    verdict: &SorryDetectVerdict,
) {
    if verdict.pass {
        return;
    }
    if decision.outcome == crate::gate::Outcome::Allow {
        decision.outcome = crate::gate::Outcome::Refuse;
    }
    for reason in &verdict.reasons {
        if !decision.reasons.contains(reason) {
            decision.reasons.push(reason.clone());
        }
    }
}
