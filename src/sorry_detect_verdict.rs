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
//! * `sorry_detect:c5_replay_*`: the C5 replay provenance is missing,
//!   malformed, incomplete, or names an unknown checker. A pass needs every
//!   planned module replayed by `["leanchecker"]` or by the fallback quorum
//!   `["con-leche", "con-ron"]`. Legacy bare-string entries refuse. The only
//!   pass without `c5_replay` is the separate `--c5 quorum` mode, which must
//!   carry a unanimous seven-checker quorum.
//!
//! A pass needs all of: exit 0, `status` `pass`, an empty `flags` list,
//! no refusal rule above, and well-typed `flags`, `histogram`,
//! `extra_axioms`, `checkers`, and (when present) `not_reached`,
//! `gap_import_unchecked`, `infra_error`, `c4b`, `trusted_native`.

use crate::json::{self, Value};

/// The sorry-detect commit whose result format this verdict reads. Kept equal
/// to the commit in `vendor/sorry-detect/PIN` (checked by the tests).
pub const SORRY_DETECT_RESULT_PIN: &str = "b8af507260e8c84747580b79034dded941f18730";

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
    /// Validated checker provenance. `None` when `c5_replay` is absent or invalid.
    pub c5_replay: Option<C5ReplayProvenance>,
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
            (
                "c5_replay".into(),
                self.c5_replay
                    .as_ref()
                    .map(C5ReplayProvenance::to_value)
                    .unwrap_or(Value::Null),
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
        c5_replay: None,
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

    let c5_replay = check_c5_replay(&doc, &status, &mut reasons);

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
        c5_replay,
    }
}

/// Checker labels that sorry-detect at the pinned commit writes into
/// `c5_replay.replayed[].checker`.
pub const C5_REPLAY_CHECKERS: [&str; 3] = ["leanchecker", "con-leche", "con-ron"];

/// One module whose C5 replay reached a verdict, and the checkers that reached it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C5ReplayedModule {
    pub module: String,
    pub checker: Vec<String>,
}

/// Which checkers replayed the modules of a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C5ReplayKind {
    /// No module reached a replay verdict (only possible on a non-pass).
    None,
    /// Every replayed module was checked by `leanchecker`.
    Leanchecker,
    /// Every replayed module was accepted by both `con-leche` and `con-ron`.
    FallbackQuorum,
    /// Some modules used `leanchecker` and some the accepting fallback quorum.
    Mixed,
    /// At least one module was rejected by a single fallback kernel.
    FallbackRejection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C5ReplayProvenance {
    pub kind: C5ReplayKind,
    pub replayed: Vec<C5ReplayedModule>,
}

impl C5ReplayKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            C5ReplayKind::None => "none",
            C5ReplayKind::Leanchecker => "leanchecker",
            C5ReplayKind::FallbackQuorum => "fallback_quorum",
            C5ReplayKind::Mixed => "mixed",
            C5ReplayKind::FallbackRejection => "fallback_rejection",
        }
    }
}

impl C5ReplayProvenance {
    pub fn to_value(&self) -> Value {
        Value::Object(vec![
            ("kind".into(), Value::String(self.kind.as_str().into())),
            (
                "replayed".into(),
                Value::Array(
                    self.replayed
                        .iter()
                        .map(|e| {
                            Value::Object(vec![
                                ("module".into(), Value::String(e.module.clone())),
                                (
                                    "checker".into(),
                                    Value::Array(
                                        e.checker.iter().cloned().map(Value::String).collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

fn c5_reason(reasons: &mut Vec<String>, reason: &str) {
    reasons.push(format!("sorry_detect:c5_replay_{reason}"));
}

fn nonempty_name(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.trim().is_empty())
}

fn labels_are(labels: &[String], want: &[&str]) -> bool {
    labels.len() == want.len() && labels.iter().zip(want).all(|(a, b)| a == b)
}

fn parse_module_list<'a>(
    v: Option<&'a Value>,
    reasons: &mut Vec<String>,
) -> Option<Vec<&'a str>> {
    let Some(items) = v.and_then(Value::as_array) else {
        c5_reason(reasons, "malformed");
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    let mut seen = std::collections::HashSet::new();
    let mut ok = true;
    for item in items {
        match nonempty_name(Some(item)) {
            Some(name) => {
                if !seen.insert(name) {
                    c5_reason(reasons, "duplicate_module");
                    ok = false;
                }
                out.push(name);
            }
            None => {
                c5_reason(reasons, "invalid_module");
                ok = false;
            }
        }
    }
    ok.then_some(out)
}

/// The separate `--c5 quorum` mode writes no `c5_replay`. It is the only
/// pass that may omit it, and only with a unanimous seven-checker quorum.
fn valid_seven_checker_quorum(doc: &Value) -> bool {
    const SEVEN: [&str; 7] = [
        "lean-kernel",
        "leanchecker-paranoid",
        "lean4lean",
        "nanoda",
        "con-leche",
        "con-ron",
        "ind-models",
    ];
    let Some(checkers) = doc.get("checkers").and_then(Value::as_object) else {
        return false;
    };
    let checker_status = |name: &str| {
        checkers
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.get("status"))
            .and_then(Value::as_str)
    };
    if checker_status("C5 7-checker quorum") != Some("pass")
        || checker_status("C7 execution trust") != Some("pass")
        || checkers.iter().any(|(k, _)| k == "C5 leanchecker")
    {
        return false;
    }
    let Some(q) = doc.get("quorum").filter(|q| q.as_object().is_some()) else {
        return false;
    };
    if q.get("schema").and_then(Value::as_str) != Some("sorry-detect-quorum/1")
        || q.get("quorum").and_then(Value::as_str) != Some("7-checker-unanimous")
        || q.get("verdict").and_then(Value::as_str) != Some("PASS")
        || q.get("sandboxed").and_then(Value::as_bool) != Some(true)
        || q.get("pin_ok").and_then(Value::as_bool) != Some(true)
        || q.get("c4_passed").and_then(Value::as_bool) != Some(true)
    {
        return false;
    }
    let order = q.get("checker_order").and_then(Value::as_array);
    if !order.is_some_and(|o| {
        o.len() == SEVEN.len() && o.iter().zip(SEVEN).all(|(a, b)| a.as_str() == Some(b))
    }) {
        return false;
    }
    let Some(rows) = q.get("checkers").and_then(Value::as_object) else {
        return false;
    };
    rows.len() == SEVEN.len()
        && SEVEN.iter().all(|name| {
            rows.iter().any(|(k, v)| {
                k == name && v.get("outcome").and_then(Value::as_str) == Some("accept")
            })
        })
}

/// Parse and enforce the pinned `c5_replay` contract. Returns provenance only
/// when the whole block is valid.
fn check_c5_replay(
    doc: &Value,
    status: &str,
    reasons: &mut Vec<String>,
) -> Option<C5ReplayProvenance> {
    let is_pass = status == "pass";
    let Some(c5) = doc.get("c5_replay") else {
        if is_pass && !valid_seven_checker_quorum(doc) {
            c5_reason(reasons, "missing");
        }
        return None;
    };
    let start = reasons.len();
    let Some(fields) = c5.as_object() else {
        c5_reason(reasons, "malformed");
        return None;
    };
    if fields
        .iter()
        .any(|(k, _)| !matches!(k.as_str(), "modules" | "replayed" | "fallback" | "limits"))
    {
        c5_reason(reasons, "malformed");
    }
    if c5.get("limits").is_some_and(|l| l.as_object().is_none()) {
        c5_reason(reasons, "malformed");
    }
    let modules = parse_module_list(c5.get("modules"), reasons);
    let Some(entries) = c5.get("replayed").and_then(Value::as_array) else {
        c5_reason(reasons, "malformed");
        return None;
    };

    let mut replayed: Vec<C5ReplayedModule> = Vec::with_capacity(entries.len());
    let mut seen = std::collections::HashSet::new();
    for entry in entries {
        let Some(obj) = entry.as_object() else {
            if entry.as_str().is_some() {
                c5_reason(reasons, "legacy_entry");
            } else {
                c5_reason(reasons, "malformed");
            }
            continue;
        };
        if obj
            .iter()
            .any(|(k, _)| !matches!(k.as_str(), "module" | "checker"))
        {
            c5_reason(reasons, "malformed");
        }
        let module = nonempty_name(entry.get("module"));
        match module {
            Some(m) => {
                if !seen.insert(m) {
                    c5_reason(reasons, "duplicate_module");
                }
            }
            None => c5_reason(reasons, "invalid_module"),
        }
        let mut labels: Vec<String> = Vec::new();
        let mut labels_ok = true;
        match entry.get("checker").and_then(Value::as_array) {
            Some(list) if !list.is_empty() => {
                for label in list {
                    match label.as_str() {
                        Some(s) if C5_REPLAY_CHECKERS.contains(&s) => labels.push(s.to_string()),
                        Some(_) => {
                            c5_reason(reasons, "unknown_checker");
                            labels_ok = false;
                        }
                        None => {
                            c5_reason(reasons, "invalid_checker");
                            labels_ok = false;
                        }
                    }
                }
            }
            _ => {
                c5_reason(reasons, "invalid_checker");
                labels_ok = false;
            }
        }
        if labels_ok {
            let lean = labels_are(&labels, &["leanchecker"]);
            let fallback = labels_are(&labels, &["con-leche", "con-ron"]);
            let rejected =
                labels_are(&labels, &["con-leche"]) || labels_are(&labels, &["con-ron"]);
            if rejected && is_pass {
                // A single fallback kernel names a rejection, never an accept.
                c5_reason(reasons, "fallback_rejection");
            } else if !lean && !fallback && !rejected {
                c5_reason(reasons, "invalid_checker");
            }
        }
        if let Some(m) = module {
            replayed.push(C5ReplayedModule {
                module: m.to_string(),
                checker: labels,
            });
        }
    }

    // Every replayed module must be one of the planned modules, in order.
    if let Some(modules) = &modules {
        let mut planned = modules.iter();
        let ordered = replayed
            .iter()
            .all(|e| planned.any(|m| *m == e.module.as_str()));
        if !ordered {
            c5_reason(reasons, "module_mismatch");
        }
        if is_pass && (replayed.is_empty() || replayed.len() != modules.len()) {
            c5_reason(reasons, "incomplete");
        }
    }

    let by_module: std::collections::HashMap<&str, &[String]> = replayed
        .iter()
        .map(|e| (e.module.as_str(), e.checker.as_slice()))
        .collect();

    let mut fallback_modules: std::collections::HashMap<&str, &Value> =
        std::collections::HashMap::new();
    let planned_set: Option<std::collections::HashSet<&str>> =
        modules.as_ref().map(|ms| ms.iter().copied().collect());
    if let Some(fallback) = c5.get("fallback") {
        match fallback.as_array() {
            Some(list) => {
                for f in list {
                    match (f.as_object(), nonempty_name(f.get("module"))) {
                        (Some(_), Some(m)) => {
                            if fallback_modules.insert(m, f).is_some() {
                                c5_reason(reasons, "fallback_mismatch");
                            }
                            if planned_set.as_ref().is_some_and(|ms| !ms.contains(m)) {
                                c5_reason(reasons, "fallback_mismatch");
                            }
                        }
                        _ => c5_reason(reasons, "malformed"),
                    }
                }
            }
            None => c5_reason(reasons, "malformed"),
        }
    }

    if is_pass {
        // The selected modules are always replayed, even with no dependencies.
        if let Some(selected) = parse_module_list(doc.get("modules"), reasons) {
            if selected.is_empty() || selected.iter().any(|m| !by_module.contains_key(m)) {
                c5_reason(reasons, "incomplete");
            }
        }
        let checkers = doc.get("checkers");
        let c5_status = checkers
            .and_then(|c| c.get("C5 leanchecker"))
            .and_then(|c| c.get("status"))
            .and_then(Value::as_str);
        if c5_status != Some("pass")
            || checkers
                .and_then(|c| c.get("C5 7-checker quorum"))
                .is_some()
            || doc
                .get("quorum")
                .is_some_and(|q| !matches!(q, Value::Null))
        {
            c5_reason(reasons, "checker_mismatch");
        }

        for e in &replayed {
            let f = fallback_modules.get(e.module.as_str()).copied();
            if labels_are(&e.checker, &["con-leche", "con-ron"]) {
                let accepted = f.is_some_and(|f| {
                    f.get("status").and_then(Value::as_str) == Some("accept")
                        && f.get("leanchecker_reason").and_then(Value::as_str)
                            == Some("memory_limit")
                        && ["con-leche", "con-ron"].iter().all(|k| {
                            f.get("kernels")
                                .and_then(|ks| ks.get(k))
                                .and_then(|r| r.get("status"))
                                .and_then(Value::as_str)
                                == Some("accept")
                        })
                });
                if !accepted {
                    c5_reason(reasons, "fallback_mismatch");
                }
            } else if f.is_some() {
                c5_reason(reasons, "fallback_mismatch");
            }
        }
        if fallback_modules
            .keys()
            .any(|m| !by_module.contains_key(m))
        {
            c5_reason(reasons, "fallback_mismatch");
        }
    }

    if reasons.len() != start {
        return None;
    }
    let mut lean = 0usize;
    let mut fallback = 0usize;
    let mut rejected = 0usize;
    for e in &replayed {
        if labels_are(&e.checker, &["leanchecker"]) {
            lean += 1;
        } else if labels_are(&e.checker, &["con-leche", "con-ron"]) {
            fallback += 1;
        } else {
            rejected += 1;
        }
    }
    let kind = if rejected > 0 {
        C5ReplayKind::FallbackRejection
    } else if lean > 0 && fallback > 0 {
        C5ReplayKind::Mixed
    } else if lean > 0 {
        C5ReplayKind::Leanchecker
    } else if fallback > 0 {
        C5ReplayKind::FallbackQuorum
    } else {
        C5ReplayKind::None
    };
    Some(C5ReplayProvenance { kind, replayed })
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

#[cfg(test)]
mod tests {
    use super::*;

    const SINGLE: &str = include_str!("../tests/fixtures/sorry_detect_e53368a/pass_single.json");
    const MULTI: &str = include_str!("../tests/fixtures/sorry_detect_e53368a/pass_multi.json");
    const FLAG: &str = include_str!("../tests/fixtures/sorry_detect_e53368a/flag.json");
    const GAP: &str = include_str!("../tests/fixtures/sorry_detect_e53368a/gap.json");
    const BUILD_FAILED: &str =
        include_str!("../tests/fixtures/sorry_detect_e53368a/build_failed.json");

    fn parse(s: &str) -> Value {
        json::parse(s).unwrap()
    }

    fn field<'a>(v: &'a mut Value, key: &str) -> &'a mut Value {
        match v {
            Value::Object(kv) => {
                let i = kv.iter().position(|(k, _)| k == key).unwrap_or_else(|| {
                    kv.push((key.to_string(), Value::Null));
                    kv.len() - 1
                });
                &mut kv[i].1
            }
            _ => panic!("not an object"),
        }
    }

    fn set(v: &mut Value, key: &str, value: Value) {
        *field(v, key) = value;
    }

    fn remove(v: &mut Value, key: &str) {
        match v {
            Value::Object(kv) => kv.retain(|(k, _)| k != key),
            _ => panic!("not an object"),
        }
    }

    fn entry<'a>(doc: &'a mut Value, i: usize) -> &'a mut Value {
        match field(field(doc, "c5_replay"), "replayed") {
            Value::Array(a) => &mut a[i],
            _ => panic!("not an array"),
        }
    }

    fn run(doc: &Value, exit: i32) -> SorryDetectVerdict {
        let v = judge(Some(&doc.to_compact()), Some(exit));
        assert_eq!(v.pass, v.reasons.is_empty(), "{v:?}");
        v
    }

    fn refused(doc: &Value, reason: &str) {
        let v = run(doc, 0);
        assert!(!v.pass, "expected {reason}, got pass: {}", doc.to_compact());
        let full = format!("sorry_detect:c5_replay_{reason}");
        assert!(
            v.reasons.contains(&full),
            "expected {full}, got {:?} for {}",
            v.reasons,
            doc.to_compact()
        );
        assert!(v.c5_replay.is_none(), "{v:?}");
    }

    fn fallback_record(module: &str) -> Value {
        parse(&format!(
            r#"{{"module":"{module}","leanchecker_reason":"memory_limit","status":"accept","kernels":{{"con-leche":{{"status":"accept","exit_code":0}},"con-ron":{{"status":"accept","exit_code":0}}}}}}"#
        ))
    }

    fn set_fallback(doc: &mut Value, i: usize) {
        let e = entry(doc, i);
        let module = e.get("module").and_then(Value::as_str).unwrap().to_string();
        set(e, "checker", parse(r#"["con-leche","con-ron"]"#));
        let c5 = field(doc, "c5_replay");
        if c5.get("fallback").is_none() {
            set(c5, "fallback", Value::Array(vec![]));
        }
        match field(c5, "fallback") {
            Value::Array(a) => a.push(fallback_record(&module)),
            _ => panic!("not an array"),
        }
    }

    #[test]
    fn accepts_single_module_pass_without_external_dependencies() {
        let v = judge(Some(SINGLE), Some(0));
        assert!(v.pass, "{v:?}");
        let p = v.c5_replay.clone().unwrap();
        assert_eq!(p.kind, C5ReplayKind::Leanchecker);
        assert_eq!(
            p.replayed,
            vec![C5ReplayedModule {
                module: "Single".into(),
                checker: vec!["leanchecker".into()],
            }]
        );
        let out = v.to_value();
        assert_eq!(
            out.get("c5_replay")
                .and_then(|c| c.get("kind"))
                .and_then(Value::as_str),
            Some("leanchecker")
        );
    }

    #[test]
    fn accepts_multi_module_pass_with_replayed_dependencies() {
        let v = judge(Some(MULTI), Some(0));
        assert!(v.pass, "{v:?}");
        let p = v.c5_replay.unwrap();
        assert_eq!(p.kind, C5ReplayKind::Leanchecker);
        let names: Vec<&str> = p.replayed.iter().map(|e| e.module.as_str()).collect();
        assert_eq!(names, vec!["Dep", "Helper", "Top"]);
    }

    #[test]
    fn accepts_and_reports_fallback_quorum_and_mixed_replay() {
        let mut mixed = parse(MULTI);
        set_fallback(&mut mixed, 0);
        let v = run(&mixed, 0);
        assert!(v.pass, "{v:?}");
        assert_eq!(v.c5_replay.unwrap().kind, C5ReplayKind::Mixed);

        let mut all = parse(MULTI);
        for i in 0..3 {
            set_fallback(&mut all, i);
        }
        let v = run(&all, 0);
        assert!(v.pass, "{v:?}");
        let out = v.to_value();
        let c5 = out.get("c5_replay").unwrap();
        assert_eq!(c5.get("kind").and_then(Value::as_str), Some("fallback_quorum"));
        assert_eq!(
            c5.get("replayed"),
            all.get("c5_replay").and_then(|c| c.get("replayed"))
        );
    }

    #[test]
    fn refuses_legacy_bare_string_entries() {
        let mut d = parse(SINGLE);
        *entry(&mut d, 0) = Value::String("Single".into());
        refused(&d, "legacy_entry");

        let mut mixed = parse(MULTI);
        *entry(&mut mixed, 1) = Value::String("Helper".into());
        refused(&mixed, "legacy_entry");

        let mut all = parse(MULTI);
        set(
            field(&mut all, "c5_replay"),
            "replayed",
            Value::Array(vec![Value::String("Dep".into()), Value::String("Helper".into()), Value::String("Top".into())]),
        );
        refused(&all, "legacy_entry");
    }

    #[test]
    fn refuses_missing_or_empty_module_names() {
        let mut d = parse(SINGLE);
        remove(entry(&mut d, 0), "module");
        refused(&d, "invalid_module");
        for bad in [r#""""#, r#""   ""#, "null", "1", "[]", "{}"] {
            let mut d = parse(SINGLE);
            set(entry(&mut d, 0), "module", parse(bad));
            refused(&d, "invalid_module");
        }
    }

    #[test]
    fn refuses_missing_empty_or_invalid_checker_lists() {
        let mut d = parse(SINGLE);
        remove(entry(&mut d, 0), "checker");
        refused(&d, "invalid_checker");
        for bad in [
            "[]",
            "null",
            r#""leanchecker""#,
            "{}",
            "[null]",
            "[1]",
            r#"["leanchecker", 1]"#,
            r#"["leanchecker", "leanchecker"]"#,
            r#"["leanchecker", "con-leche", "con-ron"]"#,
            r#"["con-ron", "con-leche"]"#,
            r#"["con-leche", "con-ron", "con-ron"]"#,
        ] {
            let mut d = parse(SINGLE);
            set(entry(&mut d, 0), "checker", parse(bad));
            refused(&d, "invalid_checker");
        }
    }

    #[test]
    fn refuses_unknown_checker_labels() {
        for bad in [
            r#"[""]"#,
            r#"["unknown"]"#,
            r#"["Leanchecker"]"#,
            r#"["leanchecker "]"#,
            r#"["nanoda"]"#,
            r#"["leanchecker", "unknown"]"#,
            r#"["con-leche", "con-ron", "unknown"]"#,
        ] {
            let mut d = parse(MULTI);
            set(entry(&mut d, 2), "checker", parse(bad));
            refused(&d, "unknown_checker");
        }
    }

    #[test]
    fn refuses_empty_replayed_on_pass_even_without_dependencies() {
        // sorry-detect always replays the selected module itself.
        let mut d = parse(SINGLE);
        set(field(&mut d, "c5_replay"), "replayed", Value::Array(vec![]));
        refused(&d, "incomplete");
        set(field(&mut d, "c5_replay"), "modules", Value::Array(vec![]));
        refused(&d, "incomplete");

        let mut d = parse(MULTI);
        if let Value::Array(a) = field(field(&mut d, "c5_replay"), "replayed") {
            a.remove(0);
        }
        refused(&d, "incomplete");

        // Removing a module from both lists cannot hide a selected module.
        let mut d = parse(MULTI);
        if let Value::Array(a) = field(field(&mut d, "c5_replay"), "replayed") {
            a.pop();
        }
        set(
            field(&mut d, "c5_replay"),
            "modules",
            parse(r#"["Dep","Helper"]"#),
        );
        refused(&d, "incomplete");
    }

    #[test]
    fn refuses_missing_or_malformed_c5_replay() {
        let mut d = parse(SINGLE);
        remove(&mut d, "c5_replay");
        refused(&d, "missing");

        for bad in ["null", "[]", r#""replayed""#, "true", "0", "{}"] {
            let mut d = parse(SINGLE);
            set(&mut d, "c5_replay", parse(bad));
            refused(&d, "malformed");
        }
        for key in ["modules", "replayed"] {
            let mut d = parse(SINGLE);
            remove(field(&mut d, "c5_replay"), key);
            refused(&d, "malformed");
            for bad in ["null", "{}", r#""Single""#, "1"] {
                let mut d = parse(SINGLE);
                set(field(&mut d, "c5_replay"), key, parse(bad));
                refused(&d, "malformed");
            }
        }
        for bad in ["null", "[]", "1", "true"] {
            let mut d = parse(SINGLE);
            *entry(&mut d, 0) = parse(bad);
            refused(&d, "malformed");
        }
        let mut d = parse(SINGLE);
        set(entry(&mut d, 0), "extra", Value::Bool(true));
        refused(&d, "malformed");

        for (key, bad) in [("limits", "null"), ("fallback", "{}"), ("fallback", "[null]")] {
            let mut d = parse(SINGLE);
            set(field(&mut d, "c5_replay"), key, parse(bad));
            refused(&d, "malformed");
        }
    }

    #[test]
    fn refuses_duplicate_or_mismatched_modules() {
        let mut d = parse(MULTI);
        set(entry(&mut d, 1), "module", Value::String("Dep".into()));
        refused(&d, "duplicate_module");

        let mut d = parse(MULTI);
        set(entry(&mut d, 1), "module", Value::String("Other".into()));
        refused(&d, "module_mismatch");

        let mut d = parse(MULTI);
        if let Value::Array(a) = field(field(&mut d, "c5_replay"), "replayed") {
            a.swap(0, 1);
        }
        refused(&d, "module_mismatch");

        let mut d = parse(SINGLE);
        remove(&mut d, "modules");
        refused(&d, "malformed");

        let mut d = parse(SINGLE);
        set(
            field(field(&mut d, "checkers"), "C5 leanchecker"),
            "status",
            Value::String("not-run".into()),
        );
        refused(&d, "checker_mismatch");
    }

    #[test]
    fn refuses_fallback_rejections_and_inconsistent_fallback_records() {
        for kernel in ["con-leche", "con-ron"] {
            let mut d = parse(SINGLE);
            set(
                entry(&mut d, 0),
                "checker",
                Value::Array(vec![Value::String(kernel.into())]),
            );
            refused(&d, "fallback_rejection");
        }

        let mut d = parse(SINGLE);
        set_fallback(&mut d, 0);
        remove(field(&mut d, "c5_replay"), "fallback");
        refused(&d, "fallback_mismatch");

        for status in ["reject", "inconclusive"] {
            let mut d = parse(SINGLE);
            set_fallback(&mut d, 0);
            if let Value::Array(a) = field(field(&mut d, "c5_replay"), "fallback") {
                set(
                    field(field(&mut a[0], "kernels"), "con-ron"),
                    "status",
                    Value::String(status.into()),
                );
            }
            refused(&d, "fallback_mismatch");
        }

        // A fallback record cannot accompany a leanchecker label.
        let mut d = parse(SINGLE);
        set_fallback(&mut d, 0);
        set(entry(&mut d, 0), "checker", parse(r#"["leanchecker"]"#));
        refused(&d, "fallback_mismatch");
    }

    #[test]
    fn keeps_non_pass_results_refused_and_reports_their_provenance() {
        let flag = judge(Some(FLAG), Some(1));
        assert!(!flag.pass);
        assert_eq!(
            flag.c5_replay.unwrap().kind,
            C5ReplayKind::Leanchecker
        );

        let gap = judge(Some(GAP), Some(2));
        assert!(!gap.pass);
        assert!(gap
            .reasons
            .contains(&"sorry_detect:gap_import_unchecked".to_string()));
        assert_eq!(gap.c5_replay.unwrap().kind, C5ReplayKind::None);

        let build = judge(Some(BUILD_FAILED), Some(1));
        assert!(!build.pass);
        assert!(build.c5_replay.is_none());
        assert!(!build
            .reasons
            .iter()
            .any(|r| r.starts_with("sorry_detect:c5_replay_")));

        let mut rejected = parse(FLAG);
        set(entry(&mut rejected, 0), "checker", parse(r#"["con-ron"]"#));
        let v = run(&rejected, 1);
        assert!(!v.pass);
        assert_eq!(
            v.c5_replay.unwrap().kind,
            C5ReplayKind::FallbackRejection
        );

        // A partial replay on a gap is well-formed provenance, but still refuses.
        let mut partial = parse(MULTI);
        set(&mut partial, "status", Value::String("gap-import-unchecked".into()));
        if let Value::Array(a) = field(field(&mut partial, "c5_replay"), "replayed") {
            a.truncate(1);
        }
        let v = run(&partial, 2);
        assert!(!v.pass);
        assert_eq!(v.c5_replay.unwrap().replayed.len(), 1);

        let mut bad = parse(FLAG);
        set(entry(&mut bad, 0), "checker", parse(r#"["unknown"]"#));
        let v = run(&bad, 1);
        assert!(!v.pass);
        assert!(v
            .reasons
            .contains(&"sorry_detect:c5_replay_unknown_checker".to_string()));
    }

    fn quorum_doc() -> Value {
        let mut d = parse(SINGLE);
        remove(&mut d, "c5_replay");
        remove(&mut d, "not_reached");
        remove(&mut d, "gap_import_unchecked");
        let checkers = field(&mut d, "checkers");
        remove(checkers, "C5 leanchecker");
        set(checkers, "C5 7-checker quorum", parse(r#"{"status":"pass"}"#));
        set(checkers, "C7 execution trust", parse(r#"{"status":"pass"}"#));
        set(
            &mut d,
            "quorum",
            parse(
                r#"{"schema":"sorry-detect-quorum/1","quorum":"7-checker-unanimous","verdict":"PASS","sandboxed":true,"pin_ok":true,"c4_passed":true,"checker_order":["lean-kernel","leanchecker-paranoid","lean4lean","nanoda","con-leche","con-ron","ind-models"],"checkers":{"lean-kernel":{"outcome":"accept"},"leanchecker-paranoid":{"outcome":"accept"},"lean4lean":{"outcome":"accept"},"nanoda":{"outcome":"accept"},"con-leche":{"outcome":"accept"},"con-ron":{"outcome":"accept"},"ind-models":{"outcome":"accept"}}}"#,
            ),
        );
        d
    }

    #[test]
    fn accepts_only_a_unanimous_separate_quorum_when_c5_replay_is_absent() {
        let d = quorum_doc();
        let v = run(&d, 0);
        assert!(v.pass, "{v:?}");
        assert!(v.c5_replay.is_none());

        let mut bad = quorum_doc();
        set(
            field(field(field(&mut bad, "quorum"), "checkers"), "nanoda"),
            "outcome",
            Value::String("inconclusive".into()),
        );
        refused(&bad, "missing");

        let mut bad = quorum_doc();
        set(field(&mut bad, "quorum"), "verdict", Value::String("FAIL".into()));
        refused(&bad, "missing");

        let mut bad = quorum_doc();
        set(&mut bad, "c5_replay", Value::Null);
        refused(&bad, "malformed");

        let mut bad = quorum_doc();
        let c5 = parse(SINGLE).get("c5_replay").unwrap().clone();
        set(&mut bad, "c5_replay", c5);
        refused(&bad, "checker_mismatch");
    }

    #[test]
    fn refuses_duplicate_provenance_keys() {
        let text = SINGLE.replacen(
            "\"checker\":",
            "\"checker\": [\"unknown\"], \"checker\":",
            1,
        );
        assert_ne!(text, SINGLE);
        let v = judge(Some(&text), Some(0));
        assert!(!v.pass);
        assert_eq!(v.reasons, vec!["sorry_detect:malformed_json".to_string()]);
    }
}
