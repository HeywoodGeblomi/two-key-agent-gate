//! Proof-Carrying Agent Gate refusal rules over sorry-detect results.
//!
//! Inputs are real `scripts/lean_integrity.py --json` outputs from
//! HeywoodGeblomi/sorry-detect at 0477ccc723d74e7de989f0561eabe9b8700f9efd
//! (an earlier pin), saved under
//! `tests/fixtures/sorry_detect_results/`. Their `c5_replay.replayed` entries
//! were converted to the checker-labeled objects of e53368a. Derived cases (a tampered status,
//! a missing field, a truncated file) are edits of those files made here.
//!
//! Rules covered: `Lean.ofReduceBool`, `sorryAx`, `infra_error`, C4b
//! incompatible `--extra-axioms`, `gap-import-unchecked` / non-empty
//! `not_reached`, the exit-2 split between `infra_error` and
//! `gap-import-unchecked` by JSON `status`, and fail-closed handling of
//! unknown exits, unknown statuses, exit/status disagreement, and missing or
//! malformed JSON. Clean passes are covered too.

use std::path::PathBuf;
use std::process::Command;
use two_key_gate::json::{self, Value};
use two_key_gate::sorry_detect_verdict::{judge, SORRY_DETECT_RESULT_PIN};

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sorry_detect_results")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn reasons(text: Option<&str>, exit: Option<i32>) -> Vec<String> {
    let v = judge(text, exit);
    assert_eq!(v.pass, v.reasons.is_empty(), "pass iff no reasons: {v:?}");
    v.reasons
}

fn assert_refused_with(text: Option<&str>, exit: Option<i32>, reason: &str) {
    let v = judge(text, exit);
    assert!(!v.pass, "expected refusal ({reason}), got pass: {v:?}");
    assert!(
        v.reasons.iter().any(|r| r == reason),
        "expected {reason} in {:?}",
        v.reasons
    );
}

#[test]
fn result_pin_equals_vendored_sorry_detect_pin() {
    let pin = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vendor/sorry-detect/PIN"),
    )
    .unwrap();
    let commit = pin
        .lines()
        .find_map(|l| l.strip_prefix("commit "))
        .expect("PIN commit line");
    assert_eq!(commit, SORRY_DETECT_RESULT_PIN);
}

// ---- clean pass ----

#[test]
fn clean_pass_v0_real() {
    let v = judge(Some(&fixture("pass_V0_real.json")), Some(0));
    assert!(v.pass, "{v:?}");
    assert_eq!(v.status.as_deref(), Some("pass"));
    assert!(v.reasons.is_empty());
}

#[test]
fn clean_pass_with_compatible_extra_axiom() {
    let v = judge(Some(&fixture("pass_extra_axiom_ax_pos.json")), Some(0));
    assert!(v.pass, "{v:?}");
}

// ---- Lean.ofReduceBool ----

#[test]
fn refuses_lean_of_reduce_bool() {
    assert_refused_with(
        Some(&fixture("flag_Lean_ofReduceBool.json")),
        Some(1),
        "sorry_detect:lean_of_reduce_bool",
    );
}

#[test]
fn refuses_lean_of_reduce_bool_even_when_sorry_detect_passes_it_as_extra_axiom() {
    let text = fixture("pass_extra_axioms_Lean_ofReduceBool.json");
    let doc = json::parse(&text).unwrap();
    assert_eq!(doc.get("status").and_then(Value::as_str), Some("pass"));
    let r = reasons(Some(&text), Some(0));
    assert_eq!(r, vec!["sorry_detect:lean_of_reduce_bool".to_string()]);
}

// ---- sorryAx ----

#[test]
fn refuses_sorry_ax_from_sorry_hidden_sorry_and_admit() {
    for name in [
        "flag_V1_sorryAx.json",
        "flag_V2_hidden_sorryAx.json",
        "flag_V5_admit_sorryAx.json",
    ] {
        assert_refused_with(Some(&fixture(name)), Some(1), "sorry_detect:sorryAx");
    }
}

#[test]
fn refuses_sorry_ax_named_in_extra_axioms() {
    assert_refused_with(
        Some(&fixture("flag_V1_extra_axioms_sorryAx.json")),
        Some(1),
        "sorry_detect:sorryAx",
    );
}

#[test]
fn refuses_sorry_ax_even_if_status_and_exit_were_rewritten_to_pass() {
    let text = fixture("flag_V1_extra_axioms_sorryAx.json")
        .replace("\"status\": \"flag\"", "\"status\": \"pass\"")
        .replace("\"flags\": [", "\"flags_original\": [");
    // Drop the flags list by renaming it, and add an empty one.
    let text = text.replacen("{", "{\n  \"flags\": [],", 1);
    let doc = json::parse(&text).expect("edited JSON parses");
    assert_eq!(doc.get("status").and_then(Value::as_str), Some("pass"));
    assert_eq!(doc.get("flags").and_then(Value::as_array).map(Vec::len), Some(0));
    assert_refused_with(Some(&text), Some(0), "sorry_detect:sorryAx");
}

// ---- other flags still refuse ----

#[test]
fn refuses_other_flags_extra_axiom_and_native_decide() {
    for name in ["flag_V3_extra_axiom.json", "flag_V4_native_decide.json"] {
        let r = reasons(Some(&fixture(name)), Some(1));
        assert!(r.iter().any(|x| x == "sorry_detect:flag"), "{name}: {r:?}");
    }
}

// ---- C4b incompatible --extra-axioms ----

#[test]
fn refuses_c4b_incompatible_allowed_axioms() {
    for name in ["flag_C4b_antiChoice.json", "flag_C4b_pair_negation.json"] {
        assert_refused_with(
            Some(&fixture(name)),
            Some(1),
            "sorry_detect:c4b_incompatible_allowed_axioms",
        );
    }
}

#[test]
fn refuses_when_extra_axioms_pass_but_c4b_result_is_missing() {
    let text = fixture("pass_extra_axiom_ax_pos.json").replace("\"c4b\":", "\"c4b_removed\":");
    assert_refused_with(Some(&text), Some(0), "sorry_detect:c4b_missing");
}

// ---- exit 2: infra_error vs gap-import-unchecked ----

#[test]
fn exit_2_infra_error_is_named_infra_error() {
    let r = reasons(Some(&fixture("infra_error_bwrap.json")), Some(2));
    assert!(r.iter().any(|x| x == "sorry_detect:infra_error"), "{r:?}");
    assert!(!r.iter().any(|x| x == "sorry_detect:gap_import_unchecked"), "{r:?}");
}

#[test]
fn exit_2_gap_import_unchecked_is_named_gap_import_unchecked() {
    let text = fixture("gap_import_unchecked_mem1.json");
    let doc = json::parse(&text).unwrap();
    assert!(!doc.get("not_reached").and_then(Value::as_array).unwrap().is_empty());
    let r = reasons(Some(&text), Some(2));
    assert!(r.iter().any(|x| x == "sorry_detect:gap_import_unchecked"), "{r:?}");
    assert!(!r.iter().any(|x| x == "sorry_detect:infra_error"), "{r:?}");
}

#[test]
fn non_empty_not_reached_refuses_even_with_pass_status_and_exit_0() {
    let gap = json::parse(&fixture("gap_import_unchecked_mem1.json")).unwrap();
    let not_reached = gap.get("not_reached").unwrap().to_compact();
    let pass = fixture("pass_V0_real.json");
    assert!(pass.contains("\"not_reached\": []"));
    let text = pass.replace("\"not_reached\": []", &format!("\"not_reached\": {not_reached}"));
    assert_refused_with(Some(&text), Some(0), "sorry_detect:gap_import_unchecked");
    assert!(pass.contains("\"gap_import_unchecked\": false"));
    let text = pass.replace("\"gap_import_unchecked\": false", "\"gap_import_unchecked\": true");
    assert_refused_with(Some(&text), Some(0), "sorry_detect:gap_import_unchecked");
}

#[test]
fn infra_error_message_refuses_even_with_pass_status_and_exit_0() {
    let text = fixture("pass_V0_real.json").replacen(
        "{",
        "{\n  \"infra_error\": \"bwrap: failed\",",
        1,
    );
    assert_refused_with(Some(&text), Some(0), "sorry_detect:infra_error");
}

// ---- fail closed ----

#[test]
fn refuses_unknown_exit_codes_and_signal_kill() {
    let pass = fixture("pass_V0_real.json");
    for exit in [Some(3), Some(137), Some(-9), None] {
        assert_refused_with(Some(&pass), exit, "sorry_detect:unknown_exit");
    }
}

#[test]
fn refuses_exit_status_disagreement() {
    assert_refused_with(
        Some(&fixture("pass_V0_real.json")),
        Some(2),
        "sorry_detect:exit_status_mismatch:exit_2_status_pass",
    );
    assert_refused_with(
        Some(&fixture("gap_import_unchecked_mem1.json")),
        Some(0),
        "sorry_detect:exit_status_mismatch:exit_0_status_gap-import-unchecked",
    );
    assert_refused_with(
        Some(&fixture("flag_V3_extra_axiom.json")),
        Some(0),
        "sorry_detect:exit_status_mismatch:exit_0_status_flag",
    );
}

#[test]
fn refuses_unknown_status() {
    let text = fixture("pass_V0_real.json").replace("\"status\": \"pass\"", "\"status\": \"ok\"");
    assert_refused_with(Some(&text), Some(0), "sorry_detect:unknown_status:ok");
}

#[test]
fn refuses_missing_or_malformed_json() {
    assert_eq!(reasons(None, Some(0)), vec!["sorry_detect:missing_json".to_string()]);
    assert_eq!(reasons(Some("  \n"), Some(0)), vec!["sorry_detect:missing_json".to_string()]);
    let pass = fixture("pass_V0_real.json");
    let truncated = &pass[..pass.len() / 2];
    assert_eq!(reasons(Some(truncated), Some(0)), vec!["sorry_detect:malformed_json".to_string()]);
    assert_eq!(reasons(Some("[]"), Some(0)), vec!["sorry_detect:malformed_json".to_string()]);
    assert_eq!(reasons(Some("{}"), Some(0)), vec!["sorry_detect:malformed_json".to_string()]);
    let no_flags = pass.replace("\"flags\":", "\"flags_x\":");
    assert_refused_with(Some(&no_flags), Some(0), "sorry_detect:malformed_json");
    let bad_not_reached = pass.replacen("{", "{\n  \"not_reached\": \"none\",", 1);
    assert_refused_with(Some(&bad_not_reached), Some(0), "sorry_detect:malformed_json");
    let dup = pass.replacen("{", "{\n  \"status\": \"flag\",", 1);
    assert_refused_with(Some(&dup), Some(0), "sorry_detect:malformed_json");
}

// ---- CLI ----

fn cli(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_two-key-gate"))
        .args(args)
        .output()
        .expect("run two-key-gate");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value = json::parse(stdout.trim()).unwrap_or_else(|e| panic!("stdout {stdout:?}: {e:?}"));
    (out.status.code().unwrap_or(-1), value)
}

fn fixture_path(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sorry_detect_results")
        .join(name)
        .display()
        .to_string()
}

#[test]
fn cli_sorry_detect_verdict_exit_codes() {
    let cases: [(&str, &str, i32, &str); 8] = [
        ("pass_V0_real.json", "0", 0, "pass"),
        ("pass_extra_axiom_ax_pos.json", "0", 0, "pass"),
        ("pass_extra_axioms_Lean_ofReduceBool.json", "0", 1, "refuse"),
        ("flag_V1_sorryAx.json", "1", 1, "refuse"),
        ("flag_C4b_antiChoice.json", "1", 1, "refuse"),
        ("infra_error_bwrap.json", "2", 1, "refuse"),
        ("gap_import_unchecked_mem1.json", "2", 1, "refuse"),
        ("pass_V0_real.json", "-1", 1, "refuse"),
    ];
    for (name, exit, want_code, want_decision) in cases {
        let path = fixture_path(name);
        let (code, v) = cli(&["sorry-detect-verdict", "--json", &path, "--exit-code", exit]);
        assert_eq!(code, want_code, "{name} exit {exit}: {}", v.to_compact());
        assert_eq!(v.get("decision").and_then(Value::as_str), Some(want_decision), "{name}");
    }
    let (code, v) = cli(&[
        "sorry-detect-verdict",
        "--json",
        "/nonexistent/sorry-detect-result.json",
        "--exit-code",
        "0",
    ]);
    assert_eq!(code, 1);
    assert!(v.to_compact().contains("sorry_detect:missing_json"));
}

// ---- admit --sorry-detect-json / --sorry-detect-exit-code ----

/// Probe, sign, and admit the clean fixture, with `extra` appended to the
/// admit command line. Returns (exit code, decision JSON).
fn admit_clean(tag: &str, extra: &[String]) -> (i32, Value) {
    let bin = env!("CARGO_BIN_EXE_two-key-gate");
    let dir = std::env::temp_dir().join(format!("sdv-admit-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let project = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/proof-carrying/clean");
    let toolchain = std::fs::read_to_string(project.join("lean-toolchain")).unwrap();
    let toolchain = toolchain.trim().to_string();
    let probe = Command::new(bin)
        .args([
            "probe",
            "--project",
            project.to_str().unwrap(),
            "--toolchain",
            &toolchain,
            "--decl",
            "Clean::Clean.target",
            "--timeout-ms",
            "600000",
        ])
        .output()
        .expect("probe");
    assert!(probe.status.success(), "{}", String::from_utf8_lossy(&probe.stderr));
    let probed = json::parse(&String::from_utf8(probe.stdout).unwrap()).unwrap();
    let row = probed
        .get("theorems")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .unwrap();
    let field = |k: &str| row.get(k).and_then(Value::as_str).unwrap().to_string();
    let spec = two_key_gate::admit::render_spec(
        &toolchain,
        &[two_key_gate::admit::SpecEntry {
            module: "Clean".into(),
            constant: "Clean.target".into(),
            statement_hash: field("statement_hash"),
            definition_hash: field("definition_hash"),
        }],
    );
    let spec_path = dir.join("spec.txt");
    std::fs::write(&spec_path, &spec).unwrap();
    let ok = |out: std::process::Output, what: &str| {
        assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr))
    };
    ok(
        Command::new(bin)
            .args([
                "proof-keygen",
                "--public",
                dir.join("pub.hex").to_str().unwrap(),
                "--private",
                dir.join("priv.hex").to_str().unwrap(),
            ])
            .output()
            .unwrap(),
        "keygen",
    );
    ok(
        Command::new(bin)
            .args([
                "proof-sign",
                "--private",
                dir.join("priv.hex").to_str().unwrap(),
                "--spec",
                spec_path.to_str().unwrap(),
                "--out",
                dir.join("spec.sig").to_str().unwrap(),
            ])
            .output()
            .unwrap(),
        "sign",
    );
    let mut args: Vec<String> = [
        "admit",
        "--project",
        project.to_str().unwrap(),
        "--spec",
        spec_path.to_str().unwrap(),
        "--signature",
        dir.join("spec.sig").to_str().unwrap(),
        "--public-key",
        dir.join("pub.hex").to_str().unwrap(),
        "--timeout-ms",
        "600000",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(extra.iter().cloned());
    let admit = Command::new(bin).args(&args).output().unwrap();
    let stdout = String::from_utf8_lossy(&admit.stdout).to_string();
    let body = json::parse(stdout.lines().next().unwrap_or(""))
        .unwrap_or_else(|e| panic!("admit stdout {stdout:?}: {e:?}"));
    let _ = std::fs::remove_dir_all(&dir);
    (admit.status.code().unwrap_or(-1), body)
}

fn decision(body: &Value) -> &str {
    body.get("decision").and_then(Value::as_str).unwrap_or("")
}

fn body_reasons(body: &Value) -> Vec<String> {
    body.get("reasons")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

#[test]
fn cli_admit_without_sorry_detect_result_is_unchanged() {
    let (code, body) = admit_clean("none", &[]);
    assert_eq!(code, 0, "{}", body.to_compact());
    assert_eq!(decision(&body), "allow");
}

#[test]
fn cli_admit_with_clean_sorry_detect_pass_still_admits() {
    for name in ["pass_V0_real.json", "pass_extra_axiom_ax_pos.json"] {
        let (code, body) = admit_clean(
            "pass",
            &[
                "--sorry-detect-json".into(),
                fixture_path(name),
                "--sorry-detect-exit-code".into(),
                "0".into(),
            ],
        );
        assert_eq!(code, 0, "{name}: {}", body.to_compact());
        assert_eq!(decision(&body), "allow", "{name}");
    }
}

#[test]
fn cli_admit_refuses_on_each_sorry_detect_refusal() {
    let cases: [(&str, &str, &str); 8] = [
        ("flag_Lean_ofReduceBool.json", "1", "sorry_detect:lean_of_reduce_bool"),
        ("pass_extra_axioms_Lean_ofReduceBool.json", "0", "sorry_detect:lean_of_reduce_bool"),
        ("flag_V1_sorryAx.json", "1", "sorry_detect:sorryAx"),
        ("flag_C4b_antiChoice.json", "1", "sorry_detect:c4b_incompatible_allowed_axioms"),
        ("flag_C4b_pair_negation.json", "1", "sorry_detect:c4b_incompatible_allowed_axioms"),
        ("infra_error_bwrap.json", "2", "sorry_detect:infra_error"),
        ("gap_import_unchecked_mem1.json", "2", "sorry_detect:gap_import_unchecked"),
        ("pass_V0_real.json", "2", "sorry_detect:exit_status_mismatch:exit_2_status_pass"),
    ];
    for (name, exit, reason) in cases {
        let (code, body) = admit_clean(
            "refuse",
            &[
                "--sorry-detect-json".into(),
                fixture_path(name),
                "--sorry-detect-exit-code".into(),
                exit.into(),
            ],
        );
        assert_eq!(code, 1, "{name}: {}", body.to_compact());
        assert_eq!(decision(&body), "refuse", "{name}: {}", body.to_compact());
        assert!(body_reasons(&body).iter().any(|r| r == reason), "{name}: {:?}", body_reasons(&body));
    }
}

#[test]
fn cli_admit_fails_closed_on_missing_result_or_half_arguments() {
    let (code, body) = admit_clean(
        "missing",
        &[
            "--sorry-detect-json".into(),
            "/nonexistent/sorry-detect-result.json".into(),
            "--sorry-detect-exit-code".into(),
            "0".into(),
        ],
    );
    assert_eq!(code, 1, "{}", body.to_compact());
    assert_eq!(decision(&body), "refuse");
    assert!(body_reasons(&body).iter().any(|r| r == "sorry_detect:missing_json"));

    let (code, body) = admit_clean(
        "half",
        &["--sorry-detect-json".into(), fixture_path("pass_V0_real.json")],
    );
    assert_eq!(code, 1, "{}", body.to_compact());
    assert_eq!(decision(&body), "refuse");
    assert!(body_reasons(&body).iter().any(|r| r == "sorry_detect:incomplete_arguments"));

    let (code, body) = admit_clean("half2", &["--sorry-detect-exit-code".into(), "0".into()]);
    assert_eq!(code, 1, "{}", body.to_compact());
    assert_eq!(decision(&body), "refuse");
    assert!(body_reasons(&body).iter().any(|r| r == "sorry_detect:incomplete_arguments"));
}

// ---- --require-sorry-detect-verdict / signed `require_sorry_detect_verdict` ----

/// How the spec given to `admit` is built and signed.
#[derive(Clone, Copy)]
enum SpecKind {
    /// Version 2, as rendered.
    V2,
    /// Version 3 with `require_second_kernel false`.
    V3,
    /// The rendered spec with `line` inserted after `after` header lines
    /// (2 for version 2, 3 for version 3), then signed.
    Insert { v3: bool, after: usize, line: &'static str },
    /// The rendered spec with `line` appended after the last entry, signed.
    Append { line: &'static str },
    /// Signed as rendered, then `line` inserted after the header lines:
    /// the signature no longer covers the bytes.
    TamperInsert { line: &'static str },
}

fn insert_after(text: &str, after: usize, line: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = lines[..after].iter().map(|s| s.to_string()).collect();
    out.push(line.to_string());
    out.extend(lines[after..].iter().map(|s| s.to_string()));
    out.join("\n") + "\n"
}

/// Probe, build, and sign the clean fixture's spec as `kind` says, then
/// admit it with `extra` appended. Returns (exit code, decision JSON).
fn admit_clean_spec(tag: &str, kind: SpecKind, extra: &[String]) -> (i32, Value) {
    let bin = env!("CARGO_BIN_EXE_two-key-gate");
    let dir = std::env::temp_dir().join(format!("sdv-policy-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let project = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/proof-carrying/clean");
    let toolchain = std::fs::read_to_string(project.join("lean-toolchain")).unwrap();
    let toolchain = toolchain.trim().to_string();
    let probe = Command::new(bin)
        .args([
            "probe",
            "--project",
            project.to_str().unwrap(),
            "--toolchain",
            &toolchain,
            "--decl",
            "Clean::Clean.target",
            "--timeout-ms",
            "600000",
        ])
        .output()
        .expect("probe");
    assert!(probe.status.success(), "{}", String::from_utf8_lossy(&probe.stderr));
    let probed = json::parse(&String::from_utf8(probe.stdout).unwrap()).unwrap();
    let row = probed
        .get("theorems")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .unwrap();
    let field = |k: &str| row.get(k).and_then(Value::as_str).unwrap().to_string();
    let entries = [two_key_gate::admit::SpecEntry {
        module: "Clean".into(),
        constant: "Clean.target".into(),
        statement_hash: field("statement_hash"),
        definition_hash: field("definition_hash"),
    }];
    let v2 = String::from_utf8(two_key_gate::admit::render_spec(&toolchain, &entries)).unwrap();
    let v3 =
        String::from_utf8(two_key_gate::admit::render_spec_v3(&toolchain, false, &entries)).unwrap();
    let (to_sign, to_admit) = match kind {
        SpecKind::V2 => (v2.clone(), v2),
        SpecKind::V3 => (v3.clone(), v3),
        SpecKind::Insert { v3: use_v3, after, line } => {
            let base = if use_v3 { v3 } else { v2 };
            let edited = insert_after(&base, after, line);
            (edited.clone(), edited)
        }
        SpecKind::Append { line } => {
            let edited = format!("{v2}{line}\n");
            (edited.clone(), edited)
        }
        SpecKind::TamperInsert { line } => (v2.clone(), insert_after(&v2, 2, line)),
    };
    let spec_path = dir.join("spec.txt");
    std::fs::write(&spec_path, &to_sign).unwrap();
    let ok = |out: std::process::Output, what: &str| {
        assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr))
    };
    ok(
        Command::new(bin)
            .args([
                "proof-keygen",
                "--public",
                dir.join("pub.hex").to_str().unwrap(),
                "--private",
                dir.join("priv.hex").to_str().unwrap(),
            ])
            .output()
            .unwrap(),
        "keygen",
    );
    ok(
        Command::new(bin)
            .args([
                "proof-sign",
                "--private",
                dir.join("priv.hex").to_str().unwrap(),
                "--spec",
                spec_path.to_str().unwrap(),
                "--out",
                dir.join("spec.sig").to_str().unwrap(),
            ])
            .output()
            .unwrap(),
        "sign",
    );
    std::fs::write(&spec_path, &to_admit).unwrap();
    let mut args: Vec<String> = [
        "admit",
        "--project",
        project.to_str().unwrap(),
        "--spec",
        spec_path.to_str().unwrap(),
        "--signature",
        dir.join("spec.sig").to_str().unwrap(),
        "--public-key",
        dir.join("pub.hex").to_str().unwrap(),
        "--timeout-ms",
        "600000",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(extra.iter().cloned());
    let admit = Command::new(bin).args(&args).output().unwrap();
    let stdout = String::from_utf8_lossy(&admit.stdout).to_string();
    let body = json::parse(stdout.lines().next().unwrap_or(""))
        .unwrap_or_else(|e| panic!("admit stdout {stdout:?}: {e:?}"));
    let _ = std::fs::remove_dir_all(&dir);
    (admit.status.code().unwrap_or(-1), body)
}

fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn pass_pair() -> Vec<String> {
    vec![
        "--sorry-detect-json".into(),
        fixture_path("pass_V0_real.json"),
        "--sorry-detect-exit-code".into(),
        "0".into(),
    ]
}

fn assert_refused(code: i32, body: &Value, reason: &str, what: &str) {
    assert_eq!(code, 1, "{what}: {}", body.to_compact());
    assert_eq!(decision(body), "refuse", "{what}: {}", body.to_compact());
    assert!(
        body_reasons(body).iter().any(|r| r == reason),
        "{what}: {:?}",
        body_reasons(body)
    );
}

fn assert_admitted(code: i32, body: &Value, what: &str) {
    assert_eq!(code, 0, "{what}: {}", body.to_compact());
    assert_eq!(decision(body), "allow", "{what}: {}", body.to_compact());
}

const SDV_TRUE: &str = "require_sorry_detect_verdict true";
const SDV_FALSE: &str = "require_sorry_detect_verdict false";

fn v2_true() -> SpecKind {
    SpecKind::Insert { v3: false, after: 2, line: SDV_TRUE }
}

fn v3_true() -> SpecKind {
    SpecKind::Insert { v3: true, after: 3, line: SDV_TRUE }
}

fn dummy_entries() -> [two_key_gate::admit::SpecEntry; 1] {
    [two_key_gate::admit::SpecEntry {
        module: "M".into(),
        constant: "c".into(),
        statement_hash: "a".repeat(64),
        definition_hash: "b".repeat(64),
    }]
}

#[test]
fn policy_cli_flag_without_verdict_is_refused() {
    let (code, body) =
        admit_clean_spec("cli-absent", SpecKind::V2, &strs(&["--require-sorry-detect-verdict"]));
    assert_refused(code, &body, "sorry_detect:verdict_required", "cli flag, no verdict");
}

#[test]
fn policy_signed_spec_line_without_verdict_is_refused() {
    for (tag, kind) in [("v2-absent", v2_true()), ("v3-absent", v3_true())] {
        let (code, body) = admit_clean_spec(tag, kind, &[]);
        assert_refused(code, &body, "sorry_detect:verdict_required", tag);
    }
}

#[test]
fn policy_half_given_verdict_is_refused() {
    let json_only = vec!["--sorry-detect-json".to_string(), fixture_path("pass_V0_real.json")];
    let exit_only = strs(&["--sorry-detect-exit-code", "0"]);
    let mut cli_json = strs(&["--require-sorry-detect-verdict"]);
    cli_json.extend(json_only.clone());
    let mut cli_exit = strs(&["--require-sorry-detect-verdict"]);
    cli_exit.extend(exit_only.clone());
    for (tag, kind, extra) in [
        ("cli-half-json", SpecKind::V2, cli_json),
        ("cli-half-exit", SpecKind::V2, cli_exit),
        ("spec-half-json", v2_true(), json_only),
        ("spec-half-exit", v2_true(), exit_only),
    ] {
        let (code, body) = admit_clean_spec(tag, kind, &extra);
        assert_refused(code, &body, "sorry_detect:incomplete_arguments", tag);
    }
}

#[test]
fn policy_non_pass_verdict_is_refused() {
    let flag = vec![
        "--sorry-detect-json".into(),
        fixture_path("flag_V1_sorryAx.json"),
        "--sorry-detect-exit-code".into(),
        "1".into(),
    ];
    let mut cli = strs(&["--require-sorry-detect-verdict"]);
    cli.extend(flag.clone());
    for (tag, kind, extra) in [
        ("cli-nonpass", SpecKind::V2, cli),
        ("spec-nonpass", v2_true(), flag),
    ] {
        let (code, body) = admit_clean_spec(tag, kind, &extra);
        assert_refused(code, &body, "sorry_detect:sorryAx", tag);
    }
}

#[test]
fn policy_clean_pass_is_admitted() {
    let cli = strs(&["--require-sorry-detect-verdict"]);
    let mut cli_pass = cli.clone();
    cli_pass.extend(pass_pair());
    for (tag, kind, extra) in [
        ("cli-pass", SpecKind::V2, cli_pass.clone()),
        ("v2-pass", v2_true(), pass_pair()),
        ("v3-pass", v3_true(), pass_pair()),
    ] {
        let (code, body) = admit_clean_spec(tag, kind, &extra);
        assert_admitted(code, &body, tag);
    }
    let mut both = cli_pass.clone();
    both.extend(pass_pair());
    let (code, body) = admit_clean_spec("both-pass", v2_true(), &both);
    assert_admitted(code, &body, "flag and spec line, clean pass");
}

#[test]
fn policy_omitted_or_false_keeps_earlier_behavior() {
    // No flag, no line: admitted without a verdict, as before.
    for (tag, kind) in [("v2-plain", SpecKind::V2), ("v3-plain", SpecKind::V3)] {
        let (code, body) = admit_clean_spec(tag, kind, &[]);
        assert_admitted(code, &body, tag);
    }
    // A signed `false` line does not require a verdict.
    for (tag, kind) in [
        ("v2-false", SpecKind::Insert { v3: false, after: 2, line: SDV_FALSE }),
        ("v3-false", SpecKind::Insert { v3: true, after: 3, line: SDV_FALSE }),
    ] {
        let (code, body) = admit_clean_spec(tag, kind, &[]);
        assert_admitted(code, &body, tag);
    }
    // Without the policy, half-given still refuses.
    let (code, body) = admit_clean_spec(
        "plain-half",
        SpecKind::V2,
        &strs(&["--sorry-detect-exit-code", "0"]),
    );
    assert_refused(code, &body, "sorry_detect:incomplete_arguments", "plain half");
}

#[test]
fn policy_signed_spec_line_parses_strictly() {
    for bad in [
        "require_sorry_detect_verdict True",
        "require_sorry_detect_verdict 1",
        "require_sorry_detect_verdict",
        "require_sorry_detect_verdict  true",
        "require_sorry_detect_verdict true ",
        "require_sorry_detect_verdict true extra",
        "require_sorry_detect_verdict=true",
    ] {
        let (code, body) = admit_clean_spec(
            "malformed",
            SpecKind::Insert { v3: false, after: 2, line: bad },
            &pass_pair(),
        );
        assert_refused(code, &body, "bad_spec", bad);
    }
    // Repeated.
    let (code, body) = admit_clean_spec(
        "repeated",
        SpecKind::Insert {
            v3: false,
            after: 2,
            line: "require_sorry_detect_verdict true\nrequire_sorry_detect_verdict true",
        },
        &pass_pair(),
    );
    assert_refused(code, &body, "bad_spec", "repeated");
    // Late: after the entries.
    let (code, body) = admit_clean_spec("late", SpecKind::Append { line: SDV_TRUE }, &pass_pair());
    assert_refused(code, &body, "bad_spec", "late");
    // Before `require_second_kernel` in a version 3 spec.
    let (code, body) = admit_clean_spec(
        "v3-early",
        SpecKind::Insert { v3: true, after: 2, line: SDV_TRUE },
        &pass_pair(),
    );
    assert_refused(code, &body, "bad_spec", "v3 before require_second_kernel");
}

#[test]
fn policy_tampered_spec_is_bad_signature() {
    // Line added after signing.
    let (code, body) = admit_clean_spec("tamper-add", SpecKind::TamperInsert { line: SDV_TRUE }, &[]);
    assert_refused(code, &body, "bad_signature", "line added after signing");
    // Line flipped from true to false after signing.
    let tc = "leanprover/lean4:v4.36.0";
    let v2 = String::from_utf8(two_key_gate::admit::render_spec(tc, &dummy_entries())).unwrap();
    let with_true = insert_after(&v2, 2, SDV_TRUE);
    let with_false = insert_after(&v2, 2, SDV_FALSE);
    let (sig, pk) = two_key_gate::admit::sign_spec(&[7u8; 32], with_true.as_bytes());
    assert!(two_key_gate::admit::spec_requires_sorry_detect_verdict(&pk, with_true.as_bytes(), &sig));
    assert!(!two_key_gate::admit::spec_requires_sorry_detect_verdict(
        &pk,
        with_false.as_bytes(),
        &sig
    ));
    assert!(two_key_gate::admit::parse_spec(with_false.as_bytes()).is_ok());
}

#[test]
fn policy_parser_accepts_optional_line_and_reports_it() {
    let tc = "leanprover/lean4:v4.36.0";
    let entries = dummy_entries();
    let v2 = String::from_utf8(two_key_gate::admit::render_spec(tc, &entries)).unwrap();
    let v3 = String::from_utf8(two_key_gate::admit::render_spec_v3(tc, true, &entries)).unwrap();
    assert!(!two_key_gate::admit::parse_spec(v2.as_bytes()).unwrap().require_sorry_detect_verdict);
    assert!(!two_key_gate::admit::parse_spec(v3.as_bytes()).unwrap().require_sorry_detect_verdict);
    let p = two_key_gate::admit::parse_spec(insert_after(&v2, 2, SDV_TRUE).as_bytes()).unwrap();
    assert!(p.require_sorry_detect_verdict);
    let p = two_key_gate::admit::parse_spec(insert_after(&v3, 3, SDV_TRUE).as_bytes()).unwrap();
    assert!(p.require_sorry_detect_verdict && p.require_second_kernel);
    let p = two_key_gate::admit::parse_spec(insert_after(&v3, 3, SDV_FALSE).as_bytes()).unwrap();
    assert!(!p.require_sorry_detect_verdict && p.require_second_kernel);
    assert!(two_key_gate::admit::parse_spec(format!("{v2}{SDV_TRUE}\n").as_bytes()).is_err());
}
