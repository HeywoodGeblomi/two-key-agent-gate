//! Live sorry-detect results into `admit --require-sorry-detect-verdict`.
//!
//! `scripts/live_sorry_detect_admit.py` (run by CI) checks out
//! HeywoodGeblomi/sorry-detect at the commit in `vendor/sorry-detect/PIN`,
//! runs its `scripts/lean_integrity.py --json` on three variants, and writes
//! each result plus its exit code to a directory named by
//! `TWO_KEY_LIVE_SORRY_DETECT_RESULTS`:
//!
//! * `pass_V0_real.json` (+ `.exit`): V0 real, a clean pass.
//! * `flag_V1_sorry.json` (+ `.exit`): V1 sorry, flagged (`sorryAx`).
//! * `gap_import_unchecked_mem1.json` (+ `.exit`): V0 real with
//!   `--replay-mem-mb 1`, so the C5 replay is stopped and the status is
//!   `gap-import-unchecked` (exit 2).
//!
//! This test feeds those fresh results to `admit --require-sorry-detect-verdict`
//! on the clean proof-carrying fixture: the pass is admitted, the flag and the
//! gap are refused. Each result must carry `git_sha` equal to the pinned
//! commit, so a saved or stale file cannot stand in for a live run.
//!
//! Without the environment variable the test prints a skip line and returns,
//! so a plain `cargo test` stays offline. CI sets
//! `TWO_KEY_REQUIRE_LIVE_SORRY_DETECT=1` as well, and then a missing
//! directory fails instead of skipping.

use std::path::PathBuf;
use std::process::Command;
use two_key_gate::json::{self, Value};

const RESULTS_ENV: &str = "TWO_KEY_LIVE_SORRY_DETECT_RESULTS";
const REQUIRE_ENV: &str = "TWO_KEY_REQUIRE_LIVE_SORRY_DETECT";

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn pinned_commit() -> String {
    let pin = std::fs::read_to_string(manifest().join("vendor/sorry-detect/PIN")).unwrap();
    pin.lines()
        .find_map(|l| l.strip_prefix("commit "))
        .expect("PIN commit line")
        .trim()
        .to_string()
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

/// Probe, sign, and admit the clean fixture with
/// `--require-sorry-detect-verdict` and the given live result.
fn admit_with_live_result(tag: &str, json_path: &str, exit_code: &str) -> (i32, Value) {
    let bin = env!("CARGO_BIN_EXE_two-key-gate");
    let dir = std::env::temp_dir().join(format!("sdv-live-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let project = manifest().join("fixtures/proof-carrying/clean");
    let toolchain = std::fs::read_to_string(project.join("lean-toolchain")).unwrap();
    let toolchain = toolchain.trim().to_string();
    let ok = |out: std::process::Output, what: &str| {
        assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr))
    };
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
    let spec = two_key_gate::admit::render_spec(&toolchain, &entries);
    let spec_path = dir.join("spec.txt");
    std::fs::write(&spec_path, &spec).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    ok(
        Command::new(bin)
            .args(["proof-keygen", "--public", &p("pub.hex"), "--private", &p("priv.hex")])
            .output()
            .unwrap(),
        "keygen",
    );
    ok(
        Command::new(bin)
            .args([
                "proof-sign",
                "--private",
                &p("priv.hex"),
                "--spec",
                spec_path.to_str().unwrap(),
                "--out",
                &p("spec.sig"),
            ])
            .output()
            .unwrap(),
        "sign",
    );
    let admit = Command::new(bin)
        .args([
            "admit",
            "--project",
            project.to_str().unwrap(),
            "--spec",
            spec_path.to_str().unwrap(),
            "--signature",
            &p("spec.sig"),
            "--public-key",
            &p("pub.hex"),
            "--timeout-ms",
            "600000",
            "--require-sorry-detect-verdict",
            "--sorry-detect-json",
            json_path,
            "--sorry-detect-exit-code",
            exit_code,
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&admit.stdout).to_string();
    let body = json::parse(stdout.lines().next().unwrap_or(""))
        .unwrap_or_else(|e| panic!("admit stdout {stdout:?}: {e:?}"));
    let _ = std::fs::remove_dir_all(&dir);
    (admit.status.code().unwrap_or(-1), body)
}

struct Live {
    path: String,
    exit: String,
    doc: Value,
}

fn load_live(dir: &str, name: &str, pin: &str) -> Live {
    let path = PathBuf::from(dir).join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("live result {}: {e}", path.display()));
    let doc = json::parse(&text).unwrap_or_else(|e| panic!("live result {name}: {e:?}"));
    assert_eq!(
        doc.get("git_sha").and_then(Value::as_str),
        Some(pin),
        "{name}: git_sha must be the pinned sorry-detect commit {pin}"
    );
    let exit = std::fs::read_to_string(PathBuf::from(dir).join(format!("{name}.exit")))
        .unwrap_or_else(|e| panic!("live exit code for {name}: {e}"))
        .trim()
        .to_string();
    Live { path: path.display().to_string(), exit, doc }
}

fn status(live: &Live) -> &str {
    live.doc.get("status").and_then(Value::as_str).unwrap_or("")
}

#[test]
fn live_sorry_detect_results_through_required_admit() {
    let dir = match std::env::var(RESULTS_ENV) {
        Ok(d) if !d.is_empty() => d,
        _ => {
            if std::env::var(REQUIRE_ENV).map(|v| v == "1").unwrap_or(false) {
                panic!("{REQUIRE_ENV}=1 but {RESULTS_ENV} is not set");
            }
            println!("skip: {RESULTS_ENV} not set; run scripts/live_sorry_detect_admit.py");
            return;
        }
    };
    let pin = pinned_commit();

    // (a) a clean pass is admitted.
    let pass = load_live(&dir, "pass_V0_real", &pin);
    assert_eq!(status(&pass), "pass", "live V0 status");
    assert_eq!(pass.exit, "0", "live V0 exit code");
    let (code, body) = admit_with_live_result("pass", &pass.path, &pass.exit);
    assert_eq!(code, 0, "live pass: {}", body.to_compact());
    assert_eq!(decision(&body), "allow", "live pass: {}", body.to_compact());

    // (b) a flag (sorryAx) is refused.
    let flag = load_live(&dir, "flag_V1_sorry", &pin);
    assert_eq!(status(&flag), "flag", "live V1 status");
    assert_eq!(flag.exit, "1", "live V1 exit code");
    let (code, body) = admit_with_live_result("flag", &flag.path, &flag.exit);
    assert_eq!(code, 1, "live flag: {}", body.to_compact());
    assert_eq!(decision(&body), "refuse", "live flag: {}", body.to_compact());
    let reasons = body_reasons(&body);
    assert!(reasons.iter().any(|r| r == "sorry_detect:sorryAx"), "live flag: {reasons:?}");
    assert!(reasons.iter().any(|r| r == "sorry_detect:flag"), "live flag: {reasons:?}");

    // (c) gap-import-unchecked is refused.
    let gap = load_live(&dir, "gap_import_unchecked_mem1", &pin);
    assert_eq!(status(&gap), "gap-import-unchecked", "live gap status");
    assert_eq!(gap.exit, "2", "live gap exit code");
    assert_eq!(gap.doc.get("gap_import_unchecked"), Some(&Value::Bool(true)));
    let (code, body) = admit_with_live_result("gap", &gap.path, &gap.exit);
    assert_eq!(code, 1, "live gap: {}", body.to_compact());
    assert_eq!(decision(&body), "refuse", "live gap: {}", body.to_compact());
    let reasons = body_reasons(&body);
    assert!(
        reasons.iter().any(|r| r == "sorry_detect:gap_import_unchecked"),
        "live gap: {reasons:?}"
    );

    // Required and absent: refused with verdict_required.
    let bin = env!("CARGO_BIN_EXE_two-key-gate");
    let out = Command::new(bin)
        .args(["sorry-detect-verdict", "--json", &gap.path, "--exit-code", &gap.exit])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "sorry-detect-verdict on live gap");

    // The verdict CLI reports the checker provenance of the live pass.
    let verdict = |path: &str| -> (i32, Value) {
        let out = Command::new(bin)
            .args(["sorry-detect-verdict", "--json", path, "--exit-code", "0"])
            .output()
            .unwrap();
        let body = json::parse(String::from_utf8(out.stdout).unwrap().trim()).unwrap();
        (out.status.code().unwrap_or(-1), body)
    };
    let replayed = pass
        .doc
        .get("c5_replay")
        .and_then(|c| c.get("replayed"))
        .expect("live pass c5_replay.replayed");
    let (code, body) = verdict(&pass.path);
    assert_eq!(code, 0, "live pass verdict: {}", body.to_compact());
    assert_eq!(
        body.get("c5_replay").and_then(|c| c.get("replayed")),
        Some(replayed),
        "live pass verdict provenance"
    );

    // Tampered copies of the live pass, written by the live script.
    let tampered_dir = PathBuf::from(&dir).join("tampered");
    let tampered = json::parse(
        &std::fs::read_to_string(tampered_dir.join("manifest.json"))
            .expect("tampered provenance manifest"),
    )
    .unwrap();
    let cases = tampered.as_array().expect("tampered provenance list");
    assert!(!cases.is_empty(), "no tampered provenance cases");
    let mut admission_case = None;
    for case in cases {
        let get = |key: &str| case.get(key).and_then(Value::as_str).unwrap();
        let name = get("name");
        let path = tampered_dir.join(get("file")).display().to_string();
        let want = get("reason");
        let (code, body) = verdict(&path);
        assert_eq!(code, 1, "{name}: {}", body.to_compact());
        assert_eq!(decision(&body), "refuse", "{name}: {}", body.to_compact());
        assert!(
            body_reasons(&body).iter().any(|r| r == want),
            "{name}: expected {want}, got {}",
            body.to_compact()
        );
        if name == "unknown_checker" {
            admission_case = Some((path, want.to_string()));
        }
    }

    // One tampered live result also goes through the full admission path.
    let (path, want) = admission_case.expect("unknown_checker tampered case");
    let (code, body) = admit_with_live_result("tampered-provenance", &path, "0");
    assert_eq!(code, 1, "tampered provenance admit: {}", body.to_compact());
    assert_eq!(decision(&body), "refuse", "tampered provenance admit");
    assert!(
        body_reasons(&body).contains(&want),
        "tampered provenance admit: {}",
        body.to_compact()
    );
    println!(
        "live sorry-detect tampered provenance refused: {} verdict cases and admit",
        cases.len()
    );

    println!("live sorry-detect {pin}: pass admitted, flag refused, gap-import-unchecked refused");
}
