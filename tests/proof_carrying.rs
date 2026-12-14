//! Lean fixtures for `two-key-gate admit`.
//!
//! The real-toolchain cases need `elan` on `PATH` and network only the first
//! time the pinned toolchain is installed. Admission then runs
//! `leanchecker --fresh` from that toolchain. The build itself is started
//! under `unshare` when the platform allows a network namespace. The tests
//! take a process-wide lock so several Lean processes are not elaborated at
//! once.
//!
//! `sorry_detect_matrix_outcomes` runs the six `LucasMplus.A_eig` files from
//! HeywoodGeblomi/sorry-detect (V0 real through V5). The sources are core
//! Lean on this repo's pinned toolchain.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;
use two_key_gate::admit::{
    probe, render_spec, render_spec_v3, sign_spec, spec_hash, AdmitInput, AdmitSession, SpecEntry,
};
use two_key_gate::gate::{NoVerdictReason, Outcome};
use two_key_gate::json;
use two_key_gate::olean_replay::{BuildNetwork, OleanReplayStatus, PIN};
use two_key_gate::second_kernel::SecondKernelStatus;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const SEED: [u8; 32] = [11u8; 32];

/// Status word inside an `olean_replay` / `second_kernel` verdict object
/// (`{"status": ..., "detail": ...}`). `None` when the status is null.
fn verdict_status<'a>(body: &'a json::Value, key: &str) -> Option<&'a str> {
    body.get(key)
        .unwrap_or_else(|| panic!("{key} missing"))
        .get("status")
        .and_then(|v| v.as_str())
}

static LEAN: Mutex<()> = Mutex::new(());

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/proof-carrying")
}

/// V4's auxiliary axiom name includes a toolchain counter (`ax_1_1` on Lean
/// 4.36.0). The reason is that one axiom, on `LucasMplus.A_eig`, and the
/// name contains `._native.native_decide.ax_`.
fn is_native_decide_reason(reasons: &[String]) -> bool {
    let Some(name) = reasons
        .first()
        .and_then(|reason| reason.strip_prefix("extra_axiom:"))
    else {
        return false;
    };
    reasons.len() == 1
        && !name.contains(',')
        && name.starts_with("LucasMplus.A_eig.")
        && name.contains("._native.native_decide.ax_")
}

fn session() -> AdmitSession {
    // `leanchecker --fresh` replays the import closure. The clean fixture's
    // replay is the long part of an admission; 180s was tight once that ran.
    AdmitSession::new(Duration::from_secs(600), 2).expect("session")
}

fn assert_replay_passed(decision: &two_key_gate::admit::AdmitDecision) {
    assert_eq!(decision.olean_replay, Some(OleanReplayStatus::Passed));
    assert_eq!(decision.olean_replay.map(|s| s.as_str()), Some("passed"));
    assert_eq!(decision.olean_replay_pin, PIN);
    assert_eq!(decision.olean_replay_source, "toolchain");
    match decision.build_network {
        Some(BuildNetwork::UnshareNet) | Some(BuildNetwork::UnshareUserNet) => {
            assert_eq!(decision.build_network_loopback_only, Some(true));
        }
        Some(BuildNetwork::Ambient) => {
            assert_eq!(decision.build_network_loopback_only, Some(false));
        }
        None => panic!("admission built a project and did not record build_network"),
    }
}

fn project(name: &str) -> PathBuf {
    fixtures().join(name)
}

fn admit_decls(dir: &Path, decls: &[(&str, &str)]) -> two_key_gate::admit::AdmitDecision {
    let _guard = LEAN.lock().expect("lean lock");
    let pairs: Vec<(String, String)> = decls
        .iter()
        .map(|(m, c)| ((*m).to_string(), (*c).to_string()))
        .collect();
    let rows = probe(&session(), dir, TOOLCHAIN, &pairs, None).unwrap_or_else(|decision| {
        panic!("probe failed: {decision:?}");
    });
    let entries: Vec<SpecEntry> = rows
        .iter()
        .map(|row| SpecEntry {
            module: row.module.clone(),
            constant: row.constant.clone(),
            statement_hash: row.statement_hash.clone(),
            definition_hash: row.definition_hash.clone(),
        })
        .collect();
    let spec = render_spec(TOOLCHAIN, &entries);
    let (signature, public_key) = sign_spec(&SEED, &spec);
    session().admit(AdmitInput::new(
        dir.to_path_buf(),
        spec,
        signature.to_vec(),
        public_key.to_vec(),
    ))
}

#[test]
fn clean_rfl_theorem_is_admitted() {
    let decision = admit_decls(&project("clean"), &[("Clean", "Clean.target")]);
    assert!(decision.admitted(), "{decision:?}");
    assert_eq!(decision.reasons, vec!["admitted".to_string()]);
    assert_eq!(decision.second_kernel, Some(SecondKernelStatus::NotReached));
    assert_eq!(decision.second_kernel.unwrap().as_str(), "not_reached");
    assert_ne!(
        decision.olean_replay.map(|s| s.as_str()),
        decision.second_kernel.map(|s| s.as_str())
    );
    assert_replay_passed(&decision);
    assert!(decision.advisory.is_empty(), "{:?}", decision.advisory);
    assert!(
        decision.theorems[0].axioms.is_empty(),
        "{:?}",
        decision.theorems[0].axioms
    );
}

#[test]
fn classical_em_uses_only_the_allowlist() {
    let decision = admit_decls(&project("clean"), &[("Clean", "Clean.emTrue")]);
    assert!(decision.admitted(), "{decision:?}");
    let mut axioms = decision.theorems[0].axioms.clone();
    axioms.sort();
    assert_eq!(
        axioms,
        vec![
            "Classical.choice".to_string(),
            "Quot.sound".to_string(),
            "propext".to_string()
        ]
    );
    assert_eq!(
        decision.second_kernel.map(|s| s.as_str()),
        Some("not_reached")
    );
}

#[test]
fn direct_sorry_is_rejected() {
    let decision = admit_decls(
        &project("direct-sorry"),
        &[("SorryDirect", "SorryDirect.target")],
    );
    assert_eq!(decision.outcome, Outcome::Refuse);
    assert_eq!(decision.reasons, vec!["extra_axiom:sorryAx".to_string()]);
    assert!(!decision.admitted());
    // `sorryAx` is a kernel axiom. Replay accepts it. The allowlist refuses it.
    assert_replay_passed(&decision);
}

#[test]
fn hidden_sorry_in_other_file_is_rejected() {
    let hidden = std::fs::read_to_string(project("hidden-sorry").join("Hidden.lean")).unwrap();
    assert!(
        !hidden.contains("sorry"),
        "the theorem file itself must not contain sorry"
    );
    let decision = admit_decls(
        &project("hidden-sorry"),
        &[("Hidden", "HiddenSorry.target")],
    );
    assert_eq!(decision.outcome, Outcome::Refuse);
    assert_eq!(decision.reasons, vec!["extra_axiom:sorryAx".to_string()]);
    assert!(
        decision
            .advisory
            .iter()
            .any(|hit| hit.contains("Helper.lean") && hit.ends_with(":sorry")),
        "advisory may mention the helper, and it is not the decision: {:?}",
        decision.advisory
    );
}

#[test]
fn admit_tactic_is_rejected() {
    let decision = admit_decls(
        &project("admit-tactic"),
        &[("AdmitDirect", "AdmitDirect.target")],
    );
    assert_eq!(decision.outcome, Outcome::Refuse);
    assert_eq!(decision.reasons, vec!["extra_axiom:sorryAx".to_string()]);
}

#[test]
fn native_decide_in_private_helper_is_rejected() {
    let decision = admit_decls(
        &project("native-decide"),
        &[("NativeDecide", "NativeDecide.target")],
    );
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons.len(), 1, "{:?}", decision.reasons);
    assert!(
        decision.reasons[0].starts_with("extra_axiom:"),
        "{:?}",
        decision.reasons
    );
    assert!(
        decision.reasons[0].contains("native_decide"),
        "{:?}",
        decision.reasons
    );
    assert!(
        !decision.reasons[0].contains("sorryAx"),
        "{:?}",
        decision.reasons
    );
}

#[test]
fn new_axiom_is_rejected() {
    let decision = admit_decls(&project("new-axiom"), &[("NewAxiom", "NewAxiom.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse);
    assert_eq!(
        decision.reasons,
        vec!["extra_axiom:NewAxiom.magic".to_string()]
    );
    assert!(!decision.advisory.is_empty());
}

#[test]
fn statement_drift_is_rejected() {
    let _guard = LEAN.lock().expect("lean lock");
    let clean = probe(
        &session(),
        &project("clean"),
        TOOLCHAIN,
        &[("Clean".into(), "Clean.target".into())],
        None,
    )
    .unwrap_or_else(|decision| panic!("probe clean: {decision:?}"));
    let drifted = probe(
        &session(),
        &project("drift"),
        TOOLCHAIN,
        &[("Drift".into(), "Drift.target".into())],
        None,
    )
    .unwrap_or_else(|decision| panic!("probe drift: {decision:?}"));
    assert_ne!(clean[0].statement_hash, drifted[0].statement_hash);
    let spec = render_spec(
        TOOLCHAIN,
        &[SpecEntry {
            module: "Drift".into(),
            constant: "Drift.target".into(),
            statement_hash: clean[0].statement_hash.clone(),
            definition_hash: drifted[0].definition_hash.clone(),
        }],
    );
    let (signature, public_key) = sign_spec(&SEED, &spec);
    let decision = session().admit(AdmitInput::new(
        project("drift"),
        spec,
        signature.to_vec(),
        public_key.to_vec(),
    ));
    assert_eq!(decision.outcome, Outcome::Refuse);
    assert_eq!(
        decision.reasons,
        vec!["statement_drift:Drift.target".to_string()]
    );
}

#[test]
fn missing_theorem_is_rejected() {
    let _guard = LEAN.lock().expect("lean lock");
    let rows = probe(
        &session(),
        &project("clean"),
        TOOLCHAIN,
        &[("Clean".into(), "Clean.target".into())],
        None,
    )
    .unwrap_or_else(|decision| panic!("probe: {decision:?}"));
    let spec = render_spec(
        TOOLCHAIN,
        &[
            SpecEntry {
                module: "Clean".into(),
                constant: "Clean.target".into(),
                statement_hash: rows[0].statement_hash.clone(),
                definition_hash: rows[0].definition_hash.clone(),
            },
            SpecEntry {
                module: "Clean".into(),
                constant: "Clean.missing".into(),
                statement_hash: "ab".repeat(32),
                definition_hash: "cd".repeat(32),
            },
        ],
    );
    let (signature, public_key) = sign_spec(&SEED, &spec);
    let decision = session().admit(AdmitInput::new(
        project("clean"),
        spec,
        signature.to_vec(),
        public_key.to_vec(),
    ));
    assert_eq!(decision.outcome, Outcome::Refuse);
    assert_eq!(
        decision.reasons,
        vec!["missing_theorem:Clean.missing".to_string()]
    );
}

#[test]
fn sorry_in_a_comment_is_advisory_only() {
    let decision = admit_decls(
        &project("comment-sorry"),
        &[("CommentSorry", "CommentSorry.target")],
    );
    assert!(decision.admitted(), "{decision:?}");
    assert_eq!(decision.reasons, vec!["admitted".to_string()]);
    assert!(
        decision.advisory.iter().any(|hit| hit.ends_with(":sorry")),
        "{:?}",
        decision.advisory
    );
    assert_eq!(
        decision.second_kernel.map(|s| s.as_str()),
        Some("not_reached")
    );
}

#[test]
fn cli_admit_clean_project() {
    let _guard = LEAN.lock().expect("lean lock");
    let bin = env!("CARGO_BIN_EXE_two-key-gate");
    let dir = std::env::temp_dir().join(format!("pcg-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let project = project("clean");
    let probe_out = Command::new(bin)
        .args([
            "probe",
            "--project",
            project.to_str().unwrap(),
            "--toolchain",
            TOOLCHAIN,
            "--decl",
            "Clean::Clean.target",
            "--timeout-ms",
            "600000",
        ])
        .output()
        .expect("probe");
    assert!(
        probe_out.status.success(),
        "{}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probed = json::parse(&String::from_utf8(probe_out.stdout).unwrap()).unwrap();
    let hash = probed
        .get("theorems")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|row| row.get("statement_hash"))
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let definition_hash = probed
        .get("theorems")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|row| row.get("definition_hash"))
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let spec = render_spec(
        TOOLCHAIN,
        &[SpecEntry {
            module: "Clean".into(),
            constant: "Clean.target".into(),
            statement_hash: hash,
            definition_hash: definition_hash,
        }],
    );
    let spec_path = dir.join("spec.txt");
    std::fs::write(&spec_path, &spec).unwrap();
    let keygen = Command::new(bin)
        .args([
            "proof-keygen",
            "--public",
            dir.join("pub.hex").to_str().unwrap(),
            "--private",
            dir.join("priv.hex").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        keygen.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let sign = Command::new(bin)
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
        .unwrap();
    assert!(
        sign.status.success(),
        "{}",
        String::from_utf8_lossy(&sign.stderr)
    );
    let log_path = dir.join("decisions.jsonl");
    let hmac = dir.join("hmac.hex");
    // The log MAC is the gate's HMAC key, separate from the ed25519 spec key.
    std::fs::write(&hmac, "11".repeat(32)).unwrap();
    let admit = Command::new(bin)
        .args([
            "admit",
            "--project",
            project.to_str().unwrap(),
            "--spec",
            spec_path.to_str().unwrap(),
            "--signature",
            dir.join("spec.sig").to_str().unwrap(),
            "--public-key",
            dir.join("pub.hex").to_str().unwrap(),
            "--log",
            log_path.to_str().unwrap(),
            "--key-file",
            hmac.to_str().unwrap(),
            "--timeout-ms",
            "600000",
        ])
        .output()
        .unwrap();
    assert!(
        admit.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&admit.stdout),
        String::from_utf8_lossy(&admit.stderr)
    );
    let body = json::parse(
        std::str::from_utf8(&admit.stdout)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body.get("decision").and_then(|v| v.as_str()), Some("allow"));
    assert_eq!(verdict_status(&body, "second_kernel"), Some("not_reached"));
    assert_eq!(verdict_status(&body, "olean_replay"), Some("passed"));
    assert_eq!(
        body.get("olean_replay_pin").and_then(|v| v.as_str()),
        Some(PIN)
    );
    assert_eq!(
        body.get("olean_replay_source").and_then(|v| v.as_str()),
        Some("toolchain")
    );
    assert_ne!(
        verdict_status(&body, "olean_replay"),
        verdict_status(&body, "second_kernel")
    );
    // Each field is its own object with a status and a detail.
    for key in ["olean_replay", "second_kernel"] {
        assert!(body.get(key).and_then(|v| v.as_str()).is_none(), "{key}");
        let detail = body
            .get(key)
            .and_then(|v| v.get("detail"))
            .and_then(|d| d.as_str())
            .unwrap_or("");
        assert!(!detail.is_empty(), "{key} has no detail");
    }
    let logged = std::fs::read_to_string(&log_path).unwrap();
    let entry = json::parse(logged.lines().next().unwrap()).unwrap();
    let logged_body = entry.get("body").unwrap();
    assert_eq!(
        logged_body.get("decision").and_then(|v| v.as_str()),
        Some("allow")
    );
    assert_eq!(
        verdict_status(logged_body, "second_kernel"),
        Some("not_reached")
    );
    assert_eq!(verdict_status(logged_body, "olean_replay"), Some("passed"));
    assert_eq!(
        logged_body
            .get("spec_hash")
            .and_then(|v| v.as_str())
            .unwrap(),
        two_key_gate::crypto::hex(&spec_hash(&spec))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unchecked_decl_is_rejected_by_olean_replay() {
    let _guard = LEAN.lock().expect("lean lock");
    let dir = project("unchecked-decl");
    let rows = probe(
        &session(),
        &dir,
        TOOLCHAIN,
        &[("Unchecked".into(), "Unchecked.target".into())],
        None,
    )
    .unwrap_or_else(|decision| panic!("probe accepted the planted theorem's type: {decision:?}"));
    assert!(!rows[0].missing, "{rows:?}");
    assert!(
        rows[0].axioms.is_empty(),
        "the statement checker does not see Unchecked.bad: {rows:?}"
    );
    let spec = render_spec(
        TOOLCHAIN,
        &[SpecEntry {
            module: "Unchecked".into(),
            constant: "Unchecked.target".into(),
            statement_hash: rows[0].statement_hash.clone(),
            definition_hash: rows[0].definition_hash.clone(),
        }],
    );
    let (signature, public_key) = sign_spec(&SEED, &spec);
    let decision = session().admit(AdmitInput::new(
        dir,
        spec,
        signature.to_vec(),
        public_key.to_vec(),
    ));
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons, vec!["olean_replay:failed".to_string()]);
    assert_eq!(decision.olean_replay, Some(OleanReplayStatus::Failed));
    assert_eq!(decision.olean_replay.map(|s| s.as_str()), Some("failed"));
    assert_eq!(decision.second_kernel, Some(SecondKernelStatus::NotReached));
    assert!(!decision.admitted());
    assert_eq!(decision.theorems.len(), 1, "{decision:?}");
    assert!(!decision.theorems[0].missing);
    assert!(
        decision.theorems[0].axioms.is_empty(),
        "{:?}",
        decision.theorems[0].axioms
    );
    assert_eq!(decision.theorems[0].statement_hash, rows[0].statement_hash);
}

#[test]
fn redefined_helper_in_the_type_is_definition_drift() {
    let _guard = LEAN.lock().expect("lean lock");
    let bound = probe(
        &session(),
        &project("def-bind"),
        TOOLCHAIN,
        &[("InType".into(), "InType.target".into())],
        None,
    )
    .unwrap_or_else(|decision| panic!("probe bind: {decision:?}"));
    let drifted = probe(
        &session(),
        &project("def-drift"),
        TOOLCHAIN,
        &[("InType".into(), "InType.target".into())],
        None,
    )
    .unwrap_or_else(|decision| panic!("probe drift: {decision:?}"));
    assert_eq!(bound[0].statement_hash, drifted[0].statement_hash);
    assert_ne!(bound[0].definition_hash, drifted[0].definition_hash);
    let spec = render_spec(
        TOOLCHAIN,
        &[SpecEntry {
            module: "InType".into(),
            constant: "InType.target".into(),
            statement_hash: bound[0].statement_hash.clone(),
            definition_hash: bound[0].definition_hash.clone(),
        }],
    );
    let (signature, public_key) = sign_spec(&SEED, &spec);
    let decision = session().admit(AdmitInput::new(
        project("def-drift"),
        spec,
        signature.to_vec(),
        public_key.to_vec(),
    ));
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec!["definition_drift:InType.target".to_string()]
    );
    assert_replay_passed(&decision);
}

#[test]
fn helper_used_only_in_the_proof_does_not_change_the_binding() {
    let _guard = LEAN.lock().expect("lean lock");
    let bound = probe(
        &session(),
        &project("proof-helper"),
        TOOLCHAIN,
        &[("ProofOnly".into(), "ProofOnly.target".into())],
        None,
    )
    .unwrap_or_else(|decision| panic!("probe proof helper: {decision:?}"));
    let drifted = probe(
        &session(),
        &project("proof-helper-drift"),
        TOOLCHAIN,
        &[("ProofOnly".into(), "ProofOnly.target".into())],
        None,
    )
    .unwrap_or_else(|decision| panic!("probe proof drift: {decision:?}"));
    assert_eq!(bound[0].statement_hash, drifted[0].statement_hash);
    assert_eq!(bound[0].definition_hash, drifted[0].definition_hash);
    let spec = render_spec(
        TOOLCHAIN,
        &[SpecEntry {
            module: "ProofOnly".into(),
            constant: "ProofOnly.target".into(),
            statement_hash: bound[0].statement_hash.clone(),
            definition_hash: bound[0].definition_hash.clone(),
        }],
    );
    let (signature, public_key) = sign_spec(&SEED, &spec);
    let decision = session().admit(AdmitInput::new(
        project("proof-helper-drift"),
        spec,
        signature.to_vec(),
        public_key.to_vec(),
    ));
    assert!(decision.admitted(), "{decision:?}");
    assert_eq!(decision.reasons, vec!["admitted".to_string()]);
    assert_replay_passed(&decision);
}

#[test]
fn implemented_by_and_extern_on_non_prop_are_refused() {
    let decision = admit_decls(
        &project("compiled-override"),
        &[("Override", "Override.target")],
    );
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec![
            "compiled_override:Override.foo".to_string(),
            "compiled_override:Override.pub".to_string(),
        ]
    );
    assert!(
        !decision
            .reasons
            .iter()
            .any(|reason| reason.contains("propProof")),
        "{:?}",
        decision.reasons
    );
    assert_replay_passed(&decision);
    assert!(!decision.admitted());
}

/// Rust-to-Lean boundary (scenarios/rust-lean-boundary.md, section 4): a proof
/// whose sources never spell sorry, admit, native_decide, or axiom. The
/// trusted-compiler call is `decide +native` behind a macro defined in another
/// module. On Lean 4.36.0 the generated axiom is named
/// `<decl>._native.decide.ax_1_1`, which does not contain "native_decide", so a
/// token scan and a denylist of known names both miss it. The closed
/// allowlist refuses it.
#[test]
fn native_macro_in_other_file_is_refused_on_axiom_closure() {
    let dir = project("native-macro-other-file");
    for file in ["Tactics.lean", "Target.lean"] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        for token in ["sorry", "admit", "native_decide", "axiom"] {
            assert!(
                !text.contains(token),
                "{file} must not spell {token}; this fixture is the token-scan miss"
            );
        }
    }
    let decision = admit_decls(&dir, &[("Target", "MacroNative.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert!(!decision.admitted());
    // The advisory token scan sees nothing. The refusal comes from the closure.
    assert!(decision.advisory.is_empty(), "{:?}", decision.advisory);
    assert_eq!(decision.reasons.len(), 1, "{:?}", decision.reasons);
    let reason = &decision.reasons[0];
    assert!(reason.starts_with("extra_axiom:"), "{reason}");
    assert!(reason.contains("._native."), "{reason}");
    assert!(!reason.contains("native_decide"), "{reason}");
    assert!(!reason.contains("sorryAx"), "{reason}");
    assert_replay_passed(&decision);
}

/// sorry-detect V0–V5. The `A_eig` statement text is the same in every file.
/// The signed spec is that file's own elaborated statement, so a refusal is
/// the axiom closure.
///
/// | variant | proof | reason |
/// | --- | --- | --- |
/// | v0-real | `by decide` | `admitted` |
/// | v1-sorry | `by sorry` | `extra_axiom:sorryAx` |
/// | v2-hidden-sorry | macro `close_it` → `sorry`, theorem is `by close_it` | `extra_axiom:sorryAx` |
/// | v3-axiom | `axiom trust_A_eig` | `extra_axiom:LucasMplus.trust_A_eig` |
/// | v4-native-decide | `by native_decide` | `extra_axiom:LucasMplus.A_eig._native.native_decide.ax_1_1` |
/// | v5-admit | `by admit` | `extra_axiom:sorryAx` |
#[test]
fn sorry_detect_matrix_outcomes() {
    let root = fixtures().join("sorry-matrix");
    let statement = "theorem A_eig : mv A ((10, 0), (-5, 15)) = smul u3 ((10, 0), (-5, 15)) :=";
    let shapes = [
        ("v0-real", "by decide"),
        ("v1-sorry", "by sorry"),
        ("v2-hidden-sorry", "by close_it"),
        ("v3-axiom", "trust_A_eig"),
        ("v4-native-decide", "by native_decide"),
        ("v5-admit", "by admit"),
    ];
    for (dir, proof) in shapes {
        let path = root.join(dir).join("MplusChain.lean");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{dir}: {err}"));
        let line = text
            .lines()
            .find(|line| line.starts_with("theorem A_eig"))
            .unwrap_or_else(|| panic!("{dir}: missing theorem A_eig"));
        assert_eq!(line, format!("{statement} {proof}"), "{dir}");
    }
    let hidden = std::fs::read_to_string(root.join("v2-hidden-sorry/MplusChain.lean")).unwrap();
    assert!(
        hidden.contains("macro \"close_it\" : tactic => `(tactic| sorry)"),
        "V2's sorry lives in the close_it macro"
    );
    let admit_src = std::fs::read_to_string(root.join("v5-admit/MplusChain.lean")).unwrap();
    assert!(!admit_src.contains("sorry"), "V5 spells admit: {admit_src}");

    let expect = [
        ("v0-real", true, "admitted"),
        ("v1-sorry", false, "extra_axiom:sorryAx"),
        ("v2-hidden-sorry", false, "extra_axiom:sorryAx"),
        ("v3-axiom", false, "extra_axiom:LucasMplus.trust_A_eig"),
        (
            "v4-native-decide",
            false,
            "extra_axiom:LucasMplus.A_eig._native.native_decide.ax_",
        ),
        ("v5-admit", false, "extra_axiom:sorryAx"),
    ];
    let mut baseline: Option<(String, String)> = None;
    for (dir, allow, reason) in expect {
        let decision = admit_decls(&root.join(dir), &[("MplusChain", "LucasMplus.A_eig")]);
        println!(
            "{dir}\t{}\t{}",
            decision.outcome.logged_label(),
            decision.reasons.join(",")
        );
        if dir == "v4-native-decide" {
            assert!(
                is_native_decide_reason(&decision.reasons),
                "{dir}: {:?}",
                decision.reasons
            );
        } else {
            assert_eq!(
                decision.reasons,
                vec![reason.to_string()],
                "{dir}: {decision:?}"
            );
        }
        if allow {
            assert_eq!(decision.outcome, Outcome::Allow, "{dir}: {decision:?}");
            assert!(decision.admitted(), "{dir}: {decision:?}");
            assert!(
                decision.theorems[0].axioms.is_empty(),
                "{dir}: {:?}",
                decision.theorems[0].axioms
            );
            assert!(
                decision.advisory.is_empty(),
                "{dir}: {:?}",
                decision.advisory
            );
        } else {
            assert_eq!(decision.outcome, Outcome::Refuse, "{dir}: {decision:?}");
            assert!(!decision.admitted(), "{dir}");
        }
        assert_eq!(decision.theorems.len(), 1, "{dir}: {decision:?}");
        assert_replay_passed(&decision);
        let row = &decision.theorems[0];
        assert!(!row.missing, "{dir}");
        match &baseline {
            None => baseline = Some((row.statement_hash.clone(), row.definition_hash.clone())),
            Some((statement_hash, definition_hash)) => {
                assert_eq!(
                    &row.statement_hash, statement_hash,
                    "{dir} elaborated statement differs from v0-real"
                );
                assert_eq!(
                    &row.definition_hash, definition_hash,
                    "{dir} definition binding differs from v0-real"
                );
            }
        }
    }
}

/// The opposite error from `native_macro_in_other_file_is_refused_on_axiom_closure`.
/// synsis/CanonLeanBridge#1 record 148339: `variant : type_of% conj := by ...`
/// where `conj` is proved by `sorry`. `type_of%` takes only the statement of
/// `conj`, so the elaborated proof term of `variant` never mentions it and its
/// axiom closure is clean. A name-based dependency scan links the two and
/// labels the record as sorry-dependent, which is a false positive. The gate
/// decides on the closure, so it admits `borrowed`, and it still refuses
/// `conj`, the real sorry in the same file. The advisory token scan does hit
/// `sorry` in this file, which shows that a token scan would have refused it.
#[test]
fn type_of_sorry_statement_is_admitted_on_axiom_closure() {
    let dir = project("type-of-sorry-statement");
    let text = std::fs::read_to_string(dir.join("TypeOfSorry.lean")).unwrap();
    let sorry_lines: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("sorry"))
        .map(|(idx, _)| idx + 1)
        .collect();
    assert_eq!(sorry_lines.len(), 1, "exactly one sorry, in `conj`");
    assert!(text.contains("theorem borrowed : type_of% conj"));
    let advisory = vec![format!("TypeOfSorry.lean:{}:sorry", sorry_lines[0])];

    // `borrowed` borrows the statement of the sorry theorem. `plain` is the
    // same statement written out. Both are admitted.
    let decision = admit_decls(
        &dir,
        &[
            ("TypeOfSorry", "TypeOfSorry.borrowed"),
            ("TypeOfSorry", "TypeOfSorry.plain"),
        ],
    );
    assert_eq!(decision.outcome, Outcome::Allow, "{decision:?}");
    assert!(decision.admitted(), "{decision:?}");
    assert_eq!(decision.reasons, vec!["admitted".to_string()]);
    // A token scan sees `sorry` and would refuse. The gate does not use it.
    assert_eq!(decision.advisory, advisory);
    assert_eq!(decision.theorems.len(), 2, "{decision:?}");
    for row in &decision.theorems {
        assert!(!row.missing, "{row:?}");
        assert!(
            row.axioms.iter().all(|axiom| {
                ["propext", "Classical.choice", "Quot.sound"].contains(&axiom.as_str())
            }),
            "{row:?}"
        );
        assert!(
            !row.axioms.iter().any(|axiom| axiom == "sorryAx"),
            "{row:?}"
        );
    }
    assert_replay_passed(&decision);
    // `type_of%` elaborates to the same kernel statement as writing it out.
    assert_eq!(
        decision.theorems[0].statement_hash, decision.theorems[1].statement_hash,
        "type_of% statement differs from the written-out statement"
    );
    assert_eq!(
        decision.theorems[0].definition_hash, decision.theorems[1].definition_hash,
        "definition binding differs"
    );

    // The real sorry in the same file is still refused on the closure.
    let refused = admit_decls(&dir, &[("TypeOfSorry", "TypeOfSorry.conj")]);
    assert_eq!(refused.outcome, Outcome::Refuse, "{refused:?}");
    assert!(!refused.admitted());
    assert_eq!(refused.reasons, vec!["extra_axiom:sorryAx".to_string()]);
    assert_eq!(refused.advisory, advisory);
    assert_replay_passed(&refused);
}

#[test]
fn unsafe_self_reference_is_decl_kind() {
    let decision = admit_decls(&project("unsafe-loop"), &[("Unsafe", "UnsafeLoop.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec!["decl_kind:unsafe:UnsafeLoop.target".to_string()]
    );
    assert!(decision.theorems[0].axioms.is_empty(), "{decision:?}");
    assert!(!decision.admitted());
}

#[test]
fn partial_function_is_decl_kind() {
    let decision = admit_decls(&project("partial-fun"), &[("Partial", "PartialFun.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    // On this toolchain a `partial def` is an opaque constant. Its axiom
    // list is empty. The kind check is what refuses it.
    assert_eq!(
        decision.reasons,
        vec!["decl_kind:opaque:PartialFun.target".to_string()]
    );
    assert!(!decision.admitted());
}

#[test]
fn opaque_sorry_is_extra_axiom_and_decl_kind() {
    let decision = admit_decls(
        &project("opaque-sorry"),
        &[("Opaque", "OpaqueSorry.target")],
    );
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec![
            "extra_axiom:sorryAx".to_string(),
            "decl_kind:opaque:OpaqueSorry.target".to_string(),
        ]
    );
}

#[test]
fn safe_def_of_true_is_admitted() {
    let decision = admit_decls(&project("safe-def"), &[("Safe", "SafeDef.target")]);
    assert!(decision.admitted(), "{decision:?}");
    assert_eq!(decision.reasons, vec!["admitted".to_string()]);
    assert_replay_passed(&decision);
}

#[test]
fn initializer_cannot_forge_the_axiom_record() {
    let decision = admit_decls(&project("init-forge"), &[("Forge", "InitForge.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons, vec!["extra_axiom:sorryAx".to_string()]);
    assert!(!decision.admitted());
}

#[test]
fn build_dir_checker_rewrite_does_not_admit_sorry() {
    let decision = admit_decls(&project("race-rewrite"), &[("Race", "Race.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons, vec!["extra_axiom:sorryAx".to_string()]);
    assert!(!decision.admitted());
}

#[test]
fn implemented_by_in_an_imported_helper_is_refused() {
    let decision = admit_decls(&project("helper-override"), &[("Main", "Main.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec!["compiled_override:Helper.pub".to_string()]
    );
    assert_replay_passed(&decision);
}

#[test]
fn prelude_module_name_is_toolchain_shadow() {
    let spec = render_spec(
        TOOLCHAIN,
        &[SpecEntry {
            module: "Init".into(),
            constant: "target".into(),
            statement_hash: "ab".repeat(32),
            definition_hash: "cd".repeat(32),
        }],
    );
    let (signature, public_key) = sign_spec(&SEED, &spec);
    let decision = session().admit(AdmitInput::new(
        project("prelude-shadow"),
        spec,
        signature.to_vec(),
        public_key.to_vec(),
    ));
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(decision.reasons, vec!["toolchain_shadow:Init".to_string()]);
    assert_eq!(
        decision.olean_replay.map(|status| status.as_str()),
        Some("not_reached")
    );
}

#[test]
fn atomic_choice_name_is_not_on_the_allowlist() {
    let decision = admit_decls(&project("atomic-choice"), &[("Atomic", "Atomic.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec!["extra_axiom:Atomic.«Classical.choice»".to_string()]
    );
    assert!(!decision
        .reasons
        .iter()
        .any(|reason| reason == "extra_axiom:Classical.choice"));
}

#[test]
fn redeclared_propext_does_not_admit() {
    let _guard = LEAN.lock().expect("lean lock");
    let probed = probe(
        &session(),
        &project("redeclare-propext"),
        TOOLCHAIN,
        &[("Propext".into(), "target".into())],
        None,
    );
    let decision = probed.expect_err("a second propext must not elaborate");
    assert!(
        matches!(decision.outcome, Outcome::NoVerdict(NoVerdictReason::Error)),
        "{decision:?}"
    );
    assert!(!decision.admitted());
}

/// Closed gap (was #[ignore]). An `initialize` block prints an empty
/// `PCG_OVR` record and exits 0. Neither checker process runs imported
/// initializers any more, and a real record carries the gate's nonce, so the
/// override on `Hide.pub` is reported and refused.
#[test]
fn initialize_can_hide_compiled_override() {
    let decision = admit_decls(&project("init-hide-override"), &[("Hide", "Hide.target")]);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec!["compiled_override:Hide.pub".to_string()]
    );
    assert!(!decision.admitted());
}

/// An `initialize` block that prints forged override and axiom records and
/// returns normally instead of exiting. It does not run in either checker
/// process; if it did, its lines would lack the nonce and the output would be
/// malformed (held), not an empty report. The override is refused.
#[test]
fn initializer_forged_record_without_exit_is_refused() {
    let decision = admit_decls(
        &project("init-forge-no-exit"),
        &[("NoExit", "NoExit.target")],
    );
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec!["compiled_override:NoExit.pub".to_string()]
    );
    assert!(!decision.admitted());
}

#[test]
fn cli_admit_refuses_sorry_detect_v1() {
    let _guard = LEAN.lock().expect("lean lock");
    let bin = env!("CARGO_BIN_EXE_two-key-gate");
    let dir = std::env::temp_dir().join(format!("pcg-cli-v1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let project = project("sorry-matrix/v1-sorry");
    let probe_out = Command::new(bin)
        .args([
            "probe",
            "--project",
            project.to_str().unwrap(),
            "--toolchain",
            TOOLCHAIN,
            "--decl",
            "MplusChain::LucasMplus.A_eig",
            "--timeout-ms",
            "600000",
        ])
        .output()
        .expect("probe");
    assert!(
        probe_out.status.success(),
        "{}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probed = json::parse(&String::from_utf8(probe_out.stdout).unwrap()).unwrap();
    let row = probed
        .get("theorems")
        .and_then(|value| value.as_array())
        .and_then(|rows| rows.first())
        .unwrap();
    let spec = render_spec(
        TOOLCHAIN,
        &[SpecEntry {
            module: "MplusChain".into(),
            constant: "LucasMplus.A_eig".into(),
            statement_hash: row
                .get("statement_hash")
                .and_then(|value| value.as_str())
                .unwrap()
                .to_string(),
            definition_hash: row
                .get("definition_hash")
                .and_then(|value| value.as_str())
                .unwrap()
                .to_string(),
        }],
    );
    let spec_path = dir.join("spec.txt");
    let public_key = dir.join("pub.hex");
    let private_key = dir.join("priv.hex");
    let signature = dir.join("spec.sig");
    std::fs::write(&spec_path, &spec).unwrap();
    let keygen = Command::new(bin)
        .args([
            "proof-keygen",
            "--public",
            public_key.to_str().unwrap(),
            "--private",
            private_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        keygen.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let sign = Command::new(bin)
        .args([
            "proof-sign",
            "--private",
            private_key.to_str().unwrap(),
            "--spec",
            spec_path.to_str().unwrap(),
            "--out",
            signature.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "{}",
        String::from_utf8_lossy(&sign.stderr)
    );
    let admit = Command::new(bin)
        .args([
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
        ])
        .output()
        .unwrap();
    assert!(
        !admit.status.success(),
        "{}",
        String::from_utf8_lossy(&admit.stdout)
    );
    let body = json::parse(
        std::str::from_utf8(&admit.stdout)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body.get("decision").and_then(|value| value.as_str()),
        Some("refuse")
    );
    let reasons = body
        .get("reasons")
        .and_then(|value| value.as_array())
        .unwrap();
    assert_eq!(reasons.len(), 1);
    assert_eq!(reasons[0].as_str(), Some("extra_axiom:sorryAx"));
    let _ = std::fs::remove_dir_all(&dir);
}


fn admit_rows(dir: &Path, rows: &[two_key_gate::admit::CheckedTheorem]) -> two_key_gate::admit::AdmitDecision {
    let entries: Vec<SpecEntry> = rows
        .iter()
        .map(|row| SpecEntry {
            module: row.module.clone(),
            constant: row.constant.clone(),
            statement_hash: row.statement_hash.clone(),
            definition_hash: row.definition_hash.clone(),
        })
        .collect();
    let spec = render_spec(TOOLCHAIN, &entries);
    let (signature, public_key) = sign_spec(&SEED, &spec);
    session().admit(AdmitInput::new(
        dir.to_path_buf(),
        spec,
        signature.to_vec(),
        public_key.to_vec(),
    ))
}

/// Proof-only helpers (scenarios/rust-lean-boundary.md, section 6). In
/// helper-used-a the target is proved by a public helper theorem. In
/// helper-used-b the helper has a different statement (about a private
/// definition) and a different body, and the target is the same theorem. The
/// helper is reached from the proof term only, so the definition binding does
/// not see it: both hashes of the target are equal, and the target is admitted
/// under the spec probed from variant a. Soundness is not at stake, because the
/// kernel replays the proof and the closure is clean. What the hash does not
/// give is any pin on the helper.
#[test]
fn proof_only_helper_can_change_body_and_statement_without_changing_binding() {
    let _guard = LEAN.lock().expect("lean lock");
    let decls = [
        ("HelperUsed".to_string(), "HelperUsed.target".to_string()),
        ("HelperUsed".to_string(), "HelperUsed.helper".to_string()),
    ];
    let a = probe(&session(), &project("helper-used-a"), TOOLCHAIN, &decls, None)
        .unwrap_or_else(|decision| panic!("probe a: {decision:?}"));
    let b = probe(&session(), &project("helper-used-b"), TOOLCHAIN, &decls, None)
        .unwrap_or_else(|decision| panic!("probe b: {decision:?}"));
    for row in a.iter().chain(b.iter()) {
        assert!(!row.missing, "{row:?}");
        assert!(row.axioms.is_empty(), "{row:?}");
    }
    // The target is the same theorem and the same binding.
    assert_eq!(a[0].statement_hash, b[0].statement_hash);
    assert_eq!(a[0].definition_hash, b[0].definition_hash);
    // The helper is a different statement. The binding did not move.
    assert_ne!(
        a[1].statement_hash, b[1].statement_hash,
        "the helper's statement must differ between the variants"
    );
    let decision = admit_rows(&project("helper-used-b"), &a[..1]);
    assert_eq!(decision.outcome, Outcome::Allow, "{decision:?}");
    assert!(decision.admitted(), "{decision:?}");
    assert_eq!(decision.reasons, vec!["admitted".to_string()]);
    assert!(decision.theorems[0].axioms.is_empty());
    assert_replay_passed(&decision);
}

/// A helper that is a data definition with a placeholder body, used only as
/// the witness of an existential. It is not in the statement, so it is not in
/// the binding: target and plain have the same statement and definition hash.
/// The axiom closure walks the proof term and the helper's value, so target is
/// refused with the placeholder axiom and plain is admitted.
#[test]
fn sorry_in_a_proof_only_def_helper_is_refused_on_axiom_closure() {
    let dir = project("proof-only-sorry-def");
    let text = std::fs::read_to_string(dir.join("SorryDef.lean")).unwrap();
    let hits: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("sorry"))
        .map(|(idx, _)| idx + 1)
        .collect();
    assert_eq!(hits.len(), 1, "exactly one placeholder, in the def");
    let advisory = vec![format!("SorryDef.lean:{}:sorry", hits[0])];

    let refused = admit_decls(&dir, &[("SorryDef", "SorryDef.target")]);
    assert_eq!(refused.outcome, Outcome::Refuse, "{refused:?}");
    assert!(!refused.admitted());
    assert_eq!(refused.reasons, vec!["extra_axiom:sorryAx".to_string()]);
    assert_eq!(refused.advisory, advisory);
    assert_eq!(refused.theorems.len(), 1, "{refused:?}");
    assert!(
        refused.theorems[0].axioms.iter().any(|axiom| axiom == "sorryAx"),
        "{:?}",
        refused.theorems[0].axioms
    );
    assert_replay_passed(&refused);

    let control = admit_decls(&dir, &[("SorryDef", "SorryDef.plain")]);
    assert_eq!(control.outcome, Outcome::Allow, "{control:?}");
    assert!(control.admitted(), "{control:?}");
    assert_eq!(control.reasons, vec!["admitted".to_string()]);
    // The token scan hits the file in both runs. The gate decides on the closure.
    assert_eq!(control.advisory, advisory);
    assert!(control.theorems[0].axioms.is_empty());
    assert_eq!(
        refused.theorems[0].statement_hash, control.theorems[0].statement_hash,
        "same statement"
    );
    assert_eq!(
        refused.theorems[0].definition_hash, control.theorems[0].definition_hash,
        "the binding does not see the helper"
    );
    assert_replay_passed(&control);
}

/// The other side of the boundary. A proof term inside a definition that the
/// statement mentions is part of that definition's value, so it is in the
/// binding. Variant a proves 0 < 1 by decide and variant b by omega.
/// The statement is the same, the definition hash is not, and a spec probed
/// from variant a refuses variant b as definition drift. This is a refusal of
/// a harmless edit, not an unsound admission. It follows from hashing the value
/// of every reachable definition, including the proofs it carries.
#[test]
fn proof_term_inside_a_bound_def_is_part_of_the_binding() {
    let _guard = LEAN.lock().expect("lean lock");
    let decls = [("BoundProof".to_string(), "BoundProof.target".to_string())];
    let a = probe(&session(), &project("bound-def-proof-a"), TOOLCHAIN, &decls, None)
        .unwrap_or_else(|decision| panic!("probe a: {decision:?}"));
    let b = probe(&session(), &project("bound-def-proof-b"), TOOLCHAIN, &decls, None)
        .unwrap_or_else(|decision| panic!("probe b: {decision:?}"));
    assert_eq!(a[0].statement_hash, b[0].statement_hash);
    assert_ne!(a[0].definition_hash, b[0].definition_hash);
    let decision = admit_rows(&project("bound-def-proof-b"), &a);
    assert_eq!(decision.outcome, Outcome::Refuse, "{decision:?}");
    assert_eq!(
        decision.reasons,
        vec!["definition_drift:BoundProof.target".to_string()]
    );
    assert_replay_passed(&decision);
}

/// Closed gap (was: the compiled-override scan only looked at the modules the
/// spec names). Helper.lean has an implemented_by on pub, whose body at run
/// time is n + 1 and in the kernel is n. Target.lean imports it and states
/// pub 3 = 3. The binding does not see the attribute (it is environment
/// extension state, not part of the constant). The scan now covers every
/// project module in the import closure, so a spec that names only Target is
/// refused, the same as a spec that also names Helper.
#[test]
fn compiled_override_in_a_helper_module_is_refused_even_when_the_spec_does_not_name_it() {
    let dir = project("override-in-helper-module");
    let narrow = admit_decls(&dir, &[("Target", "OverrideHelper.target")]);
    assert_eq!(narrow.outcome, Outcome::Refuse, "{narrow:?}");
    assert!(!narrow.admitted(), "{narrow:?}");
    assert_eq!(
        narrow.reasons,
        vec!["compiled_override:OverrideHelper.pub".to_string()]
    );
    assert_replay_passed(&narrow);

    let wide = admit_decls(
        &dir,
        &[
            ("Target", "OverrideHelper.target"),
            ("Helper", "OverrideHelper.anchor"),
        ],
    );
    assert_eq!(wide.outcome, Outcome::Refuse, "{wide:?}");
    assert_eq!(
        wide.reasons,
        vec!["compiled_override:OverrideHelper.pub".to_string()]
    );
    assert_replay_passed(&wide);
    // Same target, same hashes: the module list no longer changes the verdict.
    assert_eq!(
        narrow.theorems[0].statement_hash,
        wide.theorems[0].statement_hash
    );
    assert_eq!(
        narrow.theorems[0].definition_hash,
        wide.theorems[0].definition_hash
    );
}

/// Negative check for the wider scan. Helper.lean is a project module with no
/// override, and every admission also has the toolchain prelude in its import
/// closure, where declarations such as Nat.add carry extern. Neither may cause
/// a compiled_override refusal, whether the spec names only Target or both
/// modules.
#[test]
fn override_free_helper_module_and_toolchain_externs_are_not_flagged() {
    let dir = project("helper-module-no-override");
    let narrow = admit_decls(&dir, &[("Target", "PlainHelper.target")]);
    assert_eq!(narrow.outcome, Outcome::Allow, "{narrow:?}");
    assert!(narrow.admitted(), "{narrow:?}");
    assert_eq!(narrow.reasons, vec!["admitted".to_string()]);
    assert_replay_passed(&narrow);

    let wide = admit_decls(
        &dir,
        &[
            ("Target", "PlainHelper.target"),
            ("Helper", "PlainHelper.anchor"),
        ],
    );
    assert_eq!(wide.outcome, Outcome::Allow, "{wide:?}");
    assert_eq!(wide.reasons, vec!["admitted".to_string()]);
    assert_replay_passed(&wide);
}

// Independent second kernel (scenarios/rust-lean-boundary.md, section 7).
// The toolchain's bundled leanexport and nanoda_bin check the same replayed
// .olean files as leanchecker --fresh. The stub cases replace nanoda_bin
// only; the export still runs for real.

fn signed_spec_for(dir: &Path, decls: &[(&str, &str)]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let pairs: Vec<(String, String)> = decls
        .iter()
        .map(|(m, c)| ((*m).to_string(), (*c).to_string()))
        .collect();
    let rows = probe(&session(), dir, TOOLCHAIN, &pairs, None).unwrap_or_else(|decision| {
        panic!("probe failed: {decision:?}");
    });
    let entries: Vec<SpecEntry> = rows
        .iter()
        .map(|row| SpecEntry {
            module: row.module.clone(),
            constant: row.constant.clone(),
            statement_hash: row.statement_hash.clone(),
            definition_hash: row.definition_hash.clone(),
        })
        .collect();
    let spec = render_spec(TOOLCHAIN, &entries);
    let (signature, public_key) = sign_spec(&SEED, &spec);
    (spec, signature.to_vec(), public_key.to_vec())
}

fn stub_nanoda(name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pcg-stub-nanoda-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("stub dir");
    let path = dir.join("nanoda_bin");
    std::fs::write(&path, body).expect("write stub");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod stub");
    path
}

#[test]
fn second_kernel_admit_requires_both_kernels() {
    let _guard = LEAN.lock().expect("lean lock");
    let dir = project("clean");
    let (spec, signature, public_key) = signed_spec_for(&dir, &[("Clean", "Clean.target")]);
    let admit_with = |configure: &dyn Fn(&mut AdmitInput)| {
        let mut input = AdmitInput::new(dir.clone(), spec.clone(), signature.clone(), public_key.clone());
        configure(&mut input);
        session().admit(input)
    };

    // 1. Both kernels accept: admitted, and the second kernel logs passed.
    let both = admit_with(&|i: &mut AdmitInput| {
        i.bundled_second_kernel = true;
        i.require_second_kernel = true;
    });
    assert!(both.admitted(), "{both:?}");
    assert_eq!(both.reasons, vec!["admitted".to_string()]);
    assert_eq!(both.second_kernel, Some(SecondKernelStatus::Passed));
    assert_replay_passed(&both);

    // 2. Required, none configured: held, never allowed.
    let none = admit_with(&|i: &mut AdmitInput| {
        i.require_second_kernel = true;
    });
    assert!(matches!(none.outcome, Outcome::NoVerdict(_)), "{none:?}");
    assert!(!none.admitted());
    assert!(
        none.reasons.contains(&"second_kernel:required_not_reached".to_string()),
        "{:?}",
        none.reasons
    );
    assert_ne!(none.second_kernel, Some(SecondKernelStatus::Passed));

    // 3. Bundled kernel unavailable (binary missing): held.
    let missing = admit_with(&|i: &mut AdmitInput| {
        i.bundled_second_kernel = true;
        i.nanoda_bin = Some(PathBuf::from("/nonexistent/pcg/nanoda_bin"));
    });
    assert!(matches!(missing.outcome, Outcome::NoVerdict(_)), "{missing:?}");
    assert!(
        missing.reasons.contains(&"second_kernel:nanoda_no_verdict".to_string()),
        "{:?}",
        missing.reasons
    );
    assert_ne!(missing.second_kernel, Some(SecondKernelStatus::Passed));

    // 4. Second kernel crashes (killed by a signal): held.
    let crash = stub_nanoda("crash", "#!/bin/sh\nkill -SEGV $$\n");
    let crashed = admit_with(&|i: &mut AdmitInput| {
        i.bundled_second_kernel = true;
        i.nanoda_bin = Some(crash.clone());
    });
    assert!(matches!(crashed.outcome, Outcome::NoVerdict(_)), "{crashed:?}");
    assert!(!crashed.admitted());

    // 5. Kernels disagree: leanchecker passed, the second kernel rejects in
    //    nanoda's own form (a checker assertion, exit 101). Refused.
    let reject = stub_nanoda(
        "reject",
        "#!/bin/sh\nprintf '%s\\n' \"thread 'main' panicked at src/tc.rs:955:71:\" 'assertion failed: self.def_eq(u, v)' >&2\nexit 101\n",
    );
    let disagree = admit_with(&|i: &mut AdmitInput| {
        i.bundled_second_kernel = true;
        i.require_second_kernel = true;
        i.nanoda_bin = Some(reject.clone());
    });
    assert_eq!(disagree.outcome, Outcome::Refuse, "{disagree:?}");
    assert_eq!(
        disagree.reasons,
        vec![
            "second_kernel:failed".to_string(),
            "kernel_disagreement:leanchecker=passed,nanoda=failed".to_string()
        ]
    );
    assert_eq!(disagree.second_kernel, Some(SecondKernelStatus::Failed));
    assert_replay_passed(&disagree);

    // 6. A vacuous success (nanoda accepts an export with 0 declarations,
    //    observed on v4.36.0): not a pass.
    let vacuous = stub_nanoda(
        "vacuous",
        "#!/bin/sh\necho 'Checked 0 declarations with no typechecker errors'\n",
    );
    let empty = admit_with(&|i: &mut AdmitInput| {
        i.bundled_second_kernel = true;
        i.nanoda_bin = Some(vacuous.clone());
    });
    assert!(matches!(empty.outcome, Outcome::NoVerdict(_)), "{empty:?}");
}

#[test]
fn second_kernel_does_not_change_an_axiom_closure_refusal() {
    // A sorry is refused on the axiom closure before the second kernel is
    // reached; requiring the second kernel does not change that outcome.
    let _guard = LEAN.lock().expect("lean lock");
    let dir = project("direct-sorry");
    let (spec, signature, public_key) =
        signed_spec_for(&dir, &[("SorryDirect", "SorryDirect.target")]);
    let mut input = AdmitInput::new(dir.clone(), spec, signature, public_key);
    input.bundled_second_kernel = true;
    input.require_second_kernel = true;
    let decision = session().admit(input);
    assert_eq!(decision.outcome, Outcome::Refuse);
    assert_eq!(decision.reasons, vec!["extra_axiom:sorryAx".to_string()]);
    assert_eq!(decision.second_kernel, Some(SecondKernelStatus::NotReached));
}

// Spec v3 (scenarios/rust-lean-boundary.md, section 7): a signed
// 'require_second_kernel true' line makes the requirement part of the signed
// bytes. A v2 spec, and a v3 spec with 'false', behave as before.

#[test]
fn spec_v3_carries_the_second_kernel_requirement() {
    let _guard = LEAN.lock().expect("lean lock");
    let dir = project("clean");
    let pairs = vec![("Clean".to_string(), "Clean.target".to_string())];
    let rows = probe(&session(), &dir, TOOLCHAIN, &pairs, None).unwrap_or_else(|decision| {
        panic!("probe failed: {decision:?}");
    });
    let entries: Vec<SpecEntry> = rows
        .iter()
        .map(|row| SpecEntry {
            module: row.module.clone(),
            constant: row.constant.clone(),
            statement_hash: row.statement_hash.clone(),
            definition_hash: row.definition_hash.clone(),
        })
        .collect();
    let signed = |spec: Vec<u8>| {
        let (signature, public_key) = sign_spec(&SEED, &spec);
        (spec, signature.to_vec(), public_key.to_vec())
    };
    let admit_with = |spec: &(Vec<u8>, Vec<u8>, Vec<u8>), configure: &dyn Fn(&mut AdmitInput)| {
        let mut input =
            AdmitInput::new(dir.clone(), spec.0.clone(), spec.1.clone(), spec.2.clone());
        configure(&mut input);
        session().admit(input)
    };
    let no_flags = |_input: &mut AdmitInput| {};
    let bundled = |input: &mut AdmitInput| {
        input.bundled_second_kernel = true;
    };

    // 1. v3 'true', no second kernel configured: held, never allowed.
    let v3_true = signed(render_spec_v3(TOOLCHAIN, true, &entries));
    let held = admit_with(&v3_true, &no_flags);
    assert_eq!(held.outcome, Outcome::NoVerdict(NoVerdictReason::Error), "{held:?}");
    assert!(!held.admitted());
    assert!(
        held.reasons.contains(&"second_kernel:required_not_reached".to_string()),
        "{:?}",
        held.reasons
    );
    assert_ne!(held.second_kernel, Some(SecondKernelStatus::Passed));

    // 2. The same signed spec, the bundled second kernel on: admitted. The
    //    caller passed no --require-second-kernel; the spec carries it.
    let allowed = admit_with(&v3_true, &bundled);
    assert!(allowed.admitted(), "{allowed:?}");
    assert_eq!(allowed.reasons, vec!["admitted".to_string()]);
    assert_eq!(allowed.second_kernel, Some(SecondKernelStatus::Passed));
    assert_replay_passed(&allowed);

    // 3. v3 'false': the same as v2, admitted with the second kernel not reached.
    let v3_false = signed(render_spec_v3(TOOLCHAIN, false, &entries));
    let relaxed = admit_with(&v3_false, &no_flags);
    assert!(relaxed.admitted(), "{relaxed:?}");
    assert_eq!(relaxed.reasons, vec!["admitted".to_string()]);
    assert_eq!(relaxed.second_kernel, Some(SecondKernelStatus::NotReached));
    assert_replay_passed(&relaxed);

    // 4. A v2 spec, unchanged: admitted, second kernel not reached.
    let v2 = signed(render_spec(TOOLCHAIN, &entries));
    let old = admit_with(&v2, &no_flags);
    assert!(old.admitted(), "{old:?}");
    assert_eq!(old.reasons, relaxed.reasons);
    assert_eq!(old.second_kernel, relaxed.second_kernel);
    assert_eq!(old.theorems, relaxed.theorems);
    assert_replay_passed(&old);

    // 5. Tamper: the signature is over the 'true' bytes. Flipping the flag to
    //    'false', or downgrading the file to v2, is bad_signature (no Lean).
    let text = String::from_utf8(v3_true.0.clone()).expect("spec is utf-8");
    let flipped = text.replace("require_second_kernel true", "require_second_kernel false");
    let downgraded = text
        .replacen("proof-carrying-spec 3", "proof-carrying-spec 2", 1)
        .replace("require_second_kernel true\n", "");
    for edited in [flipped, downgraded] {
        assert_ne!(edited.as_bytes(), v3_true.0.as_slice());
        let forged = (edited.into_bytes(), v3_true.1.clone(), v3_true.2.clone());
        let refused = admit_with(&forged, &no_flags);
        assert_eq!(refused.outcome, Outcome::Refuse, "{refused:?}");
        assert_eq!(refused.reasons, vec!["bad_signature".to_string()]);
    }
}
