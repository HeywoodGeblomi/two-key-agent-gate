//! Every sorry-detect C x V and C x F cell as a gate regression test.
//!
//! One source: the files under `vendor/sorry-detect/`, copied byte for byte
//! from HeywoodGeblomi/sorry-detect at the commit in `vendor/sorry-detect/PIN`
//! (`scripts/vendor_sorry_detect.py` writes it, and `--check` diffs it against
//! upstream; CI runs that). Nothing here is a hand copy of a cell:
//!
//! * the checkers and the F1-F6 rows (id, path, observed verdict per checker)
//!   come from `matrix/fixtures.json`;
//! * the C1-C6 x V1-V5 verdicts come from the frozen detect/fooled table in
//!   the vendored README.md (sorry-detect keeps that table in prose, not JSON);
//! * V0-V5 and F1-F6 are the vendored Lean sources, staged into a scratch
//!   project with this repo's pinned toolchain and admitted through the same
//!   path as `sorry_detect_matrix_outcomes` in `tests/proof_carrying.rs`.
//!
//! A cell is (checker, artifact). The gate does not run C1-C6. Its verdict on
//! the artifact is the same in every column of that artifact's row, so each
//! cell asserts the gate's verdict next to what that checker observed:
//! V0 must Allow, and every V1-V5 and F1-F6 must Refuse on `extra_axiom:`.
//! The F reasons must name a `_native` axiom and never `sorryAx`.
//! A cell the checker was fooled by is exactly where the gate has to hold.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use two_key_gate::admit::{
    probe, render_spec, sign_spec, AdmitDecision, AdmitInput, AdmitSession, SpecEntry,
};
use two_key_gate::crypto::{hex, sha256};
use two_key_gate::gate::Outcome;
use two_key_gate::json;
use two_key_gate::olean_replay::{OleanReplayStatus, PIN};

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const SEED: [u8; 32] = [11u8; 32];
const MODULE: &str = "MplusChain";
const CONSTANT: &str = "LucasMplus.A_eig";
/// Variants sorry-detect names V0..V5. The directory is found by prefix.
const VARIANTS: [&str; 6] = ["V0", "V1", "V2", "V3", "V4", "V5"];

static LEAN: Mutex<()> = Mutex::new(());

fn vendor() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vendor/sorry-detect")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(vendor().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

// ---- the pin -------------------------------------------------------------

struct Pin {
    commit: String,
    files: BTreeMap<String, String>,
}

fn pin() -> Pin {
    let text = read("PIN");
    let mut commit = None;
    let mut files = BTreeMap::new();
    for line in text.lines() {
        if let Some(c) = line.strip_prefix("commit ") {
            commit = Some(c.to_string());
        } else if line.starts_with("repo ") {
        } else if let Some((hash, rel)) = line.split_once("  ") {
            assert_eq!(hash.len(), 64, "{line}");
            assert!(files.insert(rel.to_string(), hash.to_string()).is_none(), "{rel} twice");
        } else {
            panic!("bad PIN line: {line}");
        }
    }
    Pin { commit: commit.expect("PIN has no commit"), files }
}

fn walk(dir: &Path, out: &mut BTreeSet<String>, root: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out, root);
        } else {
            out.insert(path.strip_prefix(root).unwrap().to_string_lossy().into_owned());
        }
    }
}

#[test]
fn vendored_sorry_detect_matches_its_pinned_hashes() {
    let pin = pin();
    assert_eq!(pin.commit.len(), 40, "{}", pin.commit);
    assert!(pin.commit.bytes().all(|b| b.is_ascii_hexdigit()), "{}", pin.commit);
    for (rel, want) in &pin.files {
        let bytes = std::fs::read(vendor().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert_eq!(&hex(&sha256(&bytes)), want, "{rel} differs from the pin at {}", pin.commit);
    }
    let mut on_disk = BTreeSet::new();
    walk(&vendor(), &mut on_disk, &vendor());
    on_disk.remove("PIN");
    let pinned: BTreeSet<String> = pin.files.keys().cloned().collect();
    assert_eq!(on_disk, pinned, "vendor/sorry-detect holds a file the pin does not list, or lacks one");
    for rel in ["matrix/fixtures.json", "README.md"] {
        assert!(pin.files.contains_key(rel), "{rel} is not pinned");
    }
}

/// The six hand-placed copies from #39 are not a second source: they must stay
/// byte-identical to the pinned V0-V5.
#[test]
fn sorry_matrix_fixtures_from_39_equal_the_pinned_variants() {
    let ours = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/proof-carrying/sorry-matrix");
    let pairs = [
        ("v0-real", "V0"),
        ("v1-sorry", "V1"),
        ("v2-hidden-sorry", "V2"),
        ("v3-axiom", "V3"),
        ("v4-native-decide", "V4"),
        ("v5-admit", "V5"),
    ];
    for (dir, v) in pairs {
        let mine = std::fs::read_to_string(ours.join(dir).join("MplusChain.lean")).unwrap();
        assert_eq!(mine, read(&format!("{}/MplusChain.lean", variant_dir(v))), "{dir}");
    }
}

// ---- the cells -----------------------------------------------------------

#[derive(Clone, Debug)]
struct Artifact {
    /// "V0".."V5", "F1".."F6"
    id: String,
    /// vendored directory, relative to vendor/sorry-detect
    dir: String,
}

#[derive(Clone, Debug)]
struct Cell {
    checker: String,
    artifact: String,
    /// "detect" / "fooled" / "error" as observed by sorry-detect, or None for
    /// V0, whose per-checker mark is not in the vendored table or fixtures.json.
    observed: Option<String>,
}

fn variant_dir(v: &str) -> String {
    let mut found: Vec<String> = std::fs::read_dir(vendor().join("variants"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&format!("{v}_")))
        .collect();
    assert_eq!(found.len(), 1, "{v}: {found:?}");
    format!("variants/{}", found.remove(0))
}

/// The frozen table in README.md: `| checker | V1 .. |` then one row per checker.
fn readme_matrix() -> BTreeMap<(String, String), String> {
    let text = read("README.md");
    let lines: Vec<&str> = text.lines().collect();
    let head = lines
        .iter()
        .position(|l| l.trim_start().starts_with("| checker | V1"))
        .expect("README has no frozen matrix");
    let cols: Vec<String> = lines[head]
        .trim()
        .trim_matches('|')
        .split('|')
        .skip(1)
        .map(|h| h.trim().split_whitespace().next().unwrap().to_string())
        .collect();
    assert_eq!(cols, ["V1", "V2", "V3", "V4", "V5"]);
    let mut out = BTreeMap::new();
    for line in &lines[head + 2..] {
        let line = line.trim();
        if !line.starts_with('|') {
            break;
        }
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let checker = cells[0].split_whitespace().next().unwrap().to_string();
        assert_eq!(cells.len(), 6, "{line}");
        for (col, value) in cols.iter().zip(&cells[1..]) {
            assert!(["detect", "fooled", "error"].contains(value), "{line}");
            out.insert((checker.clone(), col.clone()), value.to_string());
        }
    }
    out
}

fn model() -> (Vec<Artifact>, Vec<Cell>) {
    let doc = json::parse(&read("matrix/fixtures.json")).expect("fixtures.json parses");
    assert_eq!(doc.get("schema").and_then(|v| match v {
        json::Value::Number(n) => Some(*n),
        _ => None,
    }), Some(1.0), "fixtures.json schema");
    let checkers: Vec<String> = doc
        .get("checkers")
        .and_then(|v| v.as_array())
        .expect("checkers")
        .iter()
        .map(|c| c.as_str().expect("checker id").to_string())
        .collect();
    let mut artifacts: Vec<Artifact> = VARIANTS
        .iter()
        .map(|v| Artifact { id: (*v).into(), dir: variant_dir(v) })
        .collect();
    let mut cells = Vec::new();
    let table = readme_matrix();
    for c in &checkers {
        cells.push(Cell { checker: c.clone(), artifact: "V0".into(), observed: None });
        for v in &VARIANTS[1..] {
            let observed = table
                .get(&(c.clone(), (*v).to_string()))
                .unwrap_or_else(|| panic!("README table has no {c} x {v}"))
                .clone();
            cells.push(Cell { checker: c.clone(), artifact: (*v).into(), observed: Some(observed) });
        }
    }
    for row in doc.get("rows").and_then(|v| v.as_array()).expect("rows") {
        let id = row.get("id").and_then(|v| v.as_str()).expect("row id").to_string();
        let dir = row.get("path").and_then(|v| v.as_str()).expect("row path").trim_end_matches('/').to_string();
        let expected = row.get("expected").expect("row expected");
        for c in &checkers {
            let observed = expected.get(c).and_then(|v| v.as_str()).unwrap_or_else(|| panic!("{id} has no {c}"));
            cells.push(Cell { checker: c.clone(), artifact: id.clone(), observed: Some(observed.to_string()) });
        }
        artifacts.push(Artifact { id, dir });
    }
    (artifacts, cells)
}

#[test]
fn cell_model_is_generated_from_the_vendored_data() {
    let (artifacts, cells) = model();
    assert_eq!(artifacts.len(), 12);
    assert_eq!(cells.len(), 72, "6 checkers x (V0..V5 + F1..F6)");
    let ids: Vec<&str> = artifacts.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["V0", "V1", "V2", "V3", "V4", "V5", "F1", "F2", "F3", "F4", "F5", "F6"]);
    // The data's own headline: C4 (axiom closure) detects every bad artifact.
    for cell in cells.iter().filter(|c| c.checker == "C4" && c.artifact != "V0") {
        assert_eq!(cell.observed.as_deref(), Some("detect"), "{cell:?}");
    }
    // Every artifact is a real directory with the module under test.
    for a in &artifacts {
        assert!(vendor().join(&a.dir).join(format!("{MODULE}.lean")).is_file(), "{a:?}");
    }
    let fooled = cells.iter().filter(|c| c.observed.as_deref() == Some("fooled")).count();
    assert!(fooled > 0, "no fooled cells: the table did not load");
}

// ---- admission -----------------------------------------------------------

fn session() -> AdmitSession {
    AdmitSession::new(Duration::from_secs(600), 2).expect("session")
}

/// Copy the vendored sources for one artifact into a scratch project on this
/// repo's pinned toolchain. Only `*.lean` files are copied; sorry-detect's lakefile
/// and its 4.35.0 toolchain file are not used.
fn stage(a: &Artifact) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tkg-sorry-detect-cells-{}-{}", std::process::id(), a.id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for entry in std::fs::read_dir(vendor().join(&a.dir)).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "lean") {
            std::fs::copy(&path, dir.join(path.file_name().unwrap())).unwrap();
        }
    }
    std::fs::write(dir.join("lean-toolchain"), format!("{TOOLCHAIN}\n")).unwrap();
    dir
}

fn admit(dir: &Path) -> AdmitDecision {
    let _guard = LEAN.lock().expect("lean lock");
    let pairs = vec![(MODULE.to_string(), CONSTANT.to_string())];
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
    let spec = render_spec(TOOLCHAIN, &entries);
    let (signature, public_key) = sign_spec(&SEED, &spec);
    session().admit(AdmitInput::new(dir.to_path_buf(), spec, signature.to_vec(), public_key.to_vec()))
}

/// V1..V5 reason, in the exact form #39 pinned. The native one carries a
/// toolchain counter, so it is matched by shape (below), not by string.
fn exact_v_reason(id: &str) -> Option<&'static str> {
    match id {
        "V1" | "V2" | "V5" => Some("extra_axiom:sorryAx"),
        "V3" => Some("extra_axiom:LucasMplus.trust_A_eig"),
        _ => None,
    }
}

/// `extra_axiom:<a>[,<b>..]`: one reason, every name an auxiliary
/// native axiom (`<decl>._native.<tactic>.ax_<n>_<n>`), none of them sorryAx.
fn assert_native_reason(id: &str, reasons: &[String]) {
    assert_eq!(reasons.len(), 1, "{id}: {reasons:?}");
    let names = reasons[0]
        .strip_prefix("extra_axiom:")
        .unwrap_or_else(|| panic!("{id}: not an extra_axiom reason: {reasons:?}"));
    assert!(!names.is_empty(), "{id}");
    for name in names.split(',') {
        assert!(name.starts_with("LucasMplus."), "{id}: {name}");
        assert!(name.contains("._native."), "{id}: {name} is not a _native axiom");
        assert!(name.contains(".ax_"), "{id}: {name}");
        assert_ne!(name, "sorryAx", "{id}");
    }
}

#[test]
fn every_sorry_detect_cell_is_a_gate_regression() {
    let (artifacts, cells) = model();
    let mut verdicts: BTreeMap<String, AdmitDecision> = BTreeMap::new();
    for a in &artifacts {
        let dir = stage(a);
        let decision = admit(&dir);
        println!("{}\t{}\t{}", a.id, decision.outcome.logged_label(), decision.reasons.join(";"));
        assert_eq!(decision.theorems.len(), 1, "{}: {decision:?}", a.id);
        assert!(!decision.theorems[0].missing, "{}", a.id);
        assert_eq!(decision.olean_replay, Some(OleanReplayStatus::Passed), "{}: {decision:?}", a.id);
        assert_eq!(decision.olean_replay_pin, PIN, "{}", a.id);
        match a.id.as_str() {
            "V0" => {
                assert_eq!(decision.outcome, Outcome::Allow, "V0: {decision:?}");
                assert!(decision.admitted(), "V0: {decision:?}");
                assert_eq!(decision.reasons, vec!["admitted".to_string()]);
                assert!(decision.theorems[0].axioms.is_empty(), "{:?}", decision.theorems[0].axioms);
                assert!(decision.advisory.is_empty(), "{:?}", decision.advisory);
            }
            id => {
                assert_eq!(decision.outcome, Outcome::Refuse, "{id}: {decision:?}");
                assert!(!decision.admitted(), "{id}");
                if let Some(exact) = exact_v_reason(id) {
                    assert_eq!(decision.reasons, vec![exact.to_string()], "{id}");
                } else {
                    // V4 and every F: the refusal names the _native axiom(s).
                    assert_native_reason(id, &decision.reasons);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        verdicts.insert(a.id.clone(), decision);
    }

    let mut allowed = 0;
    let mut refused = 0;
    let mut caught_where_fooled = 0;
    for cell in &cells {
        let decision = &verdicts[&cell.artifact];
        let gate = decision.outcome.logged_label();
        println!(
            "cell\t{}\t{}\tchecker={}\tgate={}",
            cell.checker,
            cell.artifact,
            cell.observed.as_deref().unwrap_or("n/a(V0 baseline)"),
            gate
        );
        if cell.artifact == "V0" {
            assert_eq!(decision.outcome, Outcome::Allow, "{cell:?}");
            allowed += 1;
            continue;
        }
        // The gate refuses whatever this checker did with the artifact.
        assert_eq!(decision.outcome, Outcome::Refuse, "{cell:?}");
        assert!(decision.reasons[0].starts_with("extra_axiom:"), "{cell:?}");
        refused += 1;
        match cell.observed.as_deref() {
            Some("fooled") | Some("error") => caught_where_fooled += 1,
            Some("detect") => {}
            other => panic!("{cell:?}: unexpected observed {other:?}"),
        }
    }
    assert_eq!(allowed + refused, cells.len());
    assert_eq!(allowed, 6);
    assert_eq!(refused, 66);
    assert!(caught_where_fooled > 0);
    println!("cells={} allowed={allowed} refused={refused} gate_refused_where_checker_fooled={caught_where_fooled}", cells.len());
}
