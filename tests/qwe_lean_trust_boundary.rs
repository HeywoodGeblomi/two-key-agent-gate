//! qwe-lean's A32Certs trust boundary, as read from the vendored manifest.
//!
//! One source: `vendor/qwe-lean/A32Certs/TRUST_BOUNDARY.json`, copied byte for
//! byte from HeywoodGeblomi/qwe-lean `A32Certs/TRUST_BOUNDARY.json` at the
//! commit recorded in `vendor/qwe-lean/PIN`. The test reads only the vendored
//! copy, so it needs no network.
//!
//! Schema 1 of that file (the shape qwe-lean's scripts/check_a32certs_axioms.py
//! requires): an object with "schema" = 1, "trust" = "trusted_native", a
//! "comment", and "entries", a list of objects with declaration,
//! allowed_extra_axioms, reason, data, data_source and data_sha256. There is no
//! per-entry class: the class of every entry is the top-level "trust". A
//! trusted_native declaration is NOT kernel-checked (it trusts the Lean
//! compiler through native_decide).
//!
//! The test fails if the manifest or its A32Certs entries are missing, if the
//! class is anything other than trusted_native, or if A32Certs (the library or
//! any listed declaration) appears under any kernel-checked key, class or list.

use std::collections::BTreeSet;
use std::path::PathBuf;
use two_key_gate::crypto::{hex, sha256};
use two_key_gate::json::{self, Value};

const TRUSTED_NATIVE: &str = "trusted_native";
/// The native_decide certificates qwe-lean pins in this manifest.
const PINNED_CERTS: usize = 8;
const ALLOWED_KERNEL_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];
const MANIFEST: &str = "A32Certs/TRUST_BOUNDARY.json";

fn vendor() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vendor/qwe-lean")
}

fn manifest_bytes() -> Vec<u8> {
    std::fs::read(vendor().join(MANIFEST)).expect("vendor/qwe-lean/A32Certs/TRUST_BOUNDARY.json is missing")
}

fn norm(s: &str) -> String {
    s.trim().to_ascii_lowercase().replace('-', "_").replace(' ', "_")
}

/// A key or bare value that names the kernel-checked class.
fn kernel_word(s: &str) -> bool {
    let s = norm(s);
    s.contains("kernel_checked") || s == "kernel" || s.starts_with("kernel_")
}

fn names_a32(s: &str, decls: &BTreeSet<String>) -> bool {
    s.contains("A32Cert") || decls.contains(s)
}

/// Walk the document. A kernel-checked key fails unless its value is exactly
/// false; a kernel-checked list or value that names A32Certs fails; a bare
/// string that is the kernel-checked class fails.
fn reject_kernel_checked(v: &Value, path: &str, key_is_kernel: bool, decls: &BTreeSet<String>) -> Result<(), String> {
    match v {
        Value::Object(kv) => {
            for (k, val) in kv {
                let here = format!("{path}.{k}");
                if kernel_word(k) && val.as_bool() != Some(false) {
                    // A kernel-checked key holding false is the manifest saying "not kernel-checked".
                    if !(val.as_array().map_or(false, |a| a.is_empty())) {
                        return Err(format!("{here}: kernel-checked key present"));
                    }
                }
                reject_kernel_checked(val, &here, kernel_word(k), decls)?;
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                if key_is_kernel {
                    if let Some(s) = item.as_str() {
                        if names_a32(s, decls) {
                            return Err(format!("{path}[{i}] lists {s} as kernel-checked"));
                        }
                    }
                }
                reject_kernel_checked(item, &format!("{path}[{i}]"), key_is_kernel, decls)?;
            }
        }
        Value::String(s) => {
            let n = norm(s);
            if n == "kernel_checked" || n == "kernel" {
                return Err(format!("{path}: class {s:?} is kernel-checked"));
            }
            if key_is_kernel && names_a32(s, decls) {
                return Err(format!("{path}: {s} is marked kernel-checked"));
            }
        }
        Value::Bool(true) if key_is_kernel => {
            return Err(format!("{path}: kernel_checked is true"));
        }
        _ => {}
    }
    Ok(())
}

fn check(bytes: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let doc = json::parse(text).map_err(|e| format!("TRUST_BOUNDARY.json does not parse: {e:?}"))?;
    if doc.as_object().is_none() {
        return Err("TRUST_BOUNDARY.json is not an object".into());
    }
    match doc.get("schema") {
        Some(Value::Number(n)) if *n == 1.0 => {}
        other => return Err(format!("schema is {other:?}, expected 1")),
    }

    let trust = doc
        .get("trust")
        .and_then(|v| v.as_str())
        .ok_or("A32Certs is missing: no top-level \"trust\" class")?;
    if trust != TRUSTED_NATIVE {
        return Err(format!("A32Certs class is {trust:?}, expected trusted_native"));
    }

    let entries = doc
        .get("entries")
        .and_then(|v| v.as_array())
        .ok_or("A32Certs is missing: no \"entries\" list")?;
    if entries.is_empty() {
        return Err("A32Certs is missing: the entries list is empty".into());
    }

    let mut decls = BTreeSet::new();
    for (i, e) in entries.iter().enumerate() {
        let name = e
            .get("declaration")
            .and_then(|v| v.as_str())
            .ok_or(format!("entry #{i} has no declaration"))?;
        if !name.starts_with("QWE.Pruning.A32Cert.") {
            return Err(format!("entry #{i} {name} is not an A32Certs declaration"));
        }
        if !decls.insert(name.to_string()) {
            return Err(format!("{name} is listed twice"));
        }
        for key in ["trust", "class", "status"] {
            if let Some(c) = e.get(key) {
                if c.as_str() != Some(TRUSTED_NATIVE) {
                    return Err(format!("{name}: {key} is {}, expected trusted_native", c.to_compact()));
                }
            }
        }
        let extra = e
            .get("allowed_extra_axioms")
            .and_then(|v| v.as_array())
            .ok_or(format!("{name}: no allowed_extra_axioms"))?;
        if extra.is_empty() {
            return Err(format!("{name}: no extra axiom, so it would count as kernel-checked"));
        }
        for a in extra {
            let a = a.as_str().ok_or(format!("{name}: non-string axiom"))?;
            if ALLOWED_KERNEL_AXIOMS.contains(&a) || a == "sorryAx" {
                return Err(format!("{name}: {a} may not be a trusted extra axiom"));
            }
            if !a.contains("._native.native_decide.") {
                return Err(format!("{name}: extra axiom {a} is not a native_decide axiom"));
            }
        }
    }
    if decls.len() != PINNED_CERTS {
        return Err(format!("{} A32Certs certificates listed, expected {PINNED_CERTS}", decls.len()));
    }

    let comment = doc.get("comment").and_then(|v| v.as_str()).unwrap_or("");
    if !comment.contains("A32Certs") {
        return Err("A32Certs is missing: the manifest comment does not name A32Certs".into());
    }

    reject_kernel_checked(&doc, "$", false, &decls)
}

#[test]
fn vendored_trust_boundary_matches_its_pin() {
    let pin = std::fs::read_to_string(vendor().join("PIN")).expect("vendor/qwe-lean/PIN");
    let mut commit = None;
    let mut want = None;
    let mut path = None;
    let mut repo = None;
    for line in pin.lines() {
        if let Some(c) = line.strip_prefix("commit ") {
            commit = Some(c.to_string());
        } else if let Some(p) = line.strip_prefix("path ") {
            path = Some(p.to_string());
        } else if let Some(r) = line.strip_prefix("repo ") {
            repo = Some(r.to_string());
        } else if let Some((h, rel)) = line.split_once("  ") {
            if rel == MANIFEST {
                want = Some(h.to_string());
            }
        } else {
            panic!("bad PIN line: {line}");
        }
    }
    let commit = commit.expect("PIN has no commit");
    assert_eq!(commit.len(), 40, "{commit}");
    assert!(commit.bytes().all(|b| b.is_ascii_hexdigit()), "{commit}");
    assert_eq!(repo.as_deref(), Some("https://github.com/HeywoodGeblomi/qwe-lean"));
    assert_eq!(path.as_deref(), Some(MANIFEST));
    let got = hex(&sha256(&manifest_bytes()));
    assert_eq!(Some(got), want, "vendored TRUST_BOUNDARY.json differs from the pin");
}

#[test]
fn a32certs_is_admitted_as_trusted_native_never_kernel_checked() {
    if let Err(e) = check(&manifest_bytes()) {
        panic!("{e}");
    }
}

#[test]
fn checker_rejects_missing_relabelled_and_kernel_checked_manifests() {
    let good = String::from_utf8(manifest_bytes()).unwrap();
    assert_eq!(check(good.as_bytes()), Ok(()));

    let cases: [(&str, String); 7] = [
        (
            "class kernel_checked",
            good.replacen("\"trust\": \"trusted_native\"", "\"trust\": \"kernel_checked\"", 1),
        ),
        (
            "class axiom_allowlist",
            good.replacen("\"trust\": \"trusted_native\"", "\"trust\": \"axiom_allowlist\"", 1),
        ),
        ("class missing", good.replacen("\"trust\": \"trusted_native\",", "", 1)),
        (
            "entry kernel_checked true",
            good.replacen(
                "\"declaration\": \"QWE.Pruning.A32Cert.best646_r0\",",
                "\"declaration\": \"QWE.Pruning.A32Cert.best646_r0\", \"kernel_checked\": true,",
                1,
            ),
        ),
        (
            "entry class kernel-checked",
            good.replacen(
                "\"declaration\": \"QWE.Pruning.A32Cert.best646_r0\",",
                "\"declaration\": \"QWE.Pruning.A32Cert.best646_r0\", \"class\": \"kernel-checked\",",
                1,
            ),
        ),
        (
            "kernel-checked list names a certificate",
            good.replacen(
                "\"entries\": [",
                "\"kernel_checked\": [\"QWE.Pruning.A32Cert.best646_r0\"], \"entries\": [",
                1,
            ),
        ),
        ("entries empty", {
            let start = good.find("\"entries\"").unwrap();
            format!("{}{}", &good[..start], "\"entries\": []\n}\n")
        }),
    ];
    for (name, mutated) in cases {
        assert_ne!(mutated, good, "{name}: mutation did not apply");
        assert!(check(mutated.as_bytes()).is_err(), "{name}: must fail");
    }
}
