//! Admission of an agent-proposed Lean patch.
//!
//! A patch is admitted only when a human ed25519 signature checks against the
//! spec file and the Lean environment agrees with that spec. The signature
//! covers the SHA-256 of the spec bytes. The gate holds the public key. The
//! HMAC key used for the decision log is a different key and is not consulted
//! here.
//!
//! The spec names a toolchain and, for each theorem, the module to import, the
//! SHA-256 of the elaborated statement, and the SHA-256 of the definition
//! binding of every constant reachable from that type. The hashes are computed
//! in this process over the canonical text printed by `lean/pcg_check.lean`.
//! That text is a full fold of the kernel type, so a change to a binder, a
//! universe level, an implicit argument, or metadata changes the hash. A
//! pretty-printer would not. Lean's `Expr.hash` is not used: it is 64 bits
//! and it is not the byte string the human signed.
//!
//! A spec is version 2 or version 3. Version 3 adds one signed line,
//! `require_second_kernel true` or `require_second_kernel false`, after the
//! toolchain line. With `true`, an admission needs a second kernel that
//! reported `passed`, whatever flags the caller passed; the requirement is
//! part of the signed bytes, so the patch and the caller cannot drop it.
//! Version 2 files parse and behave as before. Any other version is
//! `bad_spec`.
//!
//! A version 2 or version 3 spec may carry one optional signed line,
//! `require_sorry_detect_verdict true` or `require_sorry_detect_verdict
//! false`, directly after the other header lines and before the first
//! theorem. With `true`, `admit` refuses (`sorry_detect:verdict_required`)
//! when the caller gives neither `--sorry-detect-json` nor
//! `--sorry-detect-exit-code`. Specs without the line parse and behave as
//! before. See [`spec_requires_sorry_detect_verdict`].
//!
//! The spec's toolchain must be the toolchain of the replay pin (see
//! [`pinned_toolchain`]). A spec naming another toolchain is refused with
//! `toolchain_unpinned` before Lean runs, so the verdict's pin label is the
//! toolchain that actually elaborated and replayed the patch.
//!
//! For each theorem the checker calls `Lean.collectAxioms` on the environment
//! built from the freshly elaborated sources. The closure may contain
//! `propext`, `Classical.choice`, and `Quot.sound`. Anything else refuses the
//! patch. On the pinned Lean 4.36 toolchain, `sorry` and `admit` appear as
//! `sorryAx`. `native_decide` does not use `Lean.ofReduceBool` or
//! `Lean.ofReduceNat`; it adds a fresh axiom whose name contains
//! `native_decide`. That name is outside the allowlist, and so are
//! `Lean.ofReduceBool` and `Lean.ofReduceNat` if a proof ever mentions them.
//!
//! The named constant must be a theorem or a safe definition. An `unsafe`
//! definition, a `partial` definition, and an `opaque` are refused with
//! `decl_kind:<kind>:<constant>`. `unsafe def p : False := p` elaborates and
//! its axiom closure is empty; the kind check is what refuses it.
//!
//! The axiom record and the `@[implemented_by]` / `@[extern]` report come from
//! two Lean processes. Neither runs imported `initialize` blocks: both load
//! modules with `loadExts := false` and never enable initializer execution.
//! Each record is framed with a fresh random nonce passed in `PCG_NONCE`;
//! output that is not exactly one framed record is malformed (held), never an
//! empty report. The checker source is not written into the build directory.
//!
//! A timeout, a non-zero Lean exit, or checker output that is not the
//! expected record is [`Outcome::NoVerdict`]. The patch is held. The wait and
//! the judge-thread cap are the same `run_bounded` path the tool-call gate
//! uses, so a full cap is [`NoVerdictReason::Saturated`] and does not spawn.
//!
//! After the build, `leanchecker --fresh` replays the `.olean` files with the
//! Lean kernel from the pinned toolchain. The verdict field is `olean_replay`.
//! It is separate from `second_kernel`. `failed` refuses the patch. A crash,
//! a timeout, or output that is not a pass or a kernel rejection is
//! `no_verdict`, and `olean_replay` is null. That null is not `passed`. The
//! replay uses the same kernel that elaborated the patch. It is not a second
//! kernel. The statement checker then reads those same `.olean` files. Their
//! hash is taken before replay and again before and after the statement
//! checker. A mismatch refuses the patch. No `lake` build runs in between.
//! The files are `chmod -w` after the build, and both `leanchecker --fresh`
//! and the statement checker run in bubblewrap with the build directory
//! mounted read-only, so neither process can re-enable writes and rewrite an
//! `.olean` between replay and axiom extraction.
//!
//! An optional external checker may run after the Lean check, including
//! replay, would have admitted the patch. Its status is `passed`, `failed`,
//! or `not_reached`. `not_reached` (no checker configured, or the checker
//! reports that the module is outside its toolchain or imports) is logged as
//! that word. It is not rewritten to `passed`. `failed` refuses the patch. A
//! configured checker that crashes, times out, or prints something the parser
//! cannot read is `no_verdict`, and the patch is held.

use crate::crypto::{hex, sha256};
use crate::failure;
use crate::gate::{Decision, GateProduct, NoVerdictReason, Outcome};
use crate::json::{self, Value};
use crate::olean_replay::{
    classify_replay, isolation, rehash_oleans, set_readonly, snapshot_oleans, wrap_command,
    BuildNetwork, Isolation, OleanReplayStatus, ReplayClass, PIN as OLEAN_REPLAY_PIN,
};
use crate::second_kernel::{SecondKernelParser, SecondKernelStatus, TolerantSecondKernelParser};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Axioms a theorem may use and still be admitted.
///
/// The comparison is on the constant's full name. Order in the closure does
/// not matter. Any other name, including `sorryAx`, a `native_decide` axiom,
/// `Lean.ofReduceBool`, `Lean.ofReduceNat`, or an `axiom` the patch declared,
/// refuses the patch.
pub const ALLOWED_AXIOMS: &[&str] = &["Classical.choice", "Quot.sound", "propext"];

const SPEC_MAGIC: &str = "proof-carrying-spec 2";
const SPEC_MAGIC_V1: &str = "proof-carrying-spec 1";
const SPEC_MAGIC_V3: &str = "proof-carrying-spec 3";
const REQUIRE_SECOND_KERNEL_TRUE: &str = "require_second_kernel true";
const REQUIRE_SECOND_KERNEL_FALSE: &str = "require_second_kernel false";
const REQUIRE_SORRY_DETECT_VERDICT_KEY: &str = "require_sorry_detect_verdict";
const REQUIRE_SORRY_DETECT_VERDICT_TRUE: &str = "require_sorry_detect_verdict true";
const REQUIRE_SORRY_DETECT_VERDICT_FALSE: &str = "require_sorry_detect_verdict false";
const CHECKER_SRC: &str = include_str!("../lean/pcg_check.lean");
/// Cap on what the gate captures from one Lean-side process, and so on the
/// `leanexport` output the second kernel checks. An export of this many bytes
/// or more is held (`second_kernel:nanoda_no_verdict`), never checked.
const MAX_LEAN_OUT: usize = 16 * 1024 * 1024;

/// The toolchain id a spec must name: the tag of the replay pin, written as
/// `lean-toolchain` writes it (`leanprover/lean4:v4.36.0` for the pin
/// `leanprover/lean4@v4.36.0 611c117…`).
pub fn pinned_toolchain() -> String {
    OLEAN_REPLAY_PIN
        .split(' ')
        .next()
        .unwrap_or("")
        .replacen('@', ":", 1)
}

/// One line of a spec: import `module`, look up `constant`, expect this
/// statement hash and this definition-binding hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecEntry {
    pub module: String,
    pub constant: String,
    pub statement_hash: String,
    /// SHA-256 of the canonical binding of every constant reachable from the
    /// theorem's type. Version 2 of the spec. Not the proof.
    pub definition_hash: String,
}

/// A parsed spec. The hash the human signs is over the file bytes, not over
/// this struct. Parsing does not reorder or re-emit the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub toolchain: String,
    /// Version 3 only: the signed requirement that a second kernel passed.
    /// Always `false` for a version 2 spec.
    pub require_second_kernel: bool,
    /// The optional signed `require_sorry_detect_verdict true` line.
    /// `false` when the line says `false` or is absent.
    pub require_sorry_detect_verdict: bool,
    pub entries: Vec<SpecEntry>,
}

/// What one admitted or rejected constant looked like in the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedTheorem {
    pub module: String,
    pub constant: String,
    pub statement_hash: String,
    pub definition_hash: String,
    pub axioms: Vec<String>,
    pub missing: bool,
}

/// One verdict field: `{"status": word or null, "detail": text}`.
fn verdict_field(status: Option<&str>, detail: &str) -> Value {
    Value::Object(vec![
        (
            "status".into(),
            match status {
                Some(word) => Value::String(word.into()),
                None => Value::Null,
            },
        ),
        ("detail".into(), Value::String(detail.into())),
    ])
}

/// The admission decision. `second_kernel` is `Some` only when the status is
/// one of the three words. `None` means a configured checker did not return a
/// status (timeout, crash, or unreadable output). That is not `passed`.
///
/// `olean_replay` is a separate field with the same three words. `None` means
/// replay was started and did not return a status. That is not `passed`.
/// `not_reached` means replay did not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmitDecision {
    pub outcome: Outcome,
    pub reasons: Vec<String>,
    pub spec_hash: String,
    pub second_kernel: Option<SecondKernelStatus>,
    pub olean_replay: Option<OleanReplayStatus>,
    /// The `leanchecker` pin this binary was built to run. See
    /// [`crate::olean_replay::PIN`].
    pub olean_replay_pin: String,
    /// `toolchain` when the pinned `leanchecker` is used. `override` when
    /// `--lean-bin` or `--replay-bin` selects another program.
    pub olean_replay_source: String,
    /// How the build's network was set. `None` when no build was started.
    pub build_network: Option<BuildNetwork>,
    /// See [`Isolation::loopback_only`]. `None` when no build was started.
    pub build_network_loopback_only: Option<bool>,
    pub advisory: Vec<String>,
    pub theorems: Vec<CheckedTheorem>,
}

impl AdmitDecision {
    pub fn admitted(&self) -> bool {
        self.outcome == Outcome::Allow
    }

    /// Body stored in the hash-chained decision log.
    pub fn log_body(&self) -> Value {
        let mut kv = vec![
            ("kind".into(), Value::String("proof_admit".into())),
            (
                "decision".into(),
                Value::String(self.outcome.as_str().into()),
            ),
            ("reasons".into(), strings(&self.reasons)),
            ("spec_hash".into(), Value::String(self.spec_hash.clone())),
            ("advisory".into(), strings(&self.advisory)),
            (
                "theorems".into(),
                Value::Array(self.theorems.iter().map(CheckedTheorem::to_value).collect()),
            ),
        ];
        if let Outcome::NoVerdict(reason) = self.outcome {
            kv.push((
                "no_verdict_reason".into(),
                Value::String(reason.as_str().into()),
            ));
        }
        // Same-kernel replay and independent-kernel verification are two
        // fields, each an object with its own `status` and `detail`. Neither
        // is derived from the other.
        kv.push(("olean_replay".into(), self.olean_replay_value()));
        kv.push(("second_kernel".into(), self.second_kernel_value()));
        kv.push((
            "olean_replay_pin".into(),
            Value::String(self.olean_replay_pin.clone()),
        ));
        kv.push((
            "olean_replay_source".into(),
            Value::String(self.olean_replay_source.clone()),
        ));
        match self.build_network {
            Some(network) => kv.push((
                "build_network".into(),
                Value::String(network.as_str().into()),
            )),
            None => kv.push(("build_network".into(), Value::Null)),
        }
        match self.build_network_loopback_only {
            Some(yes) => kv.push(("build_network_loopback_only".into(), Value::Bool(yes))),
            None => kv.push(("build_network_loopback_only".into(), Value::Null)),
        }
        Value::Object(kv)
    }

    pub fn to_value(&self) -> Value {
        self.log_body()
    }

    fn has_reason(&self, reason: &str) -> bool {
        self.reasons.iter().any(|r| r == reason)
    }

    /// `{"status": ..., "detail": ...}` for the `leanchecker --fresh`
    /// replay. The status keeps the earlier words (`passed`, `failed`,
    /// `not_reached`); null means replay started and returned no status.
    fn olean_replay_value(&self) -> Value {
        let changed = self.has_reason("olean_replay:changed");
        let (status, detail) = match self.olean_replay {
            Some(OleanReplayStatus::Passed) => (
                "passed",
                "leanchecker --fresh replayed the .olean files with the same Lean kernel that elaborated the patch; not an independent kernel",
            ),
            Some(OleanReplayStatus::Failed) if changed => (
                "failed",
                "the .olean bytes changed between hashing and a checker run",
            ),
            Some(OleanReplayStatus::Failed) => {
                ("failed", "leanchecker --fresh rejected a declaration in the .olean files")
            }
            Some(OleanReplayStatus::NotReached) => (
                "not_reached",
                "replay did not run: the patch was refused or held before replay, or the build failed first",
            ),
            None => (
                "",
                "replay started and returned no status (crash, timeout, or unreadable output); not a pass",
            ),
        };
        verdict_field(self.olean_replay.map(|_| status), detail)
    }

    /// `{"status": ..., "detail": ...}` for the independent second kernel
    /// (the bundled `leanexport` + `nanoda_bin`, or an external
    /// `--second-kernel` program). Computed only from `second_kernel` and
    /// the `second_kernel:*` reasons, never from `olean_replay`.
    fn second_kernel_value(&self) -> Value {
        let required = self.has_reason("second_kernel:required_not_reached");
        let detail = match self.second_kernel {
            Some(SecondKernelStatus::Passed) => {
                "an independent second kernel checked the patch and accepted it"
            }
            Some(SecondKernelStatus::Failed) => {
                "an independent second kernel checked the patch and rejected it"
            }
            Some(SecondKernelStatus::NotReached) if required => {
                "no second kernel reported passed, and one is required; the patch is held, not admitted on the replay alone"
            }
            Some(SecondKernelStatus::NotReached) => {
                "no second kernel ran, or it reported the module outside what it supports; not a pass"
            }
            None if self.has_reason("second_kernel:nanoda_no_verdict") => {
                "the bundled second kernel (nanoda_bin) returned no verdict; not a pass"
            }
            None => match self.outcome {
                Outcome::NoVerdict(_) => {
                    "no second-kernel status was recorded for this held patch; not a pass"
                }
                _ => "the second kernel did not run, because the patch was refused earlier",
            },
        };
        verdict_field(self.second_kernel.map(|s| s.as_str()), detail)
    }
}

impl CheckedTheorem {
    fn to_value(&self) -> Value {
        Value::Object(vec![
            ("module".into(), Value::String(self.module.clone())),
            ("constant".into(), Value::String(self.constant.clone())),
            (
                "statement_hash".into(),
                Value::String(self.statement_hash.clone()),
            ),
            (
                "definition_hash".into(),
                Value::String(self.definition_hash.clone()),
            ),
            ("axioms".into(), strings(&self.axioms)),
            ("missing".into(), Value::Bool(self.missing)),
        ])
    }
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().cloned().map(Value::String).collect())
}

/// SHA-256 of the spec file bytes. The signature is over these 32 bytes.
pub fn spec_hash(spec: &[u8]) -> [u8; 32] {
    sha256(spec)
}

/// SHA-256 of the canonical statement text, lowercase hex.
pub fn statement_hash(canonical: &str) -> String {
    hex(&sha256(canonical.as_bytes()))
}

/// Names in `axioms` that are outside [`ALLOWED_AXIOMS`], sorted.
pub fn extra_axioms(axioms: &[String]) -> Vec<String> {
    let mut extra: Vec<String> = axioms
        .iter()
        .filter(|name| !ALLOWED_AXIOMS.iter().any(|allowed| allowed == name))
        .cloned()
        .collect();
    extra.sort();
    extra.dedup();
    extra
}

/// Render a spec. The bytes returned are what a human signs. A later edit of
/// any byte, including the toolchain line or a hash digit, changes
/// [`spec_hash`].
pub fn render_spec(toolchain: &str, entries: &[SpecEntry]) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(SPEC_MAGIC);
    out.push('\n');
    out.push_str("toolchain ");
    out.push_str(toolchain);
    out.push('\n');
    push_entries(&mut out, entries);
    out.into_bytes()
}

/// Render a version 3 spec: the version 2 layout with a
/// `require_second_kernel true|false` line after the toolchain line. The
/// bytes returned are what a human signs.
pub fn render_spec_v3(
    toolchain: &str,
    require_second_kernel: bool,
    entries: &[SpecEntry],
) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(SPEC_MAGIC_V3);
    out.push('\n');
    out.push_str("toolchain ");
    out.push_str(toolchain);
    out.push('\n');
    out.push_str(if require_second_kernel {
        REQUIRE_SECOND_KERNEL_TRUE
    } else {
        REQUIRE_SECOND_KERNEL_FALSE
    });
    out.push('\n');
    push_entries(&mut out, entries);
    out.into_bytes()
}

fn push_entries(out: &mut String, entries: &[SpecEntry]) {
    for entry in entries {
        out.push_str(&entry.module);
        out.push(' ');
        out.push_str(&entry.constant);
        out.push(' ');
        out.push_str(&entry.statement_hash);
        out.push(' ');
        out.push_str(&entry.definition_hash);
        out.push('\n');
    }
}

/// Parse a spec. The file is not rewritten. Empty theorem lists are rejected:
/// a signature over no obligations is not an admission.
pub fn parse_spec(bytes: &[u8]) -> Result<Spec, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "spec is not utf-8".to_string())?;
    if text.contains('\r') {
        return Err("spec must use lf line endings".into());
    }
    let mut lines = text.lines().peekable();
    let magic = lines.next().ok_or("spec is empty")?;
    let version3 = match magic {
        SPEC_MAGIC_V1 => return Err("spec version 1 is rejected".into()),
        SPEC_MAGIC => false,
        SPEC_MAGIC_V3 => true,
        _ => return Err("spec magic mismatch".into()),
    };
    let toolchain_line = lines.next().ok_or("spec is missing a toolchain line")?;
    let toolchain = toolchain_line
        .strip_prefix("toolchain ")
        .ok_or("spec toolchain line must start with 'toolchain '")?;
    if toolchain.is_empty() || toolchain.chars().any(|c| c.is_whitespace()) {
        return Err("spec toolchain must be one token".into());
    }
    // Version 3: exactly one `require_second_kernel true|false` line, third.
    // Version 2 has no such line; one there is an entry line with too few
    // fields and is rejected below.
    let require_second_kernel = if version3 {
        match lines.next() {
            Some(REQUIRE_SECOND_KERNEL_TRUE) => true,
            Some(REQUIRE_SECOND_KERNEL_FALSE) => false,
            _ => {
                return Err(
                    "spec v3 line 3 must be 'require_second_kernel true' or 'require_second_kernel false'"
                        .into(),
                )
            }
        }
    } else {
        false
    };
    // Optional `require_sorry_detect_verdict true|false`, directly after the
    // header lines. Absent means false.
    let require_sorry_detect_verdict = match lines.peek().copied() {
        Some(REQUIRE_SORRY_DETECT_VERDICT_TRUE) => {
            lines.next();
            true
        }
        Some(REQUIRE_SORRY_DETECT_VERDICT_FALSE) => {
            lines.next();
            false
        }
        Some(line) if is_sorry_detect_verdict_line(line) => {
            return Err(
                "spec require_sorry_detect_verdict line must be 'require_sorry_detect_verdict true' or 'require_sorry_detect_verdict false'"
                    .into(),
            )
        }
        _ => false,
    };
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for line in lines {
        if line.is_empty() {
            return Err("spec contains a blank line".into());
        }
        if is_sorry_detect_verdict_line(line) {
            return Err(
                "spec require_sorry_detect_verdict line is repeated or not directly after the header lines"
                    .into(),
            );
        }
        let mut parts = line.split(' ');
        let module = parts.next().ok_or("spec entry is missing a module")?;
        let constant = parts.next().ok_or("spec entry is missing a constant")?;
        let hash = parts
            .next()
            .ok_or("spec entry is missing a statement hash")?;
        let definition = parts
            .next()
            .ok_or("spec entry is missing a definition hash")?;
        if parts.next().is_some() {
            return Err("spec entry has extra fields".into());
        }
        if !is_lean_token(module) || !is_lean_token(constant) {
            return Err("spec name is not a lean token".into());
        }
        if !is_hex64(hash) {
            return Err("statement hash must be 64 lowercase hex digits".into());
        }
        if !is_hex64(definition) {
            return Err("definition hash must be 64 lowercase hex digits".into());
        }
        if !seen.insert(constant.to_string()) {
            return Err(format!("duplicate constant {constant}"));
        }
        entries.push(SpecEntry {
            module: module.to_string(),
            constant: constant.to_string(),
            statement_hash: hash.to_string(),
            definition_hash: definition.to_string(),
        });
    }
    if entries.is_empty() {
        return Err("spec lists no theorems".into());
    }
    Ok(Spec {
        toolchain: toolchain.to_string(),
        require_second_kernel,
        require_sorry_detect_verdict,
        entries,
    })
}

/// A line that names the `require_sorry_detect_verdict` flag: its first
/// space-separated word is that key and it is not a four-field theorem
/// entry (so a module literally named `require_sorry_detect_verdict`
/// still parses as a theorem).
fn is_sorry_detect_verdict_line(line: &str) -> bool {
    let mut words = line.split(' ');
    words.next() == Some(REQUIRE_SORRY_DETECT_VERDICT_KEY) && words.count() != 3
}

/// Whether the signed spec requires a sorry-detect verdict: its signature
/// checks under `public_key`, it parses, and it carries
/// `require_sorry_detect_verdict true`. A spec whose signature fails, or
/// that does not parse, reports `false`; `admit` refuses it anyway
/// (`bad_signature` or `bad_spec`).
pub fn spec_requires_sorry_detect_verdict(
    public_key: &[u8],
    spec: &[u8],
    signature: &[u8],
) -> bool {
    spec_signature_checks(public_key, spec, signature)
        && parse_spec(spec).is_ok_and(|parsed| parsed.require_sorry_detect_verdict)
}

fn is_hex64(token: &str) -> bool {
    token.len() == 64
        && token
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn is_lean_token(token: &str) -> bool {
    let mut chars = token.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'' || c == '.')
        && !token.starts_with('.')
        && !token.ends_with('.')
        && !token.contains("..")
}

/// Sign `spec_hash(spec)` with a 32-byte ed25519 seed. Returns the 64-byte
/// signature and the 32-byte public key. This is the human's operation. The
/// admit path never calls it.
pub fn sign_spec(seed: &[u8; 32], spec: &[u8]) -> ([u8; 64], [u8; 32]) {
    let signing = SigningKey::from_bytes(seed);
    let signature = signing.sign(&spec_hash(spec));
    (signature.to_bytes(), signing.verifying_key().to_bytes())
}

/// Domain separator at the start of every commit-bound approval message.
/// It keeps a commit-bound signature apart from a signature over the bare
/// spec hash: neither verifies where the other is expected.
pub const COMMIT_BOUND_APPROVAL_DOMAIN: &[u8] = b"two-key-gate commit-bound approval v1\n";

/// The bytes a human signs for a commit-bound approval:
/// [`COMMIT_BOUND_APPROVAL_DOMAIN`], then `spec_hash(spec)` (32 bytes), then
/// the 40 ASCII bytes of the lowercase hex commit SHA. The domain ends in a
/// newline and the spec hash has a fixed length, so the message splits one
/// way only.
pub fn commit_bound_approval_message(spec: &[u8], commit: &str) -> Vec<u8> {
    let mut message = Vec::with_capacity(COMMIT_BOUND_APPROVAL_DOMAIN.len() + 32 + commit.len());
    message.extend_from_slice(COMMIT_BOUND_APPROVAL_DOMAIN);
    message.extend_from_slice(&spec_hash(spec));
    message.extend_from_slice(commit.as_bytes());
    message
}

/// Sign the commit-bound approval message for `spec` and `commit` with a
/// 32-byte ed25519 seed. Returns the 64-byte signature and the 32-byte
/// public key. This is the human's operation.
pub fn sign_commit_bound_approval(
    seed: &[u8; 32],
    spec: &[u8],
    commit: &str,
) -> ([u8; 64], [u8; 32]) {
    let signing = SigningKey::from_bytes(seed);
    let signature = signing.sign(&commit_bound_approval_message(spec, commit));
    (signature.to_bytes(), signing.verifying_key().to_bytes())
}

/// Whether `signature` is a valid commit-bound approval of `spec` for
/// `commit` under `public_key`. A signature over the bare spec hash, or over
/// the same spec for another commit, does not check.
pub(crate) fn commit_bound_signature_checks(
    public_key: &[u8],
    spec: &[u8],
    commit: &str,
    signature: &[u8],
) -> bool {
    let Ok(key_bytes) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Ok(sig_bytes) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_bytes);
    key.verify(&commit_bound_approval_message(spec, commit), &signature)
        .is_ok()
}

pub(crate) fn spec_signature_checks(public_key: &[u8], spec: &[u8], signature: &[u8]) -> bool {
    let Ok(key_bytes) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig_bytes) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_bytes);
    key.verify(&spec_hash(spec), &signature).is_ok()
}

/// Decode a hex file the CLI accepts: optional surrounding whitespace.
pub fn decode_hex_key(text: &str, len: usize) -> Option<Vec<u8>> {
    let bytes = crate::crypto::unhex(text.trim())?;
    if bytes.len() == len {
        Some(bytes)
    } else {
        None
    }
}

/// Inputs to one admission. The parser is how a caller plugs in a checker
/// schema. The default is [`TolerantSecondKernelParser`].
pub struct AdmitInput {
    pub project_dir: PathBuf,
    pub spec: Vec<u8>,
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
    pub lean_bin: Option<PathBuf>,
    pub elan_bin: Option<PathBuf>,
    /// Replaces the pinned `leanchecker`. The verdict records `override`.
    pub replay_bin: Option<PathBuf>,
    pub second_kernel: Option<PathBuf>,
    pub parser: Arc<dyn SecondKernelParser>,
    /// Run the toolchain's bundled `leanexport` and `nanoda_bin` (an
    /// independent kernel written in Rust) over the same `.olean` files
    /// `leanchecker --fresh` replayed. See [`run_bundled_second_kernel`].
    pub bundled_second_kernel: bool,
    /// Replaces the toolchain's `nanoda_bin`. Tests use a stub here.
    pub nanoda_bin: Option<PathBuf>,
    /// An admission needs a second kernel that reported `passed`. Without one
    /// (none configured, or it reports `not_reached`) the patch is held.
    /// Off by default, so earlier outcomes do not change.
    pub require_second_kernel: bool,
}

impl AdmitInput {
    pub fn new(
        project_dir: PathBuf,
        spec: Vec<u8>,
        signature: Vec<u8>,
        public_key: Vec<u8>,
    ) -> AdmitInput {
        AdmitInput {
            project_dir,
            spec,
            signature,
            public_key,
            lean_bin: None,
            elan_bin: None,
            replay_bin: None,
            second_kernel: None,
            parser: Arc::new(TolerantSecondKernelParser),
            bundled_second_kernel: false,
            nanoda_bin: None,
            require_second_kernel: false,
        }
    }
}

/// Bound and thread cap for admission. The cap counts this session's live
/// and detached judge threads, the same way a tool-call gate does.
pub struct AdmitSession {
    timeout: Duration,
    max_judge_threads: usize,
    live: Arc<std::sync::atomic::AtomicUsize>,
}

impl AdmitSession {
    pub fn new(timeout: Duration, max_judge_threads: usize) -> Result<AdmitSession, String> {
        if timeout.is_zero() {
            return Err("admit timeout must be greater than zero".into());
        }
        if max_judge_threads == 0 {
            return Err("max judge threads must be greater than zero".into());
        }
        Ok(AdmitSession {
            timeout,
            max_judge_threads,
            live: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// Share a counter. A counter already at the cap makes the next admit
    /// [`NoVerdictReason::Saturated`] without spawning.
    pub fn with_shared_counter(
        timeout: Duration,
        max_judge_threads: usize,
        live: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Result<AdmitSession, String> {
        if timeout.is_zero() {
            return Err("admit timeout must be greater than zero".into());
        }
        if max_judge_threads == 0 {
            return Err("max judge threads must be greater than zero".into());
        }
        Ok(AdmitSession {
            timeout,
            max_judge_threads,
            live,
        })
    }

    pub fn live_judge_threads(&self) -> usize {
        self.live.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn admit(&self, input: AdmitInput) -> AdmitDecision {
        let digest = hex(&spec_hash(&input.spec));
        let source = replay_source(&input);
        if !spec_signature_checks(&input.public_key, &input.spec, &input.signature) {
            return Self::bad_signature(&digest, source);
        }
        self.admit_signed(input, digest, source)
    }

    fn bad_signature(digest: &str, source: &str) -> AdmitDecision {
        refuse(
            digest,
            vec!["bad_signature".into()],
            None,
            Some(OleanReplayStatus::NotReached),
            source,
            None,
        )
    }

    /// Admission for a human approval that is bound to a commit. `commit` is
    /// the commit the patch is admitted for. `input.signature` must be the
    /// human's commit-bound approval over (`spec`, `commit`); a signature
    /// over the bare spec hash is `bad_signature` here. `integrity` is the
    /// sorry-detect lean-integrity result for that commit.
    ///
    /// Before any project check runs, the commit-bound signature and the
    /// same-commit integrity check from
    /// [`crate::second_key_attestation::check_commit_bound_attestation`] must
    /// both pass. Otherwise the decision is `Refuse` with that check's
    /// reasons, and nothing is admitted. When both pass, the remaining
    /// admission steps are the same as [`AdmitSession::admit`], so its
    /// refusals, holds and `NoVerdict` outcomes keep their meaning.
    pub fn admit_commit_bound(
        &self,
        input: AdmitInput,
        commit: &str,
        integrity: Option<&crate::second_key_attestation::IntegrityResult>,
    ) -> AdmitDecision {
        let digest = hex(&spec_hash(&input.spec));
        let source = replay_source(&input);
        let attestation = crate::second_key_attestation::SecondKeyAttestation {
            commit,
            spec: &input.spec,
            signature: &input.signature,
            public_key: &input.public_key,
        };
        let check =
            crate::second_key_attestation::check_commit_bound_attestation(&attestation, integrity);
        if !check.accepted() {
            return refuse(
                &digest,
                check.reasons,
                None,
                Some(OleanReplayStatus::NotReached),
                source,
                None,
            );
        }
        self.admit_signed(input, digest, source)
    }

    /// The admission steps after the human's signature has been checked.
    fn admit_signed(&self, input: AdmitInput, digest: String, source: &str) -> AdmitDecision {
        let spec = match parse_spec(&input.spec) {
            Ok(spec) => spec,
            Err(_) => {
                return refuse(
                    &digest,
                    vec!["bad_spec".into()],
                    None,
                    Some(OleanReplayStatus::NotReached),
                    source,
                    None,
                )
            }
        };
        if !input.project_dir.is_dir() {
            return no_verdict(
                &digest,
                NoVerdictReason::Error,
                Some(OleanReplayStatus::NotReached),
                source,
                None,
            );
        }
        let project_toolchain = match read_toolchain(&input.project_dir) {
            Ok(text) => text,
            Err(_) => {
                return refuse(
                    &digest,
                    vec!["toolchain_mismatch".into()],
                    None,
                    Some(OleanReplayStatus::NotReached),
                    source,
                    None,
                )
            }
        };
        if project_toolchain != spec.toolchain {
            return refuse(
                &digest,
                vec!["toolchain_mismatch".into()],
                None,
                Some(OleanReplayStatus::NotReached),
                source,
                None,
            );
        }
        // The replay pin names one toolchain. A spec (signed, and equal to the
        // project's `lean-toolchain`) for any other would be elaborated and
        // replayed by that other toolchain while the verdict names this pin.
        if spec.toolchain != pinned_toolchain() {
            return refuse(
                &digest,
                vec!["toolchain_unpinned".into()],
                None,
                Some(OleanReplayStatus::NotReached),
                source,
                None,
            );
        }
        let boxed = Arc::new(Mutex::new(None));
        let boxed_worker = Arc::clone(&boxed);
        let timeout = self.timeout;
        let digest_for_worker = digest.clone();
        let gate = failure::run_bounded(timeout, &self.live, self.max_judge_threads, move || {
            let decision = check_project(&input, &spec, &digest_for_worker, timeout);
            let gate_decision = to_gate_decision(&decision);
            *boxed_worker.lock().unwrap_or_else(|e| e.into_inner()) = Some(decision);
            Ok(GateProduct::Decision(gate_decision))
        });
        let stored = boxed.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(full) = stored {
            return full;
        }
        // Saturated, or the worker was detached before it stored a decision.
        // Rebuild from the outcome `run_bounded` already classified. Do not
        // keep the spaced reason string that path uses for tool-call logs.
        match gate.outcome {
            Outcome::NoVerdict(NoVerdictReason::Saturated) => no_verdict(
                &digest,
                NoVerdictReason::Saturated,
                Some(OleanReplayStatus::NotReached),
                source,
                None,
            ),
            Outcome::NoVerdict(reason) => no_verdict(&digest, reason, None, source, None),
            other => AdmitDecision {
                outcome: other,
                reasons: vec![format!("no_verdict:{}", NoVerdictReason::Error.as_str())],
                spec_hash: digest,
                second_kernel: None,
                olean_replay: None,
                olean_replay_pin: OLEAN_REPLAY_PIN.to_string(),
                olean_replay_source: source.to_string(),
                build_network: None,
                build_network_loopback_only: None,
                advisory: Vec::new(),
                theorems: Vec::new(),
            },
        }
    }
}

/// Elaborate the named constants and return their statement hashes and axiom
/// closures. This does not check a signature. It is how a human fills in a
/// spec before signing it.
pub fn probe(
    session: &AdmitSession,
    project_dir: &Path,
    toolchain: &str,
    entries: &[(String, String)],
    lean_bin: Option<PathBuf>,
) -> Result<Vec<CheckedTheorem>, AdmitDecision> {
    let spec = Spec {
        toolchain: toolchain.to_string(),
        require_second_kernel: false,
        require_sorry_detect_verdict: false,
        entries: entries
            .iter()
            .map(|(module, constant)| SpecEntry {
                module: module.clone(),
                constant: constant.clone(),
                statement_hash: "0".repeat(64),
                definition_hash: "0".repeat(64),
            })
            .collect(),
    };
    if spec.entries.is_empty() {
        return Err(no_verdict(
            "probe",
            NoVerdictReason::Error,
            Some(OleanReplayStatus::NotReached),
            "toolchain",
            None,
        ));
    }
    let input = AdmitInput {
        project_dir: project_dir.to_path_buf(),
        spec: Vec::new(),
        signature: Vec::new(),
        public_key: Vec::new(),
        lean_bin,
        elan_bin: None,
        replay_bin: None,
        second_kernel: None,
        parser: Arc::new(TolerantSecondKernelParser),
        bundled_second_kernel: false,
        nanoda_bin: None,
        require_second_kernel: false,
    };
    let boxed = Arc::new(Mutex::new(None));
    let boxed_worker = Arc::clone(&boxed);
    let timeout = session.timeout;
    let gate = failure::run_bounded(
        timeout,
        &session.live,
        session.max_judge_threads,
        move || {
            let result = probe_rows(&input, &spec, timeout).map(|rows| {
                rows.into_iter()
                    .zip(spec.entries.iter())
                    .map(|(row, entry)| CheckedTheorem {
                        module: entry.module.clone(),
                        constant: row.constant,
                        statement_hash: row.statement_hash,
                        definition_hash: row.definition_hash,
                        axioms: row.axioms,
                        missing: row.missing,
                    })
                    .collect::<Vec<_>>()
            });
            let decision = match &result {
                Ok(_) => allow_placeholder(),
                Err(reason) => no_verdict(
                    "probe",
                    *reason,
                    Some(OleanReplayStatus::NotReached),
                    replay_source(&input),
                    None,
                ),
            };
            *boxed_worker.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
            Ok(GateProduct::Decision(to_gate_decision(&decision)))
        },
    );
    let probed = boxed.lock().unwrap_or_else(|e| e.into_inner()).take();
    match probed {
        Some(Ok(theorems)) => Ok(theorems),
        Some(Err(reason)) => Err(no_verdict(
            "probe",
            reason,
            Some(OleanReplayStatus::NotReached),
            "toolchain",
            None,
        )),
        None => Err(match gate.outcome {
            Outcome::NoVerdict(reason) => no_verdict(
                "probe",
                reason,
                Some(OleanReplayStatus::NotReached),
                "toolchain",
                None,
            ),
            _ => no_verdict(
                "probe",
                NoVerdictReason::Error,
                Some(OleanReplayStatus::NotReached),
                "toolchain",
                None,
            ),
        }),
    }
}

fn replay_source(input: &AdmitInput) -> &'static str {
    if input.replay_bin.is_some() || input.lean_bin.is_some() {
        "override"
    } else {
        "toolchain"
    }
}

fn allow_placeholder() -> AdmitDecision {
    AdmitDecision {
        outcome: Outcome::Allow,
        reasons: vec!["admitted".into()],
        spec_hash: String::new(),
        second_kernel: Some(SecondKernelStatus::NotReached),
        olean_replay: Some(OleanReplayStatus::NotReached),
        olean_replay_pin: OLEAN_REPLAY_PIN.to_string(),
        olean_replay_source: "toolchain".into(),
        build_network: None,
        build_network_loopback_only: None,
        advisory: Vec::new(),
        theorems: Vec::new(),
    }
}

fn refuse(
    spec_hash: &str,
    reasons: Vec<String>,
    second: Option<SecondKernelStatus>,
    replay: Option<OleanReplayStatus>,
    source: &str,
    iso: Option<Isolation>,
) -> AdmitDecision {
    AdmitDecision {
        outcome: Outcome::Refuse,
        reasons,
        spec_hash: spec_hash.to_string(),
        second_kernel: Some(second.unwrap_or(SecondKernelStatus::NotReached)),
        olean_replay: replay,
        olean_replay_pin: OLEAN_REPLAY_PIN.to_string(),
        olean_replay_source: source.to_string(),
        build_network: iso.map(|iso| iso.network),
        build_network_loopback_only: iso.map(|iso| iso.loopback_only),
        advisory: Vec::new(),
        theorems: Vec::new(),
    }
}

fn no_verdict(
    spec_hash: &str,
    reason: NoVerdictReason,
    replay: Option<OleanReplayStatus>,
    source: &str,
    iso: Option<Isolation>,
) -> AdmitDecision {
    AdmitDecision {
        outcome: Outcome::NoVerdict(reason),
        reasons: vec![format!("no_verdict:{}", reason.as_str())],
        spec_hash: spec_hash.to_string(),
        second_kernel: None,
        olean_replay: replay,
        olean_replay_pin: OLEAN_REPLAY_PIN.to_string(),
        olean_replay_source: source.to_string(),
        build_network: iso.map(|iso| iso.network),
        build_network_loopback_only: iso.map(|iso| iso.loopback_only),
        advisory: Vec::new(),
        theorems: Vec::new(),
    }
}

fn to_gate_decision(decision: &AdmitDecision) -> Decision {
    Decision {
        outcome: decision.outcome,
        privileged: true,
        reasons: decision.reasons.clone(),
        findings: Vec::new(),
        content: Vec::new(),
        signals: Vec::new(),
        quote_checks: Vec::new(),
        non_reducible_commitment: None,
    }
}

fn read_toolchain(project: &Path) -> Result<String, ()> {
    let text = fs::read_to_string(project.join("lean-toolchain")).map_err(|_| ())?;
    let line = text.trim();
    if line.is_empty() || line.chars().any(|c| c.is_whitespace()) {
        return Err(());
    }
    Ok(line.to_string())
}

fn check_project(
    input: &AdmitInput,
    spec: &Spec,
    digest: &str,
    timeout: Duration,
) -> AdmitDecision {
    let started = Instant::now();
    let advisory = scan_advisory(&input.project_dir);
    let source = replay_source(input);
    if let Ok(order) = compile_order(&input.project_dir, spec) {
        for module in &order {
            if let Some(root) = toolchain_shadow_root(module) {
                let mut decision = refuse(
                    digest,
                    vec![format!("toolchain_shadow:{root}")],
                    None,
                    Some(OleanReplayStatus::NotReached),
                    source,
                    None,
                );
                decision.advisory = advisory;
                return decision;
            }
        }
    }
    let elaborated = match elaborate(input, spec, timeout, true) {
        Ok(out) => out,
        Err(fail) => return fail_decision(digest, source, advisory, fail),
    };
    let iso = elaborated.iso;
    let replay = elaborated.replay;
    let bundled = elaborated.second;
    let rows = match elaborated.rows {
        Ok(rows) => rows,
        Err(reason) => {
            if replay == OleanReplayStatus::Failed {
                let mut decision = refuse(
                    digest,
                    vec!["olean_replay:failed".into()],
                    None,
                    Some(OleanReplayStatus::Failed),
                    source,
                    Some(iso),
                );
                decision.advisory = advisory;
                return decision;
            }
            let mut decision = no_verdict(digest, reason, Some(replay), source, Some(iso));
            decision.advisory = advisory;
            return decision;
        }
    };
    let mut reasons = Vec::new();
    let mut checked = Vec::new();
    if replay == OleanReplayStatus::Failed {
        reasons.push("olean_replay:failed".into());
    }
    for entry in &spec.entries {
        let Some(row) = rows.iter().find(|row| row.constant == entry.constant) else {
            let mut decision = no_verdict(
                digest,
                NoVerdictReason::Malformed,
                Some(replay),
                source,
                Some(iso),
            );
            decision.advisory = advisory;
            return decision;
        };
        if row.missing {
            reasons.push(format!("missing_theorem:{}", entry.constant));
        } else if row.statement_hash != entry.statement_hash {
            reasons.push(format!("statement_drift:{}", entry.constant));
        } else if row.definition_hash != entry.definition_hash {
            reasons.push(format!("definition_drift:{}", entry.constant));
        } else {
            let extra = extra_axioms(&row.axioms);
            if !extra.is_empty() {
                reasons.push(format!("extra_axiom:{}", extra.join(",")));
            }
            if let Some(reason) = decl_kind_reason(&entry.constant, &row.kind, &row.safety) {
                reasons.push(reason);
            }
        }
        for name in &row.compiled_overrides {
            let reason = format!("compiled_override:{name}");
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        checked.push(CheckedTheorem {
            module: entry.module.clone(),
            constant: entry.constant.clone(),
            statement_hash: row.statement_hash.clone(),
            definition_hash: row.definition_hash.clone(),
            axioms: row.axioms.clone(),
            missing: row.missing,
        });
    }
    if !reasons.is_empty() {
        let mut decision = refuse(digest, reasons, None, Some(replay), source, Some(iso));
        decision.advisory = advisory;
        decision.theorems = checked;
        return decision;
    }
    let remaining = timeout.saturating_sub(started.elapsed());
    let hook = |remaining: Duration| match &input.second_kernel {
        None => SecondKernelOutcome::Status(SecondKernelStatus::NotReached),
        Some(path) => run_second_kernel(input, spec, digest, path, remaining),
    };
    // The bundled kernel goes first. Only its `passed` lets the external
    // hook run as well; the hook may then still fail or hold the patch.
    let mut bundled_failed = false;
    let mut bundled_no_verdict = false;
    let second = match bundled {
        None => hook(remaining),
        Some(SecondKernelOutcome::Status(SecondKernelStatus::Passed)) => match hook(remaining) {
            SecondKernelOutcome::Status(SecondKernelStatus::NotReached) => {
                SecondKernelOutcome::Status(SecondKernelStatus::Passed)
            }
            other => other,
        },
        Some(SecondKernelOutcome::Status(SecondKernelStatus::Failed)) => {
            bundled_failed = true;
            SecondKernelOutcome::Status(SecondKernelStatus::Failed)
        }
        Some(SecondKernelOutcome::NoVerdict(reason)) => {
            bundled_no_verdict = true;
            SecondKernelOutcome::NoVerdict(reason)
        }
        // The bundled kernel never reports `not_reached`; treat it as no
        // verdict rather than as a pass.
        Some(SecondKernelOutcome::Status(SecondKernelStatus::NotReached)) => {
            bundled_no_verdict = true;
            SecondKernelOutcome::NoVerdict(NoVerdictReason::Malformed)
        }
    };
    match second {
        SecondKernelOutcome::Status(SecondKernelStatus::Failed) => {
            let mut reasons = vec!["second_kernel:failed".to_string()];
            if bundled_failed {
                // Every check above passed, including `leanchecker --fresh`,
                // so this is the two kernels disagreeing.
                reasons.push("kernel_disagreement:leanchecker=passed,nanoda=failed".into());
            }
            let mut decision = refuse(
                digest,
                reasons,
                Some(SecondKernelStatus::Failed),
                Some(replay),
                source,
                Some(iso),
            );
            decision.advisory = advisory;
            decision.theorems = checked;
            decision
        }
        SecondKernelOutcome::Status(status)
            if (input.require_second_kernel || spec.require_second_kernel)
                && status != SecondKernelStatus::Passed =>
        {
            // Required and not reached: absence of a second verdict is not a
            // pass. Held, never allowed.
            let mut decision = no_verdict(
                digest,
                NoVerdictReason::Error,
                Some(replay),
                source,
                Some(iso),
            );
            decision.reasons.push("second_kernel:required_not_reached".into());
            decision.second_kernel = Some(status);
            decision.advisory = advisory;
            decision.theorems = checked;
            decision
        }
        SecondKernelOutcome::Status(status) => AdmitDecision {
            outcome: Outcome::Allow,
            reasons: vec!["admitted".into()],
            spec_hash: digest.to_string(),
            second_kernel: Some(status),
            olean_replay: Some(replay),
            olean_replay_pin: OLEAN_REPLAY_PIN.to_string(),
            olean_replay_source: source.to_string(),
            build_network: Some(iso.network),
            build_network_loopback_only: Some(iso.loopback_only),
            advisory,
            theorems: checked,
        },
        SecondKernelOutcome::NoVerdict(reason) => {
            let mut decision = no_verdict(digest, reason, Some(replay), source, Some(iso));
            if bundled_no_verdict {
                decision.reasons.push("second_kernel:nanoda_no_verdict".into());
            }
            decision.advisory = advisory;
            decision.theorems = checked;
            decision
        }
    }
}

fn fail_decision(
    digest: &str,
    source: &str,
    advisory: Vec<String>,
    fail: ElabFail,
) -> AdmitDecision {
    let mut decision = match fail {
        ElabFail::BeforeReplay { reason, iso } => no_verdict(
            digest,
            reason,
            Some(OleanReplayStatus::NotReached),
            source,
            Some(iso),
        ),
        ElabFail::ReplayNoStatus { reason, iso } => {
            no_verdict(digest, reason, None, source, Some(iso))
        }
        ElabFail::Changed { iso } => refuse(
            digest,
            vec!["olean_replay:changed".into()],
            None,
            Some(OleanReplayStatus::Failed),
            source,
            Some(iso),
        ),
        ElabFail::NoSandbox { iso } => {
            let mut d = no_verdict(
                digest,
                NoVerdictReason::Error,
                Some(OleanReplayStatus::NotReached),
                source,
                Some(iso),
            );
            d.reasons.push("sandbox:unavailable".into());
            d
        }
    };
    decision.advisory = advisory;
    decision
}

enum SecondKernelOutcome {
    Status(SecondKernelStatus),
    NoVerdict(NoVerdictReason),
}

struct EnvRow {
    constant: String,
    statement_hash: String,
    definition_hash: String,
    axioms: Vec<String>,
    compiled_overrides: Vec<String>,
    /// `thm`, `def`, `axiom`, `opaque`, `induct`, `ctor`, `rec`, `quot`, or
    /// `missing`.
    kind: String,
    /// `safe`, `unsafe`, or `partial` for a definition. `safe` otherwise.
    safety: String,
    missing: bool,
}

/// A project module whose root is a toolchain package. `LEAN_PATH` searches
/// the build directory before the toolchain, so a file named `Init` or
/// `Lean.Foo` would be the one the compiler loads.
fn toolchain_shadow_root(module: &str) -> Option<&str> {
    let root = module.split('.').next().unwrap_or(module);
    match root {
        "Init" | "Lean" | "Lake" | "Std" => Some(root),
        _ => None,
    }
}

/// `None` when the constant is a theorem or a safe definition. Anything else
/// is named in the reason: `decl_kind:unsafe:<constant>`.
fn decl_kind_reason(constant: &str, kind: &str, safety: &str) -> Option<String> {
    let bad = match (kind, safety) {
        ("thm", _) => None,
        ("def", "safe") => None,
        ("def", safety) => Some(safety),
        (kind, _) => Some(kind),
    }?;
    if bad.is_empty() {
        return Some(format!("decl_kind:unknown:{constant}"));
    }
    Some(format!("decl_kind:{bad}:{constant}"))
}

struct ElabOk {
    rows: Result<Vec<EnvRow>, NoVerdictReason>,
    replay: OleanReplayStatus,
    iso: Isolation,
    /// The bundled second kernel's result, when it was asked for and ran.
    second: Option<SecondKernelOutcome>,
}

enum ElabFail {
    BeforeReplay {
        reason: NoVerdictReason,
        iso: Isolation,
    },
    ReplayNoStatus {
        reason: NoVerdictReason,
        iso: Isolation,
    },
    Changed {
        iso: Isolation,
    },
    /// The build sandbox (bubblewrap with a PID namespace) is missing or
    /// cannot create its namespaces. The gate does not build unsandboxed.
    NoSandbox {
        iso: Isolation,
    },
}

fn probe_rows(
    input: &AdmitInput,
    spec: &Spec,
    timeout: Duration,
) -> Result<Vec<EnvRow>, NoVerdictReason> {
    match elaborate(input, spec, timeout, false) {
        Ok(out) => out.rows,
        Err(ElabFail::BeforeReplay { reason, .. }) => Err(reason),
        Err(ElabFail::ReplayNoStatus { reason, .. }) => Err(reason),
        Err(ElabFail::Changed { .. }) => Err(NoVerdictReason::Error),
        Err(ElabFail::NoSandbox { .. }) => Err(NoVerdictReason::Error),
    }
}

fn elaborate(
    input: &AdmitInput,
    spec: &Spec,
    timeout: Duration,
    do_replay: bool,
) -> Result<ElabOk, ElabFail> {
    let iso = isolation();
    let started = Instant::now();
    let build = match stage_sources(&input.project_dir, spec) {
        Ok(path) => path,
        Err(()) => {
            return Err(ElabFail::BeforeReplay {
                reason: NoVerdictReason::Error,
                iso,
            })
        }
    };
    let _cleanup = DirGuard(build.clone());
    let lean = match resolve_lean(input, &spec.toolchain, &build) {
        Ok(path) => path,
        Err(reason) => return Err(ElabFail::BeforeReplay { reason, iso }),
    };
    // Fail closed: without the sandbox no project code is elaborated.
    if !sandbox_available() {
        return Err(ElabFail::NoSandbox { iso });
    }
    let order = match compile_order(&build, spec) {
        Ok(order) => order,
        Err(()) => {
            return Err(ElabFail::BeforeReplay {
                reason: NoVerdictReason::Error,
                iso,
            })
        }
    };
    for module in &order {
        let left = match time_left(started, timeout) {
            Ok(left) => left,
            Err(reason) => return Err(ElabFail::BeforeReplay { reason, iso }),
        };
        let rel = module_source(module);
        let olean = rel.with_extension("olean");
        if let Some(parent) = olean.parent() {
            if !parent.as_os_str().is_empty() && fs::create_dir_all(build.join(parent)).is_err() {
                return Err(ElabFail::BeforeReplay {
                    reason: NoVerdictReason::Error,
                    iso,
                });
            }
        }
        let args = vec![
            "-o".into(),
            olean.to_string_lossy().into_owned(),
            rel.to_string_lossy().into_owned(),
        ];
        match run_build(&lean, &build, &args, left, iso.network) {
            Ok(RunResult::Ok(_)) => {}
            Ok(RunResult::Timeout) => {
                return Err(ElabFail::BeforeReplay {
                    reason: NoVerdictReason::Timeout,
                    iso,
                })
            }
            Ok(RunResult::Exit(_)) => {
                return Err(ElabFail::BeforeReplay {
                    reason: NoVerdictReason::Error,
                    iso,
                })
            }
            Err(reason) => return Err(ElabFail::BeforeReplay { reason, iso }),
        }
    }
    let modules = spec_modules(spec);
    let snap = if do_replay {
        let snap = match snapshot_oleans(&build) {
            Ok(snap) if !snap.paths.is_empty() => snap,
            _ => {
                return Err(ElabFail::BeforeReplay {
                    reason: NoVerdictReason::Error,
                    iso,
                })
            }
        };
        if set_readonly(&snap.paths).is_err() {
            return Err(ElabFail::BeforeReplay {
                reason: NoVerdictReason::Error,
                iso,
            });
        }
        Some(snap)
    } else {
        None
    };
    let replay = if let Some(snap) = &snap {
        let replay_bin = match resolve_replay(input, &lean) {
            Ok(path) => path,
            Err(reason) => return Err(ElabFail::ReplayNoStatus { reason, iso }),
        };
        match replay_modules(
            &replay_bin,
            &lean,
            &build,
            &modules,
            snap,
            started,
            timeout,
            iso,
        )? {
            ReplayStop::Failed => OleanReplayStatus::Failed,
            ReplayStop::Passed => OleanReplayStatus::Passed,
        }
    } else {
        OleanReplayStatus::NotReached
    };
    let checked = run_statement_checker(spec, &lean, &build, &order, started, timeout, iso);
    // The second kernel reads the same `.olean` files, before the build
    // directory is removed and before the final hash comparison, so a
    // rewrite during export is caught as `olean_replay:changed`. Its result
    // is used only when every other check passed (see `check_project`).
    let second = if do_replay
        && input.bundled_second_kernel
        && checked.is_ok()
        && replay == OleanReplayStatus::Passed
    {
        Some(run_bundled_second_kernel(
            input, spec, &lean, &build, &modules, started, timeout, iso,
        ))
    } else {
        None
    };
    if let Some(snap) = &snap {
        if oleans_differ(&build, snap) {
            return Err(ElabFail::Changed { iso });
        }
    }
    match checked {
        Ok(rows) => Ok(ElabOk {
            rows: Ok(rows),
            replay,
            iso,
            second,
        }),
        Err(reason) if do_replay => Ok(ElabOk {
            rows: Err(reason),
            replay,
            iso,
            second,
        }),
        Err(reason) => Err(ElabFail::BeforeReplay { reason, iso }),
    }
}

enum ReplayStop {
    Passed,
    Failed,
}

fn replay_modules(
    replay_bin: &Path,
    lean: &Path,
    build: &Path,
    modules: &[String],
    snap: &crate::olean_replay::OleanSnapshot,
    started: Instant,
    timeout: Duration,
    iso: Isolation,
) -> Result<ReplayStop, ElabFail> {
    if modules.is_empty() {
        return Err(ElabFail::ReplayNoStatus {
            reason: NoVerdictReason::Error,
            iso,
        });
    }
    let mut failed = false;
    for module in modules {
        let left = match time_left(started, timeout) {
            Ok(left) => left,
            Err(reason) => return Err(ElabFail::ReplayNoStatus { reason, iso }),
        };
        let args = vec!["--fresh".into(), module.clone()];
        let ran = run_tool_readonly(
            replay_bin,
            build,
            &args,
            left,
            iso.network,
            lean.parent(),
            None,
        );
        if oleans_differ(build, snap) {
            return Err(ElabFail::Changed { iso });
        }
        let class = match ran {
            Err(reason) => return Err(ElabFail::ReplayNoStatus { reason, iso }),
            Ok(RunResult::Timeout) => {
                return Err(ElabFail::ReplayNoStatus {
                    reason: NoVerdictReason::Timeout,
                    iso,
                })
            }
            Ok(RunResult::Ok(captured)) => {
                classify_replay(true, &captured.stdout, &captured.stderr)
            }
            Ok(RunResult::Exit(captured)) => {
                classify_replay(false, &captured.stdout, &captured.stderr)
            }
        };
        match class {
            ReplayClass::Passed => {}
            ReplayClass::Failed => {
                failed = true;
                break;
            }
            ReplayClass::Setup => {
                return Err(ElabFail::ReplayNoStatus {
                    reason: NoVerdictReason::Error,
                    iso,
                })
            }
            ReplayClass::Unreadable => {
                return Err(ElabFail::ReplayNoStatus {
                    reason: NoVerdictReason::Malformed,
                    iso,
                })
            }
        }
    }
    if failed {
        Ok(ReplayStop::Failed)
    } else {
        Ok(ReplayStop::Passed)
    }
}

fn oleans_differ(build: &Path, snap: &crate::olean_replay::OleanSnapshot) -> bool {
    match rehash_oleans(build, &snap.paths) {
        Ok(hash) => hash != snap.hash,
        Err(()) => true,
    }
}

/// True when a fresh snapshot of the build directory does not match the
/// snapshot taken before replay. Used after the statement checker, which does
/// not receive the pre-replay path list: any new or rewritten `.olean` under
/// the build directory counts.
fn run_statement_checker(
    spec: &Spec,
    lean: &Path,
    build: &Path,
    modules: &[String],
    started: Instant,
    timeout: Duration,
    iso: Isolation,
) -> Result<Vec<EnvRow>, NoVerdictReason> {
    let checker_dir = private_checker_dir()?;
    let _guard = DirGuard(checker_dir.clone());
    let checker = checker_dir.join("check.lean");
    fs::write(&checker, CHECKER_SRC).map_err(|_| NoVerdictReason::Error)?;
    let mut args = vec![
        "--run".into(),
        checker.to_string_lossy().into_owned(),
        "--".into(),
        build.to_string_lossy().into_owned(),
    ];
    args.extend(modules.iter().cloned());
    args.push("--".into());
    for entry in &spec.entries {
        args.push(entry.constant.clone());
    }
    let nonce = checker_nonce()?;
    let left = time_left(started, timeout)?;
    let mut rows = match run_tool_readonly(
        lean,
        build,
        &args,
        left,
        iso.network,
        None,
        Some(("axioms", nonce.as_str())),
    )? {
        RunResult::Timeout => return Err(NoVerdictReason::Timeout),
        RunResult::Exit(_) => return Err(NoVerdictReason::Error),
        RunResult::Ok(captured) => parse_checker_output(&captured.stdout, spec, &nonce)?,
    };
    let left = time_left(started, timeout)?;
    let overrides = match run_tool_readonly(
        lean,
        build,
        &args,
        left,
        iso.network,
        None,
        Some(("overrides", nonce.as_str())),
    )? {
        RunResult::Timeout => Err(NoVerdictReason::Timeout),
        RunResult::Exit(_) => Err(NoVerdictReason::Error),
        RunResult::Ok(captured) => parse_override_output(&captured.stdout, &nonce),
    };
    match overrides {
        Ok(names) => {
            for row in &mut rows {
                row.compiled_overrides = names.clone();
            }
        }
        // A row that already carries an extra axiom or a rejected declaration
        // kind does not need the override list to be refused. A clean row
        // does: a missing override report is not an empty one.
        Err(reason) if rows.iter().all(row_already_refused) => {
            let _ = reason;
        }
        Err(reason) => return Err(reason),
    }
    Ok(rows)
}

fn row_already_refused(row: &EnvRow) -> bool {
    row.missing
        || !extra_axioms(&row.axioms).is_empty()
        || decl_kind_reason(&row.constant, &row.kind, &row.safety).is_some()
}

/// A directory that is not the build directory. Elaboration can leave a
/// process watching the build directory for `pcg_check.lean`. The checker
/// source is not written there.
fn private_checker_dir() -> Result<PathBuf, NoVerdictReason> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| NoVerdictReason::Error)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("pcg-checker-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|_| NoVerdictReason::Error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

/// 16 random bytes as hex. Each checker run gets its own. A record printed by
/// anything that does not know it is malformed.
fn checker_nonce() -> Result<String, NoVerdictReason> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| NoVerdictReason::Error)?;
    Ok(hex(&bytes))
}

/// Exactly one record: `PCG_OVR <nonce>` first, `PCG_OVR_END <nonce>` last,
/// names in between. Any other first line, an unframed `PCG` line inside, a
/// missing end, or output after the end is malformed.
fn parse_override_output(stdout: &str, nonce: &str) -> Result<Vec<String>, NoVerdictReason> {
    let start = format!("PCG_OVR {nonce}");
    let end = format!("PCG_OVR_END {nonce}");
    let mut lines = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    if lines.next() != Some(start.as_str()) {
        return Err(NoVerdictReason::Malformed);
    }
    let mut names = Vec::new();
    let mut saw_end = false;
    for line in lines {
        if saw_end {
            return Err(NoVerdictReason::Malformed);
        }
        if line == end {
            saw_end = true;
            continue;
        }
        if line.starts_with("PCG") {
            return Err(NoVerdictReason::Malformed);
        }
        names.push(line.to_string());
    }
    if !saw_end {
        Err(NoVerdictReason::Malformed)
    } else {
        Ok(names)
    }
}

fn time_left(started: Instant, timeout: Duration) -> Result<Duration, NoVerdictReason> {
    let left = timeout.saturating_sub(started.elapsed());
    if left.is_zero() {
        Err(NoVerdictReason::Timeout)
    } else {
        Ok(left)
    }
}

fn spec_modules(spec: &Spec) -> Vec<String> {
    let mut modules = Vec::new();
    for entry in &spec.entries {
        if !modules.contains(&entry.module) {
            modules.push(entry.module.clone());
        }
    }
    modules
}

fn parse_checker_output(
    stdout: &str,
    spec: &Spec,
    nonce: &str,
) -> Result<Vec<EnvRow>, NoVerdictReason> {
    let start = format!("PCG1 {nonce}");
    let end = format!("PCG_END {nonce}");
    let mut lines = stdout.lines().filter(|line| !line.trim().is_empty());
    if lines.next().map(str::trim) != Some(start.as_str()) {
        return Err(NoVerdictReason::Malformed);
    }
    let mut body = Vec::new();
    let mut saw_end = false;
    for line in lines {
        let line = line.trim();
        if saw_end {
            return Err(NoVerdictReason::Malformed);
        }
        if line == end {
            saw_end = true;
            continue;
        }
        if line.starts_with("PCG") {
            return Err(NoVerdictReason::Malformed);
        }
        body.push(line.to_string());
    }
    if !saw_end || body.len() != spec.entries.len() {
        return Err(NoVerdictReason::Malformed);
    }
    let mut rows = Vec::new();
    for (line, entry) in body.iter().zip(&spec.entries) {
        let value = json::parse(line).map_err(|_| NoVerdictReason::Malformed)?;
        let theorem = value
            .get("theorem")
            .and_then(|v| v.as_str())
            .ok_or(NoVerdictReason::Malformed)?;
        if theorem != entry.constant {
            return Err(NoVerdictReason::Malformed);
        }
        let missing = value
            .get("missing")
            .and_then(|v| v.as_bool())
            .ok_or(NoVerdictReason::Malformed)?;
        let statement = value
            .get("statement")
            .and_then(|v| v.as_str())
            .ok_or(NoVerdictReason::Malformed)?;
        let definitions = value
            .get("definitions")
            .and_then(|v| v.as_str())
            .ok_or(NoVerdictReason::Malformed)?;
        let axioms_v = value
            .get("axioms")
            .and_then(|v| v.as_array())
            .ok_or(NoVerdictReason::Malformed)?;
        let mut axioms = Vec::new();
        for item in axioms_v {
            axioms.push(item.as_str().ok_or(NoVerdictReason::Malformed)?.to_string());
        }
        let overrides_v = value
            .get("compiled_overrides")
            .and_then(|v| v.as_array())
            .ok_or(NoVerdictReason::Malformed)?;
        let mut compiled_overrides = Vec::new();
        for item in overrides_v {
            compiled_overrides.push(item.as_str().ok_or(NoVerdictReason::Malformed)?.to_string());
        }
        let kind = value
            .get("kind")
            .and_then(|v| v.as_str())
            .ok_or(NoVerdictReason::Malformed)?
            .to_string();
        let safety = value
            .get("safety")
            .and_then(|v| v.as_str())
            .ok_or(NoVerdictReason::Malformed)?
            .to_string();
        if missing && (!axioms.is_empty() || !statement.is_empty() || !definitions.is_empty()) {
            return Err(NoVerdictReason::Malformed);
        }
        if missing && kind != "missing" {
            return Err(NoVerdictReason::Malformed);
        }
        rows.push(EnvRow {
            constant: entry.constant.clone(),
            statement_hash: if missing {
                String::new()
            } else {
                statement_hash(statement)
            },
            definition_hash: if missing {
                String::new()
            } else {
                statement_hash(definitions)
            },
            axioms,
            compiled_overrides,
            kind,
            safety,
            missing,
        });
    }
    Ok(rows)
}

fn stage_sources(project: &Path, spec: &Spec) -> Result<PathBuf, ()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ())?
        .as_nanos();
    let build = std::env::temp_dir().join(format!("pcg-admit-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&build).map_err(|_| ())?;
    let order = compile_order(project, spec).map_err(|_| ())?;
    for module in &order {
        let rel = module_source(module);
        let from = project.join(&rel);
        let to = build.join(&rel);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|_| ())?;
        }
        fs::copy(&from, &to).map_err(|_| ())?;
    }
    fs::write(
        build.join("lean-toolchain"),
        format!("{}\n", spec.toolchain),
    )
    .map_err(|_| ())?;
    Ok(build)
}

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn compile_order(project: &Path, spec: &Spec) -> Result<Vec<String>, ()> {
    let mut order = Vec::new();
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for entry in &spec.entries {
        walk_module(
            project,
            &entry.module,
            &mut visiting,
            &mut visited,
            &mut order,
        )?;
    }
    Ok(order)
}

fn walk_module(
    project: &Path,
    module: &str,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    order: &mut Vec<String>,
) -> Result<(), ()> {
    if visited.contains(module) {
        return Ok(());
    }
    if !visiting.insert(module.to_string()) {
        return Err(());
    }
    let source = project.join(module_source(module));
    if !source.is_file() {
        return Err(());
    }
    for dep in project_imports(project, &source)? {
        walk_module(project, &dep, visiting, visited, order)?;
    }
    visiting.remove(module);
    visited.insert(module.to_string());
    order.push(module.to_string());
    Ok(())
}

fn module_source(module: &str) -> PathBuf {
    let parts: Vec<&str> = module.split('.').collect();
    let mut path = PathBuf::new();
    for (i, part) in parts.iter().enumerate() {
        if i + 1 == parts.len() {
            path.push(format!("{part}.lean"));
        } else {
            path.push(part);
        }
    }
    path
}

fn project_imports(project: &Path, source: &Path) -> Result<Vec<String>, ()> {
    let text = fs::read_to_string(source).map_err(|_| ())?;
    let mut imports = Vec::new();
    let mut in_block = false;
    for line in text.lines() {
        let mut rest = line.trim();
        if in_block {
            if let Some(idx) = rest.find("-/") {
                rest = rest[idx + 2..].trim();
                in_block = false;
                if rest.is_empty() {
                    continue;
                }
            } else {
                continue;
            }
        }
        if rest.is_empty() || rest.starts_with("--") {
            continue;
        }
        if rest.starts_with("/-") {
            if !rest.contains("-/") {
                in_block = true;
            }
            continue;
        }
        loop {
            if let Some(next) = rest.strip_prefix("public ") {
                rest = next.trim_start();
                continue;
            }
            if let Some(next) = rest.strip_prefix("private ") {
                rest = next.trim_start();
                continue;
            }
            if let Some(next) = rest.strip_prefix("meta ") {
                rest = next.trim_start();
                continue;
            }
            break;
        }
        if let Some(next) = rest.strip_prefix("import ") {
            let next = next
                .trim_start()
                .strip_prefix("all ")
                .unwrap_or(next.trim_start())
                .trim_start();
            let name = next.split_whitespace().next().unwrap_or("");
            if name.is_empty() {
                continue;
            }
            if project.join(module_source(name)).is_file() {
                imports.push(name.to_string());
            }
            continue;
        }
        break;
    }
    Ok(imports)
}

struct Captured {
    stdout: String,
    stderr: String,
    /// `None` when the process was ended by a signal.
    exit_code: Option<i32>,
}

enum RunResult {
    Ok(Captured),
    Exit(Captured),
    Timeout,
}

fn resolve_lean(
    input: &AdmitInput,
    toolchain: &str,
    build: &Path,
) -> Result<PathBuf, NoVerdictReason> {
    if let Some(bin) = &input.lean_bin {
        return Ok(bin.clone());
    }
    let elan = input
        .elan_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from("elan"));
    let install = Command::new(&elan)
        .args(["toolchain", "install", toolchain])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| NoVerdictReason::Error)?;
    if !install.success() {
        return Err(NoVerdictReason::Error);
    }
    let which = Command::new(&elan)
        .args(["which", "lean"])
        .current_dir(build)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| NoVerdictReason::Error)?;
    if !which.status.success() {
        return Err(NoVerdictReason::Error);
    }
    let text = String::from_utf8_lossy(&which.stdout);
    text.lines()
        .map(str::trim)
        .find(|line| Path::new(line).is_absolute() && Path::new(line).is_file())
        .map(PathBuf::from)
        .ok_or(NoVerdictReason::Error)
}

fn resolve_replay(input: &AdmitInput, lean: &Path) -> Result<PathBuf, NoVerdictReason> {
    if let Some(bin) = &input.replay_bin {
        return Ok(bin.clone());
    }
    let path = lean.with_file_name("leanchecker");
    if path.is_file() {
        Ok(path)
    } else {
        Err(NoVerdictReason::Error)
    }
}

fn run_tool(
    bin: &Path,
    build: &Path,
    args: &[String],
    timeout: Duration,
    network: BuildNetwork,
    path_prefix: Option<&Path>,
    checker_task: Option<(&str, &str)>,
) -> Result<RunResult, NoVerdictReason> {
    let cmd = wrap_command(bin, network);
    run_tool_with(cmd, build, args, timeout, path_prefix, checker_task)
}

/// [`run_tool`] for `leanchecker --fresh` and the statement checker (the
/// axiom extraction). The process runs in bubblewrap with the whole
/// filesystem, the build directory and its `.olean` files included, mounted
/// read-only, in its own PID namespace. `chmod -w` alone does not stop the
/// owner: a process of the gate's uid can `chmod u+w` and rewrite the file
/// between replay and extraction. On a read-only mount it cannot, whatever
/// the mode bits say. No `lake` build runs between the build and these two.
/// The caller has already required [`sandbox_available`].
fn run_tool_readonly(
    bin: &Path,
    build: &Path,
    args: &[String],
    timeout: Duration,
    network: BuildNetwork,
    path_prefix: Option<&Path>,
    checker_task: Option<(&str, &str)>,
) -> Result<RunResult, NoVerdictReason> {
    let cmd = readonly_command(bin, build, network);
    run_tool_with(cmd, build, args, timeout, path_prefix, checker_task)
}

fn readonly_command(bin: &Path, build: &Path, network: BuildNetwork) -> Command {
    let mut cmd = Command::new(SANDBOX_BIN);
    cmd.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
    cmd.args(["--unshare-pid", "--die-with-parent", "--new-session"]);
    if !matches!(network, BuildNetwork::Ambient) {
        cmd.arg("--unshare-net");
    }
    cmd.arg("--chdir").arg(build);
    cmd.arg("--").arg(bin);
    cmd
}

fn run_tool_with(
    mut cmd: Command,
    build: &Path,
    args: &[String],
    timeout: Duration,
    path_prefix: Option<&Path>,
    checker_task: Option<(&str, &str)>,
) -> Result<RunResult, NoVerdictReason> {
    cmd.args(args);
    cmd.current_dir(build);
    cmd.env("LEAN_PATH", build);
    if let Some((task, nonce)) = checker_task {
        cmd.env("PCG_TASK", task);
        cmd.env("PCG_NONCE", nonce);
    }
    if let Some(prefix) = path_prefix {
        let mut path = std::ffi::OsString::from(prefix);
        path.push(":");
        if let Some(old) = std::env::var_os("PATH") {
            path.push(old);
        }
        cmd.env("PATH", path);
    }
    cmd.stdin(Stdio::null());
    match spawn_wait(&mut cmd, timeout) {
        Ok(result) => Ok(result),
        Err(_) => Err(NoVerdictReason::Error),
    }
}

/// Bubblewrap, found on `PATH`. Elaboration runs the patch's metaprograms,
/// so every `lean -o` runs inside it:
///
/// - `--ro-bind / /`: the whole filesystem, including the toolchain under
///   `ELAN_HOME`, `/tmp` and `$TMPDIR` (where the private checker
///   directory is created later), is read-only. Only the build directory is
///   bound writable.
/// - `--unshare-pid` with `--die-with-parent`: the build has its own PID
///   namespace. When `lean` exits, bubblewrap's init exits and the kernel
///   kills every process left in the namespace, including ones that called
///   `setsid`. Nothing from the build is alive when the checker runs.
/// - `--new-session`: no controlling terminal.
/// - `--unshare-net` when the gate's network isolation is on.
/// - The environment is cleared; only `PATH`, `HOME`, `ELAN_HOME`,
///   `LANG` and `LEAN_PATH` are passed. `PCG_NONCE` and `PCG_TASK`
///   are never set for a build.
const SANDBOX_BIN: &str = "bwrap";

/// Whether bubblewrap runs and can create a PID namespace here. Probed once
/// per process. False means every admission that needs a build is held with
/// `no_verdict:error` and `sandbox:unavailable`.
fn sandbox_available() -> bool {
    static PROBE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *PROBE.get_or_init(|| {
        let mut cmd = Command::new(SANDBOX_BIN);
        cmd.args([
            "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--unshare-pid", "--die-with-parent", "--new-session", "--", "true",
        ]);
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        matches!(cmd.status(), Ok(status) if status.success())
    })
}

fn sandbox_command(bin: &Path, build: &Path, network: BuildNetwork) -> Command {
    let mut cmd = Command::new(SANDBOX_BIN);
    cmd.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
    cmd.arg("--bind").arg(build).arg(build);
    cmd.args(["--unshare-pid", "--die-with-parent", "--new-session"]);
    if !matches!(network, BuildNetwork::Ambient) {
        cmd.arg("--unshare-net");
    }
    cmd.arg("--chdir").arg(build);
    cmd.arg("--").arg(bin);
    cmd.env_clear();
    for key in ["PATH", "HOME", "ELAN_HOME", "LANG"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

/// One project elaboration step, inside the sandbox.
fn run_build(
    bin: &Path,
    build: &Path,
    args: &[String],
    timeout: Duration,
    network: BuildNetwork,
) -> Result<RunResult, NoVerdictReason> {
    let mut cmd = sandbox_command(bin, build, network);
    cmd.args(args);
    cmd.current_dir(build);
    cmd.env("LEAN_PATH", build);
    cmd.stdin(Stdio::null());
    match spawn_wait(&mut cmd, timeout) {
        Ok(result) => Ok(result),
        Err(_) => Err(NoVerdictReason::Error),
    }
}

fn run_second_kernel(
    input: &AdmitInput,
    spec: &Spec,
    digest: &str,
    checker: &Path,
    timeout: Duration,
) -> SecondKernelOutcome {
    if timeout.is_zero() {
        return SecondKernelOutcome::NoVerdict(NoVerdictReason::Timeout);
    }
    if !checker.is_file() {
        return SecondKernelOutcome::NoVerdict(NoVerdictReason::Error);
    }
    let mut cmd = Command::new(checker);
    cmd.arg("--project").arg(&input.project_dir);
    cmd.arg("--toolchain").arg(&spec.toolchain);
    cmd.arg("--spec-hash").arg(digest);
    for entry in &spec.entries {
        cmd.arg("--module").arg(&entry.module);
        cmd.arg("--constant").arg(&entry.constant);
    }
    cmd.current_dir(&input.project_dir);
    cmd.stdin(Stdio::null());
    let ran = match spawn_wait(&mut cmd, timeout) {
        Ok(result) => result,
        Err(_) => return SecondKernelOutcome::NoVerdict(NoVerdictReason::Error),
    };
    // A checker that rejects may exit non-zero and still print a verdict.
    // The verdict wins. No verdict plus a non-zero exit is a crash. No
    // verdict plus a zero exit is unreadable output. Neither is `passed`.
    let (captured, failed) = match ran {
        RunResult::Timeout => return SecondKernelOutcome::NoVerdict(NoVerdictReason::Timeout),
        RunResult::Exit(captured) => (captured, true),
        RunResult::Ok(captured) => (captured, false),
    };
    match input.parser.parse(&captured.stdout, &captured.stderr) {
        Ok(status) => SecondKernelOutcome::Status(status),
        Err(()) if failed => SecondKernelOutcome::NoVerdict(NoVerdictReason::Error),
        Err(()) => SecondKernelOutcome::NoVerdict(NoVerdictReason::Malformed),
    }
}

/// Independent second kernel: the toolchain's bundled `leanexport` writes
/// the spec constants and their dependencies from the replayed `.olean`
/// files as NDJSON, and the bundled `nanoda_bin` (ammkrn/nanoda_lib, a
/// separate kernel written in Rust) type-checks that export. Lean v4.36.0
/// ships both in the toolchain's `bin` next to `lean` and `leanchecker`.
///
/// Passed needs a zero exit, a `Checked N declarations with no typechecker
/// errors` line with N > 0, and an export that contains every spec constant
/// (nanoda accepts an empty or truncated export, so the gate checks that the
/// constants are there). A nanoda panic in its checker sources is how it
/// rejects a declaration: that is Failed. Everything else (a missing binary,
/// an export that fails or is too large to capture, a signal, any other exit)
/// is no verdict, never a pass.
#[allow(clippy::too_many_arguments)]
fn run_bundled_second_kernel(
    input: &AdmitInput,
    spec: &Spec,
    lean: &Path,
    build: &Path,
    modules: &[String],
    started: Instant,
    timeout: Duration,
    iso: Isolation,
) -> SecondKernelOutcome {
    let exporter = lean.with_file_name("leanexport");
    let nanoda = input
        .nanoda_bin
        .clone()
        .unwrap_or_else(|| lean.with_file_name("nanoda_bin"));
    if !exporter.is_file() || !nanoda.is_file() {
        return SecondKernelOutcome::NoVerdict(NoVerdictReason::Error);
    }
    let left = match time_left(started, timeout) {
        Ok(left) => left,
        Err(reason) => return SecondKernelOutcome::NoVerdict(reason),
    };
    let mut args: Vec<String> = modules.to_vec();
    args.push("--".into());
    for entry in &spec.entries {
        args.push(entry.constant.clone());
    }
    // `leanexport` starts the toolchain's `lean`, so the toolchain goes first
    // on PATH, as for the replay.
    let export = match run_tool(&exporter, build, &args, left, iso.network, lean.parent(), None) {
        Ok(RunResult::Ok(captured)) => captured.stdout,
        Ok(RunResult::Timeout) => return SecondKernelOutcome::NoVerdict(NoVerdictReason::Timeout),
        Ok(RunResult::Exit(_)) | Err(_) => {
            return SecondKernelOutcome::NoVerdict(NoVerdictReason::Error)
        }
    };
    if export_unusable(&export) {
        return SecondKernelOutcome::NoVerdict(NoVerdictReason::Error);
    }
    let exported = export_declaration_names(&export);
    if spec
        .entries
        .iter()
        .any(|entry| !exported.contains(&entry.constant))
    {
        return SecondKernelOutcome::NoVerdict(NoVerdictReason::Malformed);
    }
    let export_path = build.join("pcg_second_kernel.ndjson");
    let config_path = build.join("pcg_second_kernel.json");
    if fs::write(&export_path, &export).is_err() {
        return SecondKernelOutcome::NoVerdict(NoVerdictReason::Error);
    }
    let config = format!(
        "{{\"use_stdin\":false,\"export_file_path\":{},\"permitted_axioms\":[\"propext\",\"Classical.choice\",\"Quot.sound\"],\"unpermitted_axiom_hard_error\":false,\"num_threads\":1,\"nat_extension\":true,\"string_extension\":true,\"print_success_message\":true}}",
        json::quote(&export_path.to_string_lossy())
    );
    if fs::write(&config_path, config).is_err() {
        return SecondKernelOutcome::NoVerdict(NoVerdictReason::Error);
    }
    let left = match time_left(started, timeout) {
        Ok(left) => left,
        Err(reason) => return SecondKernelOutcome::NoVerdict(reason),
    };
    let config_arg = vec![config_path.to_string_lossy().into_owned()];
    match run_tool(&nanoda, build, &config_arg, left, iso.network, None, None) {
        Ok(RunResult::Ok(captured)) => classify_nanoda_success(&captured.stdout),
        Ok(RunResult::Exit(captured)) => classify_nanoda_exit(&captured),
        Ok(RunResult::Timeout) => SecondKernelOutcome::NoVerdict(NoVerdictReason::Timeout),
        Err(reason) => SecondKernelOutcome::NoVerdict(reason),
    }
}

/// An export that is empty, or that reached the capture cap (so it may have
/// been cut off), is no verdict: nanoda would accept a truncated export.
fn export_unusable(export: &str) -> bool {
    export.trim().is_empty() || export.len() >= MAX_LEAN_OUT
}

fn classify_nanoda_success(stdout: &str) -> SecondKernelOutcome {
    for line in stdout.lines() {
        let Some(rest) = line.trim().strip_prefix("Checked ") else {
            continue;
        };
        let Some((count, tail)) = rest.split_once(' ') else {
            continue;
        };
        let clean = tail.starts_with("declarations with no typechecker errors")
            || tail.starts_with("declarations with no errors");
        if clean && count.parse::<u64>().map(|n| n > 0).unwrap_or(false) {
            return SecondKernelOutcome::Status(SecondKernelStatus::Passed);
        }
    }
    SecondKernelOutcome::NoVerdict(NoVerdictReason::Malformed)
}

fn classify_nanoda_exit(captured: &Captured) -> SecondKernelOutcome {
    // Rust panics exit 101. nanoda's checker asserts (src/tc.rs and the
    // inductive, quotient and environment checks) are its rejection. A panic
    // anywhere else, a signal, or another exit code is a crash.
    let checker_panic = ["src/tc.rs", "src/inductive.rs", "src/quot.rs", "src/env.rs"]
        .iter()
        .any(|file| captured.stderr.contains(&format!("panicked at {file}")));
    if captured.exit_code == Some(101) && checker_panic {
        SecondKernelOutcome::Status(SecondKernelStatus::Failed)
    } else {
        SecondKernelOutcome::NoVerdict(NoVerdictReason::Error)
    }
}

/// Full names of the declarations in an NDJSON export (format 3.x): name
/// components are `{"in":k,"str":{"pre":p,"str":s}}` (or `"num"`), and a
/// declaration is an object such as `{"thm":{"name":k,...}}`.
fn export_declaration_names(export: &str) -> BTreeSet<String> {
    let mut names: std::collections::BTreeMap<u64, String> = std::collections::BTreeMap::new();
    names.insert(0, String::new());
    let mut decls = BTreeSet::new();
    for line in export.lines() {
        let Ok(value) = json::parse(line.trim()) else {
            continue;
        };
        let Some(fields) = value.as_object() else {
            continue;
        };
        let index = fields
            .iter()
            .find(|(k, _)| k == "in")
            .and_then(|(_, v)| number(v));
        if let Some(index) = index {
            for (kind, part) in fields {
                if kind != "str" && kind != "num" {
                    continue;
                }
                let pre = part.get("pre").and_then(number).unwrap_or(0);
                let piece = match part.get(kind.as_str()) {
                    Some(Value::String(s)) => s.clone(),
                    Some(other) => number(other).map(|n| n.to_string()).unwrap_or_default(),
                    None => continue,
                };
                let prefix = names.get(&pre).cloned().unwrap_or_default();
                let full = if prefix.is_empty() {
                    piece
                } else {
                    format!("{prefix}.{piece}")
                };
                names.insert(index, full);
            }
            continue;
        }
        for (_, body) in fields {
            if let Some(name) = body.get("name").and_then(number) {
                if let Some(full) = names.get(&name) {
                    decls.insert(full.clone());
                }
            }
        }
    }
    decls
}

fn number(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) if *n >= 0.0 && n.fract() == 0.0 => Some(*n as u64),
        _ => None,
    }
}

fn spawn_wait(cmd: &mut Command, timeout: Duration) -> Result<RunResult, ()> {
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|_| ())?;
    let mut stdout = child.stdout.take().ok_or(())?;
    let mut stderr = child.stderr.take().ok_or(())?;
    let out_handle = std::thread::spawn(move || read_capped(&mut stdout));
    let err_handle = std::thread::spawn(move || read_capped(&mut stderr));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() >= timeout => {
                kill_child(child.id());
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(_) => {
                kill_child(child.id());
                let _ = child.wait();
                return Err(());
            }
        }
    };
    let stdout = out_handle.join().unwrap_or_else(|_| String::new());
    let _stderr = err_handle.join().unwrap_or_else(|_| String::new());
    // `lean -o` can spawn a grandchild (`run_cmd`, `initialize`) that outlives
    // the compiler. The child was started in its own process group. Kill that
    // group so a watcher does not stay up to rewrite the checker.
    kill_child(child.id());
    match status {
        None => Ok(RunResult::Timeout),
        Some(status) if status.success() => Ok(RunResult::Ok(Captured {
            stdout,
            stderr: _stderr,
            exit_code: status.code(),
        })),
        Some(status) => Ok(RunResult::Exit(Captured {
            stdout,
            stderr: _stderr,
            exit_code: status.code(),
        })),
    }
}

fn read_capped<R: Read>(reader: &mut R) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < MAX_LEAN_OUT {
                    let room = MAX_LEAN_OUT - buf.len();
                    buf.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn kill_child(pid: u32) {
    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        unsafe {
            let _ = kill(-(pid as i32), 9);
            let _ = kill(pid as i32, 9);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

/// Advisory only. A hit is logged and is not a reason to admit or refuse.
fn scan_advisory(project: &Path) -> Vec<String> {
    let mut hits = Vec::new();
    let mut files = Vec::new();
    collect_lean_files(project, &mut files);
    files.sort();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let rel = path.strip_prefix(project).unwrap_or(&path);
        for (idx, line) in text.lines().enumerate() {
            for token in advisory_tokens(line) {
                hits.push(format!("{}:{}:{token}", rel.to_string_lossy(), idx + 1));
            }
        }
    }
    hits
}

fn collect_lean_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    for entry in read.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == ".lake" || name == "build" || name == "target" {
            continue;
        }
        if path.is_dir() {
            collect_lean_files(&path, out);
        } else if name.ends_with(".lean") {
            out.push(path);
        }
    }
}

fn advisory_tokens(line: &str) -> Vec<&'static str> {
    const TOKENS: &[&str] = &["sorry", "admit", "native_decide", "axiom"];
    let bytes = line.as_bytes();
    let mut found = Vec::new();
    for token in TOKENS {
        let needle = token.as_bytes();
        let mut i = 0;
        while i + needle.len() <= bytes.len() {
            if &bytes[i..i + needle.len()] == needle && ident_boundary(bytes, i, i + needle.len()) {
                found.push(*token);
                break;
            }
            i += 1;
        }
    }
    found
}

fn ident_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let before_ok = start == 0 || !is_ident(bytes[start - 1]);
    let after_ok = end == bytes.len() || !is_ident(bytes[end]);
    before_ok && after_ok
}

fn is_ident(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Write a 32-byte seed and its public key as hex. The seed file is created
/// with mode 0600 and is not overwritten.
pub fn write_keypair(public_path: &Path, private_path: &Path) -> Result<(), String> {
    if public_path.exists() || private_path.exists() {
        return Err("refusing to overwrite an existing key file".into());
    }
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    write_secret(private_path, &hex(&seed))?;
    fs::write(public_path, format!("{}\n", hex(&public)))
        .map_err(|e| format!("write public key: {e}"))?;
    Ok(())
}

fn write_secret(path: &Path, text: &str) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("create key file: {e}"))?;
    file.write_all(text.as_bytes())
        .map_err(|e| format!("write key: {e}"))?;
    file.write_all(b"\n")
        .map_err(|e| format!("write key: {e}"))?;
    Ok(())
}

pub fn sign_spec_file(private_hex: &str, spec: &[u8]) -> Result<[u8; 64], String> {
    let seed = decode_hex_key(private_hex, 32).ok_or("private key must be 32 bytes of hex")?;
    let seed =
        <[u8; 32]>::try_from(seed.as_slice()).map_err(|_| "private key must be 32 bytes of hex")?;
    Ok(sign_spec(&seed, spec).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The replay and statement-checker runner mounts the build read-only:
    /// a process that `chmod u+w`s a read-only `.olean` and appends to it
    /// fails, and the bytes are unchanged. The plain runner, by contrast, lets
    /// the owner do exactly that (the gap `chmod -w` alone leaves open).
    #[test]
    fn readonly_runner_stops_owner_rewriting_an_olean() {
        if !sandbox_available() {
            assert!(std::env::var_os("CI").is_none(), "bubblewrap is required in CI");
            eprintln!("skipped: bubblewrap unavailable here");
            return;
        }
        let dir = std::env::temp_dir().join(format!("pcg-test-ro-olean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let olean = dir.join("M.olean");
        fs::write(&olean, b"olean-bytes").unwrap();
        set_readonly(&[olean.clone()]).unwrap();
        let script = vec!["-c".to_string(), "chmod u+w M.olean && printf x >> M.olean".to_string()];
        let sh = Path::new("/bin/sh");
        let net = BuildNetwork::Ambient;
        let ro = run_tool_readonly(sh, &dir, &script, Duration::from_secs(30), net, None, None);
        assert!(matches!(ro, Ok(RunResult::Exit(_))), "read-only run must fail to write");
        assert_eq!(fs::read(&olean).unwrap(), b"olean-bytes");
        let plain = run_tool(sh, &dir, &script, Duration::from_secs(30), net, None, None);
        assert!(matches!(plain, Ok(RunResult::Ok(_))), "owner can re-enable writes outside the mount");
        assert_eq!(fs::read(&olean).unwrap(), b"olean-bytesx");
        let _ = fs::remove_dir_all(&dir);
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    const SEED: [u8; 32] = [7u8; 32];
    const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

    fn entry(module: &str, constant: &str, statement: &str) -> SpecEntry {
        SpecEntry {
            module: module.into(),
            constant: constant.into(),
            statement_hash: statement_hash(statement),
            definition_hash: statement_hash(""),
        }
    }

    #[test]
    fn spec_roundtrip_and_rejects_empty() {
        let entries = vec![entry("Clean", "Clean.target", "stmt")];
        let bytes = render_spec(TOOLCHAIN, &entries);
        let parsed = parse_spec(&bytes).unwrap();
        assert_eq!(parsed.toolchain, TOOLCHAIN);
        assert_eq!(parsed.entries, entries);
        assert!(
            parse_spec(b"proof-carrying-spec 2\ntoolchain leanprover/lean4:v4.36.0\n").is_err()
        );
        let v1 = b"proof-carrying-spec 1\ntoolchain leanprover/lean4:v4.36.0\nClean Clean.target aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        let err = parse_spec(v1).unwrap_err();
        assert!(err.contains("version 1"), "{err}");
        let mut flipped = bytes.clone();
        let last = flipped.len() - 2;
        flipped[last] ^= 1;
        assert!(parse_spec(&flipped).is_err() || spec_hash(&flipped) != spec_hash(&bytes));
    }

    #[test]
    fn spec_hash_covers_file_bytes() {
        let entries = vec![entry("Clean", "Clean.target", "stmt")];
        let bytes = render_spec(TOOLCHAIN, &entries);
        let mut changed = bytes.clone();
        changed[20] ^= 0x1;
        assert_ne!(spec_hash(&bytes), spec_hash(&changed));
    }

    #[test]
    fn ed25519_signature_rejects_wrong_key() {
        let spec = render_spec(TOOLCHAIN, &[entry("Clean", "Clean.target", "stmt")]);
        let (sig, pk) = sign_spec(&SEED, &spec);
        assert!(spec_signature_checks(&pk, &spec, &sig));
        let (other_sig, _) = sign_spec(&[9u8; 32], &spec);
        assert!(!spec_signature_checks(&pk, &spec, &other_sig));
        let mut tampered = spec.clone();
        tampered.push(b'\n');
        assert!(!spec_signature_checks(&pk, &tampered, &sig));
    }

    #[test]
    fn decl_kind_and_toolchain_roots() {
        assert!(decl_kind_reason("T", "thm", "safe").is_none());
        assert!(decl_kind_reason("T", "def", "safe").is_none());
        assert_eq!(
            decl_kind_reason("T", "def", "unsafe").as_deref(),
            Some("decl_kind:unsafe:T")
        );
        assert_eq!(
            decl_kind_reason("T", "def", "partial").as_deref(),
            Some("decl_kind:partial:T")
        );
        assert_eq!(
            decl_kind_reason("T", "opaque", "safe").as_deref(),
            Some("decl_kind:opaque:T")
        );
        assert_eq!(
            decl_kind_reason("T", "axiom", "safe").as_deref(),
            Some("decl_kind:axiom:T")
        );
        assert_eq!(toolchain_shadow_root("Init.Prelude"), Some("Init"));
        assert_eq!(toolchain_shadow_root("Lean.Elab.Command"), Some("Lean"));
        assert_eq!(toolchain_shadow_root("Lake.Main"), Some("Lake"));
        assert_eq!(toolchain_shadow_root("Std.Data"), Some("Std"));
        assert!(toolchain_shadow_root("MplusChain").is_none());
        assert!(toolchain_shadow_root("Initial").is_none());
    }

    #[test]
    fn axiom_closure_rejects_native_and_sorry_without_a_source_scan() {
        assert!(extra_axioms(&[
            "propext".into(),
            "Classical.choice".into(),
            "Quot.sound".into()
        ])
        .is_empty());
        assert_eq!(
            extra_axioms(&["sorryAx".into()]),
            vec!["sorryAx".to_string()]
        );
        let native = "_private.NativeDecide.0.NativeDecide.helper._native.native_decide.ax_1_1";
        assert_eq!(extra_axioms(&[native.into()]), vec![native.to_string()]);
        assert_eq!(
            extra_axioms(&["Lean.ofReduceBool".into(), "propext".into()]),
            vec!["Lean.ofReduceBool".to_string()]
        );
        assert_eq!(
            extra_axioms(&["Lean.ofReduceNat".into()]),
            vec!["Lean.ofReduceNat".to_string()]
        );
    }

    fn scratch_project(name: &str, lean_name: &str, lean_body: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pcg-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("lean-toolchain"), format!("{TOOLCHAIN}\n")).unwrap();
        fs::write(dir.join(lean_name), lean_body).unwrap();
        dir
    }

    fn write_exe(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn signed_input(project: &Path, statement: &str, lean_bin: PathBuf) -> AdmitInput {
        let entries = vec![entry("Clean", "Clean.target", statement)];
        let spec = render_spec(TOOLCHAIN, &entries);
        let (sig, pk) = sign_spec(&SEED, &spec);
        let mut input = AdmitInput::new(project.to_path_buf(), spec, sig.to_vec(), pk.to_vec());
        input.lean_bin = Some(lean_bin);
        input
    }

    #[test]
    fn tampered_spec_is_bad_signature() {
        let project = scratch_project("tamper", "Clean.lean", "-- unused\n");
        let spec = render_spec(TOOLCHAIN, &[entry("Clean", "Clean.target", "stmt")]);
        let (sig, pk) = sign_spec(&SEED, &spec);
        let mut bad = spec.clone();
        bad.push(b' ');
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(AdmitInput::new(project, bad, sig.to_vec(), pk.to_vec()));
        assert_eq!(decision.outcome, Outcome::Refuse);
        assert_eq!(decision.reasons, vec!["bad_signature".to_string()]);
        assert_eq!(decision.second_kernel, Some(SecondKernelStatus::NotReached));
    }

    #[test]
    fn wrong_signature_is_bad_signature() {
        let project = scratch_project("wrong-sig", "Clean.lean", "-- unused\n");
        let spec = render_spec(TOOLCHAIN, &[entry("Clean", "Clean.target", "stmt")]);
        let (sig, _) = sign_spec(&[3u8; 32], &spec);
        let pk = sign_spec(&SEED, &spec).1;
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(AdmitInput::new(project, spec, sig.to_vec(), pk.to_vec()));
        assert_eq!(decision.reasons, vec!["bad_signature".to_string()]);
        assert_ne!(decision.second_kernel.map(|s| s.as_str()), Some("passed"));
    }

    #[test]
    fn malformed_public_key_is_bad_signature() {
        let project = scratch_project("bad-key", "Clean.lean", "-- unused\n");
        let spec = render_spec(TOOLCHAIN, &[entry("Clean", "Clean.target", "stmt")]);
        let (sig, _) = sign_spec(&SEED, &spec);
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(AdmitInput::new(project, spec, sig.to_vec(), vec![1, 2, 3]));
        assert_eq!(decision.outcome, Outcome::Refuse);
        assert_eq!(decision.reasons, vec!["bad_signature".to_string()]);
    }

    #[test]
    fn toolchain_mismatch_refuses_before_lean() {
        let project = scratch_project("tool", "Clean.lean", "-- unused\n");
        let spec = render_spec(
            "leanprover/lean4:v0.0.0",
            &[entry("Clean", "Clean.target", "stmt")],
        );
        let (sig, pk) = sign_spec(&SEED, &spec);
        let session = AdmitSession::new(Duration::from_millis(200), 1).unwrap();
        let decision = session.admit(AdmitInput::new(project, spec, sig.to_vec(), pk.to_vec()));
        assert_eq!(decision.outcome, Outcome::Refuse);
        assert_eq!(decision.reasons, vec!["toolchain_mismatch".to_string()]);
        assert_eq!(decision.second_kernel, Some(SecondKernelStatus::NotReached));
    }

    #[test]
    fn spec_toolchain_other_than_the_pin_is_refused_before_lean() {
        assert_eq!(pinned_toolchain(), TOOLCHAIN);
        for toolchain in [
            "leanprover/lean4:v4.35.0",
            "leanprover/lean4:v4.37.0",
            "leanprover/lean4:nightly-2026-01-01",
        ] {
            for v3 in [false, true] {
                let project = scratch_project("unpinned", "Clean.lean", "-- unused\n");
                // The project agrees with the spec, so the mismatch check passes
                // and only the pin check is left.
                fs::write(project.join("lean-toolchain"), format!("{toolchain}\n")).unwrap();
                let entries = [entry("Clean", "Clean.target", "stmt")];
                let spec = if v3 {
                    render_spec_v3(toolchain, false, &entries)
                } else {
                    render_spec(toolchain, &entries)
                };
                let (sig, pk) = sign_spec(&SEED, &spec);
                let session = AdmitSession::new(Duration::from_millis(200), 1).unwrap();
                let decision =
                    session.admit(AdmitInput::new(project, spec, sig.to_vec(), pk.to_vec()));
                assert_eq!(decision.outcome, Outcome::Refuse, "{toolchain} v3={v3}");
                assert_eq!(decision.reasons, vec!["toolchain_unpinned".to_string()]);
                assert_eq!(decision.second_kernel, Some(SecondKernelStatus::NotReached));
                assert_eq!(decision.olean_replay, Some(OleanReplayStatus::NotReached));
                assert_eq!(decision.olean_replay_pin, OLEAN_REPLAY_PIN);
                assert!(decision.build_network.is_none());
                assert!(!decision.admitted());
            }
        }
    }

    #[test]
    fn spec_v3_roundtrip_and_strict_parse() {
        let entries = vec![entry("Clean", "Clean.target", "stmt")];
        for flag in [true, false] {
            let bytes = render_spec_v3(TOOLCHAIN, flag, &entries);
            let parsed = parse_spec(&bytes).unwrap();
            assert_eq!(parsed.toolchain, TOOLCHAIN);
            assert_eq!(parsed.require_second_kernel, flag);
            assert_eq!(parsed.entries, entries);
        }
        // A version 2 spec never requires the second kernel.
        let v2 = render_spec(TOOLCHAIN, &entries);
        assert!(!parse_spec(&v2).unwrap().require_second_kernel);
        assert!(v2.starts_with(b"proof-carrying-spec 2\n"));

        let v2_text = String::from_utf8(v2).unwrap();
        let entry_lines = v2_text.lines().skip(2).collect::<Vec<_>>().join("\n") + "\n";
        let head3 = format!("proof-carrying-spec 3\ntoolchain {TOOLCHAIN}\n");
        let good = format!("{head3}require_second_kernel true\n{entry_lines}");
        assert!(parse_spec(good.as_bytes()).is_ok());

        // The third line is exactly one of two strings.
        for bad in [
            "require_second_kernel True\n",
            "require_second_kernel TRUE\n",
            "require_second_kernel 1\n",
            "require_second_kernel yes\n",
            "require_second_kernel\n",
            "require_second_kernel  true\n",
            "require_second_kernel true \n",
            "require_second_kernel true extra\n",
            "Require_second_kernel true\n",
            "require_second_kernel=true\n",
            "require_second_kernel: true\n",
            "require_second_nanoda true\n",
            "\n",
        ] {
            let text = format!("{head3}{bad}{entry_lines}");
            assert!(parse_spec(text.as_bytes()).is_err(), "{bad:?}");
        }
        // Missing (an entry line where the flag line belongs).
        assert!(parse_spec(format!("{head3}{entry_lines}").as_bytes()).is_err());
        // Repeated, or placed after the entries.
        let twice = format!("{head3}require_second_kernel true\nrequire_second_kernel true\n{entry_lines}");
        assert!(parse_spec(twice.as_bytes()).is_err());
        let late = format!("{head3}{entry_lines}require_second_kernel true\n");
        assert!(parse_spec(late.as_bytes()).is_err());
        // A flag line in a version 2 spec is an unknown field.
        let in_v2 = format!(
            "proof-carrying-spec 2\ntoolchain {TOOLCHAIN}\nrequire_second_kernel true\n{entry_lines}"
        );
        assert!(parse_spec(in_v2.as_bytes()).is_err());
        // A version 3 spec with no theorems is still not an admission.
        assert!(parse_spec(format!("{head3}require_second_kernel true\n").as_bytes()).is_err());
        // Unknown versions and near misses.
        for magic in [
            "proof-carrying-spec 0",
            "proof-carrying-spec 4",
            "proof-carrying-spec 03",
            "proof-carrying-spec 3 ",
            "proof-carrying-spec  3",
            "Proof-Carrying-Spec 3",
            "proof-carrying-spec",
        ] {
            let text = format!("{magic}\ntoolchain {TOOLCHAIN}\nrequire_second_kernel true\n{entry_lines}");
            let err = parse_spec(text.as_bytes()).unwrap_err();
            assert!(err.contains("magic mismatch"), "{magic:?}: {err}");
        }
        // Extra fields on an entry line are refused in version 3 as in version 2.
        let extra = format!("{head3}require_second_kernel false\n{}", entry_lines.replace('\n', " x\n"));
        assert!(parse_spec(extra.as_bytes()).is_err());
    }

    #[test]
    fn spec_v3_flag_flip_or_downgrade_breaks_the_signature() {
        let project = scratch_project("v3-flip", "Clean.lean", "-- unused\n");
        let entries = vec![entry("Clean", "Clean.target", "stmt")];
        let spec = render_spec_v3(TOOLCHAIN, true, &entries);
        let (sig, pk) = sign_spec(&SEED, &spec);
        let text = String::from_utf8(spec.clone()).unwrap();
        let flipped = text
            .replace("require_second_kernel true", "require_second_kernel false")
            .into_bytes();
        let downgraded = text
            .replacen("proof-carrying-spec 3", "proof-carrying-spec 2", 1)
            .replace("require_second_kernel true\n", "")
            .into_bytes();
        for edited in [flipped, downgraded] {
            assert_ne!(edited, spec);
            // Each edit is itself a well-formed spec; only the signature stops it.
            assert!(parse_spec(&edited).is_ok());
            let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
            let decision = session.admit(AdmitInput::new(
                project.clone(),
                edited,
                sig.to_vec(),
                pk.to_vec(),
            ));
            assert_eq!(decision.outcome, Outcome::Refuse);
            assert_eq!(decision.reasons, vec!["bad_signature".to_string()]);
            assert_ne!(decision.second_kernel, Some(SecondKernelStatus::Passed));
        }
    }

    #[test]
    fn second_kernel_export_cap_is_16_mib() {
        assert_eq!(MAX_LEAN_OUT, 16 * 1024 * 1024);
        // A stream longer than the cap is cut at the cap, and a cut-off export
        // is unusable: nanoda would accept a truncated one.
        let mut long = std::io::Cursor::new(vec![b'a'; MAX_LEAN_OUT + 4096]);
        let captured = read_capped(&mut long);
        assert_eq!(captured.len(), MAX_LEAN_OUT);
        assert!(export_unusable(&captured));
        // Exactly the cap is unusable; one byte under is not.
        assert!(export_unusable(&"a".repeat(MAX_LEAN_OUT)));
        assert!(!export_unusable(&"a".repeat(MAX_LEAN_OUT - 1)));
        // Empty and blank exports are unusable too.
        assert!(export_unusable(""));
        assert!(export_unusable(" \n\t\n"));
        assert!(!export_unusable("{\"meta\":{}}\n"));
    }

    #[test]
    fn override_record_must_carry_the_nonce() {
        let n = "00ff";
        assert_eq!(
            super::parse_override_output("PCG_OVR 00ff\nA.pub\nPCG_OVR_END 00ff\n", n),
            Ok(vec!["A.pub".to_string()])
        );
        assert_eq!(
            super::parse_override_output("PCG_OVR 00ff\nPCG_OVR_END 00ff\n", n),
            Ok(Vec::new())
        );
        // A forged record without the nonce, then the real one.
        assert_eq!(
            super::parse_override_output(
                "PCG_OVR\nPCG_OVR_END\nPCG_OVR 00ff\nA.pub\nPCG_OVR_END 00ff\n",
                n
            ),
            Err(NoVerdictReason::Malformed)
        );
        // A forged empty record and an early exit.
        assert_eq!(
            super::parse_override_output("PCG_OVR\nPCG_OVR_END\n", n),
            Err(NoVerdictReason::Malformed)
        );
        assert_eq!(
            super::parse_override_output("PCG_OVR 1234\nPCG_OVR_END 1234\n", n),
            Err(NoVerdictReason::Malformed)
        );
        assert_eq!(
            super::parse_override_output("PCG_OVR 00ff\nA.pub\n", n),
            Err(NoVerdictReason::Malformed)
        );
        assert_eq!(
            super::parse_override_output("PCG_OVR 00ff\nPCG_OVR_END 00ff\nextra\n", n),
            Err(NoVerdictReason::Malformed)
        );
        assert_eq!(
            super::parse_override_output("PCG_OVR 00ff\nPCG_OVR_END\nPCG_OVR_END 00ff\n", n),
            Err(NoVerdictReason::Malformed)
        );
        assert_eq!(super::parse_override_output("", n), Err(NoVerdictReason::Malformed));
        assert_ne!(super::checker_nonce().unwrap(), super::checker_nonce().unwrap());
        assert_eq!(super::checker_nonce().unwrap().len(), 32);
    }

    fn fake_lean_ok() -> String {
        r#"#!/bin/sh
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then
    out="$a"
  fi
  prev="$a"
done
if [ -n "$out" ]; then
  mkdir -p "$(dirname "$out")"
  : > "$out"
  exit 0
fi
if [ "$PCG_TASK" = "overrides" ]; then
  printf '%s\n' "PCG_OVR $PCG_NONCE" "PCG_OVR_END $PCG_NONCE"
  exit 0
fi
printf '%s\n' "PCG1 $PCG_NONCE" '{"theorem":"Clean.target","missing":false,"axioms":[],"statement":"stmt-v1","definitions":"","compiled_overrides":[],"kind":"thm","safety":"safe"}' "PCG_END $PCG_NONCE"
"#
        .to_string()
    }

    #[test]
    fn lean_timeout_is_no_verdict() {
        let project = scratch_project(
            "timeout",
            "Clean.lean",
            "namespace Clean\ntheorem target : True := trivial\nend Clean\n",
        );
        let bin_dir = project.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let lean = bin_dir.join("lean");
        write_exe(&lean, "#!/bin/sh\nsleep 30\n");
        let session = AdmitSession::new(Duration::from_millis(400), 1).unwrap();
        let started = Instant::now();
        let decision = session.admit(signed_input(&project, "stmt-v1", lean));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout hung: {:?}",
            started.elapsed()
        );
        assert_eq!(
            decision.outcome,
            Outcome::NoVerdict(NoVerdictReason::Timeout)
        );
        assert_eq!(decision.reasons, vec!["no_verdict:timeout".to_string()]);
        assert_ne!(decision.second_kernel.map(|s| s.as_str()), Some("passed"));
        // The outer bound and the compiler bound share one timeout, so the
        // worker may be dropped before it records `not_reached`. Either value
        // is a hold. Neither is `passed`.
        assert_ne!(decision.olean_replay.map(|s| s.as_str()), Some("passed"));
        assert_ne!(decision.olean_replay.map(|s| s.as_str()), Some("failed"));
        assert!(!decision.admitted());
    }

    #[test]
    fn lean_crash_is_no_verdict() {
        let project = scratch_project("crash", "Clean.lean", "-- x\n");
        let lean = project.join("lean-bin");
        write_exe(&lean, "#!/bin/sh\necho boom >&2\nexit 1\n");
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(signed_input(&project, "stmt-v1", lean));
        assert_eq!(decision.outcome, Outcome::NoVerdict(NoVerdictReason::Error));
        assert_eq!(decision.reasons, vec!["no_verdict:error".to_string()]);
        assert_eq!(
            decision.olean_replay.map(|s| s.as_str()),
            Some("not_reached")
        );
        assert!(!decision.admitted());
    }

    #[test]
    fn lean_malformed_output_is_no_verdict() {
        let project = scratch_project("malformed", "Clean.lean", "-- x\n");
        let lean = project.join("lean-bin");
        write_exe(
            &lean,
            r#"#!/bin/sh
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
if [ -n "$out" ]; then
  mkdir -p "$(dirname "$out")"
  : > "$out"
  exit 0
fi
echo 'not a record'
"#,
        );
        write_passing_replay(&lean);
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(signed_input(&project, "stmt-v1", lean));
        assert_eq!(
            decision.outcome,
            Outcome::NoVerdict(NoVerdictReason::Malformed)
        );
        assert_eq!(decision.reasons, vec!["no_verdict:malformed".to_string()]);
        assert_ne!(decision.second_kernel.map(|s| s.as_str()), Some("passed"));
        assert_eq!(decision.olean_replay.map(|s| s.as_str()), Some("passed"));
        assert_ne!(decision.olean_replay.map(|s| s.as_str()), Some("failed"));
    }

    #[test]
    fn saturated_judge_is_no_verdict() {
        let project = scratch_project("saturated", "Clean.lean", "-- x\n");
        let lean = project.join("lean-bin");
        write_exe(&lean, "#!/bin/sh\nsleep 30\n");
        let live = Arc::new(AtomicUsize::new(1));
        let session =
            AdmitSession::with_shared_counter(Duration::from_secs(2), 1, Arc::clone(&live))
                .unwrap();
        let started = Instant::now();
        let decision = session.admit(signed_input(&project, "stmt-v1", lean));
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(
            decision.outcome,
            Outcome::NoVerdict(NoVerdictReason::Saturated)
        );
        assert_eq!(decision.reasons, vec!["no_verdict:saturated".to_string()]);
        assert_eq!(live.load(Ordering::Acquire), 1);
        assert!(!decision.admitted());
    }

    fn second_kernel_script(body: &str) -> (PathBuf, PathBuf) {
        static N: AtomicUsize = AtomicUsize::new(0);
        let project = scratch_project(
            &format!("sk-{}", N.fetch_add(1, Ordering::Relaxed)),
            "Clean.lean",
            "namespace Clean\ntheorem target : True := trivial\nend Clean\n",
        );
        let lean = project.join("lean-bin");
        write_exe(&lean, &fake_lean_ok());
        write_passing_replay(&lean);
        let gate = project.join("gate.sh");
        write_exe(&gate, body);
        (project, lean)
    }

    fn write_passing_replay(lean_bin: &Path) {
        write_exe(
            &lean_bin.with_file_name("leanchecker"),
            "#!/bin/sh\nexit 0\n",
        );
    }

    #[test]
    fn second_kernel_failed_rejects() {
        let (project, lean) = second_kernel_script(
            "#!/bin/sh\nprintf '%s\\n' '{\"status\":\"failed\",\"extra\":1}'\n",
        );
        let mut input = signed_input(&project, "stmt-v1", lean);
        input.second_kernel = Some(project.join("gate.sh"));
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(input);
        assert_eq!(decision.outcome, Outcome::Refuse);
        assert_eq!(decision.reasons, vec!["second_kernel:failed".to_string()]);
        assert_eq!(decision.second_kernel.map(|s| s.as_str()), Some("failed"));
        assert_eq!(decision.olean_replay.map(|s| s.as_str()), Some("passed"));
        assert_ne!(
            decision.olean_replay.map(|s| s.as_str()),
            decision.second_kernel.map(|s| s.as_str())
        );
        assert!(!decision.admitted());
    }

    #[test]
    fn second_kernel_passed_is_logged_passed() {
        let (project, lean) = second_kernel_script(
            "#!/bin/sh\nprintf '%s\\n' '{\"status\":\"passed\",\"checker\":\"fixture\",\"note\":\"not dedukti\"}'\n",
        );
        let mut input = signed_input(&project, "stmt-v1", lean);
        input.second_kernel = Some(project.join("gate.sh"));
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(input);
        assert!(decision.admitted());
        assert_eq!(decision.second_kernel.map(|s| s.as_str()), Some("passed"));
        assert_eq!(decision.olean_replay.map(|s| s.as_str()), Some("passed"));
        assert_eq!(decision.reasons, vec!["admitted".to_string()]);
        assert_eq!(decision.olean_replay_source, "override");
    }

    #[test]
    fn second_kernel_not_reached_does_not_reject() {
        let (project, lean) = second_kernel_script(
            "#!/bin/sh\nprintf '%s\\n' '{\"status\":\"not_reached\",\"reason\":\"unsupported toolchain\"}'\n",
        );
        let mut input = signed_input(&project, "stmt-v1", lean);
        input.second_kernel = Some(project.join("gate.sh"));
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(input);
        assert!(decision.admitted(), "{decision:?}");
        assert_eq!(
            decision.second_kernel.map(|s| s.as_str()),
            Some("not_reached")
        );
        let bare = signed_input(&project, "stmt-v1", project.join("lean-bin"));
        let again = AdmitSession::new(Duration::from_secs(2), 1)
            .unwrap()
            .admit(bare);
        assert!(again.admitted());
        assert_eq!(again.second_kernel.map(|s| s.as_str()), Some("not_reached"));
    }

    #[test]
    fn second_kernel_unparsable_is_no_verdict_not_passed() {
        let (project, lean) = second_kernel_script("#!/bin/sh\nprintf '%s\\n' '{\"foo\":1}'\n");
        let mut input = signed_input(&project, "stmt-v1", lean);
        input.second_kernel = Some(project.join("gate.sh"));
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(input);
        assert_eq!(
            decision.outcome,
            Outcome::NoVerdict(NoVerdictReason::Malformed)
        );
        assert_eq!(decision.reasons, vec!["no_verdict:malformed".to_string()]);
        assert_ne!(decision.second_kernel.map(|s| s.as_str()), Some("passed"));
        assert_ne!(
            decision.second_kernel.map(|s| s.as_str()),
            Some("not_reached")
        );
        assert!(!decision.admitted());
    }

    struct AlwaysNotReached;

    impl SecondKernelParser for AlwaysNotReached {
        fn parse(&self, _stdout: &str, _stderr: &str) -> Result<SecondKernelStatus, ()> {
            Ok(SecondKernelStatus::NotReached)
        }
    }

    #[test]
    fn custom_parser_overrides_the_script() {
        let (project, lean) =
            second_kernel_script("#!/bin/sh\nprintf '%s\\n' '{\"status\":\"passed\"}'\n");
        let mut input = signed_input(&project, "stmt-v1", lean);
        input.second_kernel = Some(project.join("gate.sh"));
        input.parser = Arc::new(AlwaysNotReached);
        let decision = AdmitSession::new(Duration::from_secs(2), 1)
            .unwrap()
            .admit(input);
        assert!(decision.admitted());
        assert_eq!(
            decision.second_kernel.map(|s| s.as_str()),
            Some("not_reached")
        );
    }

    #[test]
    fn comment_token_is_advisory_and_not_an_axiom() {
        let hits = advisory_tokens("-- sorry is not a proof, and admit is a word");
        assert!(hits.contains(&"sorry"));
        assert!(hits.contains(&"admit"));
        assert!(!advisory_tokens("sorryAx native_decider").contains(&"sorry"));
        assert!(advisory_tokens("by native_decide").contains(&"native_decide"));
    }

    fn replay_project(name: &str, replay_body: &str) -> (PathBuf, PathBuf) {
        let project = scratch_project(
            name,
            "Clean.lean",
            "namespace Clean\ntheorem target : True := trivial\nend Clean\n",
        );
        let lean = project.join("lean-bin");
        write_exe(&lean, &fake_lean_ok());
        write_exe(&lean.with_file_name("leanchecker"), replay_body);
        (project, lean)
    }

    #[test]
    fn replay_crash_is_no_verdict_not_passed() {
        let (project, lean) = replay_project("replay-crash", "#!/bin/sh\necho boom >&2\nexit 2\n");
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(signed_input(&project, "stmt-v1", lean));
        assert_eq!(
            decision.outcome,
            Outcome::NoVerdict(NoVerdictReason::Malformed)
        );
        assert!(decision.olean_replay.is_none(), "{decision:?}");
        assert_ne!(decision.olean_replay.map(|s| s.as_str()), Some("passed"));
        assert_ne!(
            decision.olean_replay.map(|s| s.as_str()),
            Some("not_reached")
        );
        assert!(!decision.admitted());
    }

    #[test]
    fn replay_timeout_is_no_verdict_not_passed() {
        let (project, lean) = replay_project("replay-timeout", "#!/bin/sh\nsleep 30\n");
        let session = AdmitSession::new(Duration::from_millis(500), 1).unwrap();
        let started = Instant::now();
        let decision = session.admit(signed_input(&project, "stmt-v1", lean));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(
            decision.outcome,
            Outcome::NoVerdict(NoVerdictReason::Timeout)
        );
        assert!(decision.olean_replay.is_none(), "{decision:?}");
        assert_ne!(decision.olean_replay.map(|s| s.as_str()), Some("passed"));
        assert!(!decision.admitted());
    }

    /// Was `olean_changed_after_replay_is_refused`: a replay program that
    /// `chmod u+w`s the .olean and appends to it used to succeed, and the
    /// rehash caught it as `olean_replay:changed`. Replay now runs on a
    /// read-only mount, so the write fails and the bytes stay as hashed. The
    /// before/after rehash is still in place, so an admission here also shows
    /// the write did not land (a landed write would be refused as changed).
    #[test]
    fn replay_program_cannot_rewrite_the_olean() {
        let (project, lean) = replay_project(
            "replay-changed",
            "#!/bin/sh\nchmod u+w Clean.olean\nprintf x >> Clean.olean\nexit 0\n",
        );
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let decision = session.admit(signed_input(&project, "stmt-v1", lean));
        assert_eq!(decision.outcome, Outcome::Allow, "{decision:?}");
        assert_eq!(decision.reasons, vec!["admitted".to_string()]);
        assert_eq!(decision.olean_replay.map(|s| s.as_str()), Some("passed"));
        assert!(decision.admitted());
    }

    fn verdict_part<'a>(body: &'a Value, key: &str) -> (Option<&'a str>, &'a str) {
        let part = body
            .get(key)
            .unwrap_or_else(|| panic!("{key} missing: {}", body.to_compact()));
        assert!(
            part.as_object().is_some(),
            "{key} must be an object with status and detail, got {}",
            part.to_compact()
        );
        let status = part.get("status").expect("status");
        let status = if matches!(status, Value::Null) {
            None
        } else {
            Some(status.as_str().expect("status word"))
        };
        let detail = part
            .get("detail")
            .and_then(|d| d.as_str())
            .expect("detail text");
        assert!(!detail.is_empty(), "{key} detail is empty");
        (status, detail)
    }

    /// Replay passes, and the second kernel is not_reached, fails, or gives
    /// no verdict. `olean_replay` stays `passed` in every case and
    /// `second_kernel` carries its own status; the decision follows the
    /// second kernel alone.
    #[test]
    fn verdict_split_replay_passed_second_kernel_independent() {
        // (a) no second kernel configured: not_reached, still admitted,
        // because a second kernel is optional unless required.
        let (project, lean) = second_kernel_script("#!/bin/sh\nexit 0\n");
        let session = AdmitSession::new(Duration::from_secs(2), 1).unwrap();
        let none = session.admit(signed_input(&project, "stmt-v1", lean));
        assert_eq!(none.outcome, Outcome::Allow, "{none:?}");
        let body = none.to_value();
        assert_eq!(verdict_part(&body, "olean_replay").0, Some("passed"));
        assert_eq!(verdict_part(&body, "second_kernel").0, Some("not_reached"));

        // (b) no second kernel configured and one is required: held.
        let (project, lean) = second_kernel_script("#!/bin/sh\nexit 0\n");
        let mut input = signed_input(&project, "stmt-v1", lean);
        input.require_second_kernel = true;
        let required = session.admit(input);
        assert_eq!(
            required.outcome,
            Outcome::NoVerdict(NoVerdictReason::Error),
            "{required:?}"
        );
        assert!(required
            .reasons
            .contains(&"second_kernel:required_not_reached".to_string()));
        let body = required.to_value();
        assert_eq!(verdict_part(&body, "olean_replay").0, Some("passed"));
        assert_eq!(verdict_part(&body, "second_kernel").0, Some("not_reached"));

        // (c) the second kernel rejects: refused, replay still passed.
        let (project, lean) = second_kernel_script(
            "#!/bin/sh\nprintf '%s\\n' '{\"status\":\"failed\"}'\n",
        );
        let mut input = signed_input(&project, "stmt-v1", lean);
        input.second_kernel = Some(project.join("gate.sh"));
        let failed = session.admit(input);
        assert_eq!(failed.outcome, Outcome::Refuse, "{failed:?}");
        assert_eq!(failed.reasons, vec!["second_kernel:failed".to_string()]);
        let body = failed.to_value();
        let (replay_status, replay_detail) = verdict_part(&body, "olean_replay");
        let (second_status, second_detail) = verdict_part(&body, "second_kernel");
        assert_eq!(replay_status, Some("passed"));
        assert_eq!(second_status, Some("failed"));
        assert_ne!(replay_detail, second_detail);

        // (d) the second kernel prints nothing readable: held, replay passed.
        let (project, lean) =
            second_kernel_script("#!/bin/sh\nprintf '%s\\n' '{\"foo\":1}'\n");
        let mut input = signed_input(&project, "stmt-v1", lean);
        input.second_kernel = Some(project.join("gate.sh"));
        let unreadable = session.admit(input);
        assert!(
            matches!(unreadable.outcome, Outcome::NoVerdict(_)),
            "{unreadable:?}"
        );
        let body = unreadable.to_value();
        assert_eq!(verdict_part(&body, "olean_replay").0, Some("passed"));
        assert_eq!(verdict_part(&body, "second_kernel").0, None);

        // The old flat string shape is gone from both fields.
        for key in ["olean_replay", "second_kernel"] {
            assert!(body.get(key).and_then(|v| v.as_str()).is_none());
        }
    }
}
