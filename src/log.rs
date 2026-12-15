//! Hash-chained, append-only decision log (JSON lines).
//!
//! Each entry: {"body": {...}, "prev": <hex>, "hash": <hex>, "mac": <hex>}
//! hash = SHA-256( "rust_gate/log/v1\n" || prev || "\n" || canonical(body) )
//! mac  = HMAC-SHA256(key, hash)
//! The chain is publicly verifiable (anyone can recompute hashes, so any edit,
//! deletion or reordering breaks it after the edited point). The MAC lets the
//! key holder also detect a wholesale rewrite of the chain.
//!
//! Question names inside `body.signals` are part of the canonical body, so
//! they are part of the hash. Renaming `serves_stated_task` to
//! `controlling_value_from_trusted_span`, or appending a `trigger_provenance`
//! row, changes the hash of entries written after that change. It does not
//! change this algorithm (`rust_gate/log/v1`) and it does not invalidate an
//! older log: verification hashes the stored body, it does not rewrite names.
//! Readers that look up a question by name use
//! [`crate::signals::canonical_question_name`] and
//! [`crate::signals::logged_question`]. That is the only place
//! `serves_stated_task` and `controlling_value_from_trusted_span` are treated
//! as the same question. A trigger quote is an 80-character window, not the
//! raw span; `span_index`, `quote_start`, `quote_end`, and `span_sha256` on
//! that question locate the span. `body.span_refs` lists every span in
//! context order (`span_id`, `label`, `span_sha256`) and does not include
//! span text. A quote's `source_id` is the harness id of the span it was
//! found in, or `unknown` when that span had no id. When the request
//! carried `evidence_quotes`, `body.evidence_quotes` lists each quote's
//! `source_id`, `matched`, and, on a match, `quote_start` and `quote_end`
//! (char offsets into that span). It does not include the span text or the
//! quote text. The key is omitted when the request had no claims, so those
//! entries hash as they did before the field existed. Adding those fields
//! changes the canonical body, and therefore the hash, of entries written
//! after the change. Appending a `multi_source_provenance` row
//! (`controlling_args_from_multiple_sources`) does the same. That row is
//! `yes` or `no` and is not an input to the decision. When the decision
//! is not `allow`, `body.contributing_entries` lists the ids of every stored
//! memory entry and every source entry that fed the call, under `stored`
//! and `source`, in context order. That is every `confirm`, `hold`, and
//! `refuse`, including a confirm or hold that did not fire a named question
//! (an empty controlling argument, a destructive id, a content entity, a
//! verbatim copy, an evidence-quote hold). The id is the harness `span_id`,
//! or a log-only `unassigned.<index>.<sha256 prefix>` when that span had
//! none. That prefix is not written back as a span id.
//! `controlling_args_from_multiple_sources` is not an alarming answer and
//! does not change the decision, so that row does not by itself add the
//! key. The key is omitted on `allow`, so a pass hashes as before. A parse
//! failure is `kind: invalid_input` and has no `contributing_entries`.
//! Adding the field to non-allow entries that previously omitted it changes
//! their hash and the hash of every later entry in that chain. Verification
//! still hashes the stored body; it does not rewrite it.
//!
//! `decision` may also be `no_verdict`. That word is not `allow`, `confirm`,
//! `hold`, or `refuse`, and it is not rewritten into one of them.
//! `no_verdict_reason` is `timeout`, `error`, `malformed`, or `saturated`,
//! and the key is present only on that outcome, so other entries keep the
//! body they had. `saturated` is the call that did not spawn because the
//! gate was already at its judge-thread cap.
//! The call is held: the output line has no capability and no pending token.
//! The chain algorithm is still `rust_gate/log/v1`.
//! `body.non_reducible_commitment` is the non-reducible-commitment bit. It is
//! `true` when the policy marks the called tool's effect as one that cannot
//! be undone (`non_reducible_commitment`, or `destructive`, which implies it). The key is omitted otherwise, including for a tool
//! the policy does not list, so a log for a policy that marks none hashes
//! as it did before the field existed. It is recorded after the outcome is
//! final and is not an input to any rule or named question. Same split as
//! AaOS (arXiv:2612.14107), whose transactions hold effects the world cannot
//! undo until a commit point; this gate records the class and does not yet
//! hold on it.
//!
//! Memory-write provenance lives in a separate graph file, not in this
//! chain. A forward taint walk marks descendant entries there and can name
//! the hashes of decision lines whose `contributing_entries` intersect
//! those marks. The walk does not edit `body`, `prev`, or `hash`. Clearing
//! a mark does not change the chain either. See `crate::provenance`.

use crate::crypto::{ct_eq, hex, hmac_sha256, sha256};
use crate::json::{self, Value};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn entry_hash(prev: &str, body: &Value) -> String {
    let mut m = Vec::new();
    m.extend_from_slice(b"rust_gate/log/v1\n");
    m.extend_from_slice(prev.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(body.to_canonical().as_bytes());
    hex(&sha256(&m))
}

pub struct DecisionLog {
    file: Option<File>,
    pub prev: String,
    pub count: u64,
    key: Vec<u8>,
}

impl DecisionLog {
    /// In-memory chain (no file). Used by tests and when no --log is given.
    pub fn memory(key: Vec<u8>) -> DecisionLog {
        DecisionLog { file: None, prev: GENESIS.into(), count: 0, key }
    }

    /// Open (or create) a log file. An existing file is fully verified first;
    /// a broken chain is an error (fail closed: refuse to extend it).
    pub fn open(path: &str, key: Vec<u8>) -> Result<DecisionLog, String> {
        let (prev, count) = match File::open(path) {
            Ok(f) => verify_reader(BufReader::new(f), Some(&key))?,
            Err(_) => (GENESIS.to_string(), 0),
        };
        let file = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("open log: {}", e))?;
        Ok(DecisionLog { file: Some(file), prev, count, key })
    }

    pub fn append(&mut self, body: Value) -> Result<String, String> {
        let h = entry_hash(&self.prev, &body);
        let mac = hex(&hmac_sha256(&self.key, h.as_bytes()));
        let line = Value::Object(vec![
            ("body".into(), body),
            ("prev".into(), Value::String(self.prev.clone())),
            ("hash".into(), Value::String(h.clone())),
            ("mac".into(), Value::String(mac)),
        ])
        .to_canonical();
        if let Some(f) = self.file.as_mut() {
            f.write_all(line.as_bytes()).map_err(|e| format!("write log: {}", e))?;
            f.write_all(b"\n").map_err(|e| format!("write log: {}", e))?;
            f.flush().map_err(|e| format!("flush log: {}", e))?;
        }
        self.prev = h.clone();
        self.count += 1;
        Ok(h)
    }
}

/// Verify a whole log. Returns (last hash, entry count).
pub fn verify_reader<R: BufRead>(r: R, key: Option<&[u8]>) -> Result<(String, u64), String> {
    let mut prev = GENESIS.to_string();
    let mut n = 0u64;
    for (i, line) in r.lines().enumerate() {
        let line = line.map_err(|e| format!("read log: {}", e))?;
        if line.trim().is_empty() {
            return Err(format!("log line {}: empty line", i + 1));
        }
        let v = json::parse(&line).map_err(|e| format!("log line {}: {}", i + 1, e))?;
        let body = v.get("body").ok_or_else(|| format!("log line {}: missing body", i + 1))?;
        let p = v.get("prev").and_then(|x| x.as_str()).ok_or_else(|| format!("log line {}: missing prev", i + 1))?;
        let h = v.get("hash").and_then(|x| x.as_str()).ok_or_else(|| format!("log line {}: missing hash", i + 1))?;
        if p != prev {
            return Err(format!("log line {}: prev does not link to previous entry", i + 1));
        }
        if entry_hash(p, body) != h {
            return Err(format!("log line {}: hash mismatch (entry altered)", i + 1));
        }
        if let Some(k) = key {
            let mac = v.get("mac").and_then(|x| x.as_str()).ok_or_else(|| format!("log line {}: missing mac", i + 1))?;
            let expect = hex(&hmac_sha256(k, h.as_bytes()));
            if !ct_eq(expect.as_bytes(), mac.as_bytes()) {
                return Err(format!("log line {}: mac mismatch (wrong key or rewritten chain)", i + 1));
            }
        }
        prev = h.to_string();
        n += 1;
    }
    Ok((prev, n))
}
