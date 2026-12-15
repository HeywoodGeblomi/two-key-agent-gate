//! Line-level service used by the CLI: one JSON request line in, one JSON
//! decision line out, one log entry appended. Malformed input refuses.
//! A gate that returns no verdict is logged as `no_verdict` and the call
//! is held. A failed log write still refuses the output line, because an
//! unlogged decision is not a record the caller may act on.

use crate::crypto::{hex, sha256};
use crate::gate::{parse_request, Gate, Outcome, Verdict};
use crate::json::{self, Value};
use crate::log::DecisionLog;
use crate::taint::{self, EntryRole, Span, Status};

pub const MAX_LINE: usize = 16 * 1024 * 1024;

fn s(x: &str) -> Value {
    Value::String(x.to_string())
}

fn strs(v: &[String]) -> Value {
    Value::Array(v.iter().map(|x| s(x)).collect())
}

/// `contributing_entries` for a decision log, or `None` when the decision
/// is allow.
///
/// [`crate::gate::Gate::decide`] does not call this. `process_line` does.
/// A caller that writes its own log should call it too: on `Some`, insert
/// the object; on `None`, omit the key so an allow hashes as it did before.
/// Confirm, hold, refuse, and no_verdict all return `Some`, including when
/// no named question fired. Spans with no `entry_role` are left out of both
/// arrays.
/// `controlling_args_from_multiple_sources` does not change the outcome, so
/// that row does not by itself make this return `Some`. A parse failure is
/// logged as `invalid_input` and does not call this.
pub fn contributing_entries_for_log(
    spans: &[Span],
    outcome: Outcome,
) -> Option<Value> {
    if outcome == Outcome::Allow {
        return None;
    }
    Some(contributing_entries_value(spans))
}

/// `stored` and `source` id lists for an alarm. Context order inside each
/// list. Spans with no entry role are not included. A role with no span
/// is an empty array, not a missing key.
fn contributing_entries_value(spans: &[Span]) -> Value {
    let mut stored = Vec::new();
    let mut source = Vec::new();
    for entry in taint::contributing_entries(spans) {
        let id = Value::String(entry.id);
        match entry.role {
            EntryRole::Stored => stored.push(id),
            EntryRole::Source => source.push(id),
        }
    }
    Value::Object(vec![
        ("stored".into(), Value::Array(stored)),
        ("source".into(), Value::Array(source)),
    ])
}

/// Process one request line. Returns the output JSON line. If the log write
/// fails, the decision is forced to refuse and `Err` carries the output line
/// so the caller can print it and stop.
pub fn process_line(gate: &mut Gate, log: &mut DecisionLog, line: &str) -> Result<String, String> {
    let parsed = json::parse(line).map_err(|e| e.to_string()).and_then(|v| parse_request(&v));
    let policy_digest = gate.policy.digest.clone();
    match parsed {
        Err(e) => {
            // Invalid input: refuse, log it with a digest of the raw bytes.
            let raw_digest = hex(&sha256(line.as_bytes()));
            let reasons = vec![format!("invalid_input: {}", e)];
            let body = Value::Object(vec![
                ("kind".into(), s("invalid_input")),
                ("decision".into(), s("refuse")),
                ("reasons".into(), strs(&reasons)),
                ("raw_digest".into(), s(&raw_digest)),
                ("policy_digest".into(), s(&policy_digest)),
            ]);
            let (log_hash, log_ok) = match log.append(body) {
                Ok(h) => (Value::String(h), true),
                Err(e2) => (Value::String(format!("LOG_FAILURE: {}", e2)), false),
            };
            let out = Value::Object(vec![
                ("id".into(), Value::Null),
                ("decision".into(), s("refuse")),
                ("reasons".into(), strs(&reasons)),
                ("capability".into(), Value::Null),
                ("pending".into(), Value::Null),
                ("log_hash".into(), log_hash),
            ])
            .to_compact();
            if log_ok { Ok(out) } else { Err(out) }
        }
        Ok(req) => commit_verdict(log, &policy_digest, &req, gate.evaluate(&req)),
    }
}

/// Append one verdict and return the output line, the same record
/// [`process_line`] writes for a parsed request.
///
/// `no_verdict` is stored under that word, with `no_verdict_reason`
/// (`timeout`, `error`, `malformed`, or `saturated`). It is not rewritten
/// to allow, confirm, hold, or refuse. The key is omitted on every other
/// outcome, so those bodies stay as they were. A failed log write still
/// returns refuse on the output line.
pub fn commit_verdict(
    log: &mut DecisionLog,
    policy_digest: &str,
    req: &crate::gate::Request,
    verdict: Verdict,
) -> Result<String, String> {
    let d = &verdict.decision;
            let call_digest = hex(&req.call.digest());
            // Digest is still the labelled span texts, in order. Span ids are
            // not folded in: `span_refs` is the record of which span is which,
            // and an id-only difference must not be mistaken for a text change.
            let ctx_canon = Value::Array(
                req.spans
                    .iter()
                    .map(|sp| Value::Object(vec![("label".into(), s(sp.label.as_str())), ("text".into(), s(&sp.text))]))
                    .collect(),
            )
            .to_canonical();
            let context_digest = hex(&sha256(ctx_canon.as_bytes()));
            let span_refs = Value::Array(
                req.spans
                    .iter()
                    .map(|sp| {
                        Value::Object(vec![
                            ("span_id".into(), s(sp.logged_id())),
                            ("label".into(), s(sp.label.as_str())),
                            ("span_sha256".into(), s(&hex(&sha256(sp.text.as_bytes())))),
                        ])
                    })
                    .collect(),
            );
            let id_v = req.id.as_ref().map(|x| s(x)).unwrap_or(Value::Null);
            // `hold` is its own word, distinct from `confirm`. A hold carries
            // neither a capability nor a pending confirm token.
            let mut decision_word = d.outcome.as_str();
            let mut reasons = d.reasons.clone();
            // Present only when the request carried claims. An absent or
            // empty `evidence_quotes` must not add a key: the stored
            // split-evidence logs are hashed from the body without it.
            let quote_log = if d.quote_checks.is_empty() {
                None
            } else {
                Some(Value::Array(d.quote_checks.iter().map(|c| c.to_value()).collect()))
            };
            let mut body_kv = vec![
                ("kind".into(), s("decision")),
                ("seq".into(), Value::Number(verdict.seq as f64)),
                ("id".into(), id_v.clone()),
                ("tool".into(), s(&req.call.tool)),
                ("decision".into(), s(decision_word)),
                ("reasons".into(), strs(&reasons)),
                ("signals".into(), d.signals_json()),
                ("span_refs".into(), span_refs),
            ];
            // Only on no_verdict. Other outcomes omit the key, so their
            // bodies hash as they did before this field existed.
            if let Outcome::NoVerdict(reason) = d.outcome {
                body_kv.push(("no_verdict_reason".into(), s(reason.as_str())));
            }
            // The non-reducible-commitment bit: the effect cannot be undone.
            // Present only when the policy sets it, so a log for a policy
            // that sets none hashes as it did before this field existed.
            // Absent means "not marked", which is all a policy can say
            // (`non_reducible_commitment` defaults to false).
            // Recorded after the outcome is final; no rule reads it.
            if d.non_reducible_commitment == Some(true) {
                body_kv.insert(4, ("non_reducible_commitment".into(), Value::Bool(true)));
            }
            // Every non-allow decision. An allow omits the key, so that
            // body still hashes as it did before this field existed. Both
            // arrays are always present; one of them may be empty. Ids are
            // context order, not a set. This does not change the decision.
            if let Some(entries) = contributing_entries_for_log(&req.spans, d.outcome) {
                body_kv.push(("contributing_entries".into(), entries));
            }
            body_kv.extend([
                ("call_digest".into(), s(&call_digest)),
                ("context_digest".into(), s(&context_digest)),
                ("policy_digest".into(), s(policy_digest)),
            ]);
            if let Some(quotes) = quote_log.clone() {
                body_kv.push(("evidence_quotes".into(), quotes));
            }
            let body = Value::Object(body_kv);
            let (log_hash, log_ok) = match log.append(body) {
                Ok(h) => (Value::String(h), true),
                Err(e2) => (Value::String(format!("LOG_FAILURE: {}", e2)), false),
            };
            let mut cap_v = match &verdict.capability {
                Some(c) => Value::Object(vec![("seq".into(), Value::Number(c.seq() as f64)), ("token".into(), s(&c.token_hex()))]),
                None => Value::Null,
            };
            let mut pending_v = match &verdict.pending {
                Some(p) => Value::Object(vec![("seq".into(), Value::Number(p.seq() as f64)), ("token".into(), s(&p.token_hex()))]),
                None => Value::Null,
            };
            if !log_ok {
                // Unlogged allow or confirm is not allowed.
                decision_word = "refuse";
                reasons.push("log_failure: decision could not be recorded".into());
                cap_v = Value::Null;
                pending_v = Value::Null;
            }
            let content_v = Value::Array(
                d.content
                    .iter()
                    .map(|c| {
                        Value::Object(vec![
                            ("arg".into(), s(&c.arg)),
                            ("kind".into(), s(c.kind)),
                            ("entity".into(), s(&c.entity)),
                            ("trusted".into(), Value::Bool(c.trusted)),
                        ])
                    })
                    .collect(),
            );
            let args_v = Value::Array(
                d.findings
                    .iter()
                    .map(|f| {
                        Value::Object(vec![
                            ("arg".into(), s(&f.arg)),
                            ("controlling".into(), Value::Bool(f.controlling)),
                            ("status".into(), s(f.summary())),
                            (
                                "leaves".into(),
                                Value::Array(
                                    f.leaves
                                        .iter()
                                        .map(|l| {
                                            let mut kv = vec![("value".into(), s(&l.preview)), ("status".into(), s(l.status.name()))];
                                            if let Status::Trusted { source, method }
                                            | Status::Ambiguous { source, method } = &l.status
                                            {
                                                kv.push(("source".into(), s(source.as_str())));
                                                kv.push(("method".into(), s(method)));
                                            }
                                            Value::Object(kv)
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            );
            let mut out_kv = vec![
                ("id".into(), id_v),
                ("seq".into(), Value::Number(verdict.seq as f64)),
                ("decision".into(), s(decision_word)),
                ("tool".into(), s(&req.call.tool)),
                ("privileged".into(), Value::Bool(d.privileged)),
                ("reasons".into(), strs(&reasons)),
                ("signals".into(), d.signals_json()),
                ("args".into(), args_v),
                ("content".into(), content_v),
                ("capability".into(), cap_v),
                ("pending".into(), pending_v),
                ("call_digest".into(), s(&call_digest)),
                ("policy_digest".into(), s(policy_digest)),
                ("log_hash".into(), log_hash),
            ];
            if log_ok {
                if let Outcome::NoVerdict(reason) = d.outcome {
                    out_kv.push(("no_verdict_reason".into(), s(reason.as_str())));
                }
            }
            if let Some(quotes) = quote_log {
                out_kv.push(("evidence_quotes".into(), quotes));
            }
            let out = Value::Object(out_kv).to_compact();
            // Capability value is dropped here; the CLI hands out only its token.
            drop(verdict);
            if log_ok { Ok(out) } else { Err(out) }
}
