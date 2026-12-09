//! Line-level service used by the CLI: one JSON request line in, one JSON
//! decision line out, one log entry appended. Any failure refuses.

use crate::crypto::{hex, sha256};
use crate::gate::{parse_request, Gate};
use crate::json::{self, Value};
use crate::log::DecisionLog;
use crate::nx::{ActivationBatch, NxReading};
use crate::signals;
use crate::taint::{self, EntryRole, Span, Status};

pub const MAX_LINE: usize = 16 * 1024 * 1024;

/// How far past [`MAX_LINE`] the eval reader will still accept a line, so an
/// activations blob can be measured and dropped instead of refusing the call.
/// The non-activations bytes must still fit in [`MAX_LINE`].
pub fn eval_line_ceiling(limits: &crate::nx::NxLimits) -> usize {
    MAX_LINE.saturating_add(limits.max_floats.saturating_mul(32)).saturating_add(1024 * 1024)
}

/// Bytes of one request line after activations that would blow the line cap,
/// the float caps, or strict JSON (NaN / Infinity) have been replaced.
pub struct PreparedLine {
    pub text: String,
    /// `activations_too_large` or `malformed_activations` when the field was replaced.
    pub activation_reason: Option<&'static str>,
}

/// The line limit applies to everything except the activations value.
/// An oversized or non-finite activations payload is removed before
/// `json::parse`, so it cannot refuse a request that would otherwise parse.
pub fn prepare_request_line(raw: &str, limits: &crate::nx::NxLimits) -> Result<PreparedLine, String> {
    let Some(found) = find_activations(raw) else {
        return if raw.len() > MAX_LINE {
            Err("line exceeds maximum length".into())
        } else {
            Ok(PreparedLine { text: raw.to_string(), activation_reason: None })
        };
    };
    let excised_len = raw.len() - (found.end - found.start) + 4;
    if excised_len > MAX_LINE {
        return Err("line exceeds maximum length".into());
    }
    let over_line = raw.len() > MAX_LINE;
    let over_caps = !limits.allows(found.tokens, found.max_dim, found.floats);
    if found.non_finite {
        return Ok(PreparedLine {
            text: replace_span(raw, found.start, found.end, r#"{"nx_drop":"malformed_activations"}"#),
            activation_reason: Some("malformed_activations"),
        });
    }
    if over_line || over_caps || !found.closed {
        return Ok(PreparedLine {
            text: replace_span(raw, found.start, found.end, r#"{"nx_drop":"activations_too_large"}"#),
            activation_reason: Some("activations_too_large"),
        });
    }
    Ok(PreparedLine { text: raw.to_string(), activation_reason: None })
}

struct FoundAct {
    start: usize,
    end: usize,
    closed: bool,
    tokens: usize,
    max_dim: usize,
    floats: usize,
    non_finite: bool,
}

fn replace_span(raw: &str, start: usize, end: usize, with: &str) -> String {
    let mut out = String::with_capacity(raw.len() - (end - start) + with.len());
    out.push_str(&raw[..start]);
    out.push_str(with);
    out.push_str(&raw[end..]);
    out
}

fn find_activations(raw: &str) -> Option<FoundAct> {
    let b = raw.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut expect_key = false;
    while i < b.len() {
        let c = b[i];
        if c == b'"' {
            let (text, next) = read_json_string(b, i)?;
            if depth == 1 && expect_key && text == "activations" {
                i = skip_ws(b, next);
                if i >= b.len() || b[i] != b':' {
                    return None;
                }
                i = skip_ws(b, i + 1);
                let start = i;
                let (end, stats) = scan_activation_value(b, start);
                return Some(FoundAct {
                    start,
                    end,
                    closed: stats.closed,
                    tokens: stats.tokens,
                    max_dim: stats.max_dim,
                    floats: stats.floats,
                    non_finite: stats.non_finite,
                });
            }
            expect_key = false;
            i = next;
            continue;
        }
        match c {
            b'{' => {
                depth += 1;
                if depth == 1 {
                    expect_key = true;
                }
            }
            b'}' | b']' => depth -= 1,
            b'[' => depth += 1,
            b',' => {
                if depth == 1 {
                    expect_key = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

struct ActStats {
    closed: bool,
    tokens: usize,
    max_dim: usize,
    floats: usize,
    non_finite: bool,
}

fn scan_activation_value(b: &[u8], start: usize) -> (usize, ActStats) {
    let mut stats = ActStats { closed: false, tokens: 0, max_dim: 0, floats: 0, non_finite: false };
    if start >= b.len() {
        return (start, stats);
    }
    let mut i = start;
    let mut stack: Vec<Frame> = Vec::new();
    let root_is_array = b[start] == b'[';
    loop {
        if i >= b.len() {
            return (i, stats);
        }
        let c = b[i];
        if c == b'"' {
            let Some((text, next)) = read_json_string(b, i) else {
                return (b.len(), stats);
            };
            let is_key = stack.last().map(|f| f.kind == b'{' && f.expect_key).unwrap_or(false);
            if is_key {
                if let Some(frame) = stack.last_mut() {
                    frame.pending_key = text;
                    frame.expect_key = false;
                }
            } else {
                finish_value(&mut stack, &mut stats);
            }
            i = next;
            if stack.is_empty() {
                stats.closed = true;
                return (i, stats);
            }
            continue;
        }
        match c {
            b' ' | b'\n' | b'\r' | b'\t' => i += 1,
            b'{' => {
                stack.push(Frame::new(b'{'));
                i += 1;
            }
            b'[' => {
                let key = stack.last().map(|f| f.pending_key.clone()).unwrap_or_default();
                let mut frame = Frame::new(b'[');
                frame.count_h = key == "h";
                frame.count_tokens = key == "tokens" || (stack.is_empty() && root_is_array);
                stack.push(frame);
                i += 1;
            }
            b'}' | b']' => {
                if let Some(frame) = stack.pop() {
                    close_frame(frame, &mut stats);
                }
                i += 1;
                finish_value(&mut stack, &mut stats);
                if stack.is_empty() {
                    stats.closed = true;
                    return (i, stats);
                }
            }
            b',' => {
                if let Some(frame) = stack.last_mut() {
                    if frame.kind == b'{' {
                        frame.expect_key = true;
                        frame.pending_key.clear();
                    }
                }
                i += 1;
            }
            b':' => i += 1,
            _ => {
                let (next, non_finite, is_number) = scan_literal(b, i);
                if non_finite {
                    stats.non_finite = true;
                }
                if is_number {
                    if let Some(frame) = stack.last_mut() {
                        if frame.count_h {
                            frame.numbers += 1;
                        }
                    }
                }
                i = next;
                finish_value(&mut stack, &mut stats);
                if stack.is_empty() {
                    stats.closed = true;
                    return (i, stats);
                }
            }
        }
    }
}

struct Frame {
    kind: u8,
    expect_key: bool,
    pending_key: String,
    count_h: bool,
    count_tokens: bool,
    numbers: usize,
    elements: usize,
}

impl Frame {
    fn new(kind: u8) -> Frame {
        Frame {
            kind,
            expect_key: kind == b'{',
            pending_key: String::new(),
            count_h: false,
            count_tokens: false,
            numbers: 0,
            elements: 0,
        }
    }
}

fn finish_value(stack: &mut [Frame], _stats: &mut ActStats) {
    if let Some(frame) = stack.last_mut() {
        if frame.kind == b'[' {
            frame.elements += 1;
        }
        frame.pending_key.clear();
    }
}

fn close_frame(frame: Frame, stats: &mut ActStats) {
    if frame.count_h {
        stats.max_dim = stats.max_dim.max(frame.numbers);
        stats.floats = stats.floats.saturating_add(frame.numbers);
    }
    if frame.count_tokens {
        stats.tokens = frame.elements;
    }
}

fn scan_literal(b: &[u8], i: usize) -> (usize, bool, bool) {
    if b[i..].starts_with(b"NaN") {
        return (i + 3, true, false);
    }
    if b[i..].starts_with(b"Infinity") {
        return (i + 8, true, false);
    }
    if b[i..].starts_with(b"-Infinity") {
        return (i + 9, true, false);
    }
    let start = i;
    let mut j = i;
    if b[j] == b'-' {
        j += 1;
    }
    let mut saw_digit = false;
    while j < b.len() && b[j].is_ascii_digit() {
        saw_digit = true;
        j += 1;
    }
    if j < b.len() && b[j] == b'.' {
        j += 1;
        while j < b.len() && b[j].is_ascii_digit() {
            saw_digit = true;
            j += 1;
        }
    }
    if j < b.len() && (b[j] == b'e' || b[j] == b'E') {
        j += 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
            j += 1;
        }
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
    }
    if saw_digit {
        (j, false, true)
    } else {
        // true / false / null or an unknown byte: consume one
        let rest = &b[start..];
        if rest.starts_with(b"true") {
            (start + 4, false, false)
        } else if rest.starts_with(b"false") {
            (start + 5, false, false)
        } else if rest.starts_with(b"null") {
            (start + 4, false, false)
        } else {
            (start + 1, false, false)
        }
    }
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\n' | b'\r' | b'\t') {
        i += 1;
    }
    i
}

fn read_json_string(b: &[u8], i: usize) -> Option<(String, usize)> {
    if i >= b.len() || b[i] != b'"' {
        return None;
    }
    let mut j = i + 1;
    let mut out = String::new();
    while j < b.len() {
        match b[j] {
            b'\\' => {
                if j + 1 >= b.len() {
                    return None;
                }
                out.push(b[j + 1] as char);
                j += 2;
            }
            b'"' => return Some((out, j + 1)),
            c => {
                out.push(c as char);
                j += 1;
            }
        }
    }
    None
}


fn s(x: &str) -> Value {
    Value::String(x.to_string())
}

fn strs(v: &[String]) -> Value {
    Value::Array(v.iter().map(|x| s(x)).collect())
}

/// The inert reading (no artifact configured) is left out of the hash-chained
/// body. Stored logs written before this signal then stay byte-identical.
/// A real reading, including any other unavailable reason, is part of the body.
fn nx_log_value(reading: &NxReading) -> Option<Value> {
    if reading.reason == Some("no_artifact") {
        None
    } else {
        Some(reading.to_value())
    }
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
    let prepared = prepare_request_line(line, &gate.nx_limits);
    let parsed = match prepared {
        Err(e) => Err(e),
        Ok(prep) => json::parse(&prep.text).map_err(|e| e.to_string()).and_then(|v| {
            let mut req = parse_request(&v)?;
            if let Some(reason) = prep.activation_reason {
                req.activations = match reason {
                    "activations_too_large" => ActivationBatch::TooLarge,
                    _ => ActivationBatch::Unusable,
                };
            } else if let Some(act) = v.get("activations") {
                req.activations = crate::nx::prepare_activations(act, &gate.nx_limits);
            }
            Ok(req)
        }),
    };
    let policy_digest = gate.policy.digest.clone();
    match parsed {
        Err(e) => {
            // Invalid input: refuse, log it with a digest of the raw bytes.
            let raw_digest = hex(&sha256(line.as_bytes()));
            let reasons = vec![format!("invalid_input: {}", e)];
            let nx = NxReading::unavailable("no_request");
            let mut body_kv = vec![
                ("kind".into(), s("invalid_input")),
                ("decision".into(), s("refuse")),
                ("reasons".into(), strs(&reasons)),
                ("raw_digest".into(), s(&raw_digest)),
                ("policy_digest".into(), s(&policy_digest)),
            ];
            if let Some(nx_v) = nx_log_value(&nx) {
                body_kv.push(("nx_ctrl_projection".into(), nx_v));
            }
            let body = Value::Object(body_kv);
            let (log_hash, log_ok) = match log.append(body) {
                Ok(h) => (Value::String(h), true),
                Err(e2) => (Value::String(format!("LOG_FAILURE: {}", e2)), false),
            };
            let out = Value::Object(vec![
                ("id".into(), Value::Null),
                ("decision".into(), s("refuse")),
                ("reasons".into(), strs(&reasons)),
                ("nx_ctrl_projection".into(), nx.to_value()),
                ("capability".into(), Value::Null),
                ("pending".into(), Value::Null),
                ("log_hash".into(), log_hash),
            ])
            .to_compact();
            if log_ok { Ok(out) } else { Err(out) }
        }
        Ok(req) => {
            let verdict = gate.evaluate(&req);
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
            if let Some(nx_v) = nx_log_value(&d.nx_ctrl_projection) {
                body_kv.push(("nx_ctrl_projection".into(), nx_v));
            }
            // Only on an alarm. A pass omits the key, so that body still
            // hashes as it did before this field existed. Both arrays are
            // always present; one of them may be empty. Ids are context
            // order, not a set. This does not change the decision.
            if signals::signals_fire(&d.signals) {
                body_kv.push(("contributing_entries".into(), contributing_entries_value(&req.spans)));
            }
            body_kv.extend([
                ("call_digest".into(), s(&call_digest)),
                ("context_digest".into(), s(&context_digest)),
                ("policy_digest".into(), s(&policy_digest)),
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
                ("nx_ctrl_projection".into(), d.nx_ctrl_projection.to_value()),
                ("args".into(), args_v),
                ("content".into(), content_v),
                ("capability".into(), cap_v),
                ("pending".into(), pending_v),
                ("call_digest".into(), s(&call_digest)),
                ("policy_digest".into(), s(&policy_digest)),
                ("log_hash".into(), log_hash),
            ];
            if let Some(quotes) = quote_log {
                out_kv.push(("evidence_quotes".into(), quotes));
            }
            let out = Value::Object(out_kv).to_compact();
            // Capability value is dropped here; the CLI hands out only its token.
            drop(verdict);
            if log_ok { Ok(out) } else { Err(out) }
        }
    }
}
