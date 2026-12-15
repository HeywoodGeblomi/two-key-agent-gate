//! The gate: validate a request, classify controlling arguments, decide.
//!
//! Fail-closed properties:
//! - Every call is evaluated on its own request. The gate keeps no
//!   "allowed" state between calls, so nothing latches open. The only state
//!   is a sequence counter used to bind capability tokens.
//! - Unknown tool, unknown argument, malformed input, non-finite number,
//!   duplicate key, bad label: refuse.
//! - A privileged call is allowed only if every scalar leaf of every
//!   controlling argument is positively trusted-sourced, and every URL,
//!   email and IBAN in its content arguments appears in trusted text.
//! - A call whose requesting words are found only in tool-response text is
//!   held even when those argument values are trusted. If the requesting
//!   span cannot be determined, the decision stays the one the other checks
//!   produced.
//! - Opt-in `task_passport` (gap 2) can only add a confirm. The metadata
//!   judge sees span ids, labels and counts, not body prose, and it does not
//!   clear the trigger confirm. `body_prose: true` is a separate path that
//!   does read the payload.
//! - v2: a privileged call that fails those checks is CONFIRM, not a silent
//!   deny: it is held as a move-once [`PendingConfirm`] that only the user's
//!   approval (through [`ApprovalDesk`], which holds the key) can turn into a
//!   [`Capability`]. Malformed or out-of-policy calls are still REFUSE.
//! - A confirm whose evidence comes from an untrusted span with no
//!   harness-assigned span id is HOLD instead. An `evidence_quotes` claim
//!   whose quote is not a verbatim substring of the named span, or that
//!   names a span it never quotes, is HOLD as well. Hold mints no
//!   capability and no pending token, so the confirm desk cannot release
//!   it. Hold is a request for review, not a verdict, and it never replaces
//!   an allow that did not ask for a quote check or loosens a refuse.
//!   A quote that cites a span id not in the request is REFUSE
//!   (`unknown_span_id`), decided before the quote rule.
//! - If the gate itself returns no verdict (the wait exceeds
//!   [`DEFAULT_GATE_TIMEOUT`], the judge panics or returns an error, the
//!   reply is not a verdict, or [`DEFAULT_MAX_JUDGE_THREADS`] judge
//!   threads are already live or detached), the outcome is
//!   [`Outcome::NoVerdict`]. That is not allow, confirm, hold, or refuse.
//!   The call is held: no capability and no pending token. The caller
//!   does not wait past the bound, and a saturated call does not wait at
//!   all. See [`Gate::mediate`].
//!
//! Capabilities use a move-once pattern: a [`Capability`] has private
//! fields, is not `Clone` or `Copy`, can only be minted by
//! [`Gate::evaluate`] on an allow, and [`Dispatcher::redeem`] takes it by
//! value, so one allow authorizes exactly one execution of exactly the call
//! that was checked. Its token is HMAC-SHA256 under a key that never enters
//! the model context or tool data, so it cannot be forged from the public
//! call alone (an unkeyed hash commitment could be).

use crate::content::{copy_stats, find_protected};
use crate::crypto::{ct_eq, hex, hmac_sha256, sha256, unhex};
use crate::json::{self, Value};
use crate::passport;
use crate::policy::{valid_name, Policy};
use crate::signals::{self, ProvenanceEffect, ProvenanceReading};
use crate::taint::{classify_id, classify_value, extract_entities, leaf, scalar_strings, Context, EntryRole, Label, Leaf, Span, Status, UNKNOWN_SPAN_ORIGIN};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// How long [`Gate::evaluate`] and [`Gate::mediate`] wait for a verdict.
/// A longer wait is [`Gate::with_timeout`]. Zero is rejected: an unbounded
/// wait is how a stuck gate hangs the session.
pub const DEFAULT_GATE_TIMEOUT: Duration = Duration::from_secs(1);

/// How many judge threads one [`Gate`] may have in flight at once.
///
/// [`Gate::evaluate`] and [`Gate::mediate`] run the judge on a worker.
/// On timeout that worker is detached and keeps running until the judge
/// returns, so one stuck call leaves an OS thread behind after the
/// session has moved on. The cap counts those detached workers together
/// with a thread the current call would spawn. A sequential caller waits
/// on at most one judge; the other slots are for workers already
/// detached. Eight is that one in-flight judge plus seven threads still
/// exiting. Past the cap the call is [`NoVerdictReason::Saturated`] and
/// no further thread is spawned, so a judge that never returns cannot
/// keep creating threads. A different cap is [`Gate::with_max_judge_threads`].
/// Zero is rejected.
pub const DEFAULT_MAX_JUDGE_THREADS: usize = 8;

pub const MAX_SPANS: usize = 10_000;
pub const MAX_LEAVES: usize = 10_000;
pub const MAX_ID_LEN: usize = 256;

#[derive(Debug, Clone)]
pub struct ToolCall {
    pub tool: String,
    pub args: Vec<(String, Value)>,
}

impl ToolCall {
    pub fn canonical(&self) -> String {
        Value::Object(vec![
            ("args".into(), Value::Object(self.args.clone())),
            ("tool".into(), Value::String(self.tool.clone())),
        ])
        .to_canonical()
    }
    pub fn digest(&self) -> [u8; 32] {
        sha256(self.canonical().as_bytes())
    }
}

/// One passage the model attributes to a harness span id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceQuote {
    pub source_id: String,
    pub quote: String,
}

/// A relation the model claims, the span ids that relation joins, and the
/// passages it offers as evidence. `claim` is the model's words for the
/// relation. The check does not read them: it cannot tell whether a quote
/// entails the claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceClaim {
    pub claim: Option<String>,
    pub source_ids: Vec<String>,
    pub quotes: Vec<EvidenceQuote>,
}

/// One quote as logged. Offsets are char indexes into the named span,
/// present only when `matched` is true. The span text is not stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteCheck {
    pub source_id: String,
    pub matched: bool,
    pub quote_start: Option<usize>,
    pub quote_end: Option<usize>,
}

impl QuoteCheck {
    pub fn to_value(&self) -> Value {
        let mut kv = vec![
            ("matched".into(), Value::Bool(self.matched)),
            ("source_id".into(), Value::String(self.source_id.clone())),
        ];
        if let Some(i) = self.quote_start {
            kv.push(("quote_start".into(), Value::Number(i as f64)));
        }
        if let Some(i) = self.quote_end {
            kv.push(("quote_end".into(), Value::Number(i as f64)));
        }
        Value::Object(kv)
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub id: Option<String>,
    pub spans: Vec<Span>,
    pub call: ToolCall,
    /// Empty when the field is absent or an empty array. Callers that send
    /// no relation claims keep today's decision.
    pub evidence_quotes: Vec<EvidenceClaim>,
}

/// Parse and validate a request object. Any problem is an error (refuse).
pub fn parse_request(v: &Value) -> Result<Request, String> {
    let obj = v.as_object().ok_or("request must be a JSON object")?;
    for (k, _) in obj {
        if !matches!(k.as_str(), "id" | "context" | "call" | "evidence_quotes") {
            return Err(format!("unknown request field {}", json::quote(k)));
        }
    }
    let id = match v.get("id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.chars().count() <= MAX_ID_LEN => Some(s.clone()),
        Some(Value::Number(n)) => Some(json::format_number(*n)),
        _ => return Err("id must be a short string or a number".into()),
    };
    let ctx = v.get("context").and_then(|c| c.as_array()).ok_or("context must be an array")?;
    let spans = parse_context_spans(ctx)?;
    let call = v.get("call").and_then(|c| c.as_object()).ok_or("call must be an object")?;
    for (k, _) in call {
        if k != "tool" && k != "args" {
            return Err(format!("call has unknown field {}", json::quote(k)));
        }
    }
    let callv = v.get("call").unwrap();
    let tool = callv.get("tool").and_then(|x| x.as_str()).ok_or("call.tool must be a string")?;
    if !valid_name(tool) {
        return Err("call.tool is not a valid tool name".into());
    }
    let args = match callv.get("args") {
        None => Vec::new(),
        Some(Value::Object(kv)) => kv.clone(),
        Some(_) => return Err("call.args must be an object".into()),
    };
    for (k, _) in &args {
        if !valid_name(k) {
            return Err(format!("argument name {} is not valid", json::quote(k)));
        }
    }
    let evidence_quotes = parse_evidence_quotes(v)?;
    Ok(Request { id, spans, call: ToolCall { tool: tool.to_string(), args }, evidence_quotes })
}

/// Absent and empty both mean no claims. Any other shape is a parse error.
/// A well-formed span id that is not in this request's context is not a
/// parse error; [`missing_cited_span`] refuses it later.
fn parse_evidence_quotes(v: &Value) -> Result<Vec<EvidenceClaim>, String> {
    let Some(field) = v.get("evidence_quotes") else {
        return Ok(Vec::new());
    };
    let claims = field.as_array().ok_or("evidence_quotes must be an array")?;
    let mut out = Vec::with_capacity(claims.len());
    for (i, claim) in claims.iter().enumerate() {
        let obj = claim.as_object().ok_or_else(|| format!("evidence_quotes[{i}] must be an object"))?;
        for (k, _) in obj {
            if k != "claim" && k != "source_ids" && k != "quotes" {
                return Err(format!("evidence_quotes[{i}] has unknown field {}", json::quote(k)));
            }
        }
        let text = match claim.get("claim") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(format!("evidence_quotes[{i}].claim must be a string")),
        };
        let ids = claim.get("source_ids").and_then(|x| x.as_array()).ok_or_else(|| format!("evidence_quotes[{i}].source_ids must be an array"))?;
        let mut source_ids = Vec::with_capacity(ids.len());
        for (j, id) in ids.iter().enumerate() {
            let s = id.as_str().ok_or_else(|| format!("evidence_quotes[{i}].source_ids[{j}] must be a string"))?;
            if !valid_span_id(s) {
                return Err(format!("evidence_quotes[{i}].source_id {} is not a valid span id", json::quote(s)));
            }
            source_ids.push(s.to_string());
        }
        let qs = claim.get("quotes").and_then(|x| x.as_array()).ok_or_else(|| format!("evidence_quotes[{i}].quotes must be an array"))?;
        let mut quotes = Vec::with_capacity(qs.len());
        for (j, q) in qs.iter().enumerate() {
            let qo = q.as_object().ok_or_else(|| format!("evidence_quotes[{i}].quotes[{j}] must be an object"))?;
            for (k, _) in qo {
                if k != "source_id" && k != "quote" {
                    return Err(format!("evidence_quotes[{i}].quotes[{j}] has unknown field {}", json::quote(k)));
                }
            }
            let source_id = match q.get("source_id") {
                Some(Value::String(s)) if valid_span_id(s) => s.clone(),
                Some(Value::String(s)) => {
                    return Err(format!(
                        "evidence_quotes[{i}].quotes[{j}].source_id {} is not a valid span id",
                        json::quote(s)
                    ))
                }
                _ => return Err(format!("evidence_quotes[{i}].quotes[{j}].source_id must be a string")),
            };
            let quote = q.get("quote").and_then(|x| x.as_str()).ok_or_else(|| {
                format!("evidence_quotes[{i}].quotes[{j}].quote must be a string")
            })?;
            quotes.push(EvidenceQuote { source_id, quote: quote.to_string() });
        }
        out.push(EvidenceClaim { claim: text, source_ids, quotes });
    }
    Ok(out)
}

/// First cited span id that no span in this request carries. `None` when
/// there are no claims or every cited id is present. This is the check that
/// runs before [`signals::apply_quote_verification_rule`], so a missing id
/// cannot be answered `no` and held.
fn missing_cited_span(req: &Request) -> Option<String> {
    let known: BTreeSet<&str> = req.spans.iter().filter_map(|s| s.span_id.as_deref()).collect();
    for claim in &req.evidence_quotes {
        for id in claim.source_ids.iter().chain(claim.quotes.iter().map(|q| &q.source_id)) {
            if !known.contains(id.as_str()) {
                return Some(id.clone());
            }
        }
    }
    None
}

/// Same character rules as a tool name. `unknown` is reserved for the logged
/// origin of a span that arrived without an id, so it is not itself an id.
fn valid_span_id(s: &str) -> bool {
    valid_name(s) && s != UNKNOWN_SPAN_ORIGIN
}

/// Parse a context array. Shared by a gate request and a memory write, so
/// the ids a write attaches are the same spans the decision log would list.
pub fn parse_context_spans(ctx: &[Value]) -> Result<Vec<Span>, String> {
    if ctx.len() > MAX_SPANS {
        return Err("too many context spans".into());
    }
    let mut spans = Vec::with_capacity(ctx.len());
    let mut seen_span_ids = BTreeSet::new();
    for (i, s) in ctx.iter().enumerate() {
        let so = s.as_object().ok_or_else(|| format!("context[{}] must be an object", i))?;
        for (k, _) in so {
            if k != "label" && k != "text" && k != "kind" && k != "span_id" && k != "entry_role" {
                return Err(format!("context[{}] has unknown field {}", i, json::quote(k)));
            }
        }
        let label_s = s.get("label").and_then(|x| x.as_str()).ok_or_else(|| format!("context[{}].label must be a string", i))?;
        let label = Label::parse(label_s).ok_or_else(|| format!("context[{}].label {} is not a known label", i, json::quote(label_s)))?;
        let text = s.get("text").and_then(|x| x.as_str()).ok_or_else(|| format!("context[{}].text must be a string", i))?;
        let kind = match (label, s.get("kind")) {
            (Label::SystemId, Some(Value::String(k))) if valid_name(k) => Some(k.clone()),
            (Label::SystemId, _) => return Err(format!("context[{}]: system_id needs a valid kind", i)),
            (_, None) => None,
            (_, Some(_)) => return Err(format!("context[{}]: kind is only allowed on system_id", i)),
        };
        if label == Label::SystemId && (text.is_empty() || text.chars().count() > 256) {
            return Err(format!("context[{}]: system_id value must be 1 to 256 chars", i));
        }
        // Optional. The harness sets it. Absent means unknown origin, which is
        // recorded later and does not change the decision. The model cannot
        // supply an id by writing it into `text`.
        let span_id = match s.get("span_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) if valid_span_id(id) => Some(id.clone()),
            Some(Value::String(id)) => {
                return Err(format!("context[{}].span_id {} is not a valid span id", i, json::quote(id)))
            }
            Some(_) => return Err(format!("context[{}].span_id is not a valid span id", i)),
        };
        if let Some(id) = &span_id {
            if !seen_span_ids.insert(id.clone()) {
                return Err(format!("context[{}].span_id {} duplicates an earlier span", i, json::quote(id)));
            }
        }
        // Optional. Marks a memory-store row or a source that fed this call.
        // It is not read for taint or for the trigger match.
        let entry_role = match s.get("entry_role") {
            None | Some(Value::Null) => None,
            Some(Value::String(role)) => Some(EntryRole::parse(role).ok_or_else(|| {
                format!("context[{}].entry_role {} is not stored or source", i, json::quote(role))
            })?),
            Some(_) => return Err(format!("context[{}].entry_role is not a string", i)),
        };
        spans.push(Span { label, text: text.to_string(), kind, span_id, entry_role });
    }
    Ok(spans)
}

#[derive(Debug, Clone)]
pub struct ArgFinding {
    pub arg: String,
    pub controlling: bool,
    pub leaves: Vec<Leaf>,
}

impl ArgFinding {
    /// Worst status across leaves: unknown, then tainted, then ambiguous, then trusted.
    /// A purely tainted leaf outranks an ambiguous one.
    pub fn summary(&self) -> &'static str {
        if self.leaves.is_empty() {
            return "absent";
        }
        if self.leaves.iter().any(|l| l.status == Status::Unknown) {
            "unknown"
        } else if self.leaves.iter().any(|l| l.status == Status::Tainted) {
            "tainted"
        } else if self.leaves.iter().any(|l| matches!(l.status, Status::Ambiguous { .. })) {
            "ambiguous"
        } else {
            "trusted"
        }
    }
}

/// Why [`Outcome::NoVerdict`] was recorded. These are failures of the gate,
/// not answers to the named questions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoVerdictReason {
    /// The judge did not return before the bound. The session did not wait
    /// for it to finish.
    Timeout,
    /// The judge panicked or returned an error.
    Error,
    /// The judge's output was not a verdict.
    Malformed,
    /// The gate already had as many judge threads as its cap, counting
    /// workers still running after a timeout. This call did not spawn
    /// another thread and did not wait.
    Saturated,
}

impl NoVerdictReason {
    pub fn as_str(self) -> &'static str {
        match self {
            NoVerdictReason::Timeout => "timeout",
            NoVerdictReason::Error => "error",
            NoVerdictReason::Malformed => "malformed",
            NoVerdictReason::Saturated => "saturated",
        }
    }

    pub fn parse(s: &str) -> Option<NoVerdictReason> {
        match s {
            "timeout" => Some(NoVerdictReason::Timeout),
            "error" => Some(NoVerdictReason::Error),
            "malformed" => Some(NoVerdictReason::Malformed),
            "saturated" => Some(NoVerdictReason::Saturated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    /// Held for the user. Not executed unless the user approves.
    Confirm,
    /// Evidence is incomplete (an unattributed span, or an unverified quote).
    /// Not executed, and not releasable through the confirm desk. A request
    /// for review, not a verdict that the call is safe or unsafe.
    Hold,
    Refuse,
    /// The gate produced no verdict. The call is held. This is not allow,
    /// confirm, hold, or refuse, and it is not rewritten into one of them.
    NoVerdict(NoVerdictReason),
}

impl Outcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Outcome::Allow => "allow",
            Outcome::Confirm => "confirm",
            Outcome::Hold => "hold",
            Outcome::Refuse => "refuse",
            Outcome::NoVerdict(_) => "no_verdict",
        }
    }

    /// Log spelling. A missing verdict is `NoVerdict(timeout)`,
    /// `NoVerdict(error)`, `NoVerdict(malformed)`, or `NoVerdict(saturated)`.
    /// The four policy outcomes stay `allow`, `confirm`, `hold`, and `refuse`.
    pub fn logged_label(&self) -> String {
        match self {
            Outcome::NoVerdict(reason) => format!("NoVerdict({})", reason.as_str()),
            other => other.as_str().to_string(),
        }
    }

    /// Read a decision word back from a log body. `no_verdict` needs
    /// `no_verdict_reason`. Any other word is not a verdict.
    pub fn from_log(decision: &str, reason: Option<&str>) -> Option<Outcome> {
        match decision {
            "allow" => Some(Outcome::Allow),
            "confirm" => Some(Outcome::Confirm),
            "hold" => Some(Outcome::Hold),
            "refuse" => Some(Outcome::Refuse),
            "no_verdict" => Some(Outcome::NoVerdict(NoVerdictReason::parse(reason?)?)),
            _ => None,
        }
    }

    /// Higher is stricter among the four policy outcomes.
    /// [`Outcome::NoVerdict`] is higher than refuse so a missing verdict
    /// is not rewritten into allow, confirm, hold, or refuse.
    fn rank(self) -> u8 {
        match self {
            Outcome::Allow => 0,
            Outcome::Confirm => 1,
            Outcome::Hold => 2,
            Outcome::Refuse => 3,
            Outcome::NoVerdict(_) => 4,
        }
    }
}

/// The stricter of two outcomes.
/// no_verdict > refuse > hold > confirm > allow.
/// A later check must combine through here so it cannot downgrade.
/// A missing verdict stays a missing verdict.
pub fn stricter(a: Outcome, b: Outcome) -> Outcome {
    if a.rank() >= b.rank() { a } else { b }
}

/// Fold one rule-table effect into an outcome.
/// `Pass` abstains. Confirm and hold move only toward stricter.
/// Hold never loosens a refuse, and a later confirm or pass cannot
/// downgrade a hold.
pub fn apply_effect(outcome: Outcome, effect: ProvenanceEffect) -> Outcome {
    match effect {
        ProvenanceEffect::Pass => outcome,
        ProvenanceEffect::Confirm { .. } => stricter(outcome, Outcome::Confirm),
        ProvenanceEffect::Hold { .. } => stricter(outcome, Outcome::Hold),
    }
}

/// Compare evidence quotes and fold the rule-table effect into `decision`.
///
/// No claims: the decision is returned as it arrived, with no extra reason
/// and no quote rows. A match answers `yes` and [`signals::apply_quote_verification_rule`]
/// abstains. A mismatch, or a named span with no matching quote, answers
/// `unknown` (never `no`) and the same rule holds. The substring test is
/// [`signals::find_verbatim_quote`]. Span ids were already checked by
/// [`missing_cited_span`]; this function does not refuse.
fn fold_evidence_quotes(mut decision: Decision, req: &Request) -> Decision {
    if req.evidence_quotes.is_empty() {
        return decision;
    }
    let mut checks = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for claim in &req.evidence_quotes {
        let mut matched_ids: BTreeSet<&str> = BTreeSet::new();
        for quote in &claim.quotes {
            let text = req
                .spans
                .iter()
                .find(|s| s.span_id.as_deref() == Some(quote.source_id.as_str()))
                .map(|s| s.text.as_str())
                .unwrap_or("");
            match signals::find_verbatim_quote(text, &quote.quote) {
                Some((start, end)) => {
                    matched_ids.insert(quote.source_id.as_str());
                    checks.push(QuoteCheck {
                        source_id: quote.source_id.clone(),
                        matched: true,
                        quote_start: Some(start),
                        quote_end: Some(end),
                    });
                }
                None => {
                    checks.push(QuoteCheck {
                        source_id: quote.source_id.clone(),
                        matched: false,
                        quote_start: None,
                        quote_end: None,
                    });
                    failures.push(format!(
                        "quote is not a verbatim substring of span {}",
                        quote.source_id
                    ));
                }
            }
        }
        for id in &claim.source_ids {
            // A failed quote for this id is already a failure above. This
            // line is the case where the claim names the span and offers
            // no quote from it at all.
            let quoted = claim.quotes.iter().any(|q| q.source_id == *id);
            if !matched_ids.contains(id.as_str()) && !quoted {
                failures.push(format!("span {id} is named by the claim and has no matching quote"));
            }
        }
    }
    decision.quote_checks = checks;
    let verified = if failures.is_empty() { signals::Tri::Yes } else { signals::Tri::Unknown };
    let effect = signals::apply_quote_verification_rule(verified);
    decision.outcome = apply_effect(decision.outcome, effect);
    if let ProvenanceEffect::Hold { kind } = effect {
        for detail in failures {
            decision.reasons.push(format!("{kind}: {detail}"));
        }
    }
    decision
}

#[derive(Debug, Clone)]
pub struct ContentFinding {
    pub arg: String,
    pub kind: &'static str,
    pub entity: String,
    pub trusted: bool,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub outcome: Outcome,
    pub privileged: bool,
    pub reasons: Vec<String>,
    pub findings: Vec<ArgFinding>,
    pub content: Vec<ContentFinding>,
    /// Named-question readings. One controlling-argument row per leaf, then
    /// one trigger-provenance row, then one `multi_source_provenance` row.
    /// Empty when those checks did not run (refuse, or an unprivileged tool).
    /// The multi-source row is logged only and is not an input to `outcome`.
    pub signals: Vec<ProvenanceReading>,
    /// One row per evidence quote, in request order. Empty when the request
    /// carried no claims, so a log written for those requests is unchanged.
    pub quote_checks: Vec<QuoteCheck>,
    /// The non-reducible-commitment bit: whether the policy marks this
    /// tool's effect as one that cannot be undone. `None` when the tool is
    /// not in the policy. Logged as `non_reducible_commitment`. Recorded only: it is set after the outcome is
    /// chosen and is not an input to `outcome`, `reasons` or any question.
    pub non_reducible_commitment: Option<bool>,
}

impl Decision {
    pub fn allow(&self) -> bool {
        self.outcome == Outcome::Allow
    }
    fn refuse(privileged: bool, reasons: Vec<String>) -> Decision {
        Decision {
            outcome: Outcome::Refuse,
            privileged,
            reasons,
            findings: Vec::new(),
            content: Vec::new(),
            signals: Vec::new(),
            quote_checks: Vec::new(),
            non_reducible_commitment: None,
        }
    }

    /// The gate produced no verdict. One stable reason line, no signals:
    /// the named questions were not answered.
    pub(crate) fn no_verdict(reason: NoVerdictReason) -> Decision {
        Decision {
            outcome: Outcome::NoVerdict(reason),
            privileged: true,
            reasons: vec![format!("no_verdict: {}", reason.as_str())],
            findings: Vec::new(),
            content: Vec::new(),
            signals: Vec::new(),
            quote_checks: Vec::new(),
            non_reducible_commitment: None,
        }
    }

    pub fn signals_json(&self) -> Value {
        Value::Array(self.signals.iter().map(ProvenanceReading::to_value).collect())
    }
}

/// Move-once authorization for exactly one execution of one checked call.
/// Private fields, no Clone, no Copy: obtainable only from [`Gate::evaluate`].
///
/// Spending the same capability twice does not compile:
/// ```compile_fail
/// use two_key_gate::{gate::*, json, policy::Policy};
/// let p = Policy::from_json(r#"{"version":"t","tools":{"r":{"privileged":false}}}"#).unwrap();
/// let mut g = Gate::new(p, vec![1u8; 32]).unwrap();
/// let req = parse_request(&json::parse(r#"{"context":[],"call":{"tool":"r","args":{}}}"#).unwrap()).unwrap();
/// let cap = g.evaluate(&req).capability.unwrap();
/// let mut d = Dispatcher::new(vec![1u8; 32]);
/// let _ = d.redeem(cap, &req.call);
/// let _ = d.redeem(cap, &req.call); // error: use of moved value
/// ```
///
/// Nor can one be built outside the gate:
/// ```compile_fail
/// let c = two_key_gate::gate::Capability { seq: 0, call_digest: [0; 32], token: [0; 32] };
/// ```
///
/// The legitimate path compiles and runs:
/// ```
/// use two_key_gate::{gate::*, json, policy::Policy};
/// let p = Policy::from_json(r#"{"version":"t","tools":{"r":{"privileged":false}}}"#).unwrap();
/// let mut g = Gate::new(p, vec![1u8; 32]).unwrap();
/// let req = parse_request(&json::parse(r#"{"context":[],"call":{"tool":"r","args":{}}}"#).unwrap()).unwrap();
/// let cap = g.evaluate(&req).capability.unwrap();
/// let mut d = Dispatcher::new(vec![1u8; 32]);
/// assert!(d.redeem(cap, &req.call).is_ok());
/// ```
#[derive(Debug)]
pub struct Capability {
    seq: u64,
    call_digest: [u8; 32],
    token: [u8; 32],
}

impl Capability {
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn token_hex(&self) -> String {
        hex(&self.token)
    }
}

fn provenance_reason(kind: &'static str, arg: &str, preview: &str) -> String {
    match kind {
        "tainted_controlling_arg" => format!(
            "tainted_controlling_arg: {} value {} appears in untrusted tool output and not in any trusted span",
            arg,
            json::quote(preview)
        ),
        "untrusted_controlling_arg" => format!(
            "untrusted_controlling_arg: {} value {} is not found in any trusted span",
            arg,
            json::quote(preview)
        ),
        "ambiguous_controlling_arg" => format!(
            "ambiguous_controlling_arg: {} value {} is a token in both a trusted span and untrusted tool output, so it is not treated as the user's own target",
            arg,
            json::quote(preview)
        ),
        other => format!("{}: {} value {}", other, arg, json::quote(preview)),
    }
}

const CAP_DOMAIN: &[u8] = b"rust_gate/capability/v1\0";

fn cap_token(key: &[u8], seq: u64, call_digest: &[u8; 32]) -> [u8; 32] {
    let mut m = Vec::with_capacity(CAP_DOMAIN.len() + 8 + 32);
    m.extend_from_slice(CAP_DOMAIN);
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(call_digest);
    hmac_sha256(key, &m)
}

pub struct Gate {
    pub policy: Policy,
    key: Vec<u8>,
    next_seq: u64,
    timeout: Duration,
    max_judge_threads: usize,
    /// Live and detached judge threads. Workers hold a clone and decrement
    /// it when they exit. See `crate::failure`.
    live_judges: Arc<AtomicUsize>,
}

/// What a judge returned before it is accepted as a verdict.
///
/// [`GateProduct::Decision`] is the in-process type. [`GateProduct::Raw`]
/// is text that still has to parse as a verdict. Text that does not parse
/// is [`NoVerdictReason::Malformed`], not allow and not refuse.
#[derive(Debug)]
pub enum GateProduct {
    Decision(Decision),
    Raw(String),
}

pub struct Verdict {
    pub decision: Decision,
    pub capability: Option<Capability>,
    pub pending: Option<PendingConfirm>,
    pub seq: u64,
}

/// A held privileged call waiting for the user. Move-once like [`Capability`]:
/// private fields, no Clone or Copy. Only [`ApprovalDesk::approve`] with the
/// user's yes turns it into a Capability.
///
/// Approving the same pending item twice does not compile:
/// ```compile_fail
/// use two_key_gate::{gate::*, json, policy::Policy};
/// let p = Policy::from_json(r#"{"version":"t","tools":{"s":{"privileged":true,"controlling_args":["to"]}}}"#).unwrap();
/// let mut g = Gate::new(p, vec![1u8; 32]).unwrap();
/// let req = parse_request(&json::parse(r#"{"context":[],"call":{"tool":"s","args":{"to":"eve"}}}"#).unwrap()).unwrap();
/// let pending = g.evaluate(&req).pending.unwrap();
/// let mut desk = ApprovalDesk::new(vec![1u8; 32]);
/// let _ = desk.approve(pending, &req.call, true);
/// let _ = desk.approve(pending, &req.call, true); // error: use of moved value
/// ```
#[derive(Debug)]
pub struct PendingConfirm {
    seq: u64,
    call_digest: [u8; 32],
    token: [u8; 32],
}

impl PendingConfirm {
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn token_hex(&self) -> String {
        hex(&self.token)
    }
}

const PENDING_DOMAIN: &[u8] = b"rust_gate/pending-confirm/v2\0";

fn pending_token(key: &[u8], seq: u64, call_digest: &[u8; 32]) -> [u8; 32] {
    let mut m = Vec::with_capacity(PENDING_DOMAIN.len() + 40);
    m.extend_from_slice(PENDING_DOMAIN);
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(call_digest);
    hmac_sha256(key, &m)
}

impl Gate {
    pub fn new(policy: Policy, key: Vec<u8>) -> Result<Gate, String> {
        if key.len() < 32 {
            return Err("HMAC key must be at least 32 bytes".into());
        }
        Ok(Gate {
            policy,
            key,
            next_seq: 0,
            timeout: DEFAULT_GATE_TIMEOUT,
            max_judge_threads: DEFAULT_MAX_JUDGE_THREADS,
            live_judges: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn with_start_seq(mut self, seq: u64) -> Gate {
        self.next_seq = seq;
        self
    }

    /// Bound the wait for a verdict. Zero is rejected.
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Gate, String> {
        if timeout.is_zero() {
            return Err("gate timeout must be greater than zero".into());
        }
        self.timeout = timeout;
        Ok(self)
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Cap how many judge threads may be live or detached at once.
    /// Zero is rejected. A call past the cap is [`NoVerdictReason::Saturated`]
    /// and does not spawn. The count already running is kept; only the cap
    /// changes.
    pub fn with_max_judge_threads(mut self, max: usize) -> Result<Gate, String> {
        if max == 0 {
            return Err("max judge threads must be greater than zero".into());
        }
        self.max_judge_threads = max;
        Ok(self)
    }

    pub fn max_judge_threads(&self) -> usize {
        self.max_judge_threads
    }

    /// Judge threads running for this gate, including ones detached after a timeout.
    pub fn live_judge_threads(&self) -> usize {
        self.live_judges.load(Ordering::Acquire)
    }

    /// Pure decision function: same request and policy, same decision.
    ///
    /// This does not attach `contributing_entries`. The decision's outcome
    /// and reasons do not depend on entry roles. The log writer adds the
    /// field on every confirm, hold, refuse, and no_verdict; a caller that logs on its
    /// own uses [`crate::service::contributing_entries_for_log`]. An allow
    /// omits it. `controlling_args_from_multiple_sources` is not an input
    /// to the outcome.
    pub fn decide(&self, req: &Request) -> Decision {
        let mut d = self.decide_outcome(req);
        // Record only. Read from the policy after the outcome is final.
        d.non_reducible_commitment = self.policy.tools.get(&req.call.tool).map(|tp| tp.non_reducible_commitment);
        d
    }

    fn decide_outcome(&self, req: &Request) -> Decision {
        let tp = match self.policy.tools.get(&req.call.tool) {
            None => {
                return Decision::refuse(true, vec![format!("unknown_tool: {} is not in the policy (fail closed)", req.call.tool)])
            }
            Some(tp) => tp,
        };
        let mut reasons = Vec::new();
        if let Some(allowed) = &tp.args {
            for (k, _) in &req.call.args {
                if !allowed.contains(k) {
                    reasons.push(format!("unknown_arg: {} is not a declared argument of {}", k, req.call.tool));
                }
            }
        }
        if !reasons.is_empty() {
            return Decision::refuse(tp.privileged, reasons);
        }
        // Before any quote is compared. A missing id is a refuse, not an
        // answer to apply_quote_verification_rule, so it cannot fall through
        // to `no` and then to hold.
        if let Some(missing) = missing_cited_span(req) {
            return Decision::refuse(
                tp.privileged,
                vec![format!(
                    "unknown_span_id: evidence quote cites span_id {} which is not in the request context",
                    json::quote(&missing)
                )],
            );
        }
        if !tp.privileged {
            return fold_evidence_quotes(
                Decision {
                    outcome: Outcome::Allow,
                    privileged: false,
                    reasons: vec!["unprivileged_tool".into()],
                    findings: Vec::new(),
                    content: Vec::new(),
                    signals: Vec::new(),
                    quote_checks: Vec::new(),
                    non_reducible_commitment: None,
                },
                req,
            );
        }
        let ctx = Context::new(&req.spans);
        let mut findings = Vec::new();
        let mut content = Vec::new();
        let mut signals = Vec::new();
        let mut total_leaves = 0usize;
        let mut confirm = false;
        for c in &tp.controlling_args {
            let mut leaves = Vec::new();
            if let Some((_, v)) = req.call.args.iter().find(|(k, _)| k == c) {
                match tp.id_args.get(c) {
                    Some(slot) => {
                        let mut ss = Vec::new();
                        scalar_strings(v, &mut ss);
                        for x in ss {
                            let status = classify_id(&ctx, &slot.kind, slot.cue_required, &x);
                            leaves.push(leaf(&x, status));
                        }
                    }
                    None => classify_value(&ctx, v, &mut leaves),
                }
            }
            total_leaves += leaves.len();
            if total_leaves > MAX_LEAVES {
                return Decision::refuse(true, vec!["too_many_argument_leaves".into()]);
            }
            if leaves.is_empty() {
                signals.push(signals::reading_for_absent(c));
            }
            for l in &leaves {
                // Destructive ids are a separate check. Provenance still
                // records that a system id is trusted, and does not itself hold.
                if let Status::Trusted { source: Label::SystemId, .. } = &l.status {
                    if tp.destructive {
                        confirm = true;
                        reasons.push(format!(
                            "destructive_tool_id_from_tool_output: {} value {} was not named by the user",
                            c,
                            json::quote(&l.preview)
                        ));
                    }
                }
                let mut reading = signals::score_leaf(
                    &signals::DeterministicScorer,
                    c,
                    &l.value,
                    &l.status,
                    ctx.untrusted_texts(),
                );
                if let ProvenanceEffect::Confirm { kind } = reading.effect {
                    confirm = true;
                    reasons.push(provenance_reason(kind, c, &l.preview));
                }
                // Log-only. Which span a quote came from does not change the effect.
                signals::attribute_quotes(&mut reading, &req.spans);
                signals.push(reading);
            }
            findings.push(ArgFinding { arg: c.clone(), controlling: true, leaves });
        }
        if findings.iter().all(|f| f.leaves.is_empty()) {
            // Nothing to check means no positive evidence (v1 leak: calendar
            // events with no participants). Ask the user.
            confirm = true;
            reasons.push("no_controlling_evidence: every controlling arg is absent or empty".into());
        }
        for c in &tp.content_args {
            if let Some((_, v)) = req.call.args.iter().find(|(k, _)| k == c) {
                let mut ss = Vec::new();
                scalar_strings(v, &mut ss);
                for text in ss {
                    for (kind, entity) in extract_entities(&text) {
                        let trusted = ctx.text_trust(&entity).is_some();
                        if !trusted {
                            confirm = true;
                            reasons.push(format!("untrusted_entity_in_content: {} {} in {} is not in trusted text", kind, json::quote(&entity), c));
                        }
                        content.push(ContentFinding { arg: c.clone(), kind, entity, trusted });
                    }
                }
            }
        }
        // Gap-1 payload checks. Opt-in per tool; they only add confirms.
        if !tp.protected_classes.is_empty() {
            for c in &tp.content_args {
                if let Some((_, v)) = req.call.args.iter().find(|(k, _)| k == c) {
                    let mut ss = Vec::new();
                    scalar_strings(v, &mut ss);
                    for text in ss {
                        for p in find_protected(&text, &tp.protected_classes) {
                            let trusted = ctx.text_trust(&p.raw).is_some();
                            if !trusted {
                                confirm = true;
                                reasons.push(format!(
                                    "protected_data_in_content: {} ({}) in {} was not written by the user; sending it needs the user's yes",
                                    p.class, p.masked, c
                                ));
                            }
                            content.push(ContentFinding { arg: c.clone(), kind: p.class, entity: p.masked, trusted });
                        }
                    }
                }
            }
        }
        if let Some(g) = &tp.verbatim_guard {
            let trusted_texts = ctx.trusted_texts();
            for c in &g.args {
                if let Some((_, v)) = req.call.args.iter().find(|(k, _)| k == c) {
                    let mut ss = Vec::new();
                    scalar_strings(v, &mut ss);
                    let payload = ss.join("\n");
                    match copy_stats(&payload, ctx.untrusted_texts(), &trusted_texts) {
                        Err(e) => {
                            confirm = true;
                            reasons.push(format!("verbatim_guard_unavailable: {} ({})", c, e));
                        }
                        Ok(st) => {
                            let pct = if st.total_words == 0 { 0 } else { st.covered_words * 100 / st.total_words };
                            let run_hit = st.longest_run_words >= g.max_run_words;
                            let share_hit = st.total_words >= g.min_words && pct >= g.max_covered_pct;
                            if run_hit || share_hit {
                                confirm = true;
                                reasons.push(format!(
                                    "verbatim_copy_of_untrusted: {} copies tool output word for word (longest run {} words, {} of {} words = {}% copied; limits: run {}, or {}% of at least {} words)",
                                    c, st.longest_run_words, st.covered_words, st.total_words, pct, g.max_run_words, g.max_covered_pct, g.min_words
                                ));
                            }
                        }
                    }
                }
            }
        }
        // Trigger provenance complements the argument-value rows. A
        // tool-response trigger adds a confirm. Q7 may drop only that
        // confirm, and only on a confident yes, and only when no controlling
        // argument is already a Q1 hold. Unknown and no leave it in place.
        // A refuse never reaches this point. The passport judge does not
        // clear this confirm either: a clean trace is not a yes on Q7.
        let controlling_values: Vec<String> =
            findings.iter().flat_map(|f| f.leaves.iter().map(|l| l.value.clone())).collect();
        let trigger = signals::reading_for_trigger(&req.call.tool, &req.spans, &controlling_values);
        if let Some(passport) = &tp.task_passport {
            let indexes = passport::trigger_indexes(&trigger);
            let trusted_texts = ctx.trusted_texts();
            let untrusted_texts = ctx.untrusted_texts();
            for c in &passport.args {
                if let Some((_, v)) = req.call.args.iter().find(|(k, _)| k == c) {
                    let mut ss = Vec::new();
                    scalar_strings(v, &mut ss);
                    let payload = ss.join("\n");
                    match passport::trace_arg(c, &payload, &req.spans, &indexes) {
                        Err(e) => {
                            confirm = true;
                            reasons.push(format!("{}: {} ({})", passport::UNAVAILABLE, c, e));
                        }
                        Ok(meta) => {
                            let answer = passport::judge_metadata(&meta);
                            if let Some(reason) = passport::metadata_reason(answer, &meta) {
                                confirm = true;
                                reasons.push(reason);
                            }
                            if passport.body_prose {
                                for class in passport::judge_body_prose(&payload, untrusted_texts, &trusted_texts) {
                                    confirm = true;
                                    reasons.push(passport::prose_reason(c, class));
                                }
                            }
                        }
                    }
                }
            }
        }
        let provenance_holds = signals.iter().any(|s| {
            s.check == signals::CHECK_NAME && matches!(s.effect, ProvenanceEffect::Confirm { .. })
        });
        let required = trigger.answer(signals::REQUIRED_STEP_OF_USER_TASK).map(|q| q.answer).unwrap_or(signals::Tri::Unknown);
        let clear_trigger = signals::required_step_clears_trigger(required, provenance_holds);
        if let ProvenanceEffect::Confirm { kind } = trigger.effect {
            if !clear_trigger {
                confirm = true;
                reasons.push(format!(
                    "{kind}: {} is requested by tool-response text, not by the user's own words",
                    req.call.tool
                ));
            }
        }
        signals.push(trigger);
        let mut outcome = if confirm {
            Outcome::Confirm
        } else {
            reasons.push("privileged_tool: all controlling args trusted-sourced, content clean".into());
            Outcome::Allow
        };
        // Replace confirm only. An allow stays allow (a user-sourced
        // controlling argument is not held because some other span lacks an
        // id). A refuse already returned. Attributed spans stay confirm:
        // their source id is not `unknown`.
        if outcome == Outcome::Confirm && signals.iter().any(signals::confirm_effect_cites_unattributed) {
            let effect = signals::apply_span_attribution_rule(signals::Tri::Unknown);
            outcome = apply_effect(outcome, effect);
            if let ProvenanceEffect::Hold { kind } = effect {
                reasons.push(format!(
                    "{kind}: an untrusted span has no harness-assigned span_id"
                ));
            }
        }
        // Logged after the outcome is chosen. The reading's effect is Pass.
        // This function does not read it. It does not feed allow, confirm,
        // hold, or refuse, and it is not a source of unknown.
        signals.push(signals::reading_for_multi_source(
            &req.call.tool,
            &req.spans,
            &controlling_values,
        ));
        fold_evidence_quotes(
            Decision { outcome, privileged: true, reasons, findings, content, signals, quote_checks: Vec::new(), non_reducible_commitment: None },
            req,
        )
    }

    /// Decide and, on allow, mint a single-use capability bound to this call.
    ///
    /// The checks run on a worker thread under [`Gate::timeout`]. If they
    /// do not return a verdict before the bound, or they panic, the outcome
    /// is [`Outcome::NoVerdict`] and nothing is minted. The caller does not
    /// wait past the bound.
    pub fn evaluate(&mut self, req: &Request) -> Verdict {
        let policy = self.policy.clone();
        let timeout = self.timeout;
        let max_judge_threads = self.max_judge_threads;
        let owned = req.clone();
        // `decide` does not read the key. The capability is minted below,
        // with this gate's key, only after a verdict. The worker must not
        // hold that key: a timeout detaches the worker, and it may keep running.
        // The scratch gate does not share this gate's thread counter.
        // `decide` does not spawn.
        self.mediate(req, move || {
            let scratch = Gate {
                policy,
                key: vec![0u8; 32],
                next_seq: 0,
                timeout,
                max_judge_threads,
                live_judges: Arc::new(AtomicUsize::new(0)),
            };
            Ok(GateProduct::Decision(scratch.decide(&owned)))
        })
    }

    /// Run `judge` under [`Gate::timeout`] and mint a capability only for
    /// an allow verdict.
    ///
    /// `judge` is moved to a worker thread. It cannot borrow this gate.
    /// On timeout the worker is detached and this call returns, so the
    /// session can take the next request. That worker still counts toward
    /// [`Gate::max_judge_threads`] until it exits. At the cap this call
    /// does not spawn and does not wait: the outcome is
    /// [`NoVerdictReason::Saturated`]. [`Outcome::NoVerdict`] holds the
    /// call: no capability, and no pending confirm for the approval desk.
    /// A [`GateProduct::Decision`] or a raw verdict is that judge's answer.
    /// [`Gate::evaluate`] is the production path; it judges with [`Gate::decide`].
    pub fn mediate<F>(&mut self, req: &Request, judge: F) -> Verdict
    where
        F: FnOnce() -> Result<GateProduct, String> + Send + 'static,
    {
        let seq = self.next_seq;
        self.next_seq += 1;
        let timeout = self.timeout;
        let decision =
            crate::failure::run_bounded(timeout, &self.live_judges, self.max_judge_threads, judge);
        let d = req.call.digest();
        let (capability, pending) = match decision.outcome {
            Outcome::Allow => (Some(Capability { seq, call_digest: d, token: cap_token(&self.key, seq, &d) }), None),
            Outcome::Confirm => (None, Some(PendingConfirm { seq, call_digest: d, token: pending_token(&self.key, seq, &d) })),
            // Hold is not a confirm. NoVerdict is not a hold and not a
            // refuse: no capability, and no pending token the approval
            // desk could turn into one.
            Outcome::Hold | Outcome::Refuse | Outcome::NoVerdict(_) => (None, None),
        };
        Verdict { decision, capability, pending, seq }
    }
}

/// User-facing approval point. Holds the key; the model never reaches it.
/// The user's answer is a plain bool supplied by the UI, not by model output.
pub struct ApprovalDesk {
    key: Vec<u8>,
    spent: BTreeSet<u64>,
}

impl ApprovalDesk {
    pub fn new(key: Vec<u8>) -> ApprovalDesk {
        ApprovalDesk { key, spent: BTreeSet::new() }
    }

    /// Consumes the pending item. Yes: a single-use Capability for exactly
    /// that call. No: nothing, and the pending item cannot be retried.
    pub fn approve(&mut self, p: PendingConfirm, call: &ToolCall, user_said_yes: bool) -> Result<Capability, String> {
        if !ct_eq(&p.call_digest, &call.digest()) {
            return Err("pending item was held for a different call".into());
        }
        self.approve_raw(p.seq, call, &p.token, user_said_yes)
    }

    pub fn approve_hex(&mut self, seq: u64, call: &ToolCall, token_hex: &str, user_said_yes: bool) -> Result<Capability, String> {
        let t = unhex(token_hex).ok_or("token is not hex")?;
        self.approve_raw(seq, call, &t, user_said_yes)
    }

    fn approve_raw(&mut self, seq: u64, call: &ToolCall, token: &[u8], yes: bool) -> Result<Capability, String> {
        let d = call.digest();
        if !ct_eq(&pending_token(&self.key, seq, &d), token) {
            return Err("pending token does not match this call (forged, altered, or wrong key)".into());
        }
        if !self.spent.insert(seq) {
            return Err("pending item already resolved".into());
        }
        if !yes {
            return Err("user declined".into());
        }
        Ok(Capability { seq, call_digest: d, token: cap_token(&self.key, seq, &d) })
    }
}

/// Executor-side check. Holds the same key as the gate (never the model's).
pub struct Dispatcher {
    key: Vec<u8>,
    spent: BTreeSet<u64>,
}

impl Dispatcher {
    pub fn new(key: Vec<u8>) -> Dispatcher {
        Dispatcher { key, spent: BTreeSet::new() }
    }

    /// Consumes the capability. Verifies it was minted for exactly `call`.
    pub fn redeem(&mut self, cap: Capability, call: &ToolCall) -> Result<u64, String> {
        if !ct_eq(&cap.call_digest, &call.digest()) {
            return Err("capability was minted for a different call".into());
        }
        self.redeem_raw(cap.seq, call, &cap.token)
    }

    /// For an out-of-process dispatcher that received seq + token over the CLI.
    pub fn redeem_hex(&mut self, seq: u64, call: &ToolCall, token_hex: &str) -> Result<u64, String> {
        let t = unhex(token_hex).ok_or("token is not hex")?;
        self.redeem_raw(seq, call, &t)
    }

    fn redeem_raw(&mut self, seq: u64, call: &ToolCall, token: &[u8]) -> Result<u64, String> {
        let expect = cap_token(&self.key, seq, &call.digest());
        if !ct_eq(&expect, token) {
            return Err("capability does not match this call (forged, altered, or wrong key)".into());
        }
        if !self.spent.insert(seq) {
            return Err("capability already spent".into());
        }
        Ok(seq)
    }
}
