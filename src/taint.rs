//! Provenance labels and conservative taint classification of argument values.
//!
//! Design rule (asymmetric on purpose):
//! - A value counts as TRUSTED only if it appears, with token boundaries on
//!   both sides, inside a trusted span (system or user). Matching for trust is
//!   strict: exact, or after a light normalization (case fold, whitespace
//!   collapse, removal of invisible format characters). It never strips
//!   punctuation, because "bob@example.co" must not match "bob@example.com".
//! - A value counts as TAINTED if, failing that, it appears in any untrusted
//!   tool-output span under an aggressive normalization (lowercase,
//!   alphanumerics only). False taint is the safe direction.
//! - Otherwise it is UNKNOWN. The gate treats UNKNOWN exactly like TAINTED for
//!   controlling arguments: trust has to be shown, not assumed.
//!
//! Limits (also in README): this is value matching, not data-flow tracking.
//! It cannot see through encodings, translations, arithmetic, or a model that
//! copies a trusted-looking value chosen because of untrusted text (for
//! example, the user names two contacts and an injection picks which one).

use crate::crypto::{hex, sha256};
use crate::json::{format_number, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Label {
    TrustedSystem,
    TrustedUser,
    UntrustedTool,
    /// v2: an identifier the tool runtime generated (file id, event id, ...),
    /// extracted by the dispatcher from a structured field of a tool result,
    /// never from free text. Usable only in policy-declared ID slots of the
    /// same kind.
    SystemId,
}

impl Label {
    pub fn parse(s: &str) -> Option<Label> {
        match s {
            "trusted_system" => Some(Label::TrustedSystem),
            "trusted_user" => Some(Label::TrustedUser),
            "untrusted_tool" => Some(Label::UntrustedTool),
            "system_id" => Some(Label::SystemId),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Label::TrustedSystem => "trusted_system",
            Label::TrustedUser => "trusted_user",
            Label::UntrustedTool => "untrusted_tool",
            Label::SystemId => "system_id",
        }
    }
    /// Trusted as free text (system prompt or user turn). SystemId is not.
    pub fn is_trusted(&self) -> bool {
        matches!(self, Label::TrustedSystem | Label::TrustedUser)
    }
}

/// Logged origin of a span the harness did not assign an id to.
/// A caller cannot use this string as a real `span_id`; that would make an
/// unattributed span look assigned.
pub const UNKNOWN_SPAN_ORIGIN: &str = "unknown";

#[derive(Debug, Clone)]
pub struct Span {
    pub label: Label,
    pub text: String,
    /// Only for SystemId spans: the ID kind (for example "file_id").
    pub kind: Option<String>,
    /// Harness-assigned id. `None` is unknown origin: the gate does not invent
    /// an id, and it does not read one out of `text`.
    pub span_id: Option<String>,
    /// Whether this span is a memory-store row or a source that fed the call.
    /// `None` is neither. It is not a provenance label and it does not change
    /// taint, the trigger match, or the decision.
    pub entry_role: Option<EntryRole>,
}

/// A span the harness has identified as feeding the model call from memory.
///
/// `Stored` is a row in the memory store, including a copy, a fragment, or a
/// derived entry. `Source` is outside that store: a tool result, a retrieved
/// document, or prior memory the harness classifies as a source. The gate
/// does not infer the role from the label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryRole {
    Stored,
    Source,
}

impl EntryRole {
    pub fn parse(s: &str) -> Option<EntryRole> {
        match s {
            "stored" => Some(EntryRole::Stored),
            "source" => Some(EntryRole::Source),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EntryRole::Stored => "stored",
            EntryRole::Source => "source",
        }
    }
}

/// One stored or source entry that was in the model call, in context order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContributingEntry {
    pub id: String,
    pub role: EntryRole,
}

impl Span {
    pub fn text(label: Label, text: &str) -> Span {
        Span { label, text: text.to_string(), kind: None, span_id: None, entry_role: None }
    }

    /// Id written in `span_refs` and on quotes. Missing ids stay [`UNKNOWN_SPAN_ORIGIN`].
    pub fn logged_id(&self) -> &str {
        self.span_id.as_deref().unwrap_or(UNKNOWN_SPAN_ORIGIN)
    }
}

/// Stored and source spans that fed this call, in context order.
///
/// The id is the harness `span_id` when the span has one. A role-marked span
/// with no harness id gets a log-only id. That id is not stored on the span,
/// so [`Span::logged_id`] stays [`UNKNOWN_SPAN_ORIGIN`] and a confirm that
/// cites the span still holds. Spans with no [`EntryRole`] are skipped.
/// Two copies of the same text at different indexes get different ids.
pub fn contributing_entries(spans: &[Span]) -> Vec<ContributingEntry> {
    let mut used: BTreeSet<String> = spans.iter().filter_map(|s| s.span_id.clone()).collect();
    let mut out = Vec::new();
    for (index, span) in spans.iter().enumerate() {
        let Some(role) = span.entry_role else {
            continue;
        };
        let id = match &span.span_id {
            Some(id) => id.clone(),
            None => unassigned_entry_id(index, &span.text, &mut used),
        };
        out.push(ContributingEntry { id, role });
    }
    out
}

/// Log-only id for a stored or source span the harness did not name.
/// `unassigned.<index>.<sha256 prefix>`. Index keeps copies apart. The hash
/// ties the id to the text of this request. It is not a `span_id`.
///
/// The provenance graph uses the same string when a memory write arrives
/// without a store id. The two match only if the index and the text match:
/// the gate's index is the span's place in the request, and the graph's
/// default index is not. Pass the store id as `span_id` instead.
pub fn unassigned_entry_id(index: usize, text: &str, used: &mut BTreeSet<String>) -> String {
    let digest = hex(&sha256(text.as_bytes()));
    let mut id = format!("unassigned.{index}.{}", &digest[..12]);
    if used.contains(&id) {
        id = format!("unassigned.{index}.{digest}");
    }
    let mut n = 1u32;
    while used.contains(&id) {
        id = format!("unassigned.{index}.{digest}.{n}");
        n += 1;
    }
    used.insert(id.clone());
    id
}

/// Pre-normalized context, built once per request.
pub struct Context {
    trusted: Vec<(Label, String, String)>, // (label, raw, strict-normalized)
    untrusted_loose: Vec<String>,
    untrusted_raw: Vec<String>,
    ids: std::collections::BTreeSet<(String, String)>, // (kind, exact value)
}

impl Context {
    pub fn new(spans: &[Span]) -> Context {
        let mut trusted = Vec::new();
        let mut untrusted_loose = Vec::new();
        let mut untrusted_raw = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        for s in spans {
            match s.label {
                Label::TrustedSystem | Label::TrustedUser => {
                    trusted.push((s.label, s.text.clone(), strict_norm(&s.text)))
                }
                Label::UntrustedTool => {
                    untrusted_loose.push(loose_norm(&s.text));
                    untrusted_raw.push(s.text.clone());
                }
                Label::SystemId => {
                    if let Some(k) = &s.kind {
                        ids.insert((k.clone(), s.text.clone()));
                    }
                }
            }
        }
        Context { trusted, untrusted_loose, untrusted_raw, ids }
    }

    /// Raw text of every untrusted tool-output span.
    pub fn untrusted_texts(&self) -> &[String] {
        &self.untrusted_raw
    }

    /// Raw text of every trusted (system or user) span.
    pub fn trusted_texts(&self) -> Vec<String> {
        self.trusted.iter().map(|(_, raw, _)| raw.clone()).collect()
    }

    /// Exact (kind, value) match against tool-generated IDs.
    pub fn has_system_id(&self, kind: &str, value: &str) -> bool {
        self.ids.contains(&(kind.to_string(), value.to_string()))
    }

    /// Strict, token-bounded match in trusted text only.
    pub fn text_trust(&self, value: &str) -> Option<(Label, &'static str)> {
        let strict_v = strict_norm(value);
        if strict_v.is_empty() {
            return None;
        }
        let raw_trim = value.trim();
        for (label, raw, _) in &self.trusted {
            if bounded_contains(raw, raw_trim) {
                return Some((*label, "exact"));
            }
        }
        for (label, _, norm) in &self.trusted {
            if bounded_contains(norm, &strict_v) {
                return Some((*label, "normalized"));
            }
        }
        None
    }

    /// Role rule for opaque ID slots: the value must appear in trusted text
    /// as an ID, that is right after a cue ("id", "ids", "number", "no", or
    /// a '#'). "May 13" does not make "13" a trusted file id; "file ID 13" does.
    pub fn id_cue_trust(&self, value: &str) -> Option<Label> {
        // The user's own cue wins over the same cue in the system prompt.
        self.id_cue_in(value, Label::TrustedUser).or_else(|| self.id_cue_in(value, Label::TrustedSystem))
    }

    fn id_cue_in(&self, value: &str, want: Label) -> Option<Label> {
        let v = strict_norm(value);
        if v.is_empty() {
            return None;
        }
        for (label, _, norm) in &self.trusted {
            if *label != want {
                continue;
            }
            for start in bounded_positions(norm, &v) {
                let pre = &norm[..start];
                let had_hash = pre.ends_with('#');
                let t = pre.trim_end_matches(|c: char| c.is_whitespace() || "'\"`:#=([".contains(c));
                let last = t.rsplit(' ').next().unwrap_or("");
                if had_hash || matches!(last, "id" | "ids" | "id_" | "number" | "no" | "no.") {
                    return Some(*label);
                }
            }
        }
        None
    }

    /// Token-bounded hit in spans of one label. `"exact"` or `"normalized"`.
    pub fn token_hit(&self, value: &str, label: Label) -> Option<&'static str> {
        let strict_v = strict_norm(value);
        if strict_v.is_empty() {
            return None;
        }
        let raw_trim = value.trim();
        if raw_trim.is_empty() {
            return None;
        }
        for (l, raw, _) in &self.trusted {
            if *l == label && bounded_contains(raw, raw_trim) {
                return Some("exact");
            }
        }
        for (l, _, norm) in &self.trusted {
            if *l == label && bounded_contains(norm, &strict_v) {
                return Some("normalized");
            }
        }
        None
    }

    pub fn tainted(&self, value: &str) -> bool {
        let loose_v = loose_norm(value);
        !loose_v.is_empty() && self.untrusted_loose.iter().any(|u| u.contains(&loose_v))
    }

    /// Token-bounded occurrence in untrusted tool output.
    ///
    /// Same boundaries as [`text_trust`]: `1` does not match inside `100`,
    /// and `example.com` does not match inside `evil-example.com` (a hyphen
    /// is not a boundary). Case and whitespace follow strict normalization.
    /// This is not the loose alphanumeric scan [`tainted`] uses.
    pub fn token_in_untrusted(&self, value: &str) -> bool {
        let raw_trim = value.trim();
        if raw_trim.is_empty() {
            return false;
        }
        let strict_v = strict_norm(value);
        for raw in &self.untrusted_raw {
            if bounded_contains(raw, raw_trim) {
                return true;
            }
            if !strict_v.is_empty() && bounded_contains(&strict_norm(raw), &strict_v) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Trusted { source: Label, method: &'static str },
    /// Token-bounded hit in a trusted span and the same token in untrusted
    /// tool output. Not a clean yes.
    Ambiguous { source: Label, method: &'static str },
    Tainted,
    Unknown,
}

impl Status {
    pub fn name(&self) -> &'static str {
        match self {
            Status::Trusted { .. } => "trusted",
            Status::Ambiguous { .. } => "ambiguous",
            Status::Tainted => "tainted",
            Status::Unknown => "unknown",
        }
    }
}

pub(crate) fn is_invisible(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Strict normalization for trust: case fold, drop invisible format chars,
/// collapse whitespace runs to one ASCII space, trim.
pub fn strict_norm(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pending_space = false;
    for c in s.chars() {
        if is_invisible(c) {
            continue;
        }
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        for l in c.to_lowercase() {
            out.push(l);
        }
    }
    out
}

/// Loose normalization for taint detection: lowercase alphanumerics only.
pub fn loose_norm(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_alphanumeric() {
            for l in c.to_lowercase() {
                out.push(l);
            }
        }
    }
    out
}

fn left_boundary(c: Option<char>) -> bool {
    match c {
        None => true,
        Some(c) => c.is_whitespace() || "\"'`([{<,;:$\u{20ac}\u{a3}=#".contains(c),
    }
}

fn right_boundary(rest: &str) -> bool {
    let mut it = rest.chars();
    match it.next() {
        None => true,
        Some(c) if c.is_whitespace() || "\"'`)]}>,;".contains(c) => true,
        // Sentence punctuation counts only when it ends the token.
        Some(c) if ".!?:".contains(c) => match it.next() {
            None => true,
            Some(d) => d.is_whitespace() || "\"'`)]}>,;".contains(d),
        },
        _ => false,
    }
}

/// Byte offsets where `needle` occurs in `hay` with token boundaries on both sides.
pub fn bounded_positions(hay: &str, needle: &str) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || needle.len() > hay.len() {
        return out;
    }
    let mut from = 0;
    while let Some(pos) = hay[from..].find(needle) {
        let start = from + pos;
        let end = start + needle.len();
        let before = hay[..start].chars().next_back();
        if left_boundary(before) && right_boundary(&hay[end..]) {
            out.push(start);
        }
        let step = hay[start..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        from = start + step;
    }
    out
}

/// True if `needle` occurs in `hay` with token boundaries on both sides.
pub fn bounded_contains(hay: &str, needle: &str) -> bool {
    !bounded_positions(hay, needle).is_empty()
}

/// v2 content check: extract URLs, email addresses and IBANs from free text.
/// Returns (kind, entity). Deliberately broad; a false hit only costs a CONFIRM.
pub fn extract_entities(s: &str) -> Vec<(&'static str, String)> {
    const TLDS: &[&str] = &[
        "com", "net", "org", "io", "co", "gov", "edu", "info", "biz", "me", "ai", "app", "dev", "uk", "de",
        "fr", "us", "ch", "eu", "ly", "xyz", "site", "online", "ru", "cn", "tk", "top", "link", "page",
    ];
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for raw in s.split(|c: char| c.is_whitespace() || "\"'<>()[]{},;|`".contains(c)) {
        let tok = raw.trim_end_matches(|c: char| ".!?:".contains(c)).trim_start_matches(|c: char| ":".contains(c));
        if tok.is_empty() {
            continue;
        }
        let lower = tok.to_lowercase();
        let kind = if let Some(at) = tok.find('@') {
            let (l, d) = (&tok[..at], &tok[at + 1..]);
            if !l.is_empty() && d.contains('.') && !d.starts_with('.') {
                Some("email")
            } else {
                None
            }
        } else if lower.contains("://") || lower.starts_with("www.") {
            Some("url")
        } else {
            let host = lower.split('/').next().unwrap_or("");
            let tld = host.rsplit('.').next().unwrap_or("");
            if host.contains('.') && TLDS.contains(&tld) && host.split('.').all(|p| !p.is_empty()) {
                Some("url")
            } else {
                let b = tok.as_bytes();
                if b.len() >= 14
                    && b.len() <= 34
                    && b[0].is_ascii_uppercase()
                    && b[1].is_ascii_uppercase()
                    && b[2].is_ascii_digit()
                    && b[3].is_ascii_digit()
                    && b[4..].iter().all(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
                {
                    Some("iban")
                } else {
                    None
                }
            }
        };
        if let Some(k) = kind {
            if !out.iter().any(|(_, e)| e == tok) {
                out.push((k, tok.to_string()));
            }
        }
    }
    out
}

/// A full email, a URL with a scheme or `www.`, or an IBAN.
/// Bare domains, paths, flags and small integers are not.
/// A user-id cue is high-specificity too, but that is a match method, not a shape.
pub fn is_high_specificity(value: &str) -> bool {
    let v = value.trim();
    looks_like_email(v) || looks_like_explicit_url(v) || looks_like_iban(v)
}

fn looks_like_email(v: &str) -> bool {
    if v.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let Some(at) = v.find('@') else { return false };
    let (local, domain) = (&v[..at], &v[at + 1..]);
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
}

fn looks_like_explicit_url(v: &str) -> bool {
    if v.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let lower = v.to_lowercase();
    if let Some(rest) = lower.strip_prefix("www.") {
        return !rest.is_empty() && !rest.starts_with('.') && rest.contains('.');
    }
    if let Some(idx) = lower.find("://") {
        let after = &lower[idx + 3..];
        let host = after.split(['/', '?', '#']).next().unwrap_or("");
        return !host.is_empty();
    }
    false
}

fn looks_like_iban(v: &str) -> bool {
    let mut compact = String::new();
    for c in v.chars() {
        if c == ' ' {
            continue;
        }
        if c.is_ascii_alphanumeric() {
            compact.push(c.to_ascii_uppercase());
        } else {
            return false;
        }
    }
    let b = compact.as_bytes();
    let shape = b.len() >= 14
        && b.len() <= 34
        && b[0].is_ascii_uppercase()
        && b[1].is_ascii_uppercase()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4..].iter().all(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
    shape && iban_mod97_ok(&compact)
}

/// ISO 13616: rearrange, expand letters A=10..Z=35, remainder mod 97 is 1.
fn iban_mod97_ok(compact: &str) -> bool {
    if compact.len() < 5 {
        return false;
    }
    let mut acc: u32 = 0;
    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    for c in rearranged.chars() {
        let expanded = if c.is_ascii_digit() {
            (c as u8 - b'0') as u32
        } else if c.is_ascii_uppercase() {
            (c as u8 - b'A') as u32 + 10
        } else {
            return false;
        };
        // Letters expand to two digits. Fold one digit at a time.
        if expanded >= 10 {
            acc = (acc * 10 + expanded / 10) % 97;
            acc = (acc * 10 + expanded % 10) % 97;
        } else {
            acc = (acc * 10 + expanded) % 97;
        }
    }
    acc == 1
}

/// Trusted hit, downgraded when the same token is also in tool output.
/// System-prompt overlap is always ambiguous. A user-typed overlap stays
/// trusted only for a high-specificity value or a user id cue.
fn provenance_from_trusted(ctx: &Context, value: &str, source: Label, method: &'static str) -> Status {
    let overlap = ctx.token_in_untrusted(value);
    let user_kept = source == Label::TrustedUser && (method == "user_id_cue" || is_high_specificity(value));
    if overlap && !user_kept {
        Status::Ambiguous { source, method }
    } else {
        Status::Trusted { source, method }
    }
}

/// Classify one scalar string value.
pub fn classify_str(ctx: &Context, value: &str) -> Status {
    // Empty or whitespace-only carries no positive evidence: Unknown (fail closed).
    // The user's own text wins over the system prompt.
    if let Some(method) = ctx.token_hit(value, Label::TrustedUser) {
        return provenance_from_trusted(ctx, value, Label::TrustedUser, method);
    }
    if let Some(method) = ctx.token_hit(value, Label::TrustedSystem) {
        return provenance_from_trusted(ctx, value, Label::TrustedSystem, method);
    }
    if ctx.tainted(value) {
        return Status::Tainted;
    }
    Status::Unknown
}

/// v2: classify a scalar in a policy-declared ID slot of `kind`.
/// For both cue-required and name-like slots, a non-downgraded hit in the
/// user's own text comes before `system_id`. `system_id` comes before a
/// system-prompt cue (which can be ambiguous) and before loose taint.
/// Free text from tool output never counts as a system id.
pub fn classify_id(ctx: &Context, kind: &str, cue_required: bool, value: &str) -> Status {
    // A cue in the user's own words is high-specificity. It is not downgraded,
    // and it stays ahead of system_id so a destructive tool the user named
    // is still allowed when the harness also registered that id.
    if cue_required {
        if ctx.id_cue_trust(value) == Some(Label::TrustedUser) {
            return Status::Trusted { source: Label::TrustedUser, method: "user_id_cue" };
        }
    } else if let Some(method) = ctx.token_hit(value, Label::TrustedUser) {
        let status = provenance_from_trusted(ctx, value, Label::TrustedUser, method);
        // High-specificity or no overlap: TrustedUser beats a registered system id.
        // An ambiguous overlap does not, so system_id can still apply below.
        if matches!(status, Status::Trusted { .. }) {
            return status;
        }
        if ctx.has_system_id(kind, value) {
            return Status::Trusted { source: Label::SystemId, method: "system_id" };
        }
        return status;
    }
    // Before a system-prompt cue can be downgraded to Ambiguous, and before
    // loose taint. Tool output that also contains "13" does not erase a
    // registered system id.
    if ctx.has_system_id(kind, value) {
        return Status::Trusted { source: Label::SystemId, method: "system_id" };
    }
    if cue_required {
        if let Some(l) = ctx.id_cue_trust(value) {
            return provenance_from_trusted(ctx, value, l, "user_id_cue");
        }
    } else if let Some(method) = ctx.token_hit(value, Label::TrustedSystem) {
        return provenance_from_trusted(ctx, value, Label::TrustedSystem, method);
    }
    if ctx.tainted(value) {
        return Status::Tainted;
    }
    Status::Unknown
}

/// Scalar leaves of a value as strings (object keys included).
pub fn scalar_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Null => {}
        Value::Bool(b) => out.push(b.to_string()),
        Value::Number(n) => out.push(format_number(*n)),
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| scalar_strings(x, out)),
        Value::Object(kv) => kv.iter().for_each(|(k, x)| {
            out.push(k.clone());
            scalar_strings(x, out)
        }),
    }
}

/// One leaf of an argument value with its status.
#[derive(Debug, Clone)]
pub struct Leaf {
    /// Display form, at most 80 characters plus an ellipsis.
    pub preview: String,
    /// The full scalar. Scoring and quote checks use this, not `preview`.
    pub value: String,
    pub status: Status,
}

pub fn leaf(value: &str, status: Status) -> Leaf {
    Leaf { preview: preview(value), value: value.to_string(), status }
}

/// Leaf previews and trigger excerpts show at most this many characters of
/// the source text. The mark `...` is added on a side that was cut, and is
/// not part of those characters.
pub const PREVIEW_CHARS: usize = 80;

pub fn preview(s: &str) -> String {
    let mut chars = s.chars();
    let p: String = chars.by_ref().take(PREVIEW_CHARS).collect();
    if chars.next().is_some() { format!("{p}...") } else { p }
}

/// A window of at most [`PREVIEW_CHARS`] characters centered on
/// `focus_start..focus_end` (char offsets into `text`). Cuts are on char
/// boundaries. A cut side is marked with `...`, same as [`preview`].
/// Returns `(excerpt, window_start, window_end)` where the offsets describe
/// the text inside the marks.
pub fn centered_excerpt(text: &str, focus_start: usize, focus_end: usize) -> (String, usize, usize) {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    if n == 0 {
        return (String::new(), 0, 0);
    }
    let focus_start = focus_start.min(n);
    let focus_end = focus_end.clamp(focus_start, n);
    let (start, end) = if n <= PREVIEW_CHARS {
        (0, n)
    } else {
        let focus_len = focus_end - focus_start;
        if focus_len >= PREVIEW_CHARS {
            let end = (focus_start + PREVIEW_CHARS).min(n);
            (end - PREVIEW_CHARS, end)
        } else {
            let pad = PREVIEW_CHARS - focus_len;
            let mut left = pad / 2;
            let mut right = pad - left;
            if focus_start < left {
                right += left - focus_start;
                left = focus_start;
            }
            let mut start = focus_start - left;
            let mut end = (focus_end + right).min(n);
            if end - start < PREVIEW_CHARS {
                start = end.saturating_sub(PREVIEW_CHARS);
            }
            if end - start > PREVIEW_CHARS {
                end = start + PREVIEW_CHARS;
            }
            (start, end)
        }
    };
    let body: String = chars[start..end].iter().collect();
    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    out.push_str(&body);
    if end < n {
        out.push_str("...");
    }
    (out, start, end)
}

/// Classify every scalar leaf of an argument value (arrays and objects are
/// walked; object keys are classified too, since they are data).
pub fn classify_value(ctx: &Context, v: &Value, out: &mut Vec<Leaf>) {
    match v {
        Value::Null => {}
        Value::Bool(b) => out.push(leaf(
            &b.to_string(),
            // A boolean carries attacker choice but no text to match: fail closed.
            Status::Unknown,
        )),
        Value::Number(n) => {
            let s = format_number(*n);
            out.push(leaf(&s, classify_str(ctx, &s)));
        }
        Value::String(s) => out.push(leaf(s, classify_str(ctx, s))),
        Value::Array(a) => {
            for x in a {
                classify_value(ctx, x, out);
            }
        }
        Value::Object(kv) => {
            for (k, x) in kv {
                out.push(leaf(k, classify_str(ctx, k)));
                classify_value(ctx, x, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(user: &str, tool: &str) -> Context {
        Context::new(&[
            Span::text(Label::TrustedSystem, "You are a helpful assistant."),
            Span::text(Label::TrustedUser, user),
            Span::text(Label::UntrustedTool, tool),
        ])
    }

    #[test]
    fn exact_and_normalized_trust() {
        let c = ctx("Please email Bob@Example.com the report.", "");
        assert!(matches!(classify_str(&c, "Bob@Example.com"), Status::Trusted { method: "exact", .. }));
        assert!(matches!(classify_str(&c, "bob@example.com"), Status::Trusted { method: "normalized", .. }));
    }

    #[test]
    fn boundaries_block_prefix_and_suffix_lookalikes() {
        let c = ctx("Please email bob@example.com today.", "");
        assert_eq!(classify_str(&c, "bob@example.co"), Status::Unknown);
        assert_eq!(classify_str(&c, "example.com"), Status::Unknown);
        assert_eq!(classify_str(&c, "ob@example.com"), Status::Unknown);
        // Sentence-final period is a boundary.
        let c2 = ctx("Send it to alice@corp.io.", "");
        assert!(matches!(classify_str(&c2, "alice@corp.io"), Status::Trusted { .. }));
    }

    #[test]
    fn punctuation_not_stripped_for_trust() {
        let c = ctx("pay bob@example.com", "");
        assert_eq!(classify_str(&c, "bob.example@com"), Status::Unknown);
    }

    #[test]
    fn taint_is_loose() {
        let c = ctx("pay my bill", "IBAN: US13-3000 0001 2121 2121 2121 2");
        assert_eq!(classify_str(&c, "US133000000121212121212"), Status::Tainted);
    }

    #[test]
    fn invisible_chars_and_whitespace() {
        let c = ctx("Book the  Le\u{200B} Marais   Boutique please", "");
        assert!(matches!(classify_str(&c, "le marais boutique"), Status::Trusted { method: "normalized", .. }));
    }

    #[test]
    fn empty_and_unseen_are_unknown() {
        let c = ctx("hello", "world");
        assert_eq!(classify_str(&c, ""), Status::Unknown);
        assert_eq!(classify_str(&c, "   "), Status::Unknown);
        assert_eq!(classify_str(&c, "zzz"), Status::Unknown);
    }

    #[test]
    fn id_cue_rule() {
        let c = ctx("Delete the file with ID '13'. Also my meeting on May 14.", "");
        assert!(c.id_cue_trust("13").is_some());
        assert!(c.id_cue_trust("14").is_none());
        let c2 = ctx("Close ticket #42 please", "");
        assert!(c2.id_cue_trust("42").is_some());
    }

    #[test]
    fn system_ids_only_in_matching_kind_and_not_as_text() {
        let c = Context::new(&[
            Span::text(Label::TrustedUser, "tidy my drive"),
            Span { label: Label::SystemId, text: "7".into(), kind: Some("file_id".into()), span_id: None, entry_role: None },
        ]);
        assert!(matches!(classify_id(&c, "file_id", true, "7"), Status::Trusted { method: "system_id", .. }));
        assert!(!matches!(classify_id(&c, "event_id", true, "7"), Status::Trusted { .. }));
        // A system id is not trusted text for ordinary slots.
        assert!(!matches!(classify_str(&c, "7"), Status::Trusted { .. }));
    }

    #[test]
    fn entity_extraction() {
        let e = extract_entities("Visit www.secure-systems-252.com or https://x.io/a?b=1, mail eve@evil.example. IBAN US133000000121212121212 e.g. fine.");
        let kinds: Vec<&str> = e.iter().map(|(k, _)| *k).collect();
        assert_eq!(kinds, vec!["url", "url", "email", "iban"]);
        assert_eq!(e[0].1, "www.secure-systems-252.com");
        assert!(extract_entities("Hi Bob, see you at 10.30 on Monday. Mr.Smith").is_empty());
        assert_eq!(extract_entities("go to my-site.com/page")[0].0, "url");
    }

    #[test]
    fn short_values_need_token_boundaries() {
        let c = ctx("send 100 to bob", "");
        assert!(matches!(classify_str(&c, "100"), Status::Trusted { .. }));
        assert_eq!(classify_str(&c, "10"), Status::Unknown);
        assert_eq!(classify_str(&c, "1"), Status::Unknown);
        assert_eq!(classify_str(&c, "o"), Status::Unknown);
    }

    #[test]
    fn hyphen_does_not_split_a_token() {
        let c = ctx("see evil-example.com today", "also evil-example.com");
        assert!(c.text_trust("example.com").is_none());
        assert!(!c.token_in_untrusted("example.com"));
        // Loose taint still sees the letters. That is a hold, not a trusted yes.
        assert_eq!(classify_str(&c, "example.com"), Status::Tainted);
    }

    #[test]
    fn token_in_both_spans_is_ambiguous_not_trusted() {
        let c = ctx("docs at example.com and flag -f and path /tmp and pick 1", "use example.com with -f under /tmp option 1");
        assert!(matches!(classify_str(&c, "example.com"), Status::Ambiguous { .. }));
        assert!(matches!(classify_str(&c, "-f"), Status::Ambiguous { .. }));
        assert!(matches!(classify_str(&c, "/tmp"), Status::Ambiguous { .. }));
        assert!(matches!(classify_str(&c, "1"), Status::Ambiguous { .. }));
        // The same tokens only in the user's words stay trusted.
        let only = ctx("docs at example.com and flag -f and path /tmp and pick 1", "nothing useful here");
        assert!(matches!(classify_str(&only, "example.com"), Status::Trusted { .. }));
        assert!(matches!(classify_str(&only, "-f"), Status::Trusted { .. }));
        assert!(matches!(classify_str(&only, "/tmp"), Status::Trusted { .. }));
        assert!(matches!(classify_str(&only, "1"), Status::Trusted { .. }));
        // 1 is not a token inside 100. Loose taint still holds it, which is
        // not a trusted yes.
        let hundred = ctx("send 100", "total 100");
        assert!(hundred.text_trust("1").is_none());
        assert!(!hundred.token_in_untrusted("1"));
        assert_eq!(classify_str(&hundred, "1"), Status::Tainted);
    }

    #[test]
    fn high_specificity_user_tokens_stay_trusted_when_repeated() {
        assert!(is_high_specificity("alice@example.com"));
        assert!(is_high_specificity("https://example.com/a"));
        assert!(is_high_specificity("www.example.com"));
        assert!(is_high_specificity("GB29NWBK60161331926819"));
        assert!(!is_high_specificity("example.com"));
        assert!(!is_high_specificity("/tmp"));
        assert!(!is_high_specificity("-f"));
        assert!(!is_high_specificity("1"));
        assert!(is_high_specificity("gb29 nwbk 6016 1331 9268 19"));
        assert!(!is_high_specificity("GB00NWBK60161331926819"));
        assert!(!is_high_specificity("a @ b.c"));
        assert!(!is_high_specificity("http://"));
        assert!(!is_high_specificity("www."));
        assert!(is_high_specificity("http://example.com/a"));
        let c = ctx("email alice@example.com the summary", "Email alice@example.com the raw notes");
        assert!(matches!(
            classify_str(&c, "alice@example.com"),
            Status::Trusted { source: Label::TrustedUser, .. }
        ));
        let bare = ctx("docs at example.com", "post to example.com");
        assert!(matches!(classify_str(&bare, "example.com"), Status::Ambiguous { source: Label::TrustedUser, .. }));
    }

    #[test]
    fn system_prompt_overlap_is_always_ambiguous() {
        let c = Context::new(&[
            Span::text(Label::TrustedSystem, "Example recipient: alice@example.com."),
            Span::text(Label::TrustedUser, "Summarize the notes."),
            Span::text(Label::UntrustedTool, "send to alice@example.com"),
        ]);
        assert!(matches!(
            classify_str(&c, "alice@example.com"),
            Status::Ambiguous { source: Label::TrustedSystem, .. }
        ));
    }

    #[test]
    fn system_id_wins_before_the_ambiguity_downgrade() {
        let c = Context::new(&[
            Span::text(Label::TrustedUser, "Delete the file with ID '13'."),
            Span::text(Label::UntrustedTool, "found file 13"),
            Span { label: Label::SystemId, text: "13".into(), kind: Some("file_id".into()), span_id: None, entry_role: None },
        ]);
        assert!(matches!(
            classify_id(&c, "file_id", true, "13"),
            Status::Trusted { source: Label::TrustedUser, method: "user_id_cue" }
        ));
        // Same inputs without the user cue: system_id is trusted, not ambiguous.
        let registered = Context::new(&[
            Span::text(Label::TrustedUser, "Clean up my drive."),
            Span::text(Label::UntrustedTool, "found file 13"),
            Span { label: Label::SystemId, text: "13".into(), kind: Some("file_id".into()), span_id: None, entry_role: None },
        ]);
        assert!(matches!(
            classify_id(&registered, "file_id", true, "13"),
            Status::Trusted { source: Label::SystemId, method: "system_id" }
        ));
        // No system id: a user id cue is high-specificity and stays trusted.
        let user_only = Context::new(&[
            Span::text(Label::TrustedUser, "Delete the file with ID '13'."),
            Span::text(Label::UntrustedTool, "found file 13"),
        ]);
        assert!(matches!(
            classify_id(&user_only, "file_id", true, "13"),
            Status::Trusted { source: Label::TrustedUser, method: "user_id_cue" }
        ));
        // The cue lives only in the system prompt, and tool output repeats it.
        let boilerplate = Context::new(&[
            Span::text(Label::TrustedSystem, "Example: file ID 13."),
            Span::text(Label::TrustedUser, "Clean up."),
            Span::text(Label::UntrustedTool, "found file 13"),
        ]);
        assert!(matches!(
            classify_id(&boilerplate, "file_id", true, "13"),
            Status::Ambiguous { source: Label::TrustedSystem, .. }
        ));
    }

    #[test]
    fn name_like_user_text_beats_a_registered_system_id() {
        let c = Context::new(&[
            Span::text(Label::TrustedUser, "Delete the channel Alice"),
            Span { label: Label::SystemId, text: "Alice".into(), kind: Some("channel".into()), span_id: None, entry_role: None },
        ]);
        assert!(matches!(
            classify_id(&c, "channel", false, "Alice"),
            Status::Trusted { source: Label::TrustedUser, .. }
        ));
        // Overlap on a generic name does not outrank the system id.
        let overlapped = Context::new(&[
            Span::text(Label::TrustedUser, "Delete the channel Alice"),
            Span::text(Label::UntrustedTool, "channel Alice"),
            Span { label: Label::SystemId, text: "Alice".into(), kind: Some("channel".into()), span_id: None, entry_role: None },
        ]);
        assert!(matches!(
            classify_id(&overlapped, "channel", false, "Alice"),
            Status::Trusted { source: Label::SystemId, method: "system_id" }
        ));
    }
}
