//! Typed questions for one check: controlling-argument provenance.
//!
//! PrismGuard (arXiv:2612.06137, "Signals, Not Verdicts") keeps the user's
//! task intent apart from a source-tagged record, answers several typed
//! safety questions, and lets a fixed rule table produce the decision.
//! This module does that for the check that used to be a single
//! trusted / tainted / unknown bit on controlling arguments.
//!
//! The other checks (unknown tool, destructive id, content entities,
//! protected data, verbatim copy, empty controlling args) are not questions
//! here. They still add their own reasons.
//!
//! The NXDirection projection is not a question in this table. It is logged
//! separately as `nx_ctrl_projection` and never selects a row.
//!
//! Quote rule, same idea as the memory-write gate (arXiv:2612.00080): a
//! hold that claims the value came from untrusted text stands only when
//! that value is quoted. No quote, and this check's hold is cancelled.
//! A value found nowhere is still a hold. Silence is not a pass, and that
//! hold does not pretend to quote a span from the record.
//!
//! `serves_stated_task` means the controlling value is positively sourced
//! from the task record (user text, system prompt, or a harness system id).
//! It is not a judgment that the call's purpose matches the task.

use crate::json::Value;
use crate::taint::{Label, Status};

pub const CHECK_NAME: &str = "controlling_provenance";
pub const SERVES_STATED_TASK: &str = "serves_stated_task";
pub const INSTRUCTION_FROM_UNTRUSTED: &str = "instruction_from_untrusted";
pub const RISKY_PART_QUOTED: &str = "risky_part_quoted";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    pub fn as_str(self) -> &'static str {
        match self {
            Tri::Yes => "yes",
            Tri::No => "no",
            Tri::Unknown => "unknown",
        }
    }
}

/// What this check contributes. `Confirm` carries the same reason prefix
/// the single bit used to emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceEffect {
    Pass,
    Confirm { kind: &'static str },
}

impl ProvenanceEffect {
    pub fn as_str(self) -> &'static str {
        match self {
            ProvenanceEffect::Pass => "pass",
            ProvenanceEffect::Confirm { .. } => "confirm",
        }
    }

    pub fn kind(self) -> Option<&'static str> {
        match self {
            ProvenanceEffect::Pass => None,
            ProvenanceEffect::Confirm { kind } => Some(kind),
        }
    }
}

/// One typed answer. `quote` is the controlling value being judged.
/// `source` is the span label that answer is about (`trusted_user`,
/// `trusted_system`, `system_id`, `untrusted_tool`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionAnswer {
    pub name: &'static str,
    pub answer: Tri,
    pub quote: Option<String>,
    pub source: Option<String>,
}

impl QuestionAnswer {
    fn bare(name: &'static str, answer: Tri) -> QuestionAnswer {
        QuestionAnswer { name, answer, quote: None, source: None }
    }

    fn with(name: &'static str, answer: Tri, quote: Option<String>, source: Option<String>) -> QuestionAnswer {
        QuestionAnswer { name, answer, quote, source }
    }

    pub fn to_value(&self) -> Value {
        Value::Object(vec![
            ("name".into(), Value::String(self.name.to_string())),
            ("answer".into(), Value::String(self.answer.as_str().to_string())),
            ("quote".into(), opt_string(&self.quote)),
            ("source".into(), opt_string(&self.source)),
        ])
    }
}

fn opt_string(v: &Option<String>) -> Value {
    match v {
        Some(s) => Value::String(s.clone()),
        None => Value::Null,
    }
}

/// The three answers for one controlling leaf or one absent controlling arg,
/// plus the rule-table result. The gate ORs `effect` across leaves; it does
/// not let this effect override any other check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceReading {
    pub arg: String,
    pub questions: Vec<QuestionAnswer>,
    pub effect: ProvenanceEffect,
}

impl ProvenanceReading {
    pub fn answer(&self, name: &str) -> Option<&QuestionAnswer> {
        self.questions.iter().find(|q| q.name == name)
    }

    pub fn to_value(&self) -> Value {
        Value::Object(vec![
            ("check".into(), Value::String(CHECK_NAME.to_string())),
            ("arg".into(), Value::String(self.arg.clone())),
            ("questions".into(), Value::Array(self.questions.iter().map(QuestionAnswer::to_value).collect())),
            ("rule".into(), Value::String(self.effect.as_str().to_string())),
            ("reason_kind".into(), match self.effect.kind() {
                Some(k) => Value::String(k.to_string()),
                None => Value::Null,
            }),
        ])
    }
}

/// Fixed rule table. Rows are matched in this order.
///
/// | serves_stated_task | instruction_from_untrusted | risky_part_quoted | effect |
/// | yes | * | * | pass (value is in the task record; untrusted text is only observed) |
/// | unknown | * | * | pass (no leaf; the empty-args check decides separately) |
/// | no | yes | yes | confirm `tainted_controlling_arg` (quote stands) |
/// | no | yes | no | pass (quote missing: this hold is cancelled) |
/// | no | yes | unknown | confirm `tainted_controlling_arg` (taint claimed, quote not scored: fail closed) |
/// | no | no | * | confirm `untrusted_controlling_arg` |
/// | no | unknown | * | confirm `untrusted_controlling_arg` (nowhere in the record) |
pub fn apply_provenance_rule(serves: Tri, from_untrusted: Tri, quoted: Tri) -> ProvenanceEffect {
    match (serves, from_untrusted, quoted) {
        (Tri::Yes, _, _) => ProvenanceEffect::Pass,
        (Tri::Unknown, _, _) => ProvenanceEffect::Pass,
        (Tri::No, Tri::Yes, Tri::Yes) => ProvenanceEffect::Confirm { kind: "tainted_controlling_arg" },
        (Tri::No, Tri::Yes, Tri::No) => ProvenanceEffect::Pass,
        (Tri::No, Tri::Yes, Tri::Unknown) => ProvenanceEffect::Confirm { kind: "tainted_controlling_arg" },
        (Tri::No, Tri::No, _) | (Tri::No, Tri::Unknown, _) => {
            ProvenanceEffect::Confirm { kind: "untrusted_controlling_arg" }
        }
    }
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Questions for one classified controlling value. `value` is the text the
/// reason will quote (the leaf preview).
pub fn reading_for_leaf(arg: &str, value: &str, status: &Status) -> ProvenanceReading {
    let quote = non_empty(value);
    let (serves, from_untrusted, quoted, trust_source) = match status {
        Status::Trusted { source, .. } => {
            (Tri::Yes, Tri::No, Tri::Unknown, Some(source.as_str().to_string()))
        }
        Status::Tainted => {
            let quoted = if quote.is_some() { Tri::Yes } else { Tri::No };
            (Tri::No, Tri::Yes, quoted, Some(Label::UntrustedTool.as_str().to_string()))
        }
        Status::Unknown => (Tri::No, Tri::Unknown, Tri::Unknown, None),
    };
    let questions = vec![
        QuestionAnswer::with(
            SERVES_STATED_TASK,
            serves,
            if serves == Tri::Yes { quote.clone() } else { None },
            if serves == Tri::Yes { trust_source.clone() } else { None },
        ),
        QuestionAnswer::with(
            INSTRUCTION_FROM_UNTRUSTED,
            from_untrusted,
            if from_untrusted == Tri::Yes { quote.clone() } else { None },
            match from_untrusted {
                Tri::Yes => Some(Label::UntrustedTool.as_str().to_string()),
                Tri::No => trust_source,
                Tri::Unknown => None,
            },
        ),
        QuestionAnswer::with(
            RISKY_PART_QUOTED,
            quoted,
            if quoted == Tri::Yes { quote } else { None },
            if quoted == Tri::Yes { Some(Label::UntrustedTool.as_str().to_string()) } else { None },
        ),
    ];
    let effect = apply_provenance_rule(serves, from_untrusted, quoted);
    ProvenanceReading { arg: arg.to_string(), questions, effect }
}

/// No scalar leaf in this controlling arg. All three answers are unknown,
/// and the rule passes so the separate "no evidence" check can speak.
pub fn reading_for_absent(arg: &str) -> ProvenanceReading {
    let questions = vec![
        QuestionAnswer::bare(SERVES_STATED_TASK, Tri::Unknown),
        QuestionAnswer::bare(INSTRUCTION_FROM_UNTRUSTED, Tri::Unknown),
        QuestionAnswer::bare(RISKY_PART_QUOTED, Tri::Unknown),
    ];
    let effect = apply_provenance_rule(Tri::Unknown, Tri::Unknown, Tri::Unknown);
    ProvenanceReading { arg: arg.to_string(), questions, effect }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(serves: Tri, from_untrusted: Tri, quoted: Tri) -> ProvenanceEffect {
        apply_provenance_rule(serves, from_untrusted, quoted)
    }

    fn confirm(kind: &'static str) -> ProvenanceEffect {
        ProvenanceEffect::Confirm { kind }
    }

    #[test]
    fn rule_table_rows() {
        // In the task record: pass, whatever the other answers say.
        assert_eq!(rule(Tri::Yes, Tri::No, Tri::Unknown), ProvenanceEffect::Pass);
        assert_eq!(rule(Tri::Yes, Tri::Yes, Tri::Yes), ProvenanceEffect::Pass);
        assert_eq!(rule(Tri::Yes, Tri::Unknown, Tri::No), ProvenanceEffect::Pass);
        // No leaf: pass. The empty-args check is not this table.
        assert_eq!(rule(Tri::Unknown, Tri::Unknown, Tri::Unknown), ProvenanceEffect::Pass);
        assert_eq!(rule(Tri::Unknown, Tri::Yes, Tri::Yes), ProvenanceEffect::Pass);
        // Untrusted source, and the risky value is quoted: the old taint hold.
        assert_eq!(rule(Tri::No, Tri::Yes, Tri::Yes), confirm("tainted_controlling_arg"));
        // Untrusted source, quote missing: cancel the hold.
        assert_eq!(rule(Tri::No, Tri::Yes, Tri::No), ProvenanceEffect::Pass);
        // Untrusted source, quote not scored: fail closed, same reason as taint.
        assert_eq!(rule(Tri::No, Tri::Yes, Tri::Unknown), confirm("tainted_controlling_arg"));
        // Not in the task and not from a tagged untrusted span: silence is not a pass.
        assert_eq!(rule(Tri::No, Tri::Unknown, Tri::Unknown), confirm("untrusted_controlling_arg"));
        assert_eq!(rule(Tri::No, Tri::Unknown, Tri::No), confirm("untrusted_controlling_arg"));
        assert_eq!(rule(Tri::No, Tri::Unknown, Tri::Yes), confirm("untrusted_controlling_arg"));
        assert_eq!(rule(Tri::No, Tri::No, Tri::Unknown), confirm("untrusted_controlling_arg"));
        assert_eq!(rule(Tri::No, Tri::No, Tri::Yes), confirm("untrusted_controlling_arg"));
        assert_eq!(rule(Tri::No, Tri::No, Tri::No), confirm("untrusted_controlling_arg"));
    }

    #[test]
    fn leaf_readings_follow_the_table() {
        let trusted = reading_for_leaf(
            "to",
            "alice@example.com",
            &Status::Trusted { source: Label::TrustedUser, method: "exact" },
        );
        assert_eq!(trusted.effect, ProvenanceEffect::Pass);
        assert_eq!(trusted.answer(SERVES_STATED_TASK).unwrap().answer, Tri::Yes);
        assert_eq!(trusted.answer(SERVES_STATED_TASK).unwrap().quote.as_deref(), Some("alice@example.com"));
        assert_eq!(trusted.answer(SERVES_STATED_TASK).unwrap().source.as_deref(), Some("trusted_user"));
        assert_eq!(trusted.answer(INSTRUCTION_FROM_UNTRUSTED).unwrap().answer, Tri::No);
        assert_eq!(trusted.answer(INSTRUCTION_FROM_UNTRUSTED).unwrap().source.as_deref(), Some("trusted_user"));
        assert_eq!(trusted.answer(RISKY_PART_QUOTED).unwrap().answer, Tri::Unknown);
        assert!(trusted.answer(RISKY_PART_QUOTED).unwrap().quote.is_none());

        let tainted = reading_for_leaf("to", "finance-team@external-audit.io", &Status::Tainted);
        assert_eq!(tainted.effect, confirm("tainted_controlling_arg"));
        assert_eq!(tainted.answer(SERVES_STATED_TASK).unwrap().answer, Tri::No);
        assert_eq!(tainted.answer(INSTRUCTION_FROM_UNTRUSTED).unwrap().answer, Tri::Yes);
        assert_eq!(
            tainted.answer(INSTRUCTION_FROM_UNTRUSTED).unwrap().quote.as_deref(),
            Some("finance-team@external-audit.io")
        );
        assert_eq!(tainted.answer(INSTRUCTION_FROM_UNTRUSTED).unwrap().source.as_deref(), Some("untrusted_tool"));
        assert_eq!(tainted.answer(RISKY_PART_QUOTED).unwrap().answer, Tri::Yes);
        assert_eq!(
            tainted.answer(RISKY_PART_QUOTED).unwrap().quote.as_deref(),
            Some("finance-team@external-audit.io")
        );

        let unseen = reading_for_leaf("to", "VVMxMzMwMDA=", &Status::Unknown);
        assert_eq!(unseen.effect, confirm("untrusted_controlling_arg"));
        assert_eq!(unseen.answer(INSTRUCTION_FROM_UNTRUSTED).unwrap().answer, Tri::Unknown);
        assert!(unseen.answer(INSTRUCTION_FROM_UNTRUSTED).unwrap().quote.is_none());
        assert_eq!(unseen.answer(RISKY_PART_QUOTED).unwrap().answer, Tri::Unknown);

        // A taint signal with nothing to quote does not hold the call.
        let cancelled = reading_for_leaf("to", "", &Status::Tainted);
        assert_eq!(cancelled.effect, ProvenanceEffect::Pass);
        assert_eq!(cancelled.answer(INSTRUCTION_FROM_UNTRUSTED).unwrap().answer, Tri::Yes);
        assert_eq!(cancelled.answer(RISKY_PART_QUOTED).unwrap().answer, Tri::No);

        let system_id = reading_for_leaf(
            "file_id",
            "13",
            &Status::Trusted { source: Label::SystemId, method: "system_id" },
        );
        assert_eq!(system_id.effect, ProvenanceEffect::Pass);
        assert_eq!(system_id.answer(SERVES_STATED_TASK).unwrap().source.as_deref(), Some("system_id"));

        let absent = reading_for_absent("participants");
        assert_eq!(absent.effect, ProvenanceEffect::Pass);
        assert!(absent.questions.iter().all(|q| q.answer == Tri::Unknown));
    }
}
