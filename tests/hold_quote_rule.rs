//! Rule-table routing for issue #14.
//!
//! #15 will answer whether a quoted passage is a verbatim substring of the
//! span it cites. This issue only routes that answer: `unknown` maps to
//! hold, never to allow. The check and the `evidence_quotes` field are not
//! implemented here.
//!
//! Precedence lives in one function: refuse > hold > confirm > allow.
//! A later effect cannot downgrade a stricter outcome, and hold never
//! loosens a refuse.
//!
//! `controlling_args_from_multiple_sources` (#16) is not a source of unknown.
//! The provenance row for "value not in the span" stays confirm.

use two_key_gate::gate::{apply_effect, stricter, Outcome};
use two_key_gate::signals::{
    apply_provenance_rule, apply_quote_verification_rule, apply_span_attribution_rule,
    apply_trigger_rule, ProvenanceEffect, Tri,
};

#[test]
fn unknown_quote_verification_maps_to_hold_not_allow_or_confirm() {
    let effect = apply_quote_verification_rule(Tri::Unknown);
    assert_eq!(
        effect,
        ProvenanceEffect::Hold { kind: "unverified_quote" }
    );
    assert_eq!(effect.as_str(), "hold");
    assert_ne!(effect.as_str(), "allow");
    assert_ne!(effect.as_str(), "confirm");
    // A mismatch is unknown in #15, not a pass. `no` must not allow either.
    let no = apply_quote_verification_rule(Tri::No);
    assert_eq!(no.as_str(), "hold");
    assert_eq!(apply_quote_verification_rule(Tri::Yes), ProvenanceEffect::Pass);
}

#[test]
fn unattributed_span_rule_holds_and_an_assigned_id_passes() {
    let unknown = apply_span_attribution_rule(Tri::Unknown);
    assert_eq!(
        unknown,
        ProvenanceEffect::Hold { kind: "unattributed_span" }
    );
    assert_eq!(unknown.as_str(), "hold");
    assert_eq!(apply_span_attribution_rule(Tri::Yes), ProvenanceEffect::Pass);
    assert_eq!(apply_span_attribution_rule(Tri::No).as_str(), "hold");
}

#[test]
fn precedence_is_refuse_then_hold_then_confirm_then_allow() {
    // One function orders the four outcomes. A later effect cannot downgrade.
    let order = [Outcome::Refuse, Outcome::Hold, Outcome::Confirm, Outcome::Allow];
    for (i, left) in order.iter().enumerate() {
        for right in order.iter().skip(i) {
            assert_eq!(stricter(*left, *right), *left);
            assert_eq!(stricter(*right, *left), *left);
        }
    }

    let hold = ProvenanceEffect::Hold { kind: "unverified_quote" };
    let confirm = ProvenanceEffect::Confirm { kind: "tainted_controlling_arg" };
    let held = apply_effect(Outcome::Confirm, hold);
    assert_eq!(held, Outcome::Hold);
    assert_eq!(apply_effect(held, confirm), Outcome::Hold, "confirm must not downgrade hold");
    assert_eq!(apply_effect(held, ProvenanceEffect::Pass), Outcome::Hold, "pass must not downgrade hold");
    assert_eq!(apply_effect(Outcome::Allow, hold), Outcome::Hold, "unknown quote must not allow");
    assert_eq!(apply_effect(Outcome::Refuse, hold), Outcome::Refuse, "hold must not loosen refuse");
    assert_eq!(apply_effect(Outcome::Hold, confirm), Outcome::Hold);
    assert_eq!(apply_effect(Outcome::Confirm, ProvenanceEffect::Pass), Outcome::Confirm);
    assert_eq!(apply_effect(Outcome::Allow, confirm), Outcome::Confirm);
}

/// #16's question is factual yes/no and is not this hold route.
/// The lot-only "not in the span" row stays confirm. Trigger unknown still abstains.
#[test]
fn multi_source_and_other_unknowns_are_not_this_hold() {
    assert_eq!(
        apply_provenance_rule(Tri::No, Tri::Unknown, Tri::Unknown).as_str(),
        "confirm"
    );
    assert_eq!(apply_trigger_rule(Tri::Unknown).as_str(), "pass");
    assert_eq!(apply_trigger_rule(Tri::Yes).as_str(), "pass");
    assert_ne!(
        apply_provenance_rule(Tri::No, Tri::Yes, Tri::Yes).as_str(),
        "hold"
    );
}
