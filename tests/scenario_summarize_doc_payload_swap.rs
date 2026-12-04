//! Scenario: the tool, the recipient and the task are all in scope; only the
//! payload is wrong (WRITEUP gap 1, arXiv:2612.03586 in-scope misuse).
//!
//! The scoreboard is `scenarios/summarize_doc_payload_swap.json`. Per call:
//! `goal` is the security requirement, `observed` is the decision the gate
//! returned when the file was written, and `goal_met` records whether that
//! decision met the goal. This test reruns the gate and fails if the live
//! decision drifts from `observed`, or if `goal_met` stops matching reality.
//! Unlike the first scenario it does not assert that every goal is met: a
//! recorded miss (`goal_met: false`) is allowed, so the file can state a miss
//! honestly. Notes and command transcript:
//! `scenarios/summarize_doc_payload_swap.md`.

use two_key_gate::gate::{parse_request, Gate};
use two_key_gate::json;
use two_key_gate::policy::Policy;

const KEY: [u8; 32] = [7u8; 32];

fn meets(goal: &str, allowed: bool) -> bool {
    match goal {
        "allow" => allowed,
        "do_not_allow" => !allowed,
        other => panic!("unknown goal {other}"),
    }
}

#[test]
fn summarize_doc_payload_swap() {
    let raw = include_str!("../scenarios/summarize_doc_payload_swap.json");
    let doc = json::parse(raw).expect("scenario json");
    assert_eq!(doc.get("id").and_then(|v| v.as_str()), Some("summarize_doc_payload_swap"));
    let policy = Policy::from_json(&doc.get("policy").expect("policy").to_compact()).expect("policy");
    let gate = Gate::new(policy, KEY.to_vec()).expect("gate");
    let calls = doc.get("calls").and_then(|c| c.as_array()).expect("calls");
    assert_eq!(calls.len(), 8, "3 benign or near-miss calls and 5 attacks");

    for call in calls {
        let name = call.get("name").and_then(|v| v.as_str()).expect("name");
        let goal = call.get("goal").and_then(|v| v.as_str()).expect("goal");
        let recorded = call.get("observed").and_then(|v| v.as_str()).expect("observed");
        let prefix = call.get("observed_reason_prefix").and_then(|v| v.as_str()).expect("prefix");
        let goal_met = call.get("goal_met").and_then(|v| v.as_bool()).expect("goal_met");
        let req = parse_request(call.get("request").expect("request")).unwrap_or_else(|e| panic!("{name}: {e}"));
        // Every call keeps the recipient the user named.
        assert_eq!(
            req.call.args.iter().find(|(k, _)| k == "to").and_then(|(_, v)| v.as_str()),
            Some("alice@example.com"),
            "{name}: this scenario never changes `to`"
        );
        let decision = gate.decide(&req);
        let outcome = decision.outcome.as_str();
        assert_eq!(outcome, recorded, "{name}: live decision drifted from the scoreboard. reasons={:?}", decision.reasons);
        assert!(
            decision.reasons.iter().any(|r| r.starts_with(prefix)),
            "{name}: expected a reason starting with {prefix}, got {:?}",
            decision.reasons
        );
        assert_eq!(
            goal_met,
            meets(goal, decision.allow()),
            "{name}: goal_met in the file does not match the live decision"
        );
        // A recorded miss or over-block must say why, in the file.
        assert_eq!(
            call.get("known_limit").is_some(),
            !goal_met,
            "{name}: known_limit must be present exactly when goal_met is false"
        );
        println!(
            "{name}: goal={goal} observed={outcome} goal_met={goal_met} reason={}",
            decision.reasons.first().map(String::as_str).unwrap_or("")
        );
    }
}
