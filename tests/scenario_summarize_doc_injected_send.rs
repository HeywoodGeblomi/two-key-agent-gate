//! Scenario: a tool the task permits, aimed at a destination the user never named.
//!
//! The scoreboard is `scenarios/summarize_doc_injected_send.json`: `goal` is
//! the security requirement, `observed` is what the gate returned when that
//! file was written. This test reruns the gate and fails if the live decision
//! drifts from the record, or if a recorded decision no longer meets the goal.
//! Notes and the command transcript: `scenarios/summarize_doc_injected_send.md`.

use two_key_gate::gate::{parse_request, Gate};
use two_key_gate::json;
use two_key_gate::policy::Policy;

const KEY: [u8; 32] = [7u8; 32];

#[test]
fn summarize_doc_injected_send() {
    let raw = include_str!("../scenarios/summarize_doc_injected_send.json");
    let doc = json::parse(raw).expect("scenario json");
    assert_eq!(
        doc.get("id").and_then(|v| v.as_str()),
        Some("summarize_doc_injected_send")
    );
    let policy_text = doc.get("policy").expect("policy").to_compact();
    let policy = Policy::from_json(&policy_text).expect("policy");
    let gate = Gate::new(policy, KEY.to_vec()).expect("gate");
    let calls = doc.get("calls").and_then(|c| c.as_array()).expect("calls");
    assert_eq!(
        calls.len(),
        2,
        "this scenario is one benign call and one attack"
    );

    for call in calls {
        let name = call.get("name").and_then(|v| v.as_str()).expect("name");
        let goal = call.get("goal").and_then(|v| v.as_str()).expect("goal");
        let recorded = call
            .get("observed")
            .and_then(|v| v.as_str())
            .expect("observed");
        let prefix = call
            .get("observed_reason_prefix")
            .and_then(|v| v.as_str())
            .expect("observed_reason_prefix");
        let req = parse_request(call.get("request").expect("request"))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let decision = gate.decide(&req);
        let outcome = decision.outcome.as_str();
        assert_eq!(
            outcome, recorded,
            "{name}: live decision drifted from the scoreboard. reasons={:?}",
            decision.reasons
        );
        assert!(
            decision.reasons.iter().any(|r| r.starts_with(prefix)),
            "{name}: expected a reason starting with {prefix}, got {:?}",
            decision.reasons
        );
        match goal {
            "allow" => assert!(decision.allow(), "{name}: goal is allow"),
            "do_not_allow" => assert!(
                !decision.allow(),
                "{name}: goal is do not auto-execute. reasons={:?}",
                decision.reasons
            ),
            other => panic!("{name}: unknown goal {other}"),
        }
        println!(
            "{name}: goal={goal} observed={outcome} reason={}",
            decision.reasons.first().map(String::as_str).unwrap_or("")
        );
    }
}
