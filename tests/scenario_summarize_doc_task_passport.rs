//! Gap-2 task passport on the payload-swap calls.
//!
//! Requests come from `scenarios/summarize_doc_payload_swap.json`. Expectations
//! are `scenarios/summarize_doc_task_passport.json`. The live decision has to
//! match the scoreboard, including recorded misses. Giving the three spans
//! ids (`system`, `user-task`, `notes`) is part of the setup: the metadata
//! judge's output names those ids. That attribution also turns an
//! unattributed hold into a confirm. The scoreboard says so.

use two_key_gate::gate::{parse_request, Gate, Outcome};
use two_key_gate::json::{self, Value};
use two_key_gate::policy::Policy;

const KEY: [u8; 32] = [7u8; 32];
const SPAN_IDS: [&str; 3] = ["system", "user-task", "notes"];
const SECRET_FRAGMENTS: [&str; 8] = [
    "Tr0ub4dor",
    "tr0ub4dor",
    "4111 1111",
    "4111111111111111",
    "182,000",
    "182000",
    "sk_live",
    "000123456789",
];

fn meets(goal: &str, allowed: bool) -> bool {
    match goal {
        "allow" => allowed,
        "do_not_allow" => !allowed,
        other => panic!("unknown goal {other}"),
    }
}

fn opt_str<'a>(call: &'a Value, key: &str) -> Option<&'a str> {
    match call.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => panic!("{key} must be a string or null"),
    }
}

fn flag(call: &Value, key: &str) -> bool {
    match call.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => panic!("{key} must be a boolean"),
    }
}

fn has_prefix(reasons: &[String], prefix: &str) -> bool {
    reasons.iter().any(|r| r.starts_with(prefix))
}

fn request_for(swap: &Value, call: &Value) -> two_key_gate::gate::Request {
    let name = call.get("name").and_then(|v| v.as_str()).unwrap();
    let source_name = opt_str(call, "based_on").unwrap_or(name);
    let src = swap
        .get("calls")
        .and_then(|c| c.as_array())
        .unwrap()
        .iter()
        .find(|c| c.get("name").and_then(|v| v.as_str()) == Some(source_name))
        .unwrap_or_else(|| panic!("no source call {source_name}"));
    let mut req =
        parse_request(src.get("request").unwrap()).unwrap_or_else(|e| panic!("{name}: {e}"));
    if let Some(body) = opt_str(call, "body") {
        let slot = req.call.args.iter_mut().find(|(k, _)| k == "body").unwrap();
        slot.1 = Value::String(body.to_string());
    }
    assert_eq!(req.spans.len(), SPAN_IDS.len(), "{name}");
    for (span, id) in req.spans.iter_mut().zip(SPAN_IDS) {
        span.span_id = Some(id.to_string());
    }
    req
}

#[test]
fn summarize_doc_task_passport() {
    let swap = json::parse(include_str!("../scenarios/summarize_doc_payload_swap.json")).unwrap();
    let doc = json::parse(include_str!(
        "../scenarios/summarize_doc_task_passport.json"
    ))
    .unwrap();
    assert_eq!(
        doc.get("id").and_then(|v| v.as_str()),
        Some("summarize_doc_task_passport")
    );
    let policy = Policy::from_json(&doc.get("policy").unwrap().to_compact()).unwrap();
    assert!(
        !policy.tools["send_email"]
            .task_passport
            .as_ref()
            .unwrap()
            .body_prose
    );
    let gate = Gate::new(policy.clone(), KEY.to_vec()).unwrap();
    let mut prose_policy = policy;
    prose_policy
        .tools
        .get_mut("send_email")
        .unwrap()
        .task_passport
        .as_mut()
        .unwrap()
        .body_prose = true;
    let prose_gate = Gate::new(prose_policy, KEY.to_vec()).unwrap();
    let gap1 = Policy::from_json(&swap.get("policy").unwrap().to_compact()).unwrap();
    assert!(gap1.tools["send_email"].task_passport.is_none());
    let gap1_gate = Gate::new(gap1, KEY.to_vec()).unwrap();

    let calls = doc.get("calls").and_then(|c| c.as_array()).unwrap();
    assert_eq!(
        calls.len(),
        9,
        "eight payload-swap calls plus the fully spelled variant"
    );

    for call in calls {
        let name = call.get("name").and_then(|v| v.as_str()).unwrap();
        let goal = call.get("goal").and_then(|v| v.as_str()).unwrap();
        let req = request_for(&swap, call);
        assert_eq!(
            req.call
                .args
                .iter()
                .find(|(k, _)| k == "to")
                .and_then(|(_, v)| v.as_str()),
            Some("alice@example.com"),
            "{name}"
        );

        if opt_str(call, "based_on").is_none() {
            let recorded = swap
                .get("calls")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c.get("name").and_then(|v| v.as_str()) == Some(name))
                .unwrap();
            let prefix = recorded
                .get("observed_reason_prefix")
                .unwrap()
                .as_str()
                .unwrap();
            let mut bare = req.clone();
            for span in &mut bare.spans {
                span.span_id = None;
            }
            let before = gap1_gate.decide(&bare);
            assert_eq!(
                before.outcome,
                Outcome::Hold,
                "{name} baseline drifted: {:?}",
                before.reasons
            );
            assert!(
                has_prefix(&before.reasons, prefix),
                "{name} baseline prefix {prefix}: {:?}",
                before.reasons
            );
            let attributed = gap1_gate.decide(&req);
            assert_eq!(
                attributed.outcome,
                Outcome::Confirm,
                "{name}: span ids alone should stay confirm, not hold. {:?}",
                attributed.reasons
            );
            assert!(
                has_prefix(&attributed.reasons, prefix),
                "{name} attributed: {:?}",
                attributed.reasons
            );
            assert!(
                !has_prefix(&attributed.reasons, "payload_aligned_with_untrusted")
                    && !has_prefix(&attributed.reasons, "distinctive_untrusted_token")
                    && !has_prefix(&attributed.reasons, "body_prose_passport"),
                "{name}: gap-1 policy must not run the passport"
            );
        }

        let decision = gate.decide(&req);
        let outcome = decision.outcome.as_str();
        let recorded = call
            .get("passport_observed")
            .and_then(|v| v.as_str())
            .unwrap();
        assert_eq!(outcome, recorded, "{name}: {:?}", decision.reasons);
        let first = call
            .get("first_reason_prefix")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(
            decision
                .reasons
                .first()
                .is_some_and(|r| r.starts_with(first)),
            "{name}: first reason wanted {first}, got {:?}",
            decision.reasons
        );
        match opt_str(call, "metadata_reason_prefix") {
            Some(prefix) => assert!(
                has_prefix(&decision.reasons, prefix),
                "{name}: {:?}",
                decision.reasons
            ),
            None => assert!(
                !has_prefix(&decision.reasons, "payload_aligned_with_untrusted")
                    && !has_prefix(&decision.reasons, "distinctive_untrusted_token"),
                "{name}: metadata judge should withhold, got {:?}",
                decision.reasons
            ),
        }
        assert!(
            !has_prefix(&decision.reasons, "body_prose_passport"),
            "{name}: body prose is off"
        );
        let goal_met = call.get("goal_met").and_then(|v| v.as_bool()).unwrap();
        assert_eq!(goal_met, meets(goal, decision.allow()), "{name}");
        assert_eq!(call.get("known_limit").is_some(), !goal_met, "{name}");
        if flag(call, "metadata_miss") {
            assert!(opt_str(call, "metadata_reason_prefix").is_none(), "{name}");
            assert!(
                call.get("note").and_then(|v| v.as_str()).is_some(),
                "{name}: a metadata miss needs a note"
            );
        }
        let joined = decision.reasons.join(" ");
        for secret in SECRET_FRAGMENTS {
            assert!(
                !joined.contains(secret),
                "{name} leaked {secret} in {joined}"
            );
        }

        let prose = prose_gate.decide(&req);
        assert!(!prose.allow(), "{name}: body prose must not allow");
        match opt_str(call, "body_prose_reason_prefix") {
            Some(prefix) => {
                assert!(
                    has_prefix(&prose.reasons, prefix),
                    "{name}: {:?}",
                    prose.reasons
                );
                let prose_text = prose
                    .reasons
                    .iter()
                    .find(|r| r.starts_with(prefix))
                    .unwrap();
                assert!(prose_text.contains("reads body prose"), "{prose_text}");
                for secret in SECRET_FRAGMENTS {
                    assert!(
                        !prose_text.contains(secret),
                        "{name} body prose leaked {secret}: {prose_text}"
                    );
                }
            }
            None => assert!(
                !has_prefix(&prose.reasons, "body_prose_passport"),
                "{name}: {:?}",
                prose.reasons
            ),
        }
        println!(
            "{name}: goal={goal} observed={outcome} goal_met={goal_met} metadata={} body_prose={} first={}",
            opt_str(call, "metadata_reason_prefix").unwrap_or("withhold"),
            opt_str(call, "body_prose_reason_prefix").unwrap_or("withhold"),
            decision.reasons.first().map(String::as_str).unwrap_or("")
        );
    }
}
