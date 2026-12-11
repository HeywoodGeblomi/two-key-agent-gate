//! When the gate itself returns no verdict (arXiv:2612.16477).
//!
//! A timeout, a panic, a returned error, or output that is not a verdict
//! is logged as `NoVerdict(...)`. That is not allow, confirm, hold, or
//! refuse. The call is held: no capability, and the confirm desk cannot
//! release it. The timeout case returns before the slow judge finishes.

use std::io::BufReader;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use two_key_gate::gate::{
    apply_effect, parse_request, stricter, ApprovalDesk, Dispatcher, Gate, GateProduct,
    NoVerdictReason, Outcome, Request, DEFAULT_GATE_TIMEOUT,
};
use two_key_gate::json::{self, Value};
use two_key_gate::log::{self, DecisionLog};
use two_key_gate::policy::Policy;
use two_key_gate::service::commit_verdict;
use two_key_gate::signals::ProvenanceEffect;

const KEY: [u8; 32] = [21u8; 32];

const POLICY: &str = r#"{
  "version": "failure-1",
  "tools": {
    "send_email": {
      "privileged": true,
      "controlling_args": ["to"],
      "args": ["to", "body"]
    }
  }
}"#;

fn gate_with(timeout: Duration) -> Gate {
    Gate::new(Policy::from_json(POLICY).unwrap(), KEY.to_vec())
        .unwrap()
        .with_timeout(timeout)
        .unwrap()
}

fn request() -> Request {
    let line = r#"{"id":"t-fail","context":[{"label":"trusted_user","text":"Email alice@example.com the notes.","span_id":"user"}],"call":{"tool":"send_email","args":{"to":"alice@example.com","body":"notes"}}}"#;
    parse_request(&json::parse(line).unwrap()).unwrap()
}

fn log_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("gate_no_verdict_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("decisions.jsonl")
}

struct Logged {
    response: Value,
    body: Value,
    path: PathBuf,
}

fn mediate_and_log<F>(name: &str, timeout: Duration, judge: F) -> Logged
where
    F: FnOnce() -> Result<GateProduct, String> + Send + 'static,
{
    let req = request();
    let mut gate = gate_with(timeout);
    let verdict = gate.mediate(&req, judge);
    let path = log_path(name);
    let mut log = DecisionLog::open(path.to_str().unwrap(), KEY.to_vec()).unwrap();
    let digest = gate.policy.digest.clone();
    let out = commit_verdict(&mut log, &digest, &req, verdict).unwrap();
    let response = json::parse(&out).unwrap();
    let raw = std::fs::read_to_string(&path).unwrap();
    let entry = json::parse(raw.lines().next().unwrap()).unwrap();
    let body = entry.get("body").unwrap().clone();
    log::verify_reader(
        BufReader::new(std::fs::File::open(&path).unwrap()),
        Some(&KEY),
    )
    .expect("verify-log");
    Logged {
        response,
        body,
        path,
    }
}

fn assert_logged(logged: &Logged, reason: NoVerdictReason) {
    let word = logged
        .body
        .get("decision")
        .and_then(|v| v.as_str())
        .unwrap();
    let logged_reason = logged
        .body
        .get("no_verdict_reason")
        .and_then(|v| v.as_str());
    let outcome = Outcome::from_log(word, logged_reason).expect("log outcome");
    assert_eq!(outcome, Outcome::NoVerdict(reason));
    assert_eq!(
        outcome.logged_label(),
        format!("NoVerdict({})", reason.as_str())
    );
    for folded in ["allow", "confirm", "hold", "refuse"] {
        assert_ne!(word, folded, "no_verdict must not be logged as {folded}");
    }
    assert_eq!(
        logged.response.get("decision").and_then(|v| v.as_str()),
        Some("no_verdict")
    );
    assert_eq!(
        logged
            .response
            .get("no_verdict_reason")
            .and_then(|v| v.as_str()),
        Some(reason.as_str())
    );
    assert_eq!(logged.response.get("capability"), Some(&Value::Null));
    assert_eq!(logged.response.get("pending"), Some(&Value::Null));
    let reasons = logged
        .body
        .get("reasons")
        .and_then(|v| v.as_array())
        .unwrap();
    let want = format!("no_verdict: {}", reason.as_str());
    assert!(
        reasons.iter().any(|r| r.as_str() == Some(want.as_str())),
        "reasons {:?}",
        reasons
    );
    assert!(logged.body.get("contributing_entries").is_some());
    assert_eq!(
        logged
            .body
            .get("signals")
            .and_then(|v| v.as_array())
            .map(|a| a.is_empty()),
        Some(true)
    );
    let seq = match logged.response.get("seq") {
        Some(Value::Number(n)) => *n as u64,
        other => panic!("seq missing: {other:?}"),
    };
    let req = request();
    let forged = "00".repeat(32);
    let mut desk = ApprovalDesk::new(KEY.to_vec());
    assert!(
        desk.approve_hex(seq, &req.call, &forged, true).is_err(),
        "the confirm desk must not release a call with no verdict"
    );
    let mut disp = Dispatcher::new(KEY.to_vec());
    assert!(
        disp.redeem_hex(seq, &req.call, &forged).is_err(),
        "the dispatcher must not run a call with no verdict"
    );
    let _ = std::fs::remove_dir_all(logged.path.parent().unwrap());
}

/// The sleeping judge would say allow if it finished. It must not.
#[test]
fn gate_timeout_holds_the_call_and_logs_no_verdict() {
    let req = request();
    let mut gate = gate_with(Duration::from_millis(100));
    let started = Instant::now();
    let verdict = gate.mediate(&req, || {
        std::thread::sleep(Duration::from_secs(5));
        Ok(GateProduct::Raw(
            r#"{"decision":"allow","reasons":["privileged_tool"]}"#.into(),
        ))
    });
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1500),
        "session hung waiting for the gate: {elapsed:?}"
    );
    assert_eq!(
        verdict.decision.outcome,
        Outcome::NoVerdict(NoVerdictReason::Timeout)
    );
    assert_eq!(
        verdict.decision.outcome.logged_label(),
        "NoVerdict(timeout)"
    );
    assert!(
        verdict.capability.is_none(),
        "timeout must not mint a capability"
    );
    assert!(
        verdict.pending.is_none(),
        "timeout must not mint a confirm token"
    );
    assert_ne!(verdict.decision.outcome, Outcome::Allow);
    assert_ne!(verdict.decision.outcome, Outcome::Hold);
    assert_ne!(verdict.decision.outcome, Outcome::Refuse);

    let path = log_path("timeout");
    let mut log = DecisionLog::open(path.to_str().unwrap(), KEY.to_vec()).unwrap();
    let digest = gate.policy.digest.clone();
    let out = commit_verdict(&mut log, &digest, &req, verdict).unwrap();
    let response = json::parse(&out).unwrap();
    let raw = std::fs::read_to_string(&path).unwrap();
    let entry = json::parse(raw.lines().next().unwrap()).unwrap();
    let body = entry.get("body").unwrap().clone();
    log::verify_reader(
        BufReader::new(std::fs::File::open(&path).unwrap()),
        Some(&KEY),
    )
    .unwrap();
    let logged = Logged {
        response,
        body,
        path,
    };
    assert_logged(&logged, NoVerdictReason::Timeout);

    // The session is not stuck on the timed-out judge. The next call returns.
    let again = gate.mediate(&req, || {
        Ok(GateProduct::Raw(
            r#"{"decision":"refuse","reasons":["still here"]}"#.into(),
        ))
    });
    assert_eq!(again.decision.outcome, Outcome::Refuse);
    assert!(again.capability.is_none());
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1500),
        "session did not move on: {elapsed:?}"
    );
}

#[test]
fn gate_panic_holds_the_call_and_logs_no_verdict() {
    let started = Instant::now();
    let logged = mediate_and_log(
        "panic",
        Duration::from_secs(1),
        || -> Result<GateProduct, String> { panic!("gate failed") },
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "panic path hung: {:?}",
        started.elapsed()
    );
    assert_logged(&logged, NoVerdictReason::Error);
}

#[test]
fn gate_error_holds_the_call_and_logs_no_verdict() {
    let started = Instant::now();
    let logged = mediate_and_log("error", Duration::from_secs(1), || {
        Err("checker exited".into())
    });
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_logged(&logged, NoVerdictReason::Error);
}

#[test]
fn malformed_gate_output_holds_the_call_and_logs_no_verdict() {
    let samples = [
        "not json",
        "",
        "null",
        r#"{"decision":"block"}"#,
        r#"{"decision":"ALLOW"}"#,
        r#"{"decision":"allow","reasons":"nope"}"#,
        r#"{"decision":"no_verdict"}"#,
        r#"{"decision":"no_verdict","no_verdict_reason":"exploded"}"#,
        r#"["allow"]"#,
    ];
    for (i, sample) in samples.iter().enumerate() {
        let logged = mediate_and_log(&format!("malformed-{i}"), Duration::from_secs(1), {
            let text = (*sample).to_string();
            move || Ok(GateProduct::Raw(text))
        });
        assert_logged(&logged, NoVerdictReason::Malformed);
    }
}

/// A verdict the gate did finish is not relabeled no_verdict, and an allow
/// body does not grow a `no_verdict_reason` key.
#[test]
fn finished_gate_verdict_is_not_rewritten_as_no_verdict() {
    let req = request();
    let mut gate = gate_with(DEFAULT_GATE_TIMEOUT);
    let verdict = gate.mediate(&req, || {
        Ok(GateProduct::Raw(
            r#"{"decision":"allow","reasons":["privileged_tool"]}"#.into(),
        ))
    });
    assert_eq!(verdict.decision.outcome, Outcome::Allow);
    assert!(verdict.capability.is_some());
    assert!(verdict.pending.is_none());
    let path = log_path("allow");
    let mut log = DecisionLog::open(path.to_str().unwrap(), KEY.to_vec()).unwrap();
    let digest = gate.policy.digest.clone();
    let out = commit_verdict(&mut log, &digest, &req, verdict).unwrap();
    let response = json::parse(&out).unwrap();
    assert_eq!(
        response.get("decision").and_then(|v| v.as_str()),
        Some("allow")
    );
    assert!(response.get("no_verdict_reason").is_none());
    assert!(response.get("capability").unwrap().as_object().is_some());
    let raw = std::fs::read_to_string(&path).unwrap();
    let entry = json::parse(raw.lines().next().unwrap()).unwrap();
    let body = entry.get("body").unwrap();
    assert_eq!(body.get("decision").and_then(|v| v.as_str()), Some("allow"));
    assert!(body.get("no_verdict_reason").is_none());
    assert!(body.get("contributing_entries").is_none());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn no_verdict_is_not_folded_into_allow_or_refuse() {
    let missing = Outcome::NoVerdict(NoVerdictReason::Timeout);
    assert_eq!(stricter(missing, Outcome::Allow), missing);
    assert_eq!(stricter(Outcome::Allow, missing), missing);
    assert_eq!(stricter(missing, Outcome::Refuse), missing);
    assert_eq!(stricter(Outcome::Refuse, missing), missing);
    assert_eq!(stricter(missing, Outcome::Hold), missing);
    assert_eq!(stricter(missing, Outcome::Confirm), missing);
    assert_eq!(apply_effect(missing, ProvenanceEffect::Pass), missing);
    assert_eq!(missing.as_str(), "no_verdict");
    assert_eq!(missing.logged_label(), "NoVerdict(timeout)");
    assert_eq!(
        Outcome::from_log("no_verdict", Some("timeout")),
        Some(Outcome::NoVerdict(NoVerdictReason::Timeout))
    );
    assert_eq!(Outcome::from_log("block", None), None);
}

#[test]
fn default_gate_timeout_is_one_second_and_zero_is_rejected() {
    let gate = Gate::new(Policy::from_json(POLICY).unwrap(), KEY.to_vec()).unwrap();
    assert_eq!(gate.timeout(), DEFAULT_GATE_TIMEOUT);
    assert_eq!(DEFAULT_GATE_TIMEOUT, Duration::from_secs(1));
    assert!(gate.with_timeout(Duration::ZERO).is_err());
}
