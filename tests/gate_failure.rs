//! When the gate itself returns no verdict (arXiv:2612.16477).
//!
//! A timeout, a panic, a returned error, output that is not a verdict,
//! or a judge-thread cap that is already full is logged as `NoVerdict(...)`.
//! That is not allow, confirm, hold, or refuse. The call is held: no
//! capability, and the confirm desk cannot release it. The timeout case
//! returns before the slow judge finishes. At the cap the call does not
//! spawn and does not wait.

use std::io::BufReader;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use two_key_gate::gate::{
    apply_effect, parse_request, stricter, ApprovalDesk, Dispatcher, Gate, GateProduct,
    NoVerdictReason, Outcome, Request, DEFAULT_GATE_TIMEOUT, DEFAULT_MAX_JUDGE_THREADS,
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

fn gate_capped(timeout: Duration, max_threads: usize) -> Gate {
    gate_with(timeout)
        .with_max_judge_threads(max_threads)
        .unwrap()
}

/// Sends on drop so a blocked judge can exit if an assertion fails first.
struct Release(Option<std::sync::mpsc::Sender<()>>);

impl Drop for Release {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

impl Release {
    fn send(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

/// One judge blocked on `Release`, detached by `gate`'s timeout.
/// The gate's cap must be 1 for the following call to be saturated.
fn occupy_until_timeout(gate: &mut Gate) -> Release {
    let (tx, rx) = std::sync::mpsc::channel();
    let req = request();
    let started = Instant::now();
    let verdict = gate.mediate(&req, move || {
        let _ = rx.recv();
        Ok(GateProduct::Raw(
            r#"{"decision":"allow","reasons":["blocked judge"]}"#.into(),
        ))
    });
    assert_eq!(
        verdict.decision.outcome,
        Outcome::NoVerdict(NoVerdictReason::Timeout),
        "the blocking judge should hit the timeout and stay detached"
    );
    assert!(
        verdict.capability.is_none() && verdict.pending.is_none(),
        "a timed-out judge must not mint"
    );
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "filling the cap hung: {:?}",
        started.elapsed()
    );
    assert_eq!(gate.live_judge_threads(), 1);
    Release(Some(tx))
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

    // Same rank as the other missing verdicts: above refuse, not above timeout.
    let saturated = Outcome::NoVerdict(NoVerdictReason::Saturated);
    assert_eq!(stricter(saturated, Outcome::Refuse), saturated);
    assert_eq!(stricter(Outcome::Refuse, saturated), saturated);
    assert_eq!(stricter(saturated, Outcome::Allow), saturated);
    assert_eq!(stricter(saturated, missing), saturated);
    assert_eq!(stricter(missing, saturated), missing);
    assert_eq!(saturated.logged_label(), "NoVerdict(saturated)");
    assert_eq!(NoVerdictReason::Timeout.as_str(), "timeout");
    assert_eq!(NoVerdictReason::Error.as_str(), "error");
    assert_eq!(NoVerdictReason::Malformed.as_str(), "malformed");
    assert_eq!(
        Outcome::from_log("no_verdict", Some("saturated")),
        Some(saturated)
    );
}

/// At the cap the next call is `NoVerdict(saturated)` without a new thread
/// and without waiting out the timeout.
#[test]
fn saturated_call_returns_no_verdict_without_spawning_or_waiting() {
    let timeout = Duration::from_millis(300);
    let mut gate = gate_capped(timeout, 1);
    let mut release = occupy_until_timeout(&mut gate);
    let req = request();
    let spawned = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&spawned);
    let started = Instant::now();
    let verdict = gate.mediate(&req, move || {
        flag.store(true, Ordering::SeqCst);
        Ok(GateProduct::Raw(
            r#"{"decision":"allow","reasons":["must not run"]}"#.into(),
        ))
    });
    let elapsed = started.elapsed();
    assert_eq!(
        verdict.decision.outcome,
        Outcome::NoVerdict(NoVerdictReason::Saturated)
    );
    assert_eq!(
        verdict.decision.outcome.logged_label(),
        "NoVerdict(saturated)"
    );
    assert!(
        elapsed < Duration::from_millis(100),
        "saturated call waited {elapsed:?}; timeout is {timeout:?}"
    );
    assert!(
        elapsed < timeout,
        "saturated call must not wait on the timeout"
    );
    assert!(
        !spawned.load(Ordering::SeqCst),
        "saturated call must not spawn the judge"
    );
    assert_eq!(
        gate.live_judge_threads(),
        1,
        "the saturated call must not take another slot"
    );
    assert!(verdict.capability.is_none());
    assert!(verdict.pending.is_none());

    let path = log_path("saturated");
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
    assert_logged(
        &Logged {
            response,
            body,
            path,
        },
        NoVerdictReason::Saturated,
    );
    release.send();
}

/// Releasing the blocked judge drops the count, and the next call runs.
#[test]
fn released_stuck_judge_drops_the_counter_and_the_next_call_proceeds() {
    let mut gate = gate_capped(Duration::from_millis(200), 1);
    let mut release = occupy_until_timeout(&mut gate);
    let req = request();
    let held = gate.mediate(&req, || {
        Ok(GateProduct::Raw(
            r#"{"decision":"allow","reasons":["still saturated"]}"#.into(),
        ))
    });
    assert_eq!(
        held.decision.outcome,
        Outcome::NoVerdict(NoVerdictReason::Saturated)
    );
    assert_eq!(gate.live_judge_threads(), 1);

    release.send();
    let wait = Instant::now();
    while gate.live_judge_threads() != 0 {
        assert!(
            wait.elapsed() < Duration::from_secs(2),
            "counter did not drop after the stuck judge was released"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    let next = gate.mediate(&req, || {
        Ok(GateProduct::Raw(
            r#"{"decision":"allow","reasons":["slot free"]}"#.into(),
        ))
    });
    assert_eq!(next.decision.outcome, Outcome::Allow);
    assert!(
        next.capability.is_some(),
        "a free slot must be able to mint"
    );
    assert!(next.pending.is_none());
    assert_eq!(gate.live_judge_threads(), 0);
}

/// A panic is caught inside the worker. The slot still drops before join.
#[test]
fn panicking_judge_decrements_the_thread_counter() {
    let mut gate = gate_capped(Duration::from_secs(1), 1);
    let req = request();
    let started = Instant::now();
    let verdict = gate.mediate(&req, || -> Result<GateProduct, String> {
        panic!("judge panicked");
    });
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "panic path hung: {:?}",
        started.elapsed()
    );
    assert_eq!(
        verdict.decision.outcome,
        Outcome::NoVerdict(NoVerdictReason::Error)
    );
    assert!(verdict.capability.is_none());
    assert!(verdict.pending.is_none());
    assert_eq!(
        gate.live_judge_threads(),
        0,
        "a panicking judge must drop its slot"
    );

    let next = gate.mediate(&req, || {
        Ok(GateProduct::Raw(
            r#"{"decision":"refuse","reasons":["after panic"]}"#.into(),
        ))
    });
    assert_eq!(next.decision.outcome, Outcome::Refuse);
    assert!(next.capability.is_none());
    assert_eq!(gate.live_judge_threads(), 0);
}

#[test]
fn default_max_judge_threads_is_eight_and_zero_is_rejected() {
    let gate = Gate::new(Policy::from_json(POLICY).unwrap(), KEY.to_vec()).unwrap();
    assert_eq!(gate.max_judge_threads(), DEFAULT_MAX_JUDGE_THREADS);
    assert_eq!(DEFAULT_MAX_JUDGE_THREADS, 8);
    assert_eq!(gate.live_judge_threads(), 0);
    assert!(gate.with_max_judge_threads(0).is_err());
}

#[test]
fn default_gate_timeout_is_one_second_and_zero_is_rejected() {
    let gate = Gate::new(Policy::from_json(POLICY).unwrap(), KEY.to_vec()).unwrap();
    assert_eq!(gate.timeout(), DEFAULT_GATE_TIMEOUT);
    assert_eq!(DEFAULT_GATE_TIMEOUT, Duration::from_secs(1));
    assert!(gate.with_timeout(Duration::ZERO).is_err());
}
