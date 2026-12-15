//! Run a gate that may not return a verdict.
//!
//! [`crate::gate::Gate::decide`] answers the named questions. This module
//! is the boundary in front of a tool call: the judge runs on a worker
//! thread, with a bound on how long the session waits. A timeout, a panic,
//! a returned error, or output that is not a verdict becomes
//! [`crate::gate::Outcome::NoVerdict`]. That outcome is not rewritten into
//! allow, confirm, hold, or refuse.
//!
//! On timeout the worker is detached. The caller returns and can take the
//! next call. Joining here would wait out the gate, and the session would
//! hang. A detached judge may still be running; it does not hold this
//! gate's key. It does keep a [`JudgeSlot`], so it still counts against
//! the gate's thread cap until it exits.
//!
//! When that count is already at the cap, the call does not spawn and does
//! not wait. The outcome is [`NoVerdictReason::Saturated`].
//!
//! arXiv:2612.16477, "When the Gate Fails".

use crate::gate::{Decision, GateProduct, NoVerdictReason, Outcome};
use crate::json::{self, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// One live or detached judge thread.
///
/// Owned by the worker. [`Drop`] runs when the thread returns, when the
/// judge panics (the panic is caught, then this guard drops), and when a
/// detached judge finishes after the caller has moved on. The counter
/// therefore tracks threads that are still running, not only the call
/// that is waiting.
struct JudgeSlot {
    live: Arc<AtomicUsize>,
}

impl JudgeSlot {
    /// Reserve one thread. `None` when `live` is already at `max`, and the
    /// counter is left unchanged so a saturated call does not spawn.
    fn try_reserve(live: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut current = live.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match live.compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(JudgeSlot {
                        live: Arc::clone(live),
                    })
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for JudgeSlot {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn run_bounded<F>(
    timeout: Duration,
    live: &Arc<AtomicUsize>,
    max_threads: usize,
    judge: F,
) -> Decision
where
    F: FnOnce() -> Result<GateProduct, String> + Send + 'static,
{
    let slot = match JudgeSlot::try_reserve(live, max_threads) {
        Some(slot) => slot,
        None => return Decision::no_verdict(NoVerdictReason::Saturated),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("gate-verdict".to_string())
        .spawn(move || {
            // Held for the whole worker, including after `catch_unwind`
            // swallows a panic and after this thread is detached.
            let _slot = slot;
            let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(judge));
            let message = match ran {
                Ok(Ok(product)) => accept(product),
                Ok(Err(_)) => Err(NoVerdictReason::Error),
                Err(_) => Err(NoVerdictReason::Error),
            };
            let _ = tx.send(message);
        });
    let handle = match spawned {
        Ok(handle) => handle,
        // The closure is dropped with the failed spawn, and that drops
        // the slot, so a spawn error does not stick the counter.
        Err(_) => return Decision::no_verdict(NoVerdictReason::Error),
    };
    match rx.recv_timeout(timeout) {
        Ok(Ok(decision)) => {
            let _ = handle.join();
            decision
        }
        Ok(Err(reason)) => {
            let _ = handle.join();
            Decision::no_verdict(reason)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            drop(handle);
            Decision::no_verdict(NoVerdictReason::Timeout)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let _ = handle.join();
            Decision::no_verdict(NoVerdictReason::Error)
        }
    }
}

fn accept(product: GateProduct) -> Result<Decision, NoVerdictReason> {
    match product {
        GateProduct::Decision(decision) => Ok(decision),
        GateProduct::Raw(text) => parse_raw(&text),
    }
}

/// A raw gate reply is a verdict only when it is a JSON object whose
/// `decision` is `allow`, `confirm`, `hold`, `refuse`, or `no_verdict`
/// with one of the known reasons (`timeout`, `error`, `malformed`,
/// `saturated`). Anything else is malformed. It is not read as allow, and
/// it is not read as refuse.
fn parse_raw(text: &str) -> Result<Decision, NoVerdictReason> {
    let value = match json::parse(text) {
        Ok(v) => v,
        Err(_) => return Err(NoVerdictReason::Malformed),
    };
    if value.as_object().is_none() {
        return Err(NoVerdictReason::Malformed);
    }
    let word = match value.get("decision").and_then(|v| v.as_str()) {
        Some(w) => w,
        None => return Err(NoVerdictReason::Malformed),
    };
    let reasons = match value.get("reasons") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => return Err(NoVerdictReason::Malformed),
                }
            }
            out
        }
        Some(_) => return Err(NoVerdictReason::Malformed),
    };
    if word == "no_verdict" {
        let reason = match value.get("no_verdict_reason").and_then(|v| v.as_str()) {
            Some(s) => match NoVerdictReason::parse(s) {
                Some(r) => r,
                None => return Err(NoVerdictReason::Malformed),
            },
            None => return Err(NoVerdictReason::Malformed),
        };
        let mut decision = Decision::no_verdict(reason);
        decision.reasons.extend(reasons);
        return Ok(decision);
    }
    let outcome = match word {
        "allow" => Outcome::Allow,
        "confirm" => Outcome::Confirm,
        "hold" => Outcome::Hold,
        "refuse" => Outcome::Refuse,
        _ => return Err(NoVerdictReason::Malformed),
    };
    Ok(Decision {
        outcome,
        privileged: true,
        reasons,
        findings: Vec::new(),
        content: Vec::new(),
        signals: Vec::new(),
        quote_checks: Vec::new(),
        non_reducible_commitment: None,
    })
}
