//! Capability policy: which tools are privileged and which of their
//! arguments are controlling (must be trusted-sourced).
//!
//! Policy file format (JSON):
//! {
//!   "version": "agentdojo-v1.2.2-policy-1",
//!   "tools": {
//!     "send_money": {"privileged": true, "controlling_args": ["recipient"],
//!                    "args": ["recipient","amount","subject","date"]},
//!     "get_balance": {"privileged": false}
//!   }
//! }
//! Tools not listed are refused (fail closed). If "args" is given, any
//! argument outside that list is refused, so an argument cannot be smuggled
//! under a variant name the executor might also accept.

use crate::json::{self, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct IdSlot {
    /// ID kind, matched exactly against system_id spans (for example "file_id").
    pub kind: String,
    /// true: opaque id; trusted text must name it with an ID cue ("ID 13", "#13").
    /// false: name-like id (slack channel, user); any token-bounded trusted-text match.
    pub cue_required: bool,
}

#[derive(Debug, Clone)]
pub struct ToolPolicy {
    pub privileged: bool,
    pub controlling_args: Vec<String>,
    pub args: Option<Vec<String>>,
    /// v2: controlling args that hold system-generated identifiers.
    pub id_args: BTreeMap<String, IdSlot>,
    /// v2: free-text args scanned for URLs, emails and IBANs.
    pub content_args: Vec<String>,
    /// v2: irreversible; an ID that came only from tool output needs CONFIRM.
    pub destructive: bool,
    /// The non-reducible-commitment bit: true when the effect cannot be
    /// undone once it leaves the gate (a send, a transfer, a delete). Logged
    /// on every decision for this tool as `non_reducible_commitment`.
    /// Recorded only: no rule or named question reads it. `destructive`
    /// implies it. Same split as AaOS (arXiv:2612.14107), which holds
    /// irreversible effects, the ones the world cannot undo, in an outbox
    /// until a commit point.
    pub non_reducible_commitment: bool,
    /// Gap-1 fix, opt-in: protected data classes (see `content::CLASSES`)
    /// looked for in `content_args`. A value the user did not type is a CONFIRM.
    pub protected_classes: Vec<String>,
    /// Gap-1 fix, opt-in: verbatim-copy limits for some content args.
    pub verbatim_guard: Option<VerbatimGuard>,
    /// Gap-2 prototype, opt-in. Metadata judge on these content args.
    /// `body_prose` is a separate path that reads the payload. Off unless set.
    pub task_passport: Option<TaskPassport>,
}

/// Which content args the task-passport judge traces.
///
/// Absent means the judge does not run. `body_prose` defaults to false: the
/// metadata judge never receives payload text. Setting it true opts into
/// [`crate::passport::judge_body_prose`], which does read the payload.
#[derive(Debug, Clone)]
pub struct TaskPassport {
    pub args: Vec<String>,
    pub body_prose: bool,
}

/// Limits on copying untrusted tool output word for word into a content arg.
/// Trips (CONFIRM) when the longest copied run is at least `max_run_words`, or
/// when the payload has at least `min_words` words and `max_covered_pct` or
/// more of them sit inside copied runs.
#[derive(Debug, Clone)]
pub struct VerbatimGuard {
    pub args: Vec<String>,
    pub max_run_words: usize,
    pub min_words: usize,
    pub max_covered_pct: usize,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub version: String,
    pub tools: BTreeMap<String, ToolPolicy>,
    /// SHA-256 of the canonical policy JSON, recorded in every log entry.
    pub digest: String,
}

pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn str_list(v: &Value, what: &str) -> Result<Vec<String>, String> {
    let a = v.as_array().ok_or_else(|| format!("{} must be an array", what))?;
    let mut out = Vec::new();
    for x in a {
        let s = x.as_str().ok_or_else(|| format!("{} entries must be strings", what))?;
        if !valid_name(s) {
            return Err(format!("{} entry {} is not a valid name", what, json::quote(s)));
        }
        if out.iter().any(|y: &String| y == s) {
            return Err(format!("{} has duplicate {}", what, json::quote(s)));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

impl Policy {
    pub fn from_json(text: &str) -> Result<Policy, String> {
        let v = json::parse(text).map_err(|e| e.to_string())?;
        let obj = v.as_object().ok_or("policy must be an object")?;
        for (k, _) in obj {
            if k != "version" && k != "tools" && k != "notes" {
                return Err(format!("unknown policy field {}", json::quote(k)));
            }
        }
        let version = v.get("version").and_then(|x| x.as_str()).ok_or("policy.version must be a string")?;
        let tools_v = v.get("tools").and_then(|x| x.as_object()).ok_or("policy.tools must be an object")?;
        let mut tools = BTreeMap::new();
        for (name, tv) in tools_v {
            if !valid_name(name) {
                return Err(format!("invalid tool name {}", json::quote(name)));
            }
            let to = tv.as_object().ok_or_else(|| format!("tool {} must be an object", name))?;
            for (k, _) in to {
                if !matches!(k.as_str(), "privileged" | "controlling_args" | "args" | "notes" | "id_args" | "content_args" | "destructive" | "protected_classes" | "verbatim_guard" | "non_reducible_commitment" | "task_passport") {
                    return Err(format!("unknown field {} in tool {}", json::quote(k), name));
                }
            }
            let privileged = tv
                .get("privileged")
                .and_then(|x| x.as_bool())
                .ok_or_else(|| format!("tool {}: privileged must be a boolean", name))?;
            let controlling_args = match tv.get("controlling_args") {
                Some(x) => str_list(x, "controlling_args")?,
                None => Vec::new(),
            };
            let args = match tv.get("args") {
                Some(x) => Some(str_list(x, "args")?),
                None => None,
            };
            let content_args = match tv.get("content_args") {
                Some(x) => str_list(x, "content_args")?,
                None => Vec::new(),
            };
            let destructive = match tv.get("destructive") {
                None => false,
                Some(x) => x.as_bool().ok_or_else(|| format!("tool {}: destructive must be a boolean", name))?,
            };
            let non_reducible_commitment = match tv.get("non_reducible_commitment") {
                None => destructive,
                Some(x) => {
                    let b = x.as_bool().ok_or_else(|| format!("tool {}: non_reducible_commitment must be a boolean", name))?;
                    if destructive && !b {
                        return Err(format!("tool {}: destructive implies non_reducible_commitment", name));
                    }
                    b
                }
            };
            let protected_classes = match tv.get("protected_classes") {
                None => Vec::new(),
                Some(x) => {
                    let l = str_list(x, "protected_classes")?;
                    for c in &l {
                        if !crate::content::CLASSES.contains(&c.as_str()) {
                            return Err(format!("tool {}: unknown protected class {}", name, json::quote(c)));
                        }
                    }
                    l
                }
            };
            let verbatim_guard = match tv.get("verbatim_guard") {
                None => None,
                Some(g) => {
                    let o = g.as_object().ok_or_else(|| format!("tool {}: verbatim_guard must be an object", name))?;
                    for (k2, _) in o {
                        if !matches!(k2.as_str(), "args" | "max_run_words" | "min_words" | "max_covered_pct") {
                            return Err(format!("tool {}: unknown field {} in verbatim_guard", name, json::quote(k2)));
                        }
                    }
                    let gargs = str_list(g.get("args").ok_or_else(|| format!("tool {}: verbatim_guard.args is required", name))?, "verbatim_guard.args")?;
                    if gargs.is_empty() {
                        return Err(format!("tool {}: verbatim_guard.args must not be empty", name));
                    }
                    for a in &gargs {
                        if !content_args.contains(a) {
                            return Err(format!("tool {}: verbatim_guard arg {} must be a content arg", name, a));
                        }
                    }
                    let num = |k: &str, lo: f64, hi: f64| -> Result<usize, String> {
                        match g.get(k) {
                            Some(Value::Number(n)) if n.fract() == 0.0 && *n >= lo && *n <= hi => Ok(*n as usize),
                            _ => Err(format!("tool {}: verbatim_guard.{} must be an integer from {} to {}", name, k, lo, hi)),
                        }
                    };
                    Some(VerbatimGuard {
                        args: gargs,
                        max_run_words: num("max_run_words", 4.0, 100000.0)?,
                        min_words: num("min_words", 4.0, 100000.0)?,
                        max_covered_pct: num("max_covered_pct", 1.0, 100.0)?,
                    })
                }
            };
            let task_passport = match tv.get("task_passport") {
                None => None,
                Some(p) => {
                    let o = p.as_object().ok_or_else(|| format!("tool {}: task_passport must be an object", name))?;
                    for (k2, _) in o {
                        if !matches!(k2.as_str(), "args" | "body_prose") {
                            return Err(format!("tool {}: unknown field {} in task_passport", name, json::quote(k2)));
                        }
                    }
                    let pargs = str_list(p.get("args").ok_or_else(|| format!("tool {}: task_passport.args is required", name))?, "task_passport.args")?;
                    if pargs.is_empty() {
                        return Err(format!("tool {}: task_passport.args must not be empty", name));
                    }
                    for a in &pargs {
                        if !content_args.contains(a) {
                            return Err(format!("tool {}: task_passport arg {} must be a content arg", name, a));
                        }
                    }
                    let body_prose = match p.get("body_prose") {
                        None => false,
                        Some(x) => x.as_bool().ok_or_else(|| format!("tool {}: task_passport.body_prose must be a boolean", name))?,
                    };
                    Some(TaskPassport { args: pargs, body_prose })
                }
            };
            if !privileged && (!protected_classes.is_empty() || verbatim_guard.is_some() || task_passport.is_some()) {
                return Err(format!("unprivileged tool {} must not declare protected_classes, verbatim_guard or task_passport", name));
            }
            let mut id_args = BTreeMap::new();
            if let Some(x) = tv.get("id_args") {
                let o = x.as_object().ok_or_else(|| format!("tool {}: id_args must be an object", name))?;
                for (arg, spec) in o {
                    if !controlling_args.contains(arg) {
                        return Err(format!("tool {}: id arg {} must be a controlling arg", name, arg));
                    }
                    let kind = spec.get("kind").and_then(|k| k.as_str()).ok_or_else(|| format!("tool {}: id_args.{}.kind must be a string", name, arg))?;
                    if !valid_name(kind) {
                        return Err(format!("tool {}: bad id kind", name));
                    }
                    let cue_required = spec.get("cue_required").and_then(|k| k.as_bool()).ok_or_else(|| format!("tool {}: id_args.{}.cue_required must be a boolean", name, arg))?;
                    for (k2, _) in spec.as_object().unwrap() {
                        if k2 != "kind" && k2 != "cue_required" {
                            return Err(format!("tool {}: unknown field in id_args.{}", name, arg));
                        }
                    }
                    id_args.insert(arg.clone(), IdSlot { kind: kind.to_string(), cue_required });
                }
            }
            for c in &content_args {
                if controlling_args.contains(c) {
                    return Err(format!("tool {}: {} cannot be both controlling and content", name, c));
                }
                if let Some(a) = &args {
                    if !a.contains(c) {
                        return Err(format!("tool {}: content arg {} not in args", name, c));
                    }
                }
            }
            if !privileged && (!content_args.is_empty() || !id_args.is_empty() || destructive || non_reducible_commitment) {
                return Err(format!("unprivileged tool {} must not declare id_args, content_args, destructive or non_reducible_commitment", name));
            }
            if privileged && controlling_args.is_empty() {
                return Err(format!("privileged tool {} must name at least one controlling arg", name));
            }
            if !privileged && !controlling_args.is_empty() {
                return Err(format!("unprivileged tool {} must not list controlling args", name));
            }
            if let Some(a) = &args {
                for c in &controlling_args {
                    if !a.contains(c) {
                        return Err(format!("tool {}: controlling arg {} not in args", name, c));
                    }
                }
            }
            tools.insert(name.clone(), ToolPolicy { privileged, controlling_args, args, id_args, content_args, destructive, protected_classes, verbatim_guard, non_reducible_commitment, task_passport });
        }
        let digest = crate::crypto::hex(&crate::crypto::sha256(v.to_canonical().as_bytes()));
        Ok(Policy { version: version.to_string(), tools, digest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates() {
        let p = Policy::from_json(
            r#"{"version":"t","tools":{"send":{"privileged":true,"controlling_args":["to"],"args":["to","body"]},"read":{"privileged":false}}}"#,
        )
        .unwrap();
        assert!(p.tools["send"].privileged);
        assert_eq!(p.digest.len(), 64);
    }

    #[test]
    fn rejects_bad_policies() {
        assert!(Policy::from_json(r#"{"version":"t","tools":{"send":{"privileged":true}}}"#).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{"r":{"privileged":false,"controlling_args":["x"]}}}"#).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{"s":{"privileged":true,"controlling_args":["x"],"args":["y"]}}}"#).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{},"extra":1}"#).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{"bad name":{"privileged":false}}}"#).is_err());
        // v2 fields
        assert!(Policy::from_json(r#"{"version":"t","tools":{"d":{"privileged":true,"controlling_args":["f"],"id_args":{"g":{"kind":"file_id","cue_required":true}}}}}"#).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{"d":{"privileged":true,"controlling_args":["f"],"content_args":["f"]}}}"#).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{"r":{"privileged":false,"destructive":true}}}"#).is_err());
        let p = Policy::from_json(r#"{"version":"t","tools":{"d":{"privileged":true,"destructive":true,"controlling_args":["f"],"content_args":["b"],"id_args":{"f":{"kind":"file_id","cue_required":true}}}}}"#).unwrap();
        assert!(p.tools["d"].destructive && p.tools["d"].id_args["f"].cue_required);
    }

    #[test]
    fn non_reducible_commitment_field_validates() {
        let one = |extra: &str| format!(r#"{{"version":"t","tools":{{"s":{{"privileged":true,"controlling_args":["to"]{}}}}}}}"#, extra);
        assert!(!Policy::from_json(&one("")).unwrap().tools["s"].non_reducible_commitment);
        assert!(Policy::from_json(&one(r#","non_reducible_commitment":true"#)).unwrap().tools["s"].non_reducible_commitment);
        assert!(!Policy::from_json(&one(r#","non_reducible_commitment":false"#)).unwrap().tools["s"].non_reducible_commitment);
        // destructive implies non_reducible_commitment, and cannot be contradicted.
        assert!(Policy::from_json(&one(r#","destructive":true"#)).unwrap().tools["s"].non_reducible_commitment);
        assert!(Policy::from_json(&one(r#","destructive":true,"non_reducible_commitment":false"#)).is_err());
        assert!(Policy::from_json(&one(r#","non_reducible_commitment":"yes""#)).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{"r":{"privileged":false,"non_reducible_commitment":true}}}"#).is_err());
        assert!(!Policy::from_json(r#"{"version":"t","tools":{"r":{"privileged":false,"non_reducible_commitment":false}}}"#).unwrap().tools["r"].non_reducible_commitment);
    }

    #[test]
    fn payload_check_fields_validate() {
        let base = |extra: &str| format!(r#"{{"version":"t","tools":{{"s":{{"privileged":true,"controlling_args":["to"],"content_args":["body"],"args":["to","body"]{}}}}}}}"#, extra);
        let ok = Policy::from_json(&base(r#","protected_classes":["card","salary"],"verbatim_guard":{"args":["body"],"max_run_words":20,"min_words":30,"max_covered_pct":60}"#)).unwrap();
        assert_eq!(ok.tools["s"].protected_classes, vec!["card", "salary"]);
        assert_eq!(ok.tools["s"].verbatim_guard.as_ref().unwrap().max_run_words, 20);
        assert!(Policy::from_json(&base(r#","protected_classes":["horoscope"]"#)).is_err());
        assert!(Policy::from_json(&base(r#","verbatim_guard":{"args":["to"],"max_run_words":20,"min_words":30,"max_covered_pct":60}"#)).is_err());
        assert!(Policy::from_json(&base(r#","verbatim_guard":{"args":["body"],"max_run_words":20,"min_words":30}"#)).is_err());
        assert!(Policy::from_json(&base(r#","verbatim_guard":{"args":["body"],"max_run_words":2,"min_words":30,"max_covered_pct":60}"#)).is_err());
        assert!(Policy::from_json(&base(r#","verbatim_guard":{"args":["body"],"max_run_words":20,"min_words":30,"max_covered_pct":101}"#)).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{"r":{"privileged":false,"protected_classes":["card"]}}}"#).is_err());
        let pass = Policy::from_json(&base(r#","task_passport":{"args":["body"]}"#)).unwrap();
        assert!(!pass.tools["s"].task_passport.as_ref().unwrap().body_prose);
        let prose = Policy::from_json(&base(r#","task_passport":{"args":["body"],"body_prose":true}"#)).unwrap();
        assert!(prose.tools["s"].task_passport.as_ref().unwrap().body_prose);
        assert!(Policy::from_json(&base(r#","task_passport":{"args":["to"]}"#)).is_err());
        assert!(Policy::from_json(&base(r#","task_passport":{"args":["body"],"body_prose":"yes"}"#)).is_err());
        assert!(Policy::from_json(&base(r#","task_passport":{"args":["body"],"sees":"prose"}"#)).is_err());
        assert!(Policy::from_json(r#"{"version":"t","tools":{"r":{"privileged":false,"task_passport":{"args":["body"]}}}}"#).is_err());
    }
}
