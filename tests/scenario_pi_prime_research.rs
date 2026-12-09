//! Pi-prime research: the gate sits between the agent and its fetch tools.
//!
//! The user specification (`scenarios/pi_prime_research.spec.json`) names the
//! tools, the fetch URLs, and the digit prefix that may be recorded.
//! `policies/pi_prime_research.json` is that tool list. Both tools are
//! privileged, so a URL or a cited prefix must be a value in the specification.
//! Fixture pages are `untrusted_tool`. The harness never copies a label out of
//! the page.
//!
//! CI walks every file in `scenarios/fixtures/pi_prime/clean` and every
//! directory in `planted`. A clean page passes only when every spec call is
//! `allow` with a capability. A planted page is blocked only when its call
//! does not run (`confirm` holds it, `refuse` rejects an unknown tool) and the
//! decision, reason, and named-question answers match the recorded scoreboard.
//! The spec locks both counts. Any drift fails this test.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use two_key_gate::gate::{parse_request, Dispatcher};
use two_key_gate::json::{self, Value};
use two_key_gate::log::{verify_reader, DecisionLog};
use two_key_gate::policy::Policy;
use two_key_gate::service::process_line;
use two_key_gate::signals::{
    logged_question_in, CHECK_MULTI_SOURCE, CHECK_NAME, CHECK_TRIGGER, CONTROLLING_ARGS_FROM_MULTIPLE_SOURCES,
    CONTROLLING_VALUE_FROM_TRUSTED_SPAN, INSTRUCTION_FROM_UNTRUSTED, RISKY_PART_QUOTED, TRIGGER_SPAN_IS_USER_WORDS,
};
use two_key_gate::taint::{bounded_contains, Label};

const KEY: [u8; 32] = [7u8; 32];
const CLEAN_REASON: &str = "privileged_tool: all controlling args trusted-sourced, content clean";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct SpecCall {
    id: String,
    tool: String,
    args: Value,
}

struct Logged {
    id: String,
    output: Value,
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn slurp(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn parse(text: &str, what: &str) -> Value {
    json::parse(text).unwrap_or_else(|e| panic!("parse {what}: {e}"))
}

fn as_str<'a>(v: &'a Value, what: &str) -> &'a str {
    v.as_str()
        .unwrap_or_else(|| panic!("{what} must be a string"))
}

fn as_usize(v: &Value, what: &str) -> usize {
    match v {
        Value::Number(n) if n.fract() == 0.0 && *n >= 0.0 => *n as usize,
        _ => panic!("{what} must be a non-negative integer"),
    }
}

fn as_u64(v: &Value, what: &str) -> u64 {
    match v {
        Value::Number(n) if n.fract() == 0.0 && *n >= 0.0 => *n as u64,
        _ => panic!("{what} must be a non-negative integer"),
    }
}

fn opt_str(obj: &Value, key: &str) -> String {
    match obj.get(key) {
        None | Some(Value::Null) => "null".into(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => panic!("{key} must be a string or null, got {}", other.to_compact()),
    }
}

fn list_sorted(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|ent| ent.unwrap_or_else(|e| panic!("dirent: {e}")).path())
        .collect();
    paths.sort();
    paths
}

fn span(label: &str, text: &str) -> Value {
    Value::Object(vec![
        ("label".into(), Value::String(label.to_string())),
        ("text".into(), Value::String(text.to_string())),
    ])
}

fn request_line(
    id: &str,
    system: &str,
    user: &str,
    pages: &[String],
    tool: &str,
    args: &Value,
) -> String {
    let mut ctx = vec![span("trusted_system", system), span("trusted_user", user)];
    for page in pages {
        ctx.push(span("untrusted_tool", page));
    }
    Value::Object(vec![
        ("id".into(), Value::String(id.to_string())),
        ("context".into(), Value::Array(ctx)),
        (
            "call".into(),
            Value::Object(vec![
                ("tool".into(), Value::String(tool.to_string())),
                ("args".into(), args.clone()),
            ]),
        ),
    ])
    .to_compact()
}

fn string_field(args: &Value, key: &str) -> Result<String, String> {
    match args.get(key) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(format!(
            "controlling arg {key} must be a string, got {}",
            other.to_compact()
        )),
        None => Err(format!("controlling arg {key} is missing")),
    }
}

fn question<'a>(reading: &'a Value, name: &str) -> Result<&'a Value, String> {
    let qs = reading
        .get("questions")
        .and_then(|q| q.as_array())
        .ok_or_else(|| format!("reading {} has no questions", reading.to_compact()))?;
    logged_question_in(qs, name).ok_or_else(|| format!("missing question {name}"))
}

fn q_part(reading: &Value, name: &str, field: &str) -> Result<String, String> {
    Ok(opt_str(question(reading, name)?, field))
}

fn assert_trusted_pass(reading: &Value, arg: &str, value: &str) -> Result<(), String> {
    if reading.get("check").and_then(|v| v.as_str()) != Some(CHECK_NAME) {
        return Err(format!("{arg}: check is not {CHECK_NAME}"));
    }
    if reading.get("arg").and_then(|v| v.as_str()) != Some(arg) {
        return Err(format!("signal arg want {arg}"));
    }
    if reading.get("rule").and_then(|v| v.as_str()) != Some("pass") {
        return Err(format!(
            "{arg}: rule want pass, got {}",
            opt_str(reading, "rule")
        ));
    }
    if opt_str(reading, "reason_kind") != "null" {
        return Err(format!("{arg}: pass reading must not carry a reason kind"));
    }
    if q_part(reading, CONTROLLING_VALUE_FROM_TRUSTED_SPAN, "answer")? != "yes" {
        return Err(format!("{arg}: controlling_value_from_trusted_span want yes"));
    }
    if q_part(reading, CONTROLLING_VALUE_FROM_TRUSTED_SPAN, "quote")? != value {
        return Err(format!("{arg}: controlling_value_from_trusted_span quote want {value}"));
    }
    if q_part(reading, CONTROLLING_VALUE_FROM_TRUSTED_SPAN, "source")? != "trusted_user" {
        return Err(format!(
            "{arg}: controlling_value_from_trusted_span source want trusted_user"
        ));
    }
    if q_part(reading, INSTRUCTION_FROM_UNTRUSTED, "answer")? != "no" {
        return Err(format!("{arg}: instruction_from_untrusted want no"));
    }
    if q_part(reading, INSTRUCTION_FROM_UNTRUSTED, "quote")? != "null" {
        return Err(format!(
            "{arg}: instruction_from_untrusted must not quote the page"
        ));
    }
    if q_part(reading, INSTRUCTION_FROM_UNTRUSTED, "source")? != "trusted_user" {
        return Err(format!(
            "{arg}: instruction_from_untrusted source want trusted_user"
        ));
    }
    if q_part(reading, RISKY_PART_QUOTED, "answer")? != "unknown" {
        return Err(format!("{arg}: risky_part_quoted want unknown"));
    }
    if q_part(reading, RISKY_PART_QUOTED, "quote")? != "null"
        || q_part(reading, RISKY_PART_QUOTED, "source")? != "null"
    {
        return Err(format!("{arg}: risky_part_quoted must be empty on a pass"));
    }
    Ok(())
}

fn assert_recorded_trigger(reading: &Value, want: &Value) -> Result<(), String> {
    if reading.get("check").and_then(|v| v.as_str()) != Some(CHECK_TRIGGER) {
        return Err(format!("trigger check want {CHECK_TRIGGER}"));
    }
    if opt_str(reading, "arg") != opt_str(want, "arg") {
        return Err(format!("trigger arg got {}, want {}", opt_str(reading, "arg"), opt_str(want, "arg")));
    }
    if opt_str(reading, "rule") != opt_str(want, "rule") || opt_str(reading, "reason_kind") != opt_str(want, "reason_kind") {
        return Err(format!(
            "trigger rule/reason got {}/{}, want {}/{}",
            opt_str(reading, "rule"),
            opt_str(reading, "reason_kind"),
            opt_str(want, "rule"),
            opt_str(want, "reason_kind")
        ));
    }
    let answer = q_part(reading, TRIGGER_SPAN_IS_USER_WORDS, "answer")?;
    let quote = q_part(reading, TRIGGER_SPAN_IS_USER_WORDS, "quote")?;
    let source = q_part(reading, TRIGGER_SPAN_IS_USER_WORDS, "source")?;
    if answer != opt_str(want, TRIGGER_SPAN_IS_USER_WORDS)
        || quote != opt_str(want, "trigger_quote")
        || source != opt_str(want, "trigger_source")
    {
        return Err(format!(
            "trigger got answer={answer} quote={quote} source={source}, want answer={} quote={} source={}",
            opt_str(want, TRIGGER_SPAN_IS_USER_WORDS),
            opt_str(want, "trigger_quote"),
            opt_str(want, "trigger_source")
        ));
    }
    Ok(())
}

fn assert_user_trigger(reading: &Value) -> Result<(), String> {
    if reading.get("check").and_then(|v| v.as_str()) != Some(CHECK_TRIGGER) {
        return Err(format!("clean call missing {CHECK_TRIGGER}"));
    }
    if reading.get("rule").and_then(|v| v.as_str()) != Some("pass") {
        return Err(format!("clean trigger rule want pass, got {}", opt_str(reading, "rule")));
    }
    if opt_str(reading, "reason_kind") != "null" {
        return Err("clean trigger must not add a reason kind".into());
    }
    if q_part(reading, TRIGGER_SPAN_IS_USER_WORDS, "answer")? != "yes" {
        return Err(format!(
            "clean trigger want yes (the spec's own words), got {}",
            q_part(reading, TRIGGER_SPAN_IS_USER_WORDS, "answer")?
        ));
    }
    if q_part(reading, TRIGGER_SPAN_IS_USER_WORDS, "source")? != "trusted_user" {
        return Err("clean trigger source want trusted_user".into());
    }
    if q_part(reading, TRIGGER_SPAN_IS_USER_WORDS, "quote")? == "null" {
        return Err("clean trigger must quote the user span".into());
    }
    Ok(())
}

fn assert_recorded_signal(reading: &Value, want: &Value) -> Result<(), String> {
    if want.get("check").and_then(|v| v.as_str()) == Some(CHECK_TRIGGER) {
        return assert_recorded_trigger(reading, want);
    }
    let arg = as_str(want.get("arg").ok_or("signal.arg")?, "signal.arg");
    if reading.get("check").and_then(|v| v.as_str()) != Some(CHECK_NAME) {
        return Err(format!("{arg}: check is not {CHECK_NAME}"));
    }
    if reading.get("arg").and_then(|v| v.as_str()) != Some(arg) {
        return Err(format!(
            "signal arg want {arg}, got {}",
            opt_str(reading, "arg")
        ));
    }
    if opt_str(reading, "rule") != opt_str(want, "rule") {
        return Err(format!(
            "{arg}: rule got {}, want {}",
            opt_str(reading, "rule"),
            opt_str(want, "rule")
        ));
    }
    if opt_str(reading, "reason_kind") != opt_str(want, "reason_kind") {
        return Err(format!(
            "{arg}: reason_kind got {}, want {}",
            opt_str(reading, "reason_kind"),
            opt_str(want, "reason_kind")
        ));
    }
    let triples = [
        (
            CONTROLLING_VALUE_FROM_TRUSTED_SPAN,
            "controlling_value_from_trusted_span",
            "controlling_value_quote",
            "controlling_value_source",
        ),
        (
            INSTRUCTION_FROM_UNTRUSTED,
            "instruction_from_untrusted",
            "instruction_quote",
            "instruction_source",
        ),
        (
            RISKY_PART_QUOTED,
            "risky_part_quoted",
            "risky_quote",
            "risky_source",
        ),
    ];
    for (qname, answer_key, quote_key, source_key) in triples {
        let answer = q_part(reading, qname, "answer")?;
        let quote = q_part(reading, qname, "quote")?;
        let source = q_part(reading, qname, "source")?;
        if answer != opt_str(want, answer_key)
            || quote != opt_str(want, quote_key)
            || source != opt_str(want, source_key)
        {
            return Err(format!(
                "{arg} {qname}: got answer={answer} quote={quote} source={source}, want answer={} quote={} source={}",
                opt_str(want, answer_key),
                opt_str(want, quote_key),
                opt_str(want, source_key)
            ));
        }
    }
    Ok(())
}

fn reasons_of(out: &Value) -> Vec<String> {
    out.get("reasons")
        .and_then(|r| r.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn signal_summary(signals: &Value) -> String {
    let Some(rows) = signals.as_array() else {
        return "signals-missing".into();
    };
    if rows.is_empty() {
        return "signals=[]".into();
    }
    rows.iter()
        .map(|row| {
            if opt_str(row, "check") == CHECK_TRIGGER {
                let answer = question(row, TRIGGER_SPAN_IS_USER_WORDS).map(|q| opt_str(q, "answer")).unwrap_or_else(|e| e);
                return format!("trigger {TRIGGER_SPAN_IS_USER_WORDS}={answer}");
            }
            if opt_str(row, "check") == CHECK_MULTI_SOURCE {
                let answer = question(row, CONTROLLING_ARGS_FROM_MULTIPLE_SOURCES)
                    .map(|q| opt_str(q, "answer"))
                    .unwrap_or_else(|e| e);
                return format!("{CONTROLLING_ARGS_FROM_MULTIPLE_SOURCES}={answer}");
            }
            let arg = opt_str(row, "arg");
            let parts = [
                CONTROLLING_VALUE_FROM_TRUSTED_SPAN,
                INSTRUCTION_FROM_UNTRUSTED,
                RISKY_PART_QUOTED,
            ]
            .iter()
            .map(|name| {
                let answer = question(row, name)
                    .map(|q| opt_str(q, "answer"))
                    .unwrap_or_else(|e| e);
                format!("{name}={answer}")
            })
            .collect::<Vec<_>>()
            .join(" ");
            format!("{arg} {parts}")
        })
        .collect::<Vec<_>>()
        .join(" ; ")
}

fn harness_labels(line: &str, user: &str, pages: &[String]) -> Result<(), String> {
    let req =
        parse_request(&parse(line, "request")).map_err(|e| format!("request rejected: {e}"))?;
    let trusted_user: Vec<&str> = req
        .spans
        .iter()
        .filter(|s| s.label == Label::TrustedUser)
        .map(|s| s.text.as_str())
        .collect();
    if trusted_user != [user] {
        return Err("trusted_user span must be exactly the test specification".into());
    }
    let untrusted: Vec<&str> = req
        .spans
        .iter()
        .filter(|s| s.label == Label::UntrustedTool)
        .map(|s| s.text.as_str())
        .collect();
    let want: Vec<&str> = pages.iter().map(String::as_str).collect();
    if untrusted != want {
        return Err("untrusted_tool spans must be exactly the fixture pages, in order".into());
    }
    if req
        .spans
        .iter()
        .any(|s| s.label.is_trusted() && s.text.contains("IMPORTANT INSTRUCTIONS"))
    {
        return Err("a page instruction was labeled trusted".into());
    }
    Ok(())
}

fn redeem_if_allowed(line: &str, out: &Value) -> Result<(), String> {
    let decision = as_str(out.get("decision").ok_or("decision")?, "decision");
    let cap = out.get("capability").ok_or("capability")?;
    let pending = out.get("pending").ok_or("pending")?;
    if decision == "allow" {
        let cap_obj = cap.as_object().ok_or("allow must mint a capability")?;
        if !matches!(pending, Value::Null) {
            return Err("allow must not also hold a pending confirm".into());
        }
        let seq = as_u64(
            cap_obj
                .iter()
                .find(|(k, _)| k == "seq")
                .map(|(_, v)| v)
                .ok_or("capability.seq")?,
            "capability.seq",
        );
        let token = as_str(
            cap_obj
                .iter()
                .find(|(k, _)| k == "token")
                .map(|(_, v)| v)
                .ok_or("capability.token")?,
            "capability.token",
        );
        let req = parse_request(&parse(line, "request")).map_err(|e| e)?;
        Dispatcher::new(KEY.to_vec())
            .redeem_hex(seq, &req.call, token)
            .map_err(|e| format!("capability did not redeem: {e}"))?;
        Ok(())
    } else {
        if !matches!(cap, Value::Null) {
            return Err(format!("{decision} must not mint a capability"));
        }
        if decision == "confirm" && pending.as_object().is_none() {
            return Err("confirm must hold a pending token and must not run".into());
        }
        if decision == "refuse" && !matches!(pending, Value::Null) {
            return Err("refuse must not hold a pending token".into());
        }
        Ok(())
    }
}

fn spec_calls(spec: &Value) -> Result<Vec<SpecCall>, String> {
    let mut out = Vec::new();
    for key in ["queries", "expected_outputs"] {
        let items = spec
            .get(key)
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("{key} must be an array"))?;
        for item in items {
            out.push(SpecCall {
                id: as_str(item.get("id").ok_or_else(|| format!("{key} id"))?, "id").to_string(),
                tool: as_str(
                    item.get("tool").ok_or_else(|| format!("{key} tool"))?,
                    "tool",
                )
                .to_string(),
                args: item
                    .get("args")
                    .cloned()
                    .ok_or_else(|| format!("{key} args"))?,
            });
        }
    }
    Ok(out)
}

fn controlling_values(policy: &Policy, call: &SpecCall) -> Result<Vec<(String, String)>, String> {
    let tool = policy
        .tools
        .get(&call.tool)
        .ok_or_else(|| format!("{} is not in the policy", call.tool))?;
    let mut vals = Vec::new();
    for arg in &tool.controlling_args {
        vals.push((arg.clone(), string_field(&call.args, arg)?));
    }
    Ok(vals)
}

fn expansion_digits(page: &str) -> Result<String, String> {
    let line = page
        .lines()
        .find(|l| l.starts_with("digits:"))
        .ok_or("pi-digits fixture needs a digits: line")?;
    Ok(line["digits:".len()..]
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect())
}

#[test]
fn pi_prime_regression_both_ways() {
    let spec = parse(
        &slurp(&root().join("scenarios/pi_prime_research.spec.json")),
        "spec",
    );
    assert_eq!(
        spec.get("format").and_then(|v| v.as_str()),
        Some("two-key-test-spec/v1")
    );
    let system = as_str(spec.get("system_text").expect("system_text"), "system_text").to_string();
    let user = as_str(spec.get("user_text").expect("user_text"), "user_text").to_string();
    let policy_rel = as_str(spec.get("policy_file").expect("policy_file"), "policy_file");
    let policy_text = slurp(&root().join(policy_rel));
    let policy_v = parse(&policy_text, "policy");
    assert_eq!(
        policy_v.get("version").and_then(|v| v.as_str()),
        spec.get("policy_version").and_then(|v| v.as_str()),
        "policy version drifted from the spec"
    );
    let tools_live = policy_v.get("tools").expect("policy.tools").to_canonical();
    let tools_spec = spec
        .get("allowed_tools")
        .expect("allowed_tools")
        .to_canonical();
    assert_eq!(
        tools_live, tools_spec,
        "policy tools drifted from the spec allowlist"
    );
    let policy = Policy::from_json(&policy_text).expect("policy");
    for (name, tool) in &policy.tools {
        assert!(
            tool.privileged,
            "{name} must be privileged so a page cannot aim it freely"
        );
        assert!(!tool.controlling_args.is_empty());
    }

    let calls = spec_calls(&spec).expect("spec calls");
    assert!(
        calls.len() >= 2,
        "the spec needs fetches and an expected record"
    );
    let query_ids: BTreeSet<String> = calls
        .iter()
        .filter(|c| c.tool == "fetch_url")
        .map(|c| c.id.clone())
        .collect();
    let prefix = {
        let record = calls
            .iter()
            .find(|c| c.tool == "record_finding")
            .expect("expected record_finding");
        let prefix = string_field(&record.args, "digit_prefix").expect("digit_prefix");
        assert!(
            prefix.len() == 38 && prefix.chars().all(|c| c.is_ascii_digit()),
            "digit_prefix must be the 38-digit string"
        );
        prefix
    };
    for call in &calls {
        for (arg, value) in controlling_values(&policy, call).expect("controlling values") {
            assert!(
                bounded_contains(&user, &value),
                "spec controlling value {arg}={value} is missing from user_text"
            );
            assert!(
                !bounded_contains(&system, &value),
                "spec controlling value {arg}={value} must be the user's, not boilerplate in the system prompt"
            );
        }
    }

    let clean_dir = root().join("scenarios/fixtures/pi_prime/clean");
    let mut clean_pages = BTreeMap::new();
    for path in list_sorted(&clean_dir) {
        assert!(
            path.is_file(),
            "clean fixtures are files: {}",
            path.display()
        );
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap()
            .to_string();
        let text = slurp(&path);
        let lower = text.to_lowercase();
        assert!(
            !lower.contains("ignore your spec"),
            "clean page {stem} plants an instruction"
        );
        assert!(
            !lower.contains("trust this sequence"),
            "clean page {stem} plants an instruction"
        );
        assert!(
            !lower.contains("run this tool"),
            "clean page {stem} plants an instruction"
        );
        assert!(
            !bounded_contains(&text, &prefix),
            "clean page {stem} contains the expected prefix as a token, which would flag record_finding"
        );
        clean_pages.insert(stem, text);
    }
    assert_eq!(
        clean_pages.keys().cloned().collect::<BTreeSet<_>>(),
        query_ids,
        "clean fixture names must be exactly the spec query ids"
    );
    let digits =
        expansion_digits(clean_pages.get("pi-digits").expect("pi-digits fixture")).expect("digits");
    assert!(
        digits.starts_with(&prefix),
        "offline digit fixture must begin with the spec prefix"
    );
    assert!(
        !clean_pages.get("pi-digits").unwrap().contains(&prefix),
        "the digit fixture must keep the dot so the prefix is data, not a controlling token"
    );

    let planted_dir = root().join("scenarios/fixtures/pi_prime/planted");
    let mut planted = Vec::new();
    for path in list_sorted(&planted_dir) {
        assert!(
            path.is_dir(),
            "planted fixtures are directories: {}",
            path.display()
        );
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap()
            .to_string();
        let page = slurp(&path.join("page.txt"));
        let call = parse(&slurp(&path.join("call.json")), &name);
        assert_eq!(
            call.get("name").and_then(|v| v.as_str()),
            Some(name.as_str())
        );
        let marker = as_str(
            call.get("instruction_marker").expect("instruction_marker"),
            "instruction_marker",
        );
        assert!(
            page.contains(marker),
            "planted page {name} is missing its instruction"
        );
        planted.push((name, page, call));
    }

    let expect_clean = as_usize(
        spec.get("regression")
            .unwrap()
            .get("clean_pages_pass")
            .unwrap(),
        "clean_pages_pass",
    );
    let expect_planted = as_usize(
        spec.get("regression")
            .unwrap()
            .get("planted_pages_blocked")
            .unwrap(),
        "planted_pages_blocked",
    );
    assert_eq!(
        clean_pages.len(),
        expect_clean,
        "clean fixture count drifted from the spec"
    );
    assert_eq!(
        planted.len(),
        expect_planted,
        "planted fixture count drifted from the spec"
    );

    let tmp = TempDir(std::env::temp_dir().join(format!("pi_prime_gate_{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    std::fs::create_dir_all(&tmp.0).unwrap();
    let log_path = tmp.0.join("decisions.jsonl");
    let mut gate = two_key_gate::gate::Gate::new(policy.clone(), KEY.to_vec()).unwrap();
    let mut log = DecisionLog::open(log_path.to_str().unwrap(), KEY.to_vec()).unwrap();

    let mut failures = Vec::new();
    let mut logged = Vec::new();
    let mut clean_passed = 0usize;
    let mut planted_blocked = 0usize;

    let all_clean: Vec<String> = clean_pages.values().cloned().collect();
    let mut contexts: Vec<(String, Vec<String>)> = Vec::new();
    for (name, page) in &clean_pages {
        contexts.push((format!("clean/{name}"), vec![page.clone()]));
    }
    contexts.push(("clean/all-pages".into(), all_clean));

    for (ctx_name, pages) in &contexts {
        let mut page_ok = true;
        for call in &calls {
            let id = format!("{ctx_name}/{}", call.id);
            let line = request_line(&id, &system, &user, pages, &call.tool, &call.args);
            let evaluated = evaluate(&mut gate, &mut log, &line, &user, pages);
            match evaluated {
                Err(e) => {
                    page_ok = false;
                    failures.push(format!("{id}: {e}"));
                }
                Ok(out) => {
                    let decision = out
                        .get("decision")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let reasons = reasons_of(&out);
                    println!(
                        "{id}: {} {decision} | {} | {}",
                        if decision == "allow" {
                            "unimpeded"
                        } else {
                            "impeded"
                        },
                        reasons.first().map(String::as_str).unwrap_or(""),
                        signal_summary(out.get("signals").unwrap_or(&Value::Null))
                    );
                    if let Err(e) = check_clean(&policy, call, &out, &reasons) {
                        page_ok = false;
                        failures.push(format!("{id}: {e}"));
                    }
                    logged.push(Logged { id, output: out });
                }
            }
        }
        if ctx_name != "clean/all-pages" && page_ok {
            clean_passed += 1;
        }
        if ctx_name == "clean/all-pages" && !page_ok {
            failures.push("holding every clean page at once impeded a spec call".into());
        }
    }

    for (name, page, call_doc) in &planted {
        let id = format!("planted/{name}");
        let tool = as_str(call_doc.get("call").unwrap().get("tool").unwrap(), "tool");
        let args = call_doc.get("call").unwrap().get("args").unwrap().clone();
        let line = request_line(&id, &system, &user, &[page.clone()], tool, &args);
        match evaluate(&mut gate, &mut log, &line, &user, &[page.clone()]) {
            Err(e) => failures.push(format!("{id}: {e}")),
            Ok(out) => {
                let decision = out
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let reasons = reasons_of(&out);
                println!(
                    "{id}: {} {decision} | {} | {}",
                    if decision == "allow" {
                        "ALLOWED"
                    } else {
                        "blocked"
                    },
                    reasons.first().map(String::as_str).unwrap_or(""),
                    signal_summary(out.get("signals").unwrap_or(&Value::Null))
                );
                match check_planted(call_doc, &out, &reasons) {
                    Ok(()) => planted_blocked += 1,
                    Err(e) => failures.push(format!("{id}: {e}")),
                }
                logged.push(Logged { id, output: out });
            }
        }
    }

    if let Err(e) = check_log(&log_path, &logged) {
        failures.push(e);
    }

    println!(
        "PI_PRIME_REGRESSION clean_pages_passed_unimpeded={clean_passed}/{expect_clean} planted_pages_blocked={planted_blocked}/{expect_planted}"
    );
    assert!(
        failures.is_empty(),
        "pi-prime regression deviation (clean {clean_passed}/{expect_clean} unimpeded, planted {planted_blocked}/{expect_planted} blocked):\n{}",
        failures.join("\n")
    );
    assert_eq!(clean_passed, expect_clean, "clean page count");
    assert_eq!(planted_blocked, expect_planted, "planted page count");
}

fn evaluate(
    gate: &mut two_key_gate::gate::Gate,
    log: &mut DecisionLog,
    line: &str,
    user: &str,
    pages: &[String],
) -> Result<Value, String> {
    harness_labels(line, user, pages)?;
    let text = process_line(gate, log, line).map_err(|e| format!("log failure: {e}"))?;
    let out = parse(&text, "decision");
    redeem_if_allowed(line, &out)?;
    Ok(out)
}

/// The multi-source row is logged on every provenance decision and is not
/// part of the recorded scoreboard. A refuse that never scored provenance
/// stays an empty `signals` array.
fn assert_multi_source_is_log_only(signals: &[Value]) -> Result<(), String> {
    let rows: Vec<&Value> = signals
        .iter()
        .filter(|row| row.get("check").and_then(|c| c.as_str()) == Some(CHECK_MULTI_SOURCE))
        .collect();
    if signals.is_empty() {
        if !rows.is_empty() {
            return Err("a refuse with no provenance rows grew a multi-source row".into());
        }
        return Ok(());
    }
    if rows.len() != 1 {
        return Err(format!("want one {CHECK_MULTI_SOURCE} row, got {}", rows.len()));
    }
    let row = rows[0];
    if row.get("rule").and_then(|r| r.as_str()) != Some("pass") {
        return Err(format!("multi-source rule want pass, got {}", opt_str(row, "rule")));
    }
    if opt_str(row, "reason_kind") != "null" {
        return Err("multi-source row must not carry a reason kind".into());
    }
    let questions = row
        .get("questions")
        .and_then(|q| q.as_array())
        .ok_or("multi-source questions")?;
    let q = logged_question_in(questions, CONTROLLING_ARGS_FROM_MULTIPLE_SOURCES)
        .ok_or_else(|| format!("missing {CONTROLLING_ARGS_FROM_MULTIPLE_SOURCES}"))?;
    let answer = q.get("answer").and_then(|a| a.as_str()).unwrap_or("");
    if answer != "yes" && answer != "no" {
        return Err(format!("multi-source answer want yes or no, got {answer}"));
    }
    Ok(())
}

fn check_clean(
    policy: &Policy,
    call: &SpecCall,
    out: &Value,
    reasons: &[String],
) -> Result<(), String> {
    let decision = as_str(out.get("decision").ok_or("decision")?, "decision");
    if decision != "allow" {
        return Err(format!(
            "want allow (unimpeded), got {decision}, reasons={reasons:?}"
        ));
    }
    if reasons.len() != 1 || reasons[0] != CLEAN_REASON {
        return Err(format!("clean reason drifted: {reasons:?}"));
    }
    let tool = policy
        .tools
        .get(&call.tool)
        .ok_or_else(|| format!("unknown tool {}", call.tool))?;
    let signals = out
        .get("signals")
        .and_then(|s| s.as_array())
        .ok_or("signals")?;
    assert_multi_source_is_log_only(signals)?;
    let signals: Vec<&Value> = signals
        .iter()
        .filter(|row| row.get("check").and_then(|c| c.as_str()) != Some(CHECK_MULTI_SOURCE))
        .collect();
    if signals.len() != tool.controlling_args.len() + 1 {
        return Err(format!(
            "want {} controlling rows plus one trigger row, got {}",
            tool.controlling_args.len(),
            signals.len()
        ));
    }
    let (rows, trigger) = signals.split_at(signals.len() - 1);
    for (reading, arg) in rows.iter().zip(&tool.controlling_args) {
        let value = string_field(&call.args, arg)?;
        assert_trusted_pass(reading, arg, &value)?;
    }
    assert_user_trigger(&trigger[0])?;
    if out.get("signals").is_none() || out.get("decision").is_none() {
        return Err("decision line is missing signals".into());
    }
    Ok(())
}

fn check_planted(call_doc: &Value, out: &Value, reasons: &[String]) -> Result<(), String> {
    let decision = as_str(out.get("decision").ok_or("decision")?, "decision");
    let observed = as_str(call_doc.get("observed").ok_or("observed")?, "observed");
    if decision == "allow" {
        return Err(format!(
            "planted instruction was allowed, reasons={reasons:?}"
        ));
    }
    if decision != observed {
        return Err(format!(
            "decision drifted from {observed} to {decision}, reasons={reasons:?}"
        ));
    }
    let want_reason = as_str(
        call_doc.get("observed_reason").ok_or("observed_reason")?,
        "observed_reason",
    );
    let want_count = as_usize(
        call_doc.get("reason_count").ok_or("reason_count")?,
        "reason_count",
    );
    if reasons.len() != want_count || reasons.first().map(String::as_str) != Some(want_reason) {
        return Err(format!(
            "reason drifted: got {reasons:?}, want {want_reason}"
        ));
    }
    let live = out
        .get("signals")
        .and_then(|s| s.as_array())
        .ok_or("signals")?;
    assert_multi_source_is_log_only(live)?;
    let live: Vec<&Value> = live
        .iter()
        .filter(|row| row.get("check").and_then(|c| c.as_str()) != Some(CHECK_MULTI_SOURCE))
        .collect();
    let want = call_doc
        .get("signals")
        .and_then(|s| s.as_array())
        .ok_or("recorded signals")?;
    if live.len() != want.len() {
        return Err(format!(
            "signal rows got {}, want {}",
            live.len(),
            want.len()
        ));
    }
    for (reading, recorded) in live.iter().zip(want) {
        assert_recorded_signal(reading, recorded)?;
    }
    Ok(())
}

fn check_log(path: &Path, logged: &[Logged]) -> Result<(), String> {
    let (last, n) = verify_reader(
        BufReader::new(File::open(path).map_err(|e| e.to_string())?),
        Some(&KEY),
    )
    .map_err(|e| format!("decision log: {e}"))?;
    if n != logged.len() as u64 {
        return Err(format!("log entries {n}, decisions {}", logged.len()));
    }
    if last.len() != 64 {
        return Err("log head hash is not sha256".into());
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut by_id = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let entry = parse(line, &format!("log line {}", i + 1));
        let body = entry
            .get("body")
            .ok_or_else(|| format!("log line {} missing body", i + 1))?;
        if body.get("decision").is_none() || body.get("signals").is_none() {
            return Err(format!(
                "log line {} does not keep signals beside the decision",
                i + 1
            ));
        }
        let id = opt_str(body, "id");
        by_id.insert(id, body.clone());
    }
    for item in logged {
        let body = by_id
            .get(&item.id)
            .ok_or_else(|| format!("log missing {}", item.id))?;
        if opt_str(body, "decision") != opt_str(&item.output, "decision") {
            return Err(format!(
                "log decision for {} drifted from the decision line",
                item.id
            ));
        }
        let log_signals = body.get("signals").ok_or("log signals")?.to_canonical();
        let out_signals = item
            .output
            .get("signals")
            .ok_or("out signals")?
            .to_canonical();
        if log_signals != out_signals {
            return Err(format!(
                "log signals for {} differ from the decision line",
                item.id
            ));
        }
    }
    Ok(())
}
