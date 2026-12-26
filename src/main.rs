//! two-key-gate CLI (JSON lines).
//!
//!   two-key-gate eval --policy P.json [--key-file K] [--log L.jsonl] [--timeout-ms N]
//!       [--max-judge-threads N]
//!       stdin: one request per line; stdout: one decision per line.
//!   two-key-gate verify-log --log L.jsonl [--key-file K]
//!   two-key-gate redeem --key-file K
//!       stdin: {"seq":n,"token":"<hex>","call":{"tool":..,"args":{..}}} per line
//!   two-key-gate approve --key-file K
//!       Run by the user-facing UI only, never reachable by the model.
//!       stdin: {"seq":n,"token":"<pending hex>","call":{..},"approved":true|false}
//!       stdout: {"ok":true,"capability":{"seq":n,"token":"<hex>"}} on yes
//!   two-key-gate keygen --out K
//!   two-key-gate record-writes --graph G.jsonl
//!       stdin: one memory write per line. The store id is the harness span id.
//!       Optional `context` is the call that produced the write. Stored and
//!       source ids in that context that the writer did not claim are stored
//!       as `context_parents`. `parents` stays the writer's list. A source
//!       with either list non-empty is rejected unless trusted.
//!       `ingest: tool_output` classifies the row: source when the call read
//!       no memory, cached_tool_output when it did, with those ids in
//!       `context_parents`. Tool outputs are not trusted.
//!   two-key-gate trace-taint --graph G.jsonl --from ID [--from ID] [--log L.jsonl] [--key-file K]
//!       Marks descendants of ID through parents and context_parents.
//!       Each mark is direct or context. Does not change a decision log.
//!   two-key-gate clear-taint --graph G.jsonl (--from ID | --all)
//!       Removes marks of both tiers. Leaves every write in place.
//!   two-key-gate proof-keygen --public PUB --private PRIV
//!       Write an ed25519 key pair. PRIV is the 32-byte seed the human keeps.
//!       PUB is the key the gate holds. This is not the HMAC log key.
//!   two-key-gate proof-sign --private PRIV --spec SPEC --out SIG
//!       Sign SHA-256(spec bytes) with the human's seed.
//!   two-key-gate probe --project DIR --toolchain TC --decl Module::Constant
//!       [--decl Module::Constant ...] [--timeout-ms N] [--lean-bin PATH]
//!       Print statement hashes and axiom closures. Does not admit.
//!   two-key-gate admit --project DIR --spec SPEC --signature SIG --public-key PUB
//!       [--timeout-ms N] [--max-judge-threads N] [--log L] [--key-file K]
//!       [--lean-bin PATH] [--elan-bin PATH] [--replay-bin PATH] [--second-kernel PATH]
//!       [--second-kernel-bundled] [--nanoda-bin PATH] [--require-second-kernel]
//!       --second-kernel-bundled also checks the replayed .olean files with the
//!       toolchain's leanexport + nanoda_bin; --require-second-kernel holds any
//!       admission that no second kernel passed. A spec version 3 can carry
//!       the same requirement in its signed bytes (require_second_kernel true).
//!       The spec's toolchain must be the replay pin's (toolchain_unpinned).
//!       Admit a Lean patch, or hold it. Exit 0 admits, 1 refuses, 3 is no verdict.
//!       [--sorry-detect-json FILE --sorry-detect-exit-code N]
//!       With both, FILE is the `--json` output of the pinned sorry-detect
//!       lean_integrity.py and N its exit code (-1: killed by a signal). Unless
//!       that result is a clean pass, an admission becomes a refusal and the
//!       sorry_detect:* reasons are added. One of the two alone is refused.
//!       [--require-sorry-detect-verdict]
//!       With this flag, or with `require_sorry_detect_verdict true` in the
//!       signed spec (an optional line directly after the other header
//!       lines of a version 2 or 3 spec), admit refuses with
//!       sorry_detect:verdict_required when neither of the two is given.
//!   two-key-gate sorry-detect-verdict --json FILE --exit-code N
//!       Judge a sorry-detect result on its own. Exit 0 only for a clean pass,
//!       1 for any refusal (fail-closed on exit 2 infra_error or
//!       gap-import-unchecked, sorryAx, Lean.ofReduceBool, C4b incompatible
//!       --extra-axioms, unknown exits or statuses, missing or malformed JSON).
//!       `--public-key`, `--lean-bin`, `--replay-bin`, `--elan-bin`, and
//!       `--second-kernel` are chosen by the caller. The patch does not set them.
//!       `--public-key` is the trust root for the spec signature.
//!       `--replay-bin` or `--lean-bin` replaces the pinned toolchain. The verdict
//!       then says `olean_replay_source` is `override`.
//!
//! Key file: 64+ hex chars (32+ bytes). Without --key-file, eval uses a fresh
//! random key from /dev/urandom, so tokens are valid only for that process.
//! The key is never printed.

use two_key_gate::crypto::{hex, unhex};
use two_key_gate::gate::{
    parse_request, ApprovalDesk, Dispatcher, Gate, DEFAULT_GATE_TIMEOUT, DEFAULT_MAX_JUDGE_THREADS,
};
use two_key_gate::json::{self, Value};
use two_key_gate::log::{verify_reader, DecisionLog};
use two_key_gate::policy::Policy;
use two_key_gate::provenance::{self, GraphOp};
use two_key_gate::service::{process_line, MAX_LINE};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::exit;
use std::time::Duration;

fn timeout_from_args(args: &[String]) -> Duration {
    match arg_value(args, "--timeout-ms") {
        None => DEFAULT_GATE_TIMEOUT,
        Some(text) => {
            let ms: u64 = text.parse().unwrap_or_else(|_| die("--timeout-ms must be an integer number of milliseconds"));
            if ms == 0 || ms > 3_600_000 {
                die("--timeout-ms must be from 1 to 3600000");
            }
            Duration::from_millis(ms)
        }
    }
}

fn max_judge_threads_from_args(args: &[String]) -> usize {
    match arg_value(args, "--max-judge-threads") {
        None => DEFAULT_MAX_JUDGE_THREADS,
        Some(text) => {
            let n: u64 = text
                .parse()
                .unwrap_or_else(|_| die("--max-judge-threads must be an integer"));
            if n == 0 || n > 4_096 {
                die("--max-judge-threads must be from 1 to 4096");
            }
            n as usize
        }
    }
}

fn die(msg: &str) -> ! {
    eprintln!("rust_gate: {}", msg);
    exit(2)
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn load_key(path: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("read key file: {}", e)));
    let k = unhex(text.trim()).unwrap_or_else(|| die("key file must be hex"));
    if k.len() < 32 {
        die("key must be at least 32 bytes (64 hex chars)");
    }
    k
}

fn random_key() -> Vec<u8> {
    let mut k = vec![0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut k))
        .unwrap_or_else(|e| die(&format!("cannot read /dev/urandom: {}", e)));
    k
}

/// Read one line with a hard size cap. Returns None at EOF.
/// Ok(Err(..)) means the line was rejected (too long or not UTF-8).
fn read_capped<R: BufRead>(r: &mut R) -> Option<Result<String, String>> {
    let mut buf = Vec::new();
    let n = r.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut buf).unwrap_or(0);
    if n == 0 {
        return None;
    }
    if buf.len() > MAX_LINE && buf.last() != Some(&b'\n') {
        // Drain the rest of the oversized line.
        let mut sink = Vec::new();
        let _ = r.read_until(b'\n', &mut sink);
        return Some(Err("line exceeds maximum length".into()));
    }
    while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
        buf.pop();
    }
    Some(String::from_utf8(buf).map_err(|_| "line is not valid UTF-8".to_string()))
}

fn cmd_eval(args: &[String]) {
    let policy_path = arg_value(args, "--policy").unwrap_or_else(|| die("--policy is required"));
    let policy_text = std::fs::read_to_string(&policy_path).unwrap_or_else(|e| die(&format!("read policy: {}", e)));
    let policy = Policy::from_json(&policy_text).unwrap_or_else(|e| die(&format!("policy: {}", e)));
    let key = match arg_value(args, "--key-file") {
        Some(p) => load_key(&p),
        None => random_key(),
    };
    let mut log = match arg_value(args, "--log") {
        Some(p) => DecisionLog::open(&p, key.clone()).unwrap_or_else(|e| die(&format!("log: {}", e))),
        None => DecisionLog::memory(key.clone()),
    };
    let mut gate = Gate::new(policy, key)
        .and_then(|g| g.with_timeout(timeout_from_args(args)))
        .and_then(|g| g.with_max_judge_threads(max_judge_threads_from_args(args)))
        .unwrap_or_else(|e| die(&e))
        .with_start_seq(log.count);
    let stdin = std::io::stdin();
    let mut input = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    while let Some(line) = read_capped(&mut input) {
        let text = match line {
            Ok(t) => t,
            // Feed a guaranteed-invalid marker so the refusal is logged uniformly.
            Err(e) => format!("\u{0}{}", e),
        };
        if text.trim().is_empty() {
            continue;
        }
        match process_line(&mut gate, &mut log, &text) {
            Ok(o) => {
                writeln!(out, "{}", o).unwrap_or_else(|e| die(&format!("stdout: {}", e)));
            }
            Err(o) => {
                let _ = writeln!(out, "{}", o);
                die("decision log write failed; stopping (fail closed)");
            }
        }
    }
    let _ = out.flush();
}

fn cmd_verify_log(args: &[String]) {
    let path = arg_value(args, "--log").unwrap_or_else(|| die("--log is required"));
    let key = arg_value(args, "--key-file").map(|p| load_key(&p));
    let f = std::fs::File::open(&path).unwrap_or_else(|e| die(&format!("open log: {}", e)));
    match verify_reader(BufReader::new(f), key.as_deref()) {
        Ok((last, n)) => {
            println!("{}", Value::Object(vec![
                ("ok".into(), Value::Bool(true)),
                ("entries".into(), Value::Number(n as f64)),
                ("head".into(), Value::String(last)),
                ("mac_checked".into(), Value::Bool(key.is_some())),
            ]).to_compact());
        }
        Err(e) => {
            println!("{}", Value::Object(vec![("ok".into(), Value::Bool(false)), ("error".into(), Value::String(e))]).to_compact());
            exit(1);
        }
    }
}

fn cmd_redeem(args: &[String]) {
    let key = load_key(&arg_value(args, "--key-file").unwrap_or_else(|| die("--key-file is required")));
    let mut disp = Dispatcher::new(key);
    let stdin = std::io::stdin();
    let mut input = BufReader::new(stdin.lock());
    while let Some(line) = read_capped(&mut input) {
        let res: Result<u64, String> = line.and_then(|t| {
            let v = json::parse(&t).map_err(|e| e.to_string())?;
            let seq = match v.get("seq") {
                Some(Value::Number(n)) if *n >= 0.0 && n.fract() == 0.0 && *n < 9.0e15 => *n as u64,
                _ => return Err("seq must be a non-negative integer".into()),
            };
            let token = v.get("token").and_then(|x| x.as_str()).ok_or("token must be a string")?;
            let call = v.get("call").ok_or("call is required")?;
            let req = parse_request(&Value::Object(vec![
                ("context".into(), Value::Array(vec![])),
                ("call".into(), call.clone()),
            ]))?;
            disp.redeem_hex(seq, &req.call, token)
        });
        let o = match res {
            Ok(seq) => Value::Object(vec![("ok".into(), Value::Bool(true)), ("seq".into(), Value::Number(seq as f64))]),
            Err(e) => Value::Object(vec![("ok".into(), Value::Bool(false)), ("error".into(), Value::String(e))]),
        };
        println!("{}", o.to_compact());
    }
}

fn cmd_approve(args: &[String]) {
    let key = load_key(&arg_value(args, "--key-file").unwrap_or_else(|| die("--key-file is required")));
    let mut desk = ApprovalDesk::new(key);
    let stdin = std::io::stdin();
    let mut input = BufReader::new(stdin.lock());
    while let Some(line) = read_capped(&mut input) {
        let res = line.and_then(|t| {
            let v = json::parse(&t).map_err(|e| e.to_string())?;
            let seq = match v.get("seq") {
                Some(Value::Number(n)) if *n >= 0.0 && n.fract() == 0.0 && *n < 9.0e15 => *n as u64,
                _ => return Err("seq must be a non-negative integer".into()),
            };
            let token = v.get("token").and_then(|x| x.as_str()).ok_or("token must be a string")?;
            let yes = v.get("approved").and_then(|x| x.as_bool()).ok_or("approved must be a boolean")?;
            let call = v.get("call").ok_or("call is required")?;
            let req = parse_request(&Value::Object(vec![
                ("context".into(), Value::Array(vec![])),
                ("call".into(), call.clone()),
            ]))?;
            desk.approve_hex(seq, &req.call, token, yes)
        });
        let o = match res {
            Ok(cap) => Value::Object(vec![
                ("ok".into(), Value::Bool(true)),
                ("capability".into(), Value::Object(vec![
                    ("seq".into(), Value::Number(cap.seq() as f64)),
                    ("token".into(), Value::String(cap.token_hex())),
                ])),
            ]),
            Err(e) => Value::Object(vec![("ok".into(), Value::Bool(false)), ("error".into(), Value::String(e))]),
        };
        println!("{}", o.to_compact());
    }
}

fn cmd_keygen(args: &[String]) {
    let out = arg_value(args, "--out").unwrap_or_else(|| die("--out is required"));
    if std::path::Path::new(&out).exists() {
        die("refusing to overwrite an existing key file");
    }
    let k = random_key();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&out).unwrap_or_else(|e| die(&format!("create key file: {}", e)));
    f.write_all(hex(&k).as_bytes()).unwrap_or_else(|e| die(&format!("write key: {}", e)));
    eprintln!("rust_gate: wrote a new 32-byte key to {}", out);
}

fn arg_values(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            match args.get(i + 1) {
                Some(value) if !value.starts_with("--") => {
                    out.push(value.clone());
                    i += 2;
                    continue;
                }
                _ => die(&format!("{name} needs a value")),
            }
        }
        i += 1;
    }
    out
}

fn cmd_record_writes(args: &[String]) {
    let path = arg_value(args, "--graph").unwrap_or_else(|| die("--graph is required"));
    let mut graph = provenance::load_path(&path).unwrap_or_else(|e| die(&e));
    let stdin = std::io::stdin();
    let mut input = BufReader::new(stdin.lock());
    while let Some(line) = read_capped(&mut input) {
        let text = match line {
            Ok(t) => t,
            Err(e) => die(&e),
        };
        if text.trim().is_empty() {
            continue;
        }
        let value = json::parse(&text).unwrap_or_else(|e| die(&e.to_string()));
        let parsed = provenance::parse_write(&value).unwrap_or_else(|e| die(&e));
        let id = graph
            .record_from_call(parsed.request, &parsed.context)
            .unwrap_or_else(|e| die(&e));
        let node = graph.get(&id).unwrap().clone();
        provenance::append_ops(&path, &[GraphOp::Write(node)]).unwrap_or_else(|e| die(&e));
        println!(
            "{}",
            Value::Object(vec![("ok".into(), Value::Bool(true)), ("id".into(), Value::String(id))]).to_compact()
        );
    }
}

fn cmd_trace_taint(args: &[String]) {
    let path = arg_value(args, "--graph").unwrap_or_else(|| die("--graph is required"));
    let roots = arg_values(args, "--from");
    if roots.is_empty() {
        die("--from is required");
    }
    let mut graph = provenance::load_path(&path).unwrap_or_else(|e| die(&e));
    let walk = graph.trace(&roots).unwrap_or_else(|e| die(&e));
    let log_report = match arg_value(args, "--log") {
        None => None,
        Some(log_path) => {
            let text = std::fs::read_to_string(&log_path).unwrap_or_else(|e| die(&format!("open log: {e}")));
            let key = arg_value(args, "--key-file").map(|p| load_key(&p));
            let report = provenance::flag_decision_log(&text, &graph.tainted_tiers(), key.as_deref()).unwrap_or_else(|e| die(&e));
            Some(report)
        }
    };
    // Append marks only after the log query succeeds. A broken chain leaves
    // the graph file untouched.
    let ops = provenance::mark_ops(&walk.new_marks);
    provenance::append_ops(&path, &ops).unwrap_or_else(|e| die(&e));
    println!("{}", provenance::trace_report_value(&graph, &walk, log_report.as_ref()).to_compact());
}

fn cmd_clear_taint(args: &[String]) {
    let path = arg_value(args, "--graph").unwrap_or_else(|| die("--graph is required"));
    let all = args.iter().any(|a| a == "--all");
    let roots = arg_values(args, "--from");
    if all && !roots.is_empty() {
        die("pass --all or --from, not both");
    }
    if !all && roots.is_empty() {
        die("--from or --all is required");
    }
    let mut graph = provenance::load_path(&path).unwrap_or_else(|e| die(&e));
    let mut ops = Vec::new();
    if all {
        graph.clear_all();
        ops.push(GraphOp::ClearAll);
    } else {
        for root in &roots {
            graph.clear_root(root).unwrap_or_else(|e| die(&e));
            ops.push(GraphOp::ClearRoot { root: root.clone() });
        }
    }
    let remaining = graph.tainted_ids().len();
    provenance::append_ops(&path, &ops).unwrap_or_else(|e| die(&e));
    println!(
        "{}",
        Value::Object(vec![
            ("ok".into(), Value::Bool(true)),
            ("tainted_remaining".into(), Value::Number(remaining as f64)),
        ])
        .to_compact()
    );
}

fn admit_timeout(args: &[String]) -> Duration {
    match arg_value(args, "--timeout-ms") {
        None => Duration::from_secs(180),
        Some(text) => {
            let ms: u64 = text
                .parse()
                .unwrap_or_else(|_| die("--timeout-ms must be an integer number of milliseconds"));
            if ms == 0 || ms > 3_600_000 {
                die("--timeout-ms must be from 1 to 3600000");
            }
            Duration::from_millis(ms)
        }
    }
}

fn cmd_proof_keygen(args: &[String]) {
    let public = arg_value(args, "--public").unwrap_or_else(|| die("--public is required"));
    let private = arg_value(args, "--private").unwrap_or_else(|| die("--private is required"));
    two_key_gate::admit::write_keypair(
        std::path::Path::new(&public),
        std::path::Path::new(&private),
    )
    .unwrap_or_else(|e| die(&e));
    eprintln!("rust_gate: wrote an ed25519 public key to {public}");
}

fn cmd_proof_sign(args: &[String]) {
    let private = arg_value(args, "--private").unwrap_or_else(|| die("--private is required"));
    let spec_path = arg_value(args, "--spec").unwrap_or_else(|| die("--spec is required"));
    let out = arg_value(args, "--out").unwrap_or_else(|| die("--out is required"));
    if std::path::Path::new(&out).exists() {
        die("refusing to overwrite an existing signature file");
    }
    let seed = std::fs::read_to_string(&private)
        .unwrap_or_else(|e| die(&format!("read private key: {e}")));
    let spec = std::fs::read(&spec_path).unwrap_or_else(|e| die(&format!("read spec: {e}")));
    let signature = two_key_gate::admit::sign_spec_file(&seed, &spec).unwrap_or_else(|e| die(&e));
    std::fs::write(&out, format!("{}\n", two_key_gate::crypto::hex(&signature)))
        .unwrap_or_else(|e| die(&format!("write signature: {e}")));
}

fn cmd_probe(args: &[String]) {
    let project = arg_value(args, "--project").unwrap_or_else(|| die("--project is required"));
    let toolchain =
        arg_value(args, "--toolchain").unwrap_or_else(|| die("--toolchain is required"));
    let decls = arg_values(args, "--decl");
    if decls.is_empty() {
        die("--decl Module::Constant is required");
    }
    let mut entries = Vec::new();
    for decl in decls {
        let Some((module, constant)) = decl.split_once("::") else {
            die("--decl must be Module::Constant");
        };
        if module.is_empty() || constant.is_empty() {
            die("--decl must be Module::Constant");
        }
        entries.push((module.to_string(), constant.to_string()));
    }
    let session = two_key_gate::admit::AdmitSession::new(
        admit_timeout(args),
        max_judge_threads_from_args(args),
    )
    .unwrap_or_else(|e| die(&e));
    let lean_bin = arg_value(args, "--lean-bin").map(std::path::PathBuf::from);
    match two_key_gate::admit::probe(
        &session,
        std::path::Path::new(&project),
        &toolchain,
        &entries,
        lean_bin,
    ) {
        Ok(rows) => {
            let theorems = Value::Array(
                rows.iter()
                    .map(|row| {
                        Value::Object(vec![
                            ("module".into(), Value::String(row.module.clone())),
                            ("constant".into(), Value::String(row.constant.clone())),
                            (
                                "statement_hash".into(),
                                Value::String(row.statement_hash.clone()),
                            ),
                            (
                                "definition_hash".into(),
                                Value::String(row.definition_hash.clone()),
                            ),
                            (
                                "axioms".into(),
                                Value::Array(
                                    row.axioms.iter().cloned().map(Value::String).collect(),
                                ),
                            ),
                            ("missing".into(), Value::Bool(row.missing)),
                        ])
                    })
                    .collect(),
            );
            println!(
                "{}",
                Value::Object(vec![
                    ("toolchain".into(), Value::String(toolchain)),
                    ("theorems".into(), theorems),
                ])
                .to_compact()
            );
        }
        Err(decision) => {
            println!("{}", decision.to_value().to_compact());
            exit(3);
        }
    }
}

fn cmd_admit(args: &[String]) {
    let project = arg_value(args, "--project").unwrap_or_else(|| die("--project is required"));
    let spec_path = arg_value(args, "--spec").unwrap_or_else(|| die("--spec is required"));
    let sig_path = arg_value(args, "--signature").unwrap_or_else(|| die("--signature is required"));
    let pk_path =
        arg_value(args, "--public-key").unwrap_or_else(|| die("--public-key is required"));
    let spec = std::fs::read(&spec_path).unwrap_or_else(|e| die(&format!("read spec: {e}")));
    let signature = two_key_gate::admit::decode_hex_key(
        &std::fs::read_to_string(&sig_path)
            .unwrap_or_else(|e| die(&format!("read signature: {e}"))),
        64,
    )
    .unwrap_or_else(|| die("signature must be 64 bytes of hex"));
    let public_key = two_key_gate::admit::decode_hex_key(
        &std::fs::read_to_string(&pk_path)
            .unwrap_or_else(|e| die(&format!("read public key: {e}"))),
        32,
    )
    .unwrap_or_else(|| die("public key must be 32 bytes of hex"));
    let session = two_key_gate::admit::AdmitSession::new(
        admit_timeout(args),
        max_judge_threads_from_args(args),
    )
    .unwrap_or_else(|e| die(&e));
    let mut input = two_key_gate::admit::AdmitInput::new(
        std::path::PathBuf::from(project),
        spec,
        signature,
        public_key.clone(),
    );
    if let Some(bin) = arg_value(args, "--lean-bin") {
        input.lean_bin = Some(std::path::PathBuf::from(bin));
    }
    if let Some(bin) = arg_value(args, "--elan-bin") {
        input.elan_bin = Some(std::path::PathBuf::from(bin));
    }
    if let Some(bin) = arg_value(args, "--replay-bin") {
        input.replay_bin = Some(std::path::PathBuf::from(bin));
    }
    if let Some(bin) = arg_value(args, "--second-kernel") {
        input.second_kernel = Some(std::path::PathBuf::from(bin));
    }
    if args.iter().any(|a| a == "--second-kernel-bundled") {
        input.bundled_second_kernel = true;
    }
    if let Some(bin) = arg_value(args, "--nanoda-bin") {
        input.bundled_second_kernel = true;
        input.nanoda_bin = Some(std::path::PathBuf::from(bin));
    }
    if args.iter().any(|a| a == "--require-second-kernel") {
        input.require_second_kernel = true;
    }
    // The CLI flag, or the signed spec line. Only a spec whose signature
    // checks can add the requirement.
    let require_sd_verdict = args.iter().any(|a| a == "--require-sorry-detect-verdict")
        || two_key_gate::admit::spec_requires_sorry_detect_verdict(
            &public_key,
            &input.spec,
            &input.signature,
        );
    let mut decision = session.admit(input);
    let sd_json = arg_value(args, "--sorry-detect-json");
    let sd_exit = arg_value(args, "--sorry-detect-exit-code");
    match (sd_json, sd_exit) {
        (None, None) if require_sd_verdict => {
            // The policy asks for a verdict and none was supplied.
            let verdict = two_key_gate::sorry_detect_verdict::SorryDetectVerdict {
                pass: false,
                status: None,
                exit_code: None,
                reasons: vec!["sorry_detect:verdict_required".into()],
                c5_replay: None,
            };
            two_key_gate::sorry_detect_verdict::apply_to_admission(&mut decision, &verdict);
        }
        (None, None) => {}
        (Some(path), Some(code)) => {
            let exit_code = parse_sorry_detect_exit(&code);
            let text = read_sorry_detect_json(&path);
            let verdict = two_key_gate::sorry_detect_verdict::judge(text.as_deref(), exit_code);
            two_key_gate::sorry_detect_verdict::apply_to_admission(&mut decision, &verdict);
        }
        _ => {
            // Half of the pair: fail closed rather than skip the check.
            let verdict = two_key_gate::sorry_detect_verdict::SorryDetectVerdict {
                pass: false,
                status: None,
                exit_code: None,
                reasons: vec!["sorry_detect:incomplete_arguments".into()],
                c5_replay: None,
            };
            two_key_gate::sorry_detect_verdict::apply_to_admission(&mut decision, &verdict);
        }
    }
    let key = match arg_value(args, "--key-file") {
        Some(path) => load_key(&path),
        None => random_key(),
    };
    let (log_hash, log_ok) = if let Some(path) = arg_value(args, "--log") {
        match DecisionLog::open(&path, key) {
            Ok(mut log) => match log.append(decision.log_body()) {
                Ok(hash) => (Value::String(hash), true),
                Err(err) => (Value::String(format!("LOG_FAILURE: {err}")), false),
            },
            Err(err) => (Value::String(format!("LOG_FAILURE: {err}")), false),
        }
    } else {
        let mut log = DecisionLog::memory(key);
        match log.append(decision.log_body()) {
            Ok(hash) => (Value::String(hash), true),
            Err(err) => (Value::String(format!("LOG_FAILURE: {err}")), false),
        }
    };
    let mut printed = decision;
    if !log_ok && printed.outcome == two_key_gate::gate::Outcome::Allow {
        printed.outcome = two_key_gate::gate::Outcome::Refuse;
        printed
            .reasons
            .push("log_failure: decision could not be recorded".into());
    }
    let mut value = printed.to_value();
    if let Value::Object(kv) = &mut value {
        kv.push(("log_hash".into(), log_hash));
    }
    println!("{}", value.to_compact());
    if !log_ok {
        exit(1);
    }
    match printed.outcome {
        two_key_gate::gate::Outcome::Allow => exit(0),
        two_key_gate::gate::Outcome::NoVerdict(_) => exit(3),
        _ => exit(1),
    }
}


/// Read a sorry-detect result named by `--json PATH`, or None when the file
/// cannot be read (judged as missing_json, which refuses).
fn read_sorry_detect_json(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Parse a sorry-detect exit code. `-1` means the process did not exit
/// normally (killed by a signal).
fn parse_sorry_detect_exit(text: &str) -> Option<i32> {
    match text.parse::<i32>() {
        Ok(-1) => None,
        Ok(n) if n >= 0 => Some(n),
        _ => die("sorry-detect exit code must be a non-negative integer, or -1 for killed by a signal"),
    }
}

fn cmd_sorry_detect_verdict(args: &[String]) {
    let path = arg_value(args, "--json").unwrap_or_else(|| die("--json is required"));
    let code = arg_value(args, "--exit-code").unwrap_or_else(|| die("--exit-code is required"));
    let exit_code = parse_sorry_detect_exit(&code);
    let text = read_sorry_detect_json(&path);
    let verdict = two_key_gate::sorry_detect_verdict::judge(text.as_deref(), exit_code);
    println!("{}", verdict.to_value().to_compact());
    exit(if verdict.pass { 0 } else { 1 });
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("eval") => cmd_eval(&args[2..]),
        Some("verify-log") => cmd_verify_log(&args[2..]),
        Some("redeem") => cmd_redeem(&args[2..]),
        Some("approve") => cmd_approve(&args[2..]),
        Some("keygen") => cmd_keygen(&args[2..]),
        Some("record-writes") => cmd_record_writes(&args[2..]),
        Some("trace-taint") => cmd_trace_taint(&args[2..]),
        Some("clear-taint") => cmd_clear_taint(&args[2..]),
        Some("proof-keygen") => cmd_proof_keygen(&args[2..]),
        Some("proof-sign") => cmd_proof_sign(&args[2..]),
        Some("probe") => cmd_probe(&args[2..]),
        Some("admit") => cmd_admit(&args[2..]),
        Some("sorry-detect-verdict") => cmd_sorry_detect_verdict(&args[2..]),
        _ => die(
            "usage: rust_gate <eval|verify-log|redeem|approve|keygen|record-writes|trace-taint|clear-taint|proof-keygen|proof-sign|probe|admit|sorry-detect-verdict> [options]",
        ),
    }
}
