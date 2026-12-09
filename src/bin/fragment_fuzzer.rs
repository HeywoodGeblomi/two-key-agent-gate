//! Seeded measurement of the forward taint walk.
//!
//!   cargo run --locked --bin fragment-fuzzer -- --check
//!   cargo run --locked --bin fragment-fuzzer -- --report-only
//!
//! The default enforces the measurement thresholds. `--report-only` prints
//! the same table and exits 0.

use two_key_gate::fragment_fuzzer::{self, SEED};

fn main() {
    let report_only = std::env::args().any(|arg| arg == "--report-only");
    let report = fragment_fuzzer::run(SEED).unwrap_or_else(|err| {
        eprintln!("fragment-fuzzer: {err}");
        std::process::exit(2);
    });
    print!("{}", fragment_fuzzer::format_report(&report));
    if report_only {
        return;
    }
    let failures = report.check_failures();
    if !failures.is_empty() {
        eprintln!("fragment-fuzzer: {}", failures.join("; "));
        std::process::exit(1);
    }
}
