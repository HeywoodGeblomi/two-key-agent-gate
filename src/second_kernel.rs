//! Optional second-kernel verdict.
//!
//! An external checker (a `gate.sh` that re-checks a patch through another
//! kernel, for example) may print a JSON verdict. The field names are not
//! fixed, so the gate does not hard-code one schema. [`SecondKernelParser`]
//! is the plug. [`TolerantSecondKernelParser`] is the default: unknown fields
//! are ignored, a status object may be nested, and a few spellings of the
//! same outcome are accepted.
//!
//! The status the gate logs is exactly `passed`, `failed`, or `not_reached`.
//! Nothing in this module turns `not_reached` into `passed`. A missing status,
//! an unknown status word, or two status fields that disagree is a parse
//! failure. The caller treats that as no verdict, not as a pass.

use crate::json::{self, Value};

/// What an external checker reported, when it reported something we accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondKernelStatus {
    /// The checker says it re-checked the patch and accepted it.
    Passed,
    /// The checker says it re-checked the patch and rejected it.
    Failed,
    /// No checker ran, or the checker says this module is outside the
    /// toolchain or the imports it supports. This is not a pass.
    NotReached,
}

impl SecondKernelStatus {
    /// Log spelling. These three strings are the only ones this type emits.
    pub fn as_str(self) -> &'static str {
        match self {
            SecondKernelStatus::Passed => "passed",
            SecondKernelStatus::Failed => "failed",
            SecondKernelStatus::NotReached => "not_reached",
        }
    }
}

/// Reads a checker's stdout and stderr into a [`SecondKernelStatus`].
///
/// `Err` means the text is not a verdict. Callers must not record that as
/// `passed` or as `not_reached`.
pub trait SecondKernelParser: Send + Sync {
    fn parse(&self, stdout: &str, stderr: &str) -> Result<SecondKernelStatus, ()>;
}

/// Default parser. Extra JSON fields are ignored. The status is taken from
/// the last JSON object or string in stdout, or in stderr if stdout has none.
#[derive(Debug, Default, Clone, Copy)]
pub struct TolerantSecondKernelParser;

impl SecondKernelParser for TolerantSecondKernelParser {
    fn parse(&self, stdout: &str, stderr: &str) -> Result<SecondKernelStatus, ()> {
        let value = last_verdict(stdout)
            .or_else(|| last_verdict(stderr))
            .ok_or(())?;
        interpret(&value)
    }
}

fn last_verdict(text: &str) -> Option<Value> {
    let mut found = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(value) = verdict_value(line) {
            found = Some(value);
        }
    }
    if found.is_some() {
        return found;
    }
    verdict_value(text.trim())
}

fn verdict_value(text: &str) -> Option<Value> {
    if text.is_empty() {
        return None;
    }
    let value = json::parse(text).ok()?;
    match &value {
        Value::Object(_) | Value::String(_) => Some(value),
        _ => None,
    }
}

fn interpret(value: &Value) -> Result<SecondKernelStatus, ()> {
    match value {
        Value::String(word) => status_word(word).ok_or(()),
        Value::Object(fields) => interpret_object(fields),
        _ => Err(()),
    }
}

fn interpret_object(fields: &[(String, Value)]) -> Result<SecondKernelStatus, ()> {
    let mut explicit: Option<SecondKernelStatus> = None;
    for key in [
        "status",
        "verdict",
        "result",
        "second_kernel",
        "kernel_status",
    ] {
        let Some(value) = field(fields, key) else {
            continue;
        };
        let status = match value {
            Value::String(word) => status_word(word).ok_or(())?,
            Value::Object(inner) => interpret_object(inner)?,
            _ => return Err(()),
        };
        if let Some(previous) = explicit {
            if previous != status {
                return Err(());
            }
        } else {
            explicit = Some(status);
        }
    }
    let supported_false = field(fields, "supported").and_then(|v| v.as_bool()) == Some(false);
    if let Some(status) = explicit {
        // A pass that also says the checker does not support this input
        // is not a pass. Refuse to pick one.
        if supported_false && status == SecondKernelStatus::Passed {
            return Err(());
        }
        return Ok(status);
    }
    if supported_false || reason_says_out_of_scope(fields) {
        return Ok(SecondKernelStatus::NotReached);
    }
    Err(())
}

fn field<'a>(fields: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn reason_says_out_of_scope(fields: &[(String, Value)]) -> bool {
    for key in ["reason", "error", "message", "detail"] {
        if let Some(Value::String(text)) = field(fields, key) {
            if mentions_unsupported_scope(text) {
                return true;
            }
        }
    }
    false
}

/// The checker is describing a module it does not support, rather than a
/// proof it checked and rejected.
fn mentions_unsupported_scope(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let scope = lower.contains("toolchain") || lower.contains("import");
    let unsupported = lower.contains("unsupported")
        || lower.contains("not supported")
        || lower.contains("out of scope")
        || lower.contains("outside");
    scope && unsupported
}

fn status_word(word: &str) -> Option<SecondKernelStatus> {
    match word.trim().to_ascii_lowercase().as_str() {
        "passed" | "pass" | "ok" | "success" | "verified" => Some(SecondKernelStatus::Passed),
        "failed" | "fail" | "failure" | "rejected" | "reject" => Some(SecondKernelStatus::Failed),
        "not_reached"
        | "not-reached"
        | "notreached"
        | "unsupported"
        | "unsupported_toolchain"
        | "unsupported_imports"
        | "skipped"
        | "out_of_scope"
        | "not_supported" => Some(SecondKernelStatus::NotReached),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(stdout: &str) -> Result<SecondKernelStatus, ()> {
        TolerantSecondKernelParser.parse(stdout, "")
    }

    #[test]
    fn not_reached_serializes_as_that_word() {
        assert_eq!(SecondKernelStatus::NotReached.as_str(), "not_reached");
        assert_ne!(SecondKernelStatus::NotReached.as_str(), "passed");
        assert_eq!(SecondKernelStatus::Passed.as_str(), "passed");
        assert_eq!(SecondKernelStatus::Failed.as_str(), "failed");
    }

    #[test]
    fn tolerant_parser_reads_passed_with_unknown_fields() {
        let status = parse(
            r#"{"status":"passed","checker":"fixture","extra":{"a":1},"note":"not a dedukti claim"}"#,
        )
        .unwrap();
        assert_eq!(status, SecondKernelStatus::Passed);
    }

    #[test]
    fn tolerant_parser_not_reached_on_unsupported_toolchain() {
        let status = parse(r#"{"status":"not_reached","reason":"unsupported toolchain"}"#).unwrap();
        assert_eq!(status, SecondKernelStatus::NotReached);
        let status =
            parse(r#"{"reason":"module is outside the checker's supported toolchain"}"#).unwrap();
        assert_eq!(status, SecondKernelStatus::NotReached);
    }

    #[test]
    fn tolerant_parser_not_reached_on_unsupported_imports() {
        let status = parse(r#"{"verdict":"unsupported_imports","ignored":true}"#).unwrap();
        assert_eq!(status, SecondKernelStatus::NotReached);
        let status = parse("log line\n{\"message\":\"imports not supported\"}").unwrap();
        assert_eq!(status, SecondKernelStatus::NotReached);
    }

    #[test]
    fn tolerant_parser_does_not_treat_missing_status_as_passed() {
        assert!(parse(r#"{"foo":1}"#).is_err());
        assert!(parse("").is_err());
        assert!(parse("passed").is_err());
        assert!(parse(r#"{"status":"maybe"}"#).is_err());
    }

    #[test]
    fn tolerant_parser_contradiction_is_not_passed() {
        assert!(parse(r#"{"status":"passed","supported":false}"#).is_err());
        assert!(parse(r#"{"status":"passed","verdict":"failed"}"#).is_err());
    }

    #[test]
    fn nested_status_and_stderr_fallback() {
        let status = parse(r#"{"second_kernel":{"status":"failed","detail":"axiom"}}"#).unwrap();
        assert_eq!(status, SecondKernelStatus::Failed);
        let status = TolerantSecondKernelParser
            .parse("compiling...\n", r#"{"status":"not_reached"}"#)
            .unwrap();
        assert_eq!(status, SecondKernelStatus::NotReached);
    }
}
