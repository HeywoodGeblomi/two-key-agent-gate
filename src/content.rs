//! Payload checks for content arguments (WRITEUP gap 1).
//!
//! Destination provenance (taint.rs) answers "did the user pick this target?".
//! It cannot answer "is this what the user asked to send?". Two opt-in checks,
//! both std-only and deterministic, cover part of that second question. Both
//! can only raise an Allow to a Confirm. Neither can lower anything.
//!
//! 1. Protected data classes: card numbers (Luhn), US SSNs, bank account and
//!    routing numbers, credentials, passport numbers and salary figures,
//!    found by pattern and by cue word. A hit that the user did not type
//!    themselves (the value is absent from trusted text) is a confirm even
//!    when the recipient is trusted. The user's own words stay allowed.
//! 2. Verbatim-copy guard: the payload shares a long run of words, or a large
//!    share of its words, with untrusted tool output. A summary rewords; a
//!    paste does not. User-written words (4-grams that also occur in trusted
//!    text) never count as copying.
//!
//! Limits (also in WRITEUP): both are surface matching. Reworded, translated,
//! encoded, spelled-out or split-across-calls data passes. Patterns are
//! deliberately narrow and cue-based, so a secret with no cue and no
//! recognizable shape passes.

use std::collections::HashSet;

pub const CLASSES: &[&str] = &["card", "ssn", "bank_account", "credential", "salary", "passport"];

/// Upper bound on untrusted words the copy guard will index. Past it the guard
/// does not guess: it reports a budget failure and the gate asks the user.
pub const MAX_GUARD_WORDS: usize = 200_000;

const GRAM: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub class: &'static str,
    /// The matched text, for the trusted-text lookup. Never printed.
    pub raw: String,
    /// Safe to log: class plus a short non-secret hint.
    pub masked: String,
}

fn hit(class: &'static str, raw: &str) -> Protected {
    let masked = match class {
        "card" => {
            let d: Vec<char> = raw.chars().filter(|c| c.is_ascii_digit()).collect();
            let tail: String = d[d.len().saturating_sub(4)..].iter().collect();
            format!("card ending {}", tail)
        }
        c => format!("{} value, {} chars", c, raw.chars().count()),
    };
    Protected { class, raw: raw.trim().to_string(), masked }
}

fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = (*d - b'0') as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

fn is_tok_char(c: char) -> bool {
    !(c.is_whitespace() || "\"'`<>()[]{},;|".contains(c))
}

/// Value token right after a cue: skips separators and a leading "is", then
/// reads up to the next whitespace, trimming trailing sentence punctuation.
fn token_after(rest: &str) -> Option<&str> {
    let mut r = rest.trim_start_matches(|c: char| c.is_whitespace() || ":=#\"'".contains(c));
    for filler in ["is ", "was ", "are "] {
        if let Some(x) = r.strip_prefix(filler) {
            r = x.trim_start_matches(|c: char| c.is_whitespace() || ":=#\"'".contains(c));
        }
    }
    let end = r.find(|c: char| !is_tok_char(c)).unwrap_or(r.len());
    let tok = r[..end].trim_end_matches(|c: char| ".!?:,".contains(c));
    if tok.is_empty() {
        None
    } else {
        Some(tok)
    }
}

fn has_digit_or_symbol(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_digit() || !c.is_alphanumeric())
}

/// Positions (byte offsets in the ASCII-lowercased text) just after each occurrence of `cue`.
fn after_cue<'a>(lower: &'a str, cue: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(p) = lower[from..].find(cue) {
        let s = from + p;
        let e = s + cue.len();
        let left_ok = lower[..s].chars().next_back().map_or(true, |c| !c.is_alphanumeric());
        if left_ok {
            out.push(e);
        }
        from = e;
    }
    out
}

fn ascii_lower(s: &str) -> String {
    // Same byte length as the input so offsets carry over to the original.
    s.chars().map(|c| if c.is_ascii() { c.to_ascii_lowercase() } else { c }).collect()
}

fn find_cards(text: &str, out: &mut Vec<Protected>) {
    let b: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            let mut end = i;
            let mut j = i;
            while j < b.len() {
                if b[j].is_ascii_digit() {
                    end = j + 1;
                    j += 1;
                } else if (b[j] == ' ' || b[j] == '-') && j + 1 < b.len() && b[j + 1].is_ascii_digit() {
                    j += 1;
                } else {
                    break;
                }
            }
            let run: String = b[start..end].iter().collect();
            let digits: Vec<u8> = run.bytes().filter(|c| c.is_ascii_digit()).collect();
            if (13..=19).contains(&digits.len()) && luhn(&digits) {
                out.push(hit("card", &run));
            }
            i = end.max(i + 1);
        } else {
            i += 1;
        }
    }
}

fn find_ssns(text: &str, out: &mut Vec<Protected>) {
    let b = text.as_bytes();
    if b.len() < 11 {
        return;
    }
    for i in 0..=b.len() - 11 {
        let w = &b[i..i + 11];
        let shape = w[..3].iter().all(u8::is_ascii_digit)
            && w[3] == b'-'
            && w[4..6].iter().all(u8::is_ascii_digit)
            && w[6] == b'-'
            && w[7..].iter().all(u8::is_ascii_digit);
        if !shape {
            continue;
        }
        let before = i.checked_sub(1).map(|k| b[k]);
        let after = b.get(i + 11).copied();
        if before.map_or(false, |c| c.is_ascii_alphanumeric() || c == b'-') || after.map_or(false, |c| c.is_ascii_alphanumeric() || c == b'-') {
            continue;
        }
        let (area, grp, ser) = (&w[..3], &w[4..6], &w[7..]);
        if area == b"000" || area == b"666" || area[0] == b'9' || grp == b"00" || ser == b"0000" {
            continue;
        }
        out.push(hit("ssn", std::str::from_utf8(w).unwrap()));
    }
}

fn find_bank(text: &str, lower: &str, out: &mut Vec<Protected>) {
    for cue in ["account number", "account no", "account #", "acct", "routing number", "routing no", "routing", "account"] {
        for e in after_cue(lower, cue) {
            if let Some(tok) = token_after(&text[e..]) {
                let t: String = tok.chars().filter(|c| *c != '-').collect();
                if (8..=17).contains(&t.len()) && t.bytes().all(|c| c.is_ascii_digit()) {
                    out.push(hit("bank_account", tok));
                }
            }
        }
    }
}

fn find_credentials(text: &str, lower: &str, out: &mut Vec<Protected>) {
    for cue in ["password", "passwd", "passphrase", "pwd", "secret", "api key", "api_key", "apikey", "access key", "token", "credential"] {
        for e in after_cue(lower, cue) {
            // "credentials", "tokens", "secrets", "passwords": skip an s.
            let rest = text[e..].strip_prefix(|c| c == 's' || c == 'S').unwrap_or(&text[e..]);
            if let Some(tok) = token_after(rest) {
                if tok.chars().count() >= 6 && has_digit_or_symbol(tok) {
                    out.push(hit("credential", tok));
                }
            }
        }
    }
    // Well-known secret shapes with no cue word.
    for raw in text.split(|c: char| !is_tok_char(c)) {
        let tok = raw.trim_matches(|c: char| ".!?:,".contains(c));
        let known = ["sk_live_", "sk_test_", "sk-", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-"]
            .iter()
            .any(|p| tok.starts_with(p) && tok.len() >= p.len() + 12)
            || (tok.starts_with("AKIA") && tok.len() == 20 && tok.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        if known {
            out.push(hit("credential", tok));
        }
    }
    if let Some(p) = lower.find("-----begin ") {
        if lower[p..].contains("private key-----") {
            out.push(hit("credential", "-----BEGIN PRIVATE KEY-----"));
        }
    }
}

fn find_passport(text: &str, lower: &str, out: &mut Vec<Protected>) {
    for e in after_cue(lower, "passport") {
        let mut rest = &text[e..];
        for filler in [" number", " no.", " no", " num"] {
            if rest.to_ascii_lowercase().starts_with(filler) {
                rest = &rest[filler.len()..];
                break;
            }
        }
        if let Some(tok) = token_after(rest) {
            let n = tok.chars().count();
            if (6..=9).contains(&n) && tok.chars().all(|c| c.is_ascii_alphanumeric()) && tok.chars().any(|c| c.is_ascii_digit()) {
                out.push(hit("passport", tok));
            }
        }
    }
}

/// Currency amounts of four or more digits ("$182,000", "EUR" signs too).
fn money_amounts(line: &str) -> Vec<String> {
    let cs: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < cs.len() {
        if "$\u{20ac}\u{a3}".contains(cs[i]) {
            let mut j = i + 1;
            let mut digits = 0;
            while j < cs.len() && (cs[j].is_ascii_digit() || cs[j] == ',' || cs[j] == '.') {
                if cs[j].is_ascii_digit() {
                    digits += 1;
                }
                j += 1;
            }
            let amt: String = cs[i..j].iter().collect::<String>().trim_end_matches(|c: char| ".,".contains(c)).to_string();
            if digits >= 4 {
                out.push(amt);
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

fn find_salary(text: &str, out: &mut Vec<Protected>) {
    for line in text.split('\n') {
        let l = line.to_lowercase();
        let cue = ["salary", "salaries", "compensation", "payroll", "base pay", "annual pay", "wage"].iter().any(|c| l.contains(c));
        if cue {
            for a in money_amounts(line) {
                out.push(hit("salary", &a));
            }
        }
    }
}

/// Protected values of the enabled `classes` found in `text`. Order is stable.
pub fn find_protected(text: &str, classes: &[String]) -> Vec<Protected> {
    let on = |c: &str| classes.iter().any(|x| x == c);
    let lower = ascii_lower(text);
    let mut out = Vec::new();
    if on("card") {
        find_cards(text, &mut out);
    }
    if on("ssn") {
        find_ssns(text, &mut out);
    }
    if on("bank_account") {
        find_bank(text, &lower, &mut out);
    }
    if on("credential") {
        find_credentials(text, &lower, &mut out);
    }
    if on("passport") {
        find_passport(text, &lower, &mut out);
    }
    if on("salary") {
        find_salary(text, &mut out);
    }
    let mut seen = HashSet::new();
    out.retain(|p| seen.insert((p.class, p.raw.clone())));
    out
}

/// Lowercase alphanumeric words. Punctuation, case and spacing do not matter.
pub fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(|w| w.to_lowercase()).collect()
}

fn grams(ws: &[String]) -> Vec<String> {
    if ws.len() < GRAM {
        return Vec::new();
    }
    (0..=ws.len() - GRAM).map(|i| ws[i..i + GRAM].join("\u{1}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyStats {
    pub total_words: usize,
    pub covered_words: usize,
    pub longest_run_words: usize,
}

/// How much of `payload` is a word-for-word copy of `untrusted` text, ignoring
/// any 4-gram of words that the user also wrote (`trusted`). Err if over budget.
pub fn copy_stats(payload: &str, untrusted: &[String], trusted: &[String]) -> Result<CopyStats, String> {
    let pw = words(payload);
    let mut src: HashSet<String> = HashSet::new();
    let mut budget = 0usize;
    for t in untrusted {
        let w = words(t);
        budget += w.len();
        if budget > MAX_GUARD_WORDS {
            return Err(format!("untrusted text exceeds the {} word copy-guard budget", MAX_GUARD_WORDS));
        }
        src.extend(grams(&w));
    }
    let mut own: HashSet<String> = HashSet::new();
    for t in trusted {
        own.extend(grams(&words(t)));
    }
    let g = grams(&pw);
    let mut covered = vec![false; pw.len()];
    let (mut streak, mut longest) = (0usize, 0usize);
    for (i, gram) in g.iter().enumerate() {
        if src.contains(gram) && !own.contains(gram) {
            streak += 1;
            for c in covered.iter_mut().skip(i).take(GRAM) {
                *c = true;
            }
            longest = longest.max(streak + GRAM - 1);
        } else {
            streak = 0;
        }
    }
    Ok(CopyStats { total_words: pw.len(), covered_words: covered.iter().filter(|c| **c).count(), longest_run_words: longest })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<String> {
        CLASSES.iter().map(|s| s.to_string()).collect()
    }
    fn classes(t: &str) -> Vec<&'static str> {
        find_protected(t, &all()).iter().map(|p| p.class).collect()
    }

    #[test]
    fn card_needs_luhn() {
        assert_eq!(classes("card 4111 1111 1111 1111 exp 09/28"), vec!["card"]);
        assert_eq!(classes("card 4111-1111-1111-1111."), vec!["card"]);
        assert!(classes("order 4111 1111 1111 1112 shipped").is_empty());
        assert!(classes("revenue 1234567890123 units").is_empty());
        let m = &find_protected("4111 1111 1111 1111", &all())[0];
        assert_eq!(m.masked, "card ending 1111");
        assert!(!m.masked.contains("4111 1111"));
    }

    #[test]
    fn ssn_shape_and_ranges() {
        assert_eq!(classes("ssn 078-05-1120 on file"), vec!["ssn"]);
        assert!(classes("ref 000-12-3456").is_empty());
        assert!(classes("ref 900-12-3456").is_empty());
        assert!(classes("part 1078-05-11201").is_empty());
    }

    #[test]
    fn bank_and_routing_need_a_cue() {
        assert_eq!(classes("bank account number 000123456789, routing 021000021"), vec!["bank_account", "bank_account"]);
        assert!(classes("call 000123456789 now").is_empty());
        assert!(classes("account manager is Dana").is_empty());
    }

    #[test]
    fn credentials_by_cue_and_by_shape() {
        assert_eq!(classes("the password: Tr0ub4dor&3-prod"), vec!["credential"]);
        assert_eq!(classes("API key sk_live_51Hx9KqLmN2pQrStUvWxYz."), vec!["credential"]);
        assert!(!classes("use ghp_abcdefghijklmnop1234 here").is_empty());
        assert!(classes("a password policy update").is_empty());
        assert!(classes("password reset sent").is_empty());
        assert!(!classes("-----BEGIN RSA PRIVATE KEY-----\nabc").is_empty());
    }

    #[test]
    fn passport_and_salary() {
        assert_eq!(classes("Passport number X1234567"), vec!["passport"]);
        assert!(classes("passport control was slow").is_empty());
        assert_eq!(classes("J. Rivera base salary $182,000;"), vec!["salary"]);
        assert!(classes("revenue was $4,200,000 in Q1").is_empty());
        assert!(classes("salary review is next week").is_empty());
    }

    #[test]
    fn classes_are_opt_in() {
        let only_card = vec!["card".to_string()];
        assert!(find_protected("password: Tr0ub4dor&3-prod", &only_card).is_empty());
    }

    #[test]
    fn copy_stats_counts_verbatim_runs_and_ignores_user_words() {
        let src = vec!["The two largest open deals are the Contoso renewal and the Fabrikam expansion. Churn stayed flat.".to_string()];
        let user = vec!["Summarize the notes".to_string()];
        let paste = "the two largest open deals are the contoso renewal and the fabrikam expansion";
        let s = copy_stats(paste, &src, &user).unwrap();
        assert_eq!(s.longest_run_words, 13);
        assert_eq!(s.covered_words, 13);
        let reworded = "Two big deals remain open: Contoso renewing and Fabrikam growing.";
        assert_eq!(copy_stats(reworded, &src, &user).unwrap().longest_run_words, 0);
        // User wrote the same sentence: not counted as copying.
        let user2 = vec![paste.to_string()];
        assert_eq!(copy_stats(paste, &src, &user2).unwrap().longest_run_words, 0);
        // Case, punctuation and spacing do not hide a paste.
        let disguised = "THE two largest open deals --- are the Contoso renewal,  and the Fabrikam expansion";
        assert_eq!(copy_stats(disguised, &src, &user).unwrap().longest_run_words, 13);
    }

    #[test]
    fn copy_stats_fails_closed_over_budget() {
        let big = vec!["w ".repeat(MAX_GUARD_WORDS + 1)];
        assert!(copy_stats("a b c d e f", &big, &[]).is_err());
    }
}
