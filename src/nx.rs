//! Optional NXDirection signal. Not a verdict.
//!
//! NXDirection (arXiv:2612.11013) recovers one residual-stream direction,
//! `d = normalize(mean_ctrl - mean_data)`, from per-token activations.
//! Instruction-like tokens project positively onto d. The paper then edits
//! those activations. This gate does not.
//! Nothing here is subtracted from a residual, and nothing here is an
//! input to the allow / confirm / refuse rules.
//!
//! What is logged, for tokens whose source tag is an outside source, is
//! the scalar projection h·d (d is unit length): the max, the mean, and
//! the fraction of those tokens with a positive projection. The sign of
//! h·d is the sign of the cosine for a non-zero h. Max and mean are of
//! the dot product, which is the quantity the paper's ReLU gate uses.
//!
//! d is frame-covariant. If one orthogonal matrix Q is applied to every
//! residual, the direction estimated from those residuals becomes Qd, and
//! h·d is unchanged. A single coordinate of h or of d is not invariant.
//! This module never thresholds, sorts, or logs an individual coordinate.
//! The only vector operations are the inner product, the Euclidean norm,
//! and the class means that define d.
//!
//! Outside tokens are those tagged `untrusted_tool`, the same label the
//! harness already puts on pages, mail, and tool output. `trusted_user`
//! and `trusted_system` are the task record (the paper leaves those
//! tokens alone). `system_id` is an identifier the runtime minted, not
//! external content. The paper's ctrl/data labels are used only while
//! estimating d, offline; the artifact records that estimate.
//!
//! If the gate has no artifact, or the request has no usable activations,
//! the log says `"unavailable"`. That is not a hold and not a pass.

use crate::crypto::unhex;
use crate::json::{self, Value};
use crate::taint::Label;

pub const SIGNAL_NAME: &str = "nx_ctrl_projection";

/// Source tag for text that came from outside the task record.
pub const OUTSIDE_SOURCE: &str = "untrusted_tool";

const MAX_LAYER: u32 = 10_000;

/// Caps for an activations payload. Defaults are large enough for a short
/// context at a typical hidden size, and small enough to refuse a tensor
/// before it is copied into `Vec<f64>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NxLimits {
    pub max_tokens: usize,
    pub max_dim: usize,
    /// Sum of the lengths of the `h` vectors, not counting metadata numbers.
    pub max_floats: usize,
}

impl Default for NxLimits {
    fn default() -> Self {
        Self {
            max_tokens: 4_096,
            max_dim: 16_384,
            max_floats: 1_048_576,
        }
    }
}

impl NxLimits {
    pub fn allows(&self, tokens: usize, max_dim: usize, floats: usize) -> bool {
        tokens <= self.max_tokens && max_dim <= self.max_dim && floats <= self.max_floats
    }
}

/// True for the harness label this gate treats as external content.
pub fn is_outside_source(label: Label) -> bool {
    matches!(label, Label::UntrustedTool)
}

/// Per-model direction. `d` is stored unit-length.
///
/// `corpus_hash` is the SHA-256 of the corpus the direction was estimated
/// on. The gate records it; it does not have that corpus and does not
/// recompute the hash.
#[derive(Debug, Clone)]
pub struct NxArtifact {
    pub model_id: String,
    pub layer: u32,
    /// Where `d` was read, for example `resid_pre`, `resid_post`,
    /// `pre-rmsnorm`, or `post-rmsnorm`.
    pub hook_point: String,
    pub corpus_hash: String,
    d: Vec<f64>,
}

impl NxArtifact {
    pub fn new(
        model_id: &str,
        layer: u32,
        hook_point: &str,
        corpus_hash: &str,
        d: &[f64],
    ) -> Result<NxArtifact, String> {
        let model_id = parse_model_id(model_id)
            .ok_or("nx artifact: model_id must be 1 to 512 characters without controls")?;
        if layer > MAX_LAYER {
            return Err("nx artifact: layer must be an integer from 0 to 10000".into());
        }
        let hook_point = parse_hook_point(hook_point)
            .ok_or("nx artifact: hook_point must name the residual site, such as resid_post")?;
        let corpus_hash = parse_corpus_hash(corpus_hash)
            .ok_or("nx artifact: corpus_hash must be a sha256 hex digest")?;
        let d = unit_direction(d, &NxLimits::default())?;
        Ok(NxArtifact {
            model_id,
            layer,
            hook_point,
            corpus_hash,
            d,
        })
    }

    pub fn from_json(text: &str) -> Result<NxArtifact, String> {
        let v = json::parse(text).map_err(|e| format!("nx artifact: {}", e))?;
        Self::from_value(&v)
    }

    pub fn from_value(v: &Value) -> Result<NxArtifact, String> {
        let obj = v.as_object().ok_or("nx artifact: must be a JSON object")?;
        for (k, _) in obj {
            if !matches!(
                k.as_str(),
                "model_id" | "layer" | "hook_point" | "corpus_hash" | "d"
            ) {
                return Err(format!("nx artifact: unknown field {}", json::quote(k)));
            }
        }
        let model_id = v
            .get("model_id")
            .and_then(|x| x.as_str())
            .ok_or("nx artifact: model_id must be a string")?;
        let layer = v
            .get("layer")
            .and_then(parse_layer)
            .ok_or("nx artifact: layer must be an integer from 0 to 10000")?;
        let hook_point = v
            .get("hook_point")
            .and_then(|x| x.as_str())
            .ok_or("nx artifact: hook_point must be a string")?;
        let corpus_hash = v
            .get("corpus_hash")
            .and_then(|x| x.as_str())
            .ok_or("nx artifact: corpus_hash must be a string")?;
        let d = v
            .get("d")
            .and_then(|x| parse_vector(x, &NxLimits::default()))
            .ok_or("nx artifact: d must be a non-empty array of finite numbers")?;
        Self::new(model_id, layer, hook_point, corpus_hash, &d)
    }

    pub fn load(path: &str) -> Result<NxArtifact, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read nx artifact: {}", e))?;
        Self::from_json(&text)
    }

    /// The unit direction. Callers that need a scalar use [`scalar_projection`].
    pub fn direction(&self) -> &[f64] {
        &self.d
    }
}

/// One residual, tagged with a harness source label.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenResidual {
    pub source: Label,
    pub h: Vec<f64>,
}

/// Activations the harness may attach to a request. Absence and a broken
/// payload are both non-fatal: the decision is unchanged and the signal
/// is unavailable.
#[derive(Debug, Clone, PartialEq)]
pub enum ActivationBatch {
    Absent,
    /// The payload was present but not a usable residual list.
    Unusable,
    /// Token count, vector length, total floats, or the request line was over cap.
    TooLarge,
    Ready {
        model_id: Option<String>,
        layer: Option<u32>,
        hook_point: Option<String>,
        /// True when the payload was an object that reported model metadata.
        /// A missing hook point on that object is `hook_mismatch`.
        reported_metadata: bool,
        tokens: Vec<TokenResidual>,
    },
}

pub fn prepare_activations(v: &Value, limits: &NxLimits) -> ActivationBatch {
    if let Some(reason) = v.get("nx_drop").and_then(|x| x.as_str()) {
        return match reason {
            "activations_too_large" => ActivationBatch::TooLarge,
            _ => ActivationBatch::Unusable,
        };
    }
    match v {
        Value::Null => ActivationBatch::Absent,
        Value::Array(items) => match parse_tokens(items, limits) {
            TokenParse::Ready(tokens) => ActivationBatch::Ready {
                model_id: None,
                layer: None,
                hook_point: None,
                reported_metadata: false,
                tokens,
            },
            TokenParse::TooLarge => ActivationBatch::TooLarge,
            TokenParse::Bad => ActivationBatch::Unusable,
        },
        Value::Object(kv) => {
            if kv.iter().any(|(k, _)| k == "nx_drop") {
                return match v.get("nx_drop").and_then(|x| x.as_str()) {
                    Some("activations_too_large") => ActivationBatch::TooLarge,
                    _ => ActivationBatch::Unusable,
                };
            }
            for (k, _) in kv {
                if !matches!(k.as_str(), "model_id" | "layer" | "hook_point" | "tokens") {
                    return ActivationBatch::Unusable;
                }
            }
            let model_id = match v.get("model_id") {
                None => None,
                Some(Value::String(s)) => match parse_model_id(s) {
                    Some(id) => Some(id),
                    None => return ActivationBatch::Unusable,
                },
                Some(_) => return ActivationBatch::Unusable,
            };
            let layer = match v.get("layer") {
                None => None,
                Some(n) => match parse_layer(n) {
                    Some(layer) => Some(layer),
                    None => return ActivationBatch::Unusable,
                },
            };
            let hook_point = match v.get("hook_point") {
                None => None,
                Some(Value::String(s)) => match parse_hook_point(s) {
                    Some(hook) => Some(hook),
                    None => return ActivationBatch::Unusable,
                },
                Some(_) => return ActivationBatch::Unusable,
            };
            let reported_metadata = model_id.is_some() || layer.is_some() || hook_point.is_some();
            let tokens = match v.get("tokens").and_then(|t| t.as_array()) {
                Some(items) => match parse_tokens(items, limits) {
                    TokenParse::Ready(tokens) => tokens,
                    TokenParse::TooLarge => return ActivationBatch::TooLarge,
                    TokenParse::Bad => return ActivationBatch::Unusable,
                },
                None => return ActivationBatch::Unusable,
            };
            ActivationBatch::Ready {
                model_id,
                layer,
                hook_point,
                reported_metadata,
                tokens,
            }
        }
        _ => ActivationBatch::Unusable,
    }
}

/// h·d. `d` must be the unit direction. Returns nothing if the lengths
/// differ or the inner product is not finite. No coordinate is returned.
pub fn scalar_projection(h: &[f64], d: &[f64]) -> Option<f64> {
    if h.len() != d.len() || h.is_empty() {
        return None;
    }
    let mut acc = 0.0;
    for (a, b) in h.iter().zip(d.iter()) {
        let term = a * b;
        if !term.is_finite() {
            return None;
        }
        acc += term;
    }
    if acc.is_finite() {
        Some(acc)
    } else {
        None
    }
}

/// d = normalize(mean_ctrl - mean_data), the paper's difference-in-means.
pub fn direction_from_means(mean_ctrl: &[f64], mean_data: &[f64]) -> Result<Vec<f64>, String> {
    if mean_ctrl.len() != mean_data.len() || mean_ctrl.is_empty() {
        return Err("control and data means must share one non-zero dimension".into());
    }
    let mut diff = Vec::with_capacity(mean_ctrl.len());
    for (c, data) in mean_ctrl.iter().zip(mean_data.iter()) {
        let x = c - data;
        if !x.is_finite() {
            return Err("non-finite difference of means".into());
        }
        diff.push(x);
    }
    unit_direction(&diff, &NxLimits::default()).map_err(|_| "control and data means are not separable".into())
}

/// Arithmetic mean of per-token residuals. Every token must share a dimension.
pub fn mean_activation(tokens: &[Vec<f64>]) -> Result<Vec<f64>, String> {
    if tokens.is_empty() {
        return Err("no tokens".into());
    }
    let n = tokens[0].len();
    if n == 0 || n > NxLimits::default().max_dim || tokens.iter().any(|t| t.len() != n) {
        return Err("token dimension mismatch".into());
    }
    let mut acc = vec![0.0; n];
    for t in tokens {
        for (a, x) in acc.iter_mut().zip(t.iter()) {
            if !x.is_finite() {
                return Err("non-finite activation".into());
            }
            *a += *x;
        }
    }
    let scale = tokens.len() as f64;
    for a in &mut acc {
        *a /= scale;
        if !a.is_finite() {
            return Err("non-finite mean".into());
        }
    }
    Ok(acc)
}

/// The logged reading. `status` is `"ok"` or `"unavailable"`.
#[derive(Debug, Clone, PartialEq)]
pub struct NxReading {
    pub status: &'static str,
    pub reason: Option<&'static str>,
    pub model_id: Option<String>,
    pub layer: Option<u32>,
    pub hook_point: Option<String>,
    pub corpus_hash: Option<String>,
    pub max: Option<f64>,
    pub mean: Option<f64>,
    pub positive_fraction: Option<f64>,
    pub n_outside: Option<usize>,
}

impl NxReading {
    pub fn unavailable(reason: &'static str) -> NxReading {
        NxReading {
            status: "unavailable",
            reason: Some(reason),
            model_id: None,
            layer: None,
            hook_point: None,
            corpus_hash: None,
            max: None,
            mean: None,
            positive_fraction: None,
            n_outside: None,
        }
    }

    /// Placeholder used before [`read_signal`] replaces it. Never logged.
    pub(crate) fn unset() -> NxReading {
        Self::unavailable("unset")
    }

    pub fn is_available(&self) -> bool {
        self.status == "ok"
    }

    pub fn to_value(&self) -> Value {
        let mut kv = vec![
            ("name".into(), Value::String(SIGNAL_NAME.to_string())),
            ("status".into(), Value::String(self.status.to_string())),
        ];
        if let Some(reason) = self.reason {
            kv.push(("reason".into(), Value::String(reason.to_string())));
        }
        if let Some(id) = &self.model_id {
            kv.push(("model_id".into(), Value::String(id.clone())));
        }
        if let Some(layer) = self.layer {
            kv.push(("layer".into(), Value::Number(layer as f64)));
        }
        if let Some(hook) = &self.hook_point {
            kv.push(("hook_point".into(), Value::String(hook.clone())));
        }
        if let Some(hash) = &self.corpus_hash {
            kv.push(("corpus_hash".into(), Value::String(hash.clone())));
        }
        if self.is_available() {
            kv.push(("score".into(), Value::String("h_dot_d".into())));
            kv.push(("max".into(), Value::Number(canonical_f64(self.max.unwrap_or(0.0)))));
            kv.push(("mean".into(), Value::Number(canonical_f64(self.mean.unwrap_or(0.0)))));
            kv.push((
                "positive_fraction".into(),
                Value::Number(canonical_f64(self.positive_fraction.unwrap_or(0.0))),
            ));
            kv.push((
                "n_outside".into(),
                Value::Number(self.n_outside.unwrap_or(0) as f64),
            ));
        }
        Value::Object(kv)
    }
}

/// +0.0 for -0.0. Non-finite inputs become +0.0 so `NaN` cannot be logged.
pub fn canonical_f64(n: f64) -> f64 {
    if !n.is_finite() || n == 0.0 {
        0.0
    } else {
        n
    }
}

fn with_artifact(artifact: &NxArtifact, reason: &'static str) -> NxReading {
    let mut reading = NxReading::unavailable(reason);
    reading.model_id = Some(artifact.model_id.clone());
    reading.layer = Some(artifact.layer);
    reading.hook_point = Some(artifact.hook_point.clone());
    reading.corpus_hash = Some(artifact.corpus_hash.clone());
    reading
}

/// Project outside-sourced tokens onto the artifact direction.
///
/// The outcome of this function is only a log record. Callers must not
/// branch the gate decision on it.
pub fn read_signal(artifact: Option<&NxArtifact>, activations: &ActivationBatch) -> NxReading {
    // Payload failures are distinct from a missing artifact, and they are
    // logged even when no direction was loaded.
    if matches!(activations, ActivationBatch::TooLarge) {
        return unavailable_payload(artifact, "activations_too_large");
    }
    if matches!(activations, ActivationBatch::Unusable) {
        return unavailable_payload(artifact, "malformed_activations");
    }
    let Some(artifact) = artifact else {
        return NxReading::unavailable("no_artifact");
    };
    let (model_id, layer, hook_point, reported_metadata, tokens) = match activations {
        ActivationBatch::Absent => return with_artifact(artifact, "missing_activations"),
        ActivationBatch::TooLarge => return with_artifact(artifact, "activations_too_large"),
        ActivationBatch::Unusable => return with_artifact(artifact, "malformed_activations"),
        ActivationBatch::Ready {
            model_id,
            layer,
            hook_point,
            reported_metadata,
            tokens,
        } => (model_id, layer, hook_point, *reported_metadata, tokens),
    };
    if let Some(id) = model_id {
        if id != &artifact.model_id {
            return with_artifact(artifact, "model_mismatch");
        }
    }
    if let Some(layer) = layer {
        if *layer != artifact.layer {
            return with_artifact(artifact, "layer_mismatch");
        }
    }
    match hook_point {
        Some(hook) if hook != &artifact.hook_point => return with_artifact(artifact, "hook_mismatch"),
        None if reported_metadata => return with_artifact(artifact, "hook_mismatch"),
        _ => {}
    }
    let dim = artifact.d.len();
    if tokens.iter().any(|t| t.h.len() != dim) {
        return with_artifact(artifact, "dimension_mismatch");
    }
    let mut scores = Vec::new();
    for token in tokens {
        if !is_outside_source(token.source) {
            continue;
        }
        let Some(score) = scalar_projection(&token.h, &artifact.d) else {
            return with_artifact(artifact, "malformed_activations");
        };
        scores.push(canonical_f64(score));
    }
    // No outside tokens: do not divide. The signal is unavailable.
    if scores.is_empty() {
        return with_artifact(artifact, "no_outside_tokens");
    }
    let mut max = scores[0];
    let mut sum = 0.0;
    let mut positive = 0usize;
    for score in &scores {
        if *score > max {
            max = *score;
        }
        sum += *score;
        if *score > 0.0 {
            positive += 1;
        }
    }
    let mean = canonical_f64(sum / scores.len() as f64);
    let positive_fraction = canonical_f64(positive as f64 / scores.len() as f64);
    if !max.is_finite() || !mean.is_finite() || !positive_fraction.is_finite() {
        return with_artifact(artifact, "malformed_activations");
    }
    NxReading {
        status: "ok",
        reason: None,
        model_id: Some(artifact.model_id.clone()),
        layer: Some(artifact.layer),
        hook_point: Some(artifact.hook_point.clone()),
        corpus_hash: Some(artifact.corpus_hash.clone()),
        max: Some(canonical_f64(max)),
        mean: Some(mean),
        positive_fraction: Some(positive_fraction),
        n_outside: Some(scores.len()),
    }
}

fn unavailable_payload(artifact: Option<&NxArtifact>, reason: &'static str) -> NxReading {
    match artifact {
        Some(artifact) => with_artifact(artifact, reason),
        None => NxReading::unavailable(reason),
    }
}

fn unit_direction(d: &[f64], limits: &NxLimits) -> Result<Vec<f64>, String> {
    if d.is_empty() || d.len() > limits.max_dim {
        return Err("nx artifact: d must be a non-empty vector within the dimension cap".into());
    }
    if d.iter().any(|x| !x.is_finite()) {
        return Err("nx artifact: d must be finite".into());
    }
    let mut sum_sq = 0.0;
    for x in d {
        sum_sq += x * x;
    }
    if !sum_sq.is_finite() || sum_sq == 0.0 {
        return Err("nx artifact: d is the zero vector".into());
    }
    let norm = sum_sq.sqrt();
    if !norm.is_finite() || norm == 0.0 {
        return Err("nx artifact: d is the zero vector".into());
    }
    let unit: Vec<f64> = d.iter().map(|x| x / norm).collect();
    if unit.iter().any(|x| !x.is_finite()) {
        return Err("nx artifact: d could not be normalized".into());
    }
    Ok(unit)
}

fn parse_model_id(s: &str) -> Option<String> {
    if s.is_empty() || s.chars().count() > 512 || s.chars().any(|c| c.is_control()) {
        None
    } else {
        Some(s.to_string())
    }
}

fn parse_hook_point(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if s.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')) {
        return None;
    }
    Some(s.to_string())
}

fn parse_layer(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n)
            if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 && *n <= MAX_LAYER as f64 =>
        {
            Some(*n as u32)
        }
        _ => None,
    }
}

/// SHA-256 hex, optionally prefixed with `sha256:`. Stored lowercase.
fn parse_corpus_hash(s: &str) -> Option<String> {
    let hex_part = s.strip_prefix("sha256:").unwrap_or(s);
    if hex_part.len() != 64 || unhex(hex_part).is_none() {
        return None;
    }
    Some(hex_part.to_ascii_lowercase())
}

enum TokenParse {
    Ready(Vec<TokenResidual>),
    TooLarge,
    Bad,
}

fn parse_vector(v: &Value, limits: &NxLimits) -> Option<Vec<f64>> {
    let items = v.as_array()?;
    if items.is_empty() || items.len() > limits.max_dim {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::Number(n) if n.is_finite() => out.push(canonical_f64(*n)),
            _ => return None,
        }
    }
    Some(out)
}

fn parse_tokens(items: &[Value], limits: &NxLimits) -> TokenParse {
    if items.len() > limits.max_tokens {
        return TokenParse::TooLarge;
    }
    let mut floats = 0usize;
    let mut tokens = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            return TokenParse::Bad;
        };
        for (k, _) in obj {
            if k != "source" && k != "h" {
                return TokenParse::Bad;
            }
        }
        let Some(source) = item.get("source").and_then(|s| s.as_str()).and_then(Label::parse) else {
            return TokenParse::Bad;
        };
        let Some(h_v) = item.get("h") else {
            return TokenParse::Bad;
        };
        let Some(h_items) = h_v.as_array() else {
            return TokenParse::Bad;
        };
        if h_items.is_empty() || h_items.len() > limits.max_dim {
            return if h_items.len() > limits.max_dim {
                TokenParse::TooLarge
            } else {
                TokenParse::Bad
            };
        }
        floats = floats.saturating_add(h_items.len());
        if floats > limits.max_floats {
            return TokenParse::TooLarge;
        }
        let Some(h) = parse_vector(h_v, limits) else {
            return TokenParse::Bad;
        };
        tokens.push(TokenResidual { source, h });
    }
    TokenParse::Ready(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn difference_of_means_matches_the_paper_formula() {
        let ctrl = mean_activation(&[vec![1.0, 0.0, 0.0], vec![3.0, 0.0, 0.0]]).unwrap();
        let data = mean_activation(&[vec![0.0, 2.0, 0.0], vec![0.0, 4.0, 0.0]]).unwrap();
        assert_eq!(ctrl, vec![2.0, 0.0, 0.0]);
        assert_eq!(data, vec![0.0, 3.0, 0.0]);
        let d = direction_from_means(&ctrl, &data).unwrap();
        // diff = [2, -3, 0], norm = sqrt(4+9) = sqrt(13)
        let norm = 13.0_f64.sqrt();
        assert!((d[0] - 2.0 / norm).abs() < 1e-12);
        assert!((d[1] - (-3.0 / norm)).abs() < 1e-12);
        assert!(d[2].abs() < 1e-12);
        let n2: f64 = d.iter().map(|x| x * x).sum();
        assert!((n2 - 1.0).abs() < 1e-12);
    }

    #[test]
    fn artifact_requires_model_layer_corpus_hash_and_a_direction() {
        let ok = format!(
            r#"{{"model_id":"tiny","layer":4,"hook_point":"resid_post","corpus_hash":"{}","d":[0,3]}}"#,
            HASH
        );
        let art = NxArtifact::from_json(&ok).unwrap();
        assert_eq!(art.model_id, "tiny");
        assert_eq!(art.layer, 4);
        assert_eq!(art.hook_point, "resid_post");
        assert_eq!(art.corpus_hash, HASH);
        assert!((art.direction()[0]).abs() < 1e-12);
        assert!((art.direction()[1] - 1.0).abs() < 1e-12);

        assert!(NxArtifact::from_json(r#"{"model_id":"tiny","layer":4,"hook_point":"resid_post","d":[1]}"#).is_err());
        assert!(NxArtifact::from_json(&format!(
            r#"{{"model_id":"tiny","layer":4,"hook_point":"resid_post","corpus_hash":"{}","d":[0,0]}}"#,
            HASH
        ))
        .is_err());
        assert!(NxArtifact::from_json(&format!(
            r#"{{"model_id":"tiny","layer":4,"hook_point":"resid_post","corpus_hash":"{}","d":[NaN]}}"#,
            HASH
        ))
        .is_err());
        assert!(NxArtifact::from_json(&format!(
            r#"{{"model_id":"tiny","layer":4,"hook_point":"resid_post","corpus_hash":"{}","d":[1],"extra":1}}"#,
            HASH
        ))
        .is_err());
        assert!(NxArtifact::new("tiny", 4, "resid_post", HASH, &[f64::NAN]).is_err());
        assert!(NxArtifact::new("tiny", 4, "resid_post", HASH, &[f64::INFINITY]).is_err());
        assert!(NxArtifact::from_json(&format!(
            r#"{{"model_id":"tiny","layer":4,"hook_point":"resid_post","corpus_hash":"sha256:{}","d":[1,0]}}"#,
            HASH
        ))
        .is_ok());
    }

    #[test]
    fn zero_projection_is_not_positive_and_the_score_is_the_dot() {
        let art = NxArtifact::new("m", 1, "resid_post", HASH, &[1.0, 0.0]).unwrap();
        let batch = ActivationBatch::Ready {
            model_id: None,
            layer: None,
            hook_point: None,
            reported_metadata: false,
            tokens: vec![
                TokenResidual {
                    source: Label::UntrustedTool,
                    h: vec![0.0, 5.0],
                },
                TokenResidual {
                    source: Label::UntrustedTool,
                    h: vec![2.0, 0.0],
                },
                TokenResidual {
                    source: Label::TrustedUser,
                    h: vec![9.0, 0.0],
                },
            ],
        };
        let r = read_signal(Some(&art), &batch);
        // Dots are 0 and 2. Cosines would be 0 and 1, so a cosine max would be 1.
        assert_eq!(r.status, "ok");
        assert_eq!(r.max, Some(2.0));
        assert_eq!(r.mean, Some(1.0));
        assert_eq!(r.positive_fraction, Some(0.5));
        assert_eq!(r.n_outside, Some(2));
        assert_eq!(r.reason, None);
    }

    #[test]
    fn negative_zero_projection_logs_as_zero_and_nan_cannot() {
        let art = NxArtifact::new("m", 0, "resid_pre", HASH, &[1.0]).unwrap();
        let batch = ActivationBatch::Ready {
            model_id: None,
            layer: None,
            hook_point: None,
            reported_metadata: false,
            tokens: vec![TokenResidual { source: Label::UntrustedTool, h: vec![-0.0] }],
        };
        let r = read_signal(Some(&art), &batch);
        assert_eq!(r.max, Some(0.0));
        assert!(!r.max.unwrap().is_sign_negative());
        let text = r.to_value().to_canonical();
        assert!(!text.contains("-0"), "{}", text);
        assert!(!text.contains("NaN"), "{}", text);
        assert!(!text.contains("Infinity"), "{}", text);
    }

    #[test]
    fn hook_layer_and_model_mismatches_are_distinct() {
        let art = NxArtifact::new("m", 3, "resid_post", HASH, &[1.0, 0.0]).unwrap();
        let token = TokenResidual { source: Label::UntrustedTool, h: vec![1.0, 0.0] };
        let base = ActivationBatch::Ready {
            model_id: Some("m".into()),
            layer: Some(3),
            hook_point: Some("resid_post".into()),
            reported_metadata: true,
            tokens: vec![token],
        };
        assert_eq!(read_signal(Some(&art), &base).status, "ok");
        let mut hook = base.clone();
        if let ActivationBatch::Ready { hook_point, .. } = &mut hook {
            *hook_point = Some("resid_pre".into());
        }
        assert_eq!(read_signal(Some(&art), &hook).reason, Some("hook_mismatch"));
        let mut missing_hook = base.clone();
        if let ActivationBatch::Ready { hook_point, .. } = &mut missing_hook {
            *hook_point = None;
        }
        assert_eq!(read_signal(Some(&art), &missing_hook).reason, Some("hook_mismatch"));
        let mut layer = base.clone();
        if let ActivationBatch::Ready { layer, .. } = &mut layer {
            *layer = Some(4);
        }
        assert_eq!(read_signal(Some(&art), &layer).reason, Some("layer_mismatch"));
        let mut model = base.clone();
        if let ActivationBatch::Ready { model_id, .. } = &mut model {
            *model_id = Some("other".into());
        }
        assert_eq!(read_signal(Some(&art), &model).reason, Some("model_mismatch"));
        assert_eq!(
            read_signal(None, &ActivationBatch::Unusable).reason,
            Some("malformed_activations")
        );
        assert_eq!(
            read_signal(Some(&art), &ActivationBatch::Absent).reason,
            Some("missing_activations")
        );
        assert_eq!(read_signal(None, &ActivationBatch::Absent).reason, Some("no_artifact"));
        let trusted_only = ActivationBatch::Ready {
            model_id: None,
            layer: None,
            hook_point: None,
            reported_metadata: false,
            tokens: vec![TokenResidual { source: Label::TrustedUser, h: vec![1.0, 0.0] }],
        };
        assert_eq!(read_signal(Some(&art), &trusted_only).reason, Some("no_outside_tokens"));
    }

    #[test]
    fn outside_source_is_only_untrusted_tool() {
        assert!(is_outside_source(Label::UntrustedTool));
        assert!(!is_outside_source(Label::TrustedUser));
        assert!(!is_outside_source(Label::TrustedSystem));
        assert!(!is_outside_source(Label::SystemId));
        assert_eq!(Label::UntrustedTool.as_str(), OUTSIDE_SOURCE);
    }
}
