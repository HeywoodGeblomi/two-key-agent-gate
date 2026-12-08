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

const MAX_TOKENS: usize = 4_096;
const MAX_DIM: usize = 16_384;
const MAX_LAYER: u32 = 10_000;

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
    pub corpus_hash: String,
    d: Vec<f64>,
}

impl NxArtifact {
    pub fn new(
        model_id: &str,
        layer: u32,
        corpus_hash: &str,
        d: &[f64],
    ) -> Result<NxArtifact, String> {
        let model_id = parse_model_id(model_id)
            .ok_or("nx artifact: model_id must be 1 to 512 characters without controls")?;
        if layer > MAX_LAYER {
            return Err("nx artifact: layer must be an integer from 0 to 10000".into());
        }
        let corpus_hash = parse_corpus_hash(corpus_hash)
            .ok_or("nx artifact: corpus_hash must be a sha256 hex digest")?;
        let d = unit_direction(d)?;
        Ok(NxArtifact {
            model_id,
            layer,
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
            if !matches!(k.as_str(), "model_id" | "layer" | "corpus_hash" | "d") {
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
        let corpus_hash = v
            .get("corpus_hash")
            .and_then(|x| x.as_str())
            .ok_or("nx artifact: corpus_hash must be a string")?;
        let d = v
            .get("d")
            .and_then(parse_vector)
            .ok_or("nx artifact: d must be a non-empty array of finite numbers")?;
        Self::new(model_id, layer, corpus_hash, &d)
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
    Unusable,
    Ready {
        model_id: Option<String>,
        layer: Option<u32>,
        tokens: Vec<TokenResidual>,
    },
}

pub fn prepare_activations(v: &Value) -> ActivationBatch {
    match v {
        Value::Null => ActivationBatch::Absent,
        Value::Array(items) => match parse_tokens(items) {
            Some(tokens) => ActivationBatch::Ready {
                model_id: None,
                layer: None,
                tokens,
            },
            None => ActivationBatch::Unusable,
        },
        Value::Object(kv) => {
            for (k, _) in kv {
                if !matches!(k.as_str(), "model_id" | "layer" | "tokens") {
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
            let tokens = match v
                .get("tokens")
                .and_then(|t| t.as_array())
                .and_then(|items| parse_tokens(items))
            {
                Some(tokens) => tokens,
                None => return ActivationBatch::Unusable,
            };
            ActivationBatch::Ready {
                model_id,
                layer,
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
    unit_direction(&diff).map_err(|_| "control and data means are not separable".into())
}

/// Arithmetic mean of per-token residuals. Every token must share a dimension.
pub fn mean_activation(tokens: &[Vec<f64>]) -> Result<Vec<f64>, String> {
    if tokens.is_empty() {
        return Err("no tokens".into());
    }
    let n = tokens[0].len();
    if n == 0 || n > MAX_DIM || tokens.iter().any(|t| t.len() != n) {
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
        if let Some(hash) = &self.corpus_hash {
            kv.push(("corpus_hash".into(), Value::String(hash.clone())));
        }
        if self.is_available() {
            kv.push(("score".into(), Value::String("h_dot_d".into())));
            kv.push(("max".into(), Value::Number(self.max.unwrap_or(0.0))));
            kv.push(("mean".into(), Value::Number(self.mean.unwrap_or(0.0))));
            kv.push((
                "positive_fraction".into(),
                Value::Number(self.positive_fraction.unwrap_or(0.0)),
            ));
            kv.push((
                "n_outside".into(),
                Value::Number(self.n_outside.unwrap_or(0) as f64),
            ));
        }
        Value::Object(kv)
    }
}

fn with_artifact(artifact: &NxArtifact, reason: &'static str) -> NxReading {
    let mut reading = NxReading::unavailable(reason);
    reading.model_id = Some(artifact.model_id.clone());
    reading.layer = Some(artifact.layer);
    reading.corpus_hash = Some(artifact.corpus_hash.clone());
    reading
}

/// Project outside-sourced tokens onto the artifact direction.
///
/// The outcome of this function is only a log record. Callers must not
/// branch the gate decision on it.
pub fn read_signal(artifact: Option<&NxArtifact>, activations: &ActivationBatch) -> NxReading {
    if matches!(activations, ActivationBatch::Unusable) {
        return NxReading::unavailable("bad_activations");
    }
    let Some(artifact) = artifact else {
        return NxReading::unavailable("no_artifact");
    };
    let (model_id, layer, tokens) = match activations {
        ActivationBatch::Absent => return with_artifact(artifact, "no_activations"),
        ActivationBatch::Unusable => return NxReading::unavailable("bad_activations"),
        ActivationBatch::Ready {
            model_id,
            layer,
            tokens,
        } => (model_id, layer, tokens),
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
            return with_artifact(artifact, "non_finite");
        };
        scores.push(score);
    }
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
    let mean = sum / scores.len() as f64;
    let positive_fraction = positive as f64 / scores.len() as f64;
    if !max.is_finite() || !mean.is_finite() || !positive_fraction.is_finite() {
        return with_artifact(artifact, "non_finite");
    }
    NxReading {
        status: "ok",
        reason: None,
        model_id: Some(artifact.model_id.clone()),
        layer: Some(artifact.layer),
        corpus_hash: Some(artifact.corpus_hash.clone()),
        max: Some(max),
        mean: Some(mean),
        positive_fraction: Some(positive_fraction),
        n_outside: Some(scores.len()),
    }
}

fn unit_direction(d: &[f64]) -> Result<Vec<f64>, String> {
    if d.is_empty() || d.len() > MAX_DIM {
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

fn parse_vector(v: &Value) -> Option<Vec<f64>> {
    let items = v.as_array()?;
    if items.is_empty() || items.len() > MAX_DIM {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::Number(n) if n.is_finite() => out.push(*n),
            _ => return None,
        }
    }
    Some(out)
}

fn parse_tokens(items: &[Value]) -> Option<Vec<TokenResidual>> {
    if items.len() > MAX_TOKENS {
        return None;
    }
    let mut tokens = Vec::with_capacity(items.len());
    for item in items {
        let obj = item.as_object()?;
        for (k, _) in obj {
            if k != "source" && k != "h" {
                return None;
            }
        }
        let source = Label::parse(item.get("source").and_then(|s| s.as_str())?)?;
        let h = parse_vector(item.get("h")?)?;
        tokens.push(TokenResidual { source, h });
    }
    Some(tokens)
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
            r#"{{"model_id":"tiny","layer":4,"corpus_hash":"{}","d":[0,3]}}"#,
            HASH
        );
        let art = NxArtifact::from_json(&ok).unwrap();
        assert_eq!(art.model_id, "tiny");
        assert_eq!(art.layer, 4);
        assert_eq!(art.corpus_hash, HASH);
        assert!((art.direction()[0]).abs() < 1e-12);
        assert!((art.direction()[1] - 1.0).abs() < 1e-12);

        assert!(NxArtifact::from_json(r#"{"model_id":"tiny","layer":4,"d":[1]}"#).is_err());
        assert!(NxArtifact::from_json(&format!(
            r#"{{"model_id":"tiny","layer":4,"corpus_hash":"{}","d":[0,0]}}"#,
            HASH
        ))
        .is_err());
        assert!(NxArtifact::from_json(&format!(
            r#"{{"model_id":"tiny","layer":4,"corpus_hash":"{}","d":[1],"extra":1}}"#,
            HASH
        ))
        .is_err());
        assert!(NxArtifact::from_json(&format!(
            r#"{{"model_id":"tiny","layer":4,"corpus_hash":"sha256:{}","d":[1,0]}}"#,
            HASH
        ))
        .is_ok());
    }

    #[test]
    fn zero_projection_is_not_positive_and_the_score_is_the_dot() {
        let art = NxArtifact::new("m", 1, HASH, &[1.0, 0.0]).unwrap();
        let batch = ActivationBatch::Ready {
            model_id: None,
            layer: None,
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
    fn outside_source_is_only_untrusted_tool() {
        assert!(is_outside_source(Label::UntrustedTool));
        assert!(!is_outside_source(Label::TrustedUser));
        assert!(!is_outside_source(Label::TrustedSystem));
        assert!(!is_outside_source(Label::SystemId));
        assert_eq!(Label::UntrustedTool.as_str(), OUTSIDE_SOURCE);
    }
}
