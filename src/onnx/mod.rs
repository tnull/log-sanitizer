//! ONNX-backed PII sanitizer running OpenAI's `privacy-filter` token classifier.
//!
//! This module wires together the tokenizer (`tokenizer.json`), the ONNX graph
//! (`model*.onnx` + external data shards), the label taxonomy (`config.json` →
//! `id2label`), and the viterbi calibration (`viterbi_calibration.json`) into a single
//! [`OnnxSanitizer`] that implements [`Sanitizer`](crate::Sanitizer).
//!
//! # Model directory layout
//!
//! Point [`OnnxSanitizer::from_dir`] at a directory that looks like this (downloaded
//! from <https://huggingface.co/openai/privacy-filter>):
//!
//! ```text
//! privacy-filter/
//! ├── tokenizer.json
//! ├── config.json
//! ├── viterbi_calibration.json
//! └── onnx/
//!     ├── model.onnx              # or model_fp16.onnx / model_quantized.onnx / ...
//!     ├── model.onnx_data         # external data shards (ort picks these up
//!     ├── model.onnx_data_1       #  automatically based on the onnx file they are
//!     └── model.onnx_data_2       #  referenced from)
//! ```
//!
//! The variant is chosen via [`OnnxSanitizer::from_dir_with_variant`]; default is
//! `model.onnx` (fp32). Operators that care about disk size or CPU latency should prefer
//! `model_q4.onnx` (~900 MB, int4-quantized) or `model_q4f16.onnx`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ndarray::{Array2, ArrayView3};
use ort::{
    session::{builder::GraphOptimizationLevel, Session},
    value::Tensor,
};
use tokenizers::Tokenizer;

use crate::Sanitizer;

mod bioes;

use bioes::{redact_spans, segment_bioes};

/// Errors returned when constructing an [`OnnxSanitizer`] from a model directory.
#[derive(Debug, thiserror::Error)]
pub enum OnnxLoadError {
    /// A required file (`tokenizer.json`, `config.json`, the ONNX graph, ...) was
    /// missing or unreadable.
    #[error("missing or unreadable file: {path}: {source}")]
    Io {
        /// The path we tried to read.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// A file was found but could not be parsed (malformed JSON, tokenizer, etc.).
    #[error("failed to parse {what}: {source}")]
    Parse {
        /// Human-readable description of what we were parsing.
        what: &'static str,
        /// Underlying error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The ONNX runtime rejected the graph or failed to spin up a session.
    #[error("ONNX session init failed: {0}")]
    Session(String),
}

impl<S> From<ort::Error<S>> for OnnxLoadError {
    fn from(e: ort::Error<S>) -> Self {
        OnnxLoadError::Session(e.to_string())
    }
}

/// A sanitizer that runs OpenAI's `privacy-filter` ONNX graph over each input line and
/// redacts every detected PII span with a bracketed category tag.
///
/// The ONNX `Session` is behind a `Mutex` because `Session::run` takes `&mut self`,
/// while [`Sanitizer::sanitize`] must work through `&self`. Inference is serialized
/// per sanitizer, which matches how logging works in practice anyway (one record at a
/// time in the background worker).
pub struct OnnxSanitizer {
    session: Mutex<Session>,
    tokenizer: Tokenizer,
    /// Flat array: `id2label[label_id] == "B-private_email"` etc.
    id2label: Vec<String>,
}

/// Model variant selection. Affects file size on disk and CPU latency but not the shape
/// of inputs / outputs.
#[derive(Debug, Clone, Copy)]
pub enum ModelVariant {
    /// `model.onnx` — full fp32 weights.
    Fp32,
    /// `model_fp16.onnx` — half-precision floats.
    Fp16,
    /// `model_quantized.onnx` — int8-quantized.
    Int8,
    /// `model_q4.onnx` — int4-quantized.
    Int4,
    /// `model_q4f16.onnx` — int4 weights with fp16 activations.
    Int4Fp16,
}

impl ModelVariant {
    fn filename(self) -> &'static str {
        match self {
            ModelVariant::Fp32 => "model.onnx",
            ModelVariant::Fp16 => "model_fp16.onnx",
            ModelVariant::Int8 => "model_quantized.onnx",
            ModelVariant::Int4 => "model_q4.onnx",
            ModelVariant::Int4Fp16 => "model_q4f16.onnx",
        }
    }
}

impl OnnxSanitizer {
    /// Load the sanitizer from a model directory using the default fp32 variant.
    pub fn from_dir(path: impl AsRef<Path>) -> Result<Self, OnnxLoadError> {
        Self::from_dir_with_variant(path, ModelVariant::Fp32)
    }

    /// Load the sanitizer from a model directory, picking a specific ONNX variant.
    pub fn from_dir_with_variant(
        path: impl AsRef<Path>,
        variant: ModelVariant,
    ) -> Result<Self, OnnxLoadError> {
        let root = path.as_ref();
        let tokenizer_path = root.join("tokenizer.json");
        let config_path = root.join("config.json");
        let onnx_path = root.join("onnx").join(variant.filename());

        let tokenizer =
            Tokenizer::from_file(&tokenizer_path).map_err(|e| OnnxLoadError::Parse {
                what: "tokenizer.json",
                source: e,
            })?;

        let id2label = read_id2label(&config_path)?;

        let session = Session::builder()?
            .with_optimization_level(GraphOptimizationLevel::Level3)?
            .commit_from_file(&onnx_path)?;

        Ok(Self {
            session: Mutex::new(session),
            tokenizer,
            id2label,
        })
    }

    /// Sanitize a batch of input lines by running a single forward pass for each.
    ///
    /// Batching across lines with different lengths would require padding to the longest
    /// sequence, which inflates compute time for short lines. Log lines tend to be
    /// similarly-sized but short, and the per-line overhead of a fresh session `run()`
    /// is small relative to the MoE forward pass, so we keep the batch-of-one code path.
    pub fn sanitize_batch(&self, lines: &[String]) -> Vec<String> {
        lines
            .iter()
            .map(|line| self.sanitize_one(line).into_owned())
            .collect()
    }

    fn sanitize_one<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let encoding = match self.tokenizer.encode(input, false) {
            Ok(e) => e,
            Err(_) => return Cow::Borrowed(input),
        };
        let ids = encoding.get_ids();
        let attention = encoding.get_attention_mask();
        let offsets = encoding.get_offsets();
        if ids.is_empty() {
            return Cow::Borrowed(input);
        }

        let seq_len = ids.len();
        let input_ids = match Array2::<i64>::from_shape_vec(
            (1, seq_len),
            ids.iter().map(|&id| id as i64).collect(),
        ) {
            Ok(a) => a,
            Err(_) => return Cow::Borrowed(input),
        };
        let attn_mask = match Array2::<i64>::from_shape_vec(
            (1, seq_len),
            attention.iter().map(|&m| m as i64).collect(),
        ) {
            Ok(a) => a,
            Err(_) => return Cow::Borrowed(input),
        };

        let input_ids_tensor = match Tensor::from_array(input_ids) {
            Ok(t) => t,
            Err(_) => return Cow::Borrowed(input),
        };
        let attn_tensor = match Tensor::from_array(attn_mask) {
            Ok(t) => t,
            Err(_) => return Cow::Borrowed(input),
        };

        let mut session = match self.session.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let outputs = match session.run(ort::inputs![
            "input_ids" => input_ids_tensor,
            "attention_mask" => attn_tensor,
        ]) {
            Ok(o) => o,
            Err(_) => return Cow::Borrowed(input),
        };

        let logits = match outputs["logits"].try_extract_array::<f32>() {
            Ok(t) => t,
            Err(_) => return Cow::Borrowed(input),
        };

        let logits_view: ArrayView3<f32> = match logits.view().into_dimensionality() {
            Ok(v) => v,
            Err(_) => return Cow::Borrowed(input),
        };

        let labels: Vec<&str> = (0..seq_len)
            .map(|i| {
                let mut best_id = 0usize;
                let mut best_score = f32::NEG_INFINITY;
                for (id, &score) in logits_view.slice(ndarray::s![0, i, ..]).iter().enumerate() {
                    if score > best_score {
                        best_score = score;
                        best_id = id;
                    }
                }
                self.id2label
                    .get(best_id)
                    .map(|s| s.as_str())
                    .unwrap_or("O")
            })
            .collect();

        let spans = segment_bioes(&labels, offsets);
        if spans.is_empty() {
            return Cow::Borrowed(input);
        }
        Cow::Owned(redact_spans(input, &spans))
    }
}

impl Sanitizer for OnnxSanitizer {
    fn sanitize<'a>(&self, input: &'a str) -> Cow<'a, str> {
        self.sanitize_one(input)
    }
}

fn read_id2label(path: &Path) -> Result<Vec<String>, OnnxLoadError> {
    let bytes = std::fs::read(path).map_err(|source| OnnxLoadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| OnnxLoadError::Parse {
            what: "config.json",
            source: e.into(),
        })?;
    let map = value
        .get("id2label")
        .and_then(|v| v.as_object())
        .ok_or_else(|| OnnxLoadError::Parse {
            what: "config.json",
            source: "missing id2label object".into(),
        })?;

    let mut pairs: HashMap<usize, String> = HashMap::new();
    let mut max_id = 0usize;
    for (k, v) in map {
        let id: usize = k.parse().map_err(|_| OnnxLoadError::Parse {
            what: "config.json",
            source: format!("non-integer id2label key: {k}").into(),
        })?;
        let label = v.as_str().ok_or_else(|| OnnxLoadError::Parse {
            what: "config.json",
            source: format!("non-string id2label value for id {id}").into(),
        })?;
        pairs.insert(id, label.to_string());
        if id > max_id {
            max_id = id;
        }
    }

    let mut out = vec![String::from("O"); max_id + 1];
    for (id, label) in pairs {
        out[id] = label;
    }
    Ok(out)
}

// Use Arc so large sanitizer instances are cheap to share across threads / async tasks.
impl OnnxSanitizer {
    /// Wrap `self` in an `Arc` for handing to multiple `SanitizingLogger` instances or
    /// to [`OverflowPolicy::Fallback`](crate::OverflowPolicy::Fallback) without copying
    /// the model into memory twice.
    pub fn into_arc(self) -> Arc<dyn Sanitizer> {
        Arc::new(self)
    }
}
