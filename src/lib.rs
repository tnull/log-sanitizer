//! Wrap any [`log::Log`] implementation with a pluggable sanitizer.
//!
//! Two pieces compose to form the public API:
//!
//! * The [`Sanitizer`] trait — implement it to describe how a formatted log line should
//!   be transformed before it is written.
//! * The [`SanitizingLogger`] wrapper — adapts any existing `log::Log` implementation by
//!   running each record's message through a supplied [`Sanitizer`].
//!
//! Concrete sanitizer implementations (regex rules, ONNX-driven PII detection) are added
//! behind Cargo features in follow-up modules.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(missing_docs)]
#![deny(unsafe_code)]

mod sanitizer;
mod wrapper;

#[cfg(feature = "async")]
#[cfg_attr(docsrs, doc(cfg(feature = "async")))]
mod async_wrapper;

#[cfg(feature = "regex")]
#[cfg_attr(docsrs, doc(cfg(feature = "regex")))]
mod regex_sanitizer;

#[cfg(feature = "onnx")]
#[cfg_attr(docsrs, doc(cfg(feature = "onnx")))]
mod onnx;

pub use sanitizer::{NoopSanitizer, Sanitizer};
pub use wrapper::SanitizingLogger;

#[cfg(feature = "async")]
pub use async_wrapper::{AsyncSanitizingLogger, OverflowPolicy};

#[cfg(feature = "regex")]
pub use regex_sanitizer::RegexSanitizer;

#[cfg(feature = "onnx")]
pub use onnx::{ModelVariant, OnnxLoadError, OnnxSanitizer};
