# CLAUDE.md — log-sanitizer

Notes for future agent sessions working on this crate.

## What this crate is

A standalone Rust crate providing a pluggable `log::Log` wrapper that sanitizes PII /
secrets out of log records before they are written. Used by LDK Server behind an opt-in
Cargo feature, but designed to be generally reusable by any `log`-based project.

Built in April 2026 at the user's request, during the plan captured at
`~/.claude/plans/openai-just-released-privacy-wondrous-engelbart.md`.

## Architecture

- `src/sanitizer.rs` — the `Sanitizer` trait (synchronous, `&self -> Cow<str>`).
- `src/wrapper.rs` — the `SanitizingLogger<L, S>` generic sync wrapper, preserves
  `Record` metadata via `Record::to_builder()`. Requires `log/kv` feature.
- `src/regex_sanitizer.rs` (feature `regex`) — `RegexSanitizer` with precompiled rules
  + a curated `lightning_defaults()` rule set. Uses `RegexSet` to short-circuit
  benign log lines without allocating.
- `src/async_wrapper.rs` (feature `async`) — `AsyncSanitizingLogger` with a bounded
  tokio mpsc and `OverflowPolicy::{Drop, Block, Fallback}`. `Block` uses
  `blocking_send` and is documented as unsafe from inside a tokio runtime.
- `src/onnx/` (feature `onnx`, implies `async`) — `OnnxSanitizer` running
  OpenAI's `privacy-filter` token classifier via `ort`. Greedy argmax decoder +
  BIOES segmentation (permissive: over-redact rather than drop).

Feature layering matters: `onnx` = `["async", "dep:ort", ...]` — adding an ONNX
sanitizer that ignores `Sanitizer::sanitize`'s sync contract would break the core
assumption that sanitizers must be cheap. If you extend ONNX to do batching, keep it
inside the async worker.

## Critical invariants

1. The default build (no features) pulls only `log` as a dependency. Never add a
   default dep — downstream `ldk-server` relies on the default build being free.
2. `RegexSanitizer::lightning_defaults()` rule ordering is deliberate. More specific /
   long-prefix patterns run before general ones (e.g. xprv/xpub before generic base58
   Bitcoin addresses, BOLT11 before generic 64-hex `[TXID]`). See
   `tests/regex_critical.rs` — the negative tests guard against order regressions.
3. `SanitizingLogger::log` must rebuild the record in a single expression so
   `format_args!`'s temporary lives long enough. See the comment at `src/wrapper.rs`
   around the `self.inner.log(&record.to_builder()....build())` chain. Don't split it
   into statements.
4. `OnnxSanitizer` wraps the `Session` in a `Mutex` because `Session::run` is
   `&mut self` while `Sanitizer::sanitize` is `&self`. Inference is therefore
   serialized per sanitizer instance — that's fine; the intended consumption pattern
   is one sanitizer behind an `AsyncSanitizingLogger` with a single-worker drain loop.

## Dev commands

Cargo target dir is kept under `/tmp` per the user's global CLAUDE.md (avoids filling
the root partition with `target/`):

```bash
CARGO_TARGET_DIR=/tmp/cargo-target-log-sanitizer cargo test                    # default
CARGO_TARGET_DIR=/tmp/cargo-target-log-sanitizer cargo test --features regex
CARGO_TARGET_DIR=/tmp/cargo-target-log-sanitizer cargo test --features async
CARGO_TARGET_DIR=/tmp/cargo-target-log-sanitizer cargo test --features onnx   # compiles; tests skip without model
CARGO_TARGET_DIR=/tmp/cargo-target-log-sanitizer cargo clippy --features "regex async onnx" --all-targets -- -D warnings
cargo fmt
```

The ONNX integration test (`tests/onnx_critical.rs`) is gated behind the
`LOG_SANITIZER_MODEL_DIR` env var. Each test short-circuits via
`let Some(s) = load() else { return; };` when the var is unset so CI doesn't need to
ship the 2.8 GB+ model.

## Consumer: LDK Server

LDK Server consumes this crate behind its own `privacy-filter` Cargo feature in a
`2026-04-log-sanitizer` branch/worktree at `/home/tnull/workspace/ldk-server-log-sanitizer`.
Integration point: `ldk-server/src/main.rs` wraps the existing `ServerLogger` with
`SanitizingLogger` (regex) or `AsyncSanitizingLogger` (onnx) based on
`[log.sanitizer]` config. `ServerLogger` itself is untouched.

## What's intentionally not implemented yet

- Proper Viterbi-constrained BIOES decoding for the ONNX sanitizer. Current decoder
  is greedy argmax + permissive segmentation. `viterbi_calibration.json` is loaded
  but the 6 transition biases aren't applied yet. For redaction use cases this gap
  is tolerable (greedy already over-redacts, which is the safe failure mode); fix
  if false negatives turn out to be a problem.
- Batched multi-line ONNX inference. Currently one `Session::run()` per line — for
  log streams this is fine since the async worker drains serially anyway, but
  latency could be reduced by padding a small batch to the longest sequence and
  running one forward pass for N lines.
- Token-level model output inspection / confidence scores exposed to callers.
