# log-sanitizer

Wrap any `log::Log` implementation with a pluggable sanitizer that redacts PII or
secrets from log output before the records are written. Ships with:

- A generic, zero-dependency wrapper that composes with any existing `log::Log` impl.
- A regex-based sanitizer with Lightning-Network-aware defaults (BOLT11/12 invoices,
  node IDs, Bitcoin addresses, seed phrases, IPs, emails, 32-byte hex values, ...).
- An async adapter for heavy sanitizers, with configurable back-pressure behaviour.
- An ONNX sanitizer that runs OpenAI's
  [`privacy-filter`](https://huggingface.co/openai/privacy-filter) token-classification
  model directly from Rust (no Python runtime), redacting natural-language PII like
  person names, postal addresses, phone numbers, and free-form secrets.

## At a glance

```rust,no_run
use log::LevelFilter;
use log_sanitizer::{RegexSanitizer, SanitizingLogger};

// Any existing `log::Log` impl. Your project already has one of these.
fn build_inner_logger() -> impl log::Log { unimplemented!() }

let inner = build_inner_logger();
let wrapper = SanitizingLogger::new(inner, RegexSanitizer::lightning_defaults())
    .with_min_level(LevelFilter::Info); // skip sanitizing trace/debug firehoses
log::set_boxed_logger(Box::new(wrapper)).unwrap();
log::set_max_level(LevelFilter::Info);
```

## Cargo features

| Feature | What it adds | New deps |
|---------|--------------|----------|
| *(default)* | `Sanitizer` trait, `SanitizingLogger<L, S>` wrapper, `NoopSanitizer` | none |
| `regex` | `RegexSanitizer` + `RegexSanitizer::lightning_defaults()` | `regex` |
| `async` | `AsyncSanitizingLogger` + `OverflowPolicy::{Drop, Block, Fallback}` | `tokio` |
| `onnx` | `OnnxSanitizer` + `ModelVariant` + ONNX Runtime-backed PII detection | `ort`, `tokenizers`, `ndarray`, `serde_json`, `thiserror` (implies `async`) |

Default builds pull only `log` — the wrapper is useful on its own for anyone who
wants to plug in their own sanitizer.

## The `Sanitizer` trait

```rust
pub trait Sanitizer: Send + Sync + 'static {
    fn sanitize<'a>(&self, input: &'a str) -> std::borrow::Cow<'a, str>;
}
```

Implementations return `Cow::Borrowed(input)` on benign lines (no allocation) and
`Cow::Owned(new)` when a rewrite was necessary. Keep implementations pure and
thread-safe. Heavy sanitizers (ML inference) should pair with `AsyncSanitizingLogger`
to avoid back-pressuring every `log!` call in the process.

## Regex sanitizer

`RegexSanitizer::lightning_defaults()` ships a curated rule set of the categories a
Lightning node operator would most regret leaking when sharing logs:

- BIP39 12/24-word mnemonics → `[SEED_PHRASE]`
- BOLT11, BOLT12, LNURL → `[BOLT11]`, `[BOLT12]`, `[LNURL]`
- BIP32 extended keys → `[XPRV]`, `[XPUB]`
- WIF private keys → `[WIF_KEY]`
- secp256k1 compressed node pubkeys → `[NODE_ID]`
- Tor v3 onion addresses → `[ONION]`
- Bech32 / base58 Bitcoin addresses → `[BTC_ADDR]`
- IPv4 / IPv6 → `[IP]`
- Email addresses → `[EMAIL]`
- 32-byte hex (TXIDs, payment hashes, preimages, raw API keys) → `[TXID]`

Add custom rules via `.with_rule(pattern, replacement)?`, or call `RegexSanitizer::empty()`
and roll your own from scratch.

The `tests/regex_critical.rs` integration test pins this behaviour down as a
critical-information matrix and includes negative tests so benign log content (channel
summaries, block heights, timestamps, file paths) passes through untouched.

## Async adapter

`AsyncSanitizingLogger` decouples `log::Log::log` latency from the sanitizer's cost.
Records are captured into an owned snapshot, enqueued on a bounded tokio mpsc, and
returned to the caller immediately. A background task drains the queue, runs the
sanitizer, and forwards the sanitized record to an inner `Log`.

When the queue fills, `OverflowPolicy` chooses the behaviour:

- **`Drop`** — discard the record, bump a counter (`dropped_count()`), return immediately.
- **`Block`** — synchronous wait for capacity. Only safe from non-async OS threads;
  documented to panic if invoked from inside a tokio runtime (via `blocking_send`).
- **`Fallback(Arc<dyn Sanitizer>)`** — run a cheap fallback sanitizer on the calling
  thread and forward straight to the inner logger. Intended to pair an expensive
  primary (e.g. `OnnxSanitizer`) with a cheap secondary (`RegexSanitizer`) for graceful
  degradation.

Construction must happen inside a tokio runtime (it calls `tokio::spawn`).

## ONNX sanitizer

Runs [`openai/privacy-filter`](https://huggingface.co/openai/privacy-filter), a 1.5B
total / 50M active parameter MoE transformer token classifier, via the
[`ort`](https://docs.rs/ort) ONNX Runtime bindings. No Python required.

```rust,no_run
# #[cfg(feature = "onnx")]
# fn example() {
use log_sanitizer::{OnnxSanitizer, ModelVariant, Sanitizer};

let sanitizer = OnnxSanitizer::from_dir_with_variant(
    "/var/lib/ldk-server/privacy-filter",
    ModelVariant::Int4, // ~900 MB on disk, int4-quantized
).unwrap();

let out = sanitizer.sanitize("dinner with Alice Smith");
// -> "dinner with [NAME]"
# }
```

Model files must be downloaded out of band. Expected directory layout:

```text
privacy-filter/
├── tokenizer.json
├── config.json
├── viterbi_calibration.json
└── onnx/
    ├── model.onnx              # or model_fp16.onnx / model_q4.onnx / ...
    ├── model.onnx_data         # (external data shards are auto-loaded)
    └── model.onnx_data_*
```

Output categories: `[EMAIL]`, `[NAME]`, `[ADDRESS]`, `[PHONE]`, `[DATE]`, `[URL]`,
`[ACCOUNT]`, `[SECRET]`, `[PII]` (fallback).

**Caveats.** The full fp32 model is ~5.6 GB on disk; even the `Int4` variant is ~900 MB.
PII detection is probabilistic — false negatives are possible. Do not treat output as
compliance-grade redaction. Pair with `RegexSanitizer` via `OverflowPolicy::Fallback`
for deterministic coverage of the well-known Lightning / Bitcoin formats.

## License

Dual-licensed under MIT or Apache-2.0, at your option. See `LICENSE-MIT` and
`LICENSE-APACHE`.
