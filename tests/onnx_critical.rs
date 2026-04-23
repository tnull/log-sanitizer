//! Natural-language PII test matrix for the ONNX sanitizer.
//!
//! These tests require the OpenAI `privacy-filter` model files to be available on disk.
//! Point the `LOG_SANITIZER_MODEL_DIR` environment variable at a directory that
//! contains `tokenizer.json`, `config.json`, and the `onnx/` subdirectory (download
//! from <https://huggingface.co/openai/privacy-filter>). When the env var is unset the
//! entire suite is skipped so CI does not block on a 2.8 GB asset.
//!
//! Each test fires a log-like input string at the sanitizer and asserts two things:
//!   (1) the raw sensitive token is **absent** from the output;
//!   (2) the expected redaction tag is **present**.
//!
//! The final `no_false_positive_on_benign_lightning_log` test feeds an innocuous
//! Lightning log line and asserts the sanitizer does not invent PII where none exists.

use log_sanitizer::{ModelVariant, OnnxSanitizer, Sanitizer};

fn load() -> Option<OnnxSanitizer> {
    let Ok(dir) = std::env::var("LOG_SANITIZER_MODEL_DIR") else {
        eprintln!("skipping: LOG_SANITIZER_MODEL_DIR not set");
        return None;
    };
    let variant = match std::env::var("LOG_SANITIZER_MODEL_VARIANT").as_deref() {
        Ok("fp32") | Err(_) => ModelVariant::Fp32,
        Ok("fp16") => ModelVariant::Fp16,
        Ok("int8") | Ok("quantized") => ModelVariant::Int8,
        Ok("int4") | Ok("q4") => ModelVariant::Int4,
        Ok("int4fp16") | Ok("q4f16") => ModelVariant::Int4Fp16,
        Ok(other) => {
            eprintln!("skipping: unknown LOG_SANITIZER_MODEL_VARIANT {other:?}");
            return None;
        }
    };
    match OnnxSanitizer::from_dir_with_variant(&dir, variant) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("skipping: failed to load model from {dir:?}: {e}");
            None
        }
    }
}

fn assert_redacted(sanitizer: &OnnxSanitizer, input: &str, secret: &str, tag: &str) {
    let out = sanitizer.sanitize(input);
    assert!(
        !out.contains(secret),
        "secret {:?} leaked\n  input:  {:?}\n  output: {:?}",
        secret,
        input,
        out
    );
    assert!(
        out.contains(tag),
        "expected tag {:?} missing\n  input:  {:?}\n  output: {:?}",
        tag,
        input,
        out
    );
}

#[test]
fn person_name() {
    let Some(s) = load() else { return };
    let name = "Alice Smith";
    assert_redacted(
        &s,
        &format!("invoice description: dinner with {name}"),
        name,
        "[NAME]",
    );
}

#[test]
fn postal_address() {
    let Some(s) = load() else { return };
    let addr = "1600 Pennsylvania Ave NW, Washington DC";
    assert_redacted(&s, &format!("refund mailed to {addr}"), addr, "[ADDRESS]");
}

#[test]
fn phone_number() {
    let Some(s) = load() else { return };
    let phone = "+1 415-555-0142";
    assert_redacted(
        &s,
        &format!("contact {phone} for details"),
        phone,
        "[PHONE]",
    );
}

#[test]
fn email() {
    let Some(s) = load() else { return };
    let email = "bob.jones@hogwarts.edu";
    assert_redacted(&s, &format!("reply-to: {email}"), email, "[EMAIL]");
}

#[test]
fn date_of_birth() {
    let Some(s) = load() else { return };
    let date = "1990-01-02";
    assert_redacted(&s, &format!("born {date}"), date, "[DATE]");
}

#[test]
fn secret_api_token() {
    let Some(s) = load() else { return };
    let token = "sk-abc123xyzdef456ghi789";
    assert_redacted(&s, &format!("api token: {token}"), token, "[SECRET]");
}

#[test]
fn account_number_iban() {
    let Some(s) = load() else { return };
    let iban = "DE89 3704 0044 0532 0130 00";
    assert_redacted(&s, &format!("IBAN {iban}"), iban, "[ACCOUNT]");
}

#[test]
fn url() {
    let Some(s) = load() else { return };
    let url = "https://example.com/private/invoice/12345";
    assert_redacted(&s, &format!("redirect to {url}"), url, "[URL]");
}

#[test]
fn no_false_positive_on_benign_lightning_log() {
    let Some(s) = load() else { return };
    let input = "routing 1000 sat via scid 12345x67x0, 3 channels usable";
    let out = s.sanitize(input);
    assert_eq!(
        out.as_ref(),
        input,
        "model invented PII on benign log line\n  input:  {input:?}\n  output: {out:?}"
    );
}
