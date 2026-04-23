//! BIOES span segmentation and text redaction.
//!
//! The OpenAI privacy-filter model emits one label per token from a 33-class taxonomy:
//! a background label `O` plus BIOES-prefixed variants (`B-`, `I-`, `E-`, `S-`) for each
//! of the 8 privacy categories. This module converts a token-level label sequence into
//! character-level spans (using the byte offsets the tokenizer hands us) and then
//! rewrites the original string to replace each span with a bracketed category tag.
//!
//! The segmentation is permissive: real models occasionally emit inconsistent BIOES
//! sequences (an `I-` without a preceding `B-`, an `E-` of a different category than
//! the current `B-`, etc.). Rather than drop those tokens, we treat any non-`O` label as
//! contributing to a span and only close the span when the label returns to `O` or the
//! category switches. This errs on the side of over-redaction, which is the correct
//! failure mode for log sanitization.

/// A character-level PII span over the original input string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    /// Byte offset of the first byte included in the span (in the original input).
    pub start: usize,
    /// Byte offset one past the last byte in the span.
    pub end: usize,
    /// Category name, e.g. `"private_email"`. Strips the `B-`/`I-`/`E-`/`S-` prefix.
    pub category: String,
}

/// Parse the `B-` / `I-` / `E-` / `S-` prefix from a BIOES label, returning
/// `Some((prefix, category))`. Returns `None` for the background label `O`.
fn split_bioes(label: &str) -> Option<(char, &str)> {
    let mut chars = label.chars();
    let p = chars.next()?;
    if matches!(p, 'B' | 'I' | 'E' | 'S') && chars.next() == Some('-') {
        Some((p, chars.as_str()))
    } else {
        None
    }
}

/// Turn a sequence of per-token BIOES labels into character-level spans.
///
/// `labels[i]` must correspond to the token whose byte range in the original input is
/// `offsets[i]`. Labels and offsets must be the same length.
pub fn segment_bioes(labels: &[&str], offsets: &[(usize, usize)]) -> Vec<Span> {
    assert_eq!(labels.len(), offsets.len(), "labels and offsets must align");
    let mut spans = Vec::new();
    let mut current: Option<(String, usize, usize)> = None; // (category, start, end)

    for (label, &(tok_start, tok_end)) in labels.iter().zip(offsets.iter()) {
        // Skip "special" tokens the tokenizer inserts with zero-width offsets (e.g. BOS).
        let is_special = tok_start == tok_end;

        match split_bioes(label) {
            None => {
                // Background: close any open span.
                if let Some((cat, start, end)) = current.take() {
                    spans.push(Span {
                        start,
                        end,
                        category: cat,
                    });
                }
            }
            Some((_prefix, category)) if is_special => {
                // Non-O label on a special token: ignore; rare but defensive.
                let _ = category;
            }
            Some((_prefix, category)) => {
                match &mut current {
                    None => {
                        current = Some((category.to_string(), tok_start, tok_end));
                    }
                    Some((cur_cat, _start, end)) if cur_cat == category => {
                        *end = tok_end;
                    }
                    Some(_) => {
                        // Category switched; close the old span and open a new one.
                        let (cat, start, end) = current.take().unwrap();
                        spans.push(Span {
                            start,
                            end,
                            category: cat,
                        });
                        current = Some((category.to_string(), tok_start, tok_end));
                    }
                }
            }
        }
    }

    if let Some((cat, start, end)) = current {
        spans.push(Span {
            start,
            end,
            category: cat,
        });
    }
    spans
}

/// Map a privacy-filter category to the redaction tag that replaces detected spans in
/// the output string.
pub fn redaction_tag(category: &str) -> &'static str {
    match category {
        "account_number" => "[ACCOUNT]",
        "private_address" => "[ADDRESS]",
        "private_date" => "[DATE]",
        "private_email" => "[EMAIL]",
        "private_person" => "[NAME]",
        "private_phone" => "[PHONE]",
        "private_url" => "[URL]",
        "secret" => "[SECRET]",
        _ => "[PII]",
    }
}

/// Rewrite `input`, replacing each `Span` with its category's redaction tag. Spans must
/// be non-overlapping and sorted by `start`; [`segment_bioes`] produces them that way.
pub fn redact_spans(input: &str, spans: &[Span]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for span in spans {
        if span.start < cursor || span.end > input.len() || span.start >= span.end {
            continue; // defensive: skip malformed span rather than panic
        }
        out.push_str(&input[cursor..span.start]);
        out.push_str(redaction_tag(&span.category));
        cursor = span.end;
    }
    out.push_str(&input[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_single_token_span() {
        // "hello alice"
        //  01234567890
        let labels = &["O", "S-private_person"];
        let offsets = &[(0, 5), (6, 11)];
        let spans = segment_bioes(labels, offsets);
        assert_eq!(
            spans,
            vec![Span {
                start: 6,
                end: 11,
                category: "private_person".to_string()
            }]
        );
    }

    #[test]
    fn multi_token_span_bie() {
        // "hi alice smith there"
        //  0123456789012345678901
        let labels = &[
            "O",
            "B-private_person",
            "I-private_person",
            "E-private_person",
            "O",
        ];
        let offsets = &[(0, 2), (3, 8), (9, 14), (15, 19), (20, 25)];
        let spans = segment_bioes(labels, offsets);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].start, 3);
        assert_eq!(spans[0].end, 19);
        assert_eq!(spans[0].category, "private_person");
    }

    #[test]
    fn two_adjacent_spans_different_categories() {
        let labels = &[
            "B-private_email",
            "E-private_email",
            "B-private_phone",
            "E-private_phone",
        ];
        let offsets = &[(0, 5), (5, 10), (11, 14), (15, 18)];
        let spans = segment_bioes(labels, offsets);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].category, "private_email");
        assert_eq!(spans[1].category, "private_phone");
    }

    #[test]
    fn malformed_ie_without_bos_still_forms_a_span() {
        // If the model emits an `I-` without a preceding `B-`, we still treat it as a
        // span — over-redaction is safer than leaking.
        let labels = &["I-secret", "E-secret"];
        let offsets = &[(0, 4), (5, 9)];
        let spans = segment_bioes(labels, offsets);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].category, "secret");
    }

    #[test]
    fn redact_single_span() {
        let spans = vec![Span {
            start: 6,
            end: 11,
            category: "private_person".to_string(),
        }];
        assert_eq!(redact_spans("hello alice", &spans), "hello [NAME]");
    }

    #[test]
    fn redact_multiple_spans() {
        let input = "email alice@x.com phone 555-1212 name Bob";
        //           0         1         2         3
        //           0123456789012345678901234567890123456789012
        let spans = vec![
            Span {
                start: 6,
                end: 17,
                category: "private_email".into(),
            },
            Span {
                start: 24,
                end: 32,
                category: "private_phone".into(),
            },
            Span {
                start: 38,
                end: 41,
                category: "private_person".into(),
            },
        ];
        assert_eq!(
            redact_spans(input, &spans),
            "email [EMAIL] phone [PHONE] name [NAME]"
        );
    }

    #[test]
    fn redact_handles_malformed_span_gracefully() {
        // Span beyond the end of input: skipped, not panicking.
        let spans = vec![Span {
            start: 100,
            end: 200,
            category: "secret".into(),
        }];
        assert_eq!(redact_spans("short", &spans), "short");
    }

    #[test]
    fn redact_no_spans_is_identity() {
        assert_eq!(redact_spans("nothing here", &[]), "nothing here");
    }

    #[test]
    fn unknown_category_uses_generic_tag() {
        assert_eq!(redaction_tag("unknown_bucket"), "[PII]");
    }

    #[test]
    fn redaction_tags_are_stable() {
        assert_eq!(redaction_tag("private_email"), "[EMAIL]");
        assert_eq!(redaction_tag("private_person"), "[NAME]");
        assert_eq!(redaction_tag("account_number"), "[ACCOUNT]");
        assert_eq!(redaction_tag("private_address"), "[ADDRESS]");
        assert_eq!(redaction_tag("private_date"), "[DATE]");
        assert_eq!(redaction_tag("private_phone"), "[PHONE]");
        assert_eq!(redaction_tag("private_url"), "[URL]");
        assert_eq!(redaction_tag("secret"), "[SECRET]");
    }
}
