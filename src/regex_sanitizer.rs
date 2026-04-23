use std::borrow::Cow;

use regex::{Regex, RegexSet};

use crate::Sanitizer;

/// A sanitizer driven by precompiled regex rules.
///
/// Each rule is a `(regex, replacement)` pair: the regex locates a span, the replacement
/// string substitutes for it. Rules run in the order they were added — `lightning_defaults`
/// orders more specific / longer patterns before more general ones to avoid accidental
/// partial matches (for example, a BOLT11 invoice should be redacted as `[BOLT11]`, not
/// have its 64-hex payment hash suffix sniped out by the general `[TXID]` rule).
///
/// Matching is fast enough to run inline from [`log::Log::log`] — regex scans are linear
/// in input length with no backtracking hazards here.
#[derive(Clone)]
pub struct RegexSanitizer {
    rules: Vec<(Regex, String)>,
    // A `RegexSet` lets us ask "does any rule match?" in one scan, cheaply short-circuiting
    // benign log lines to `Cow::Borrowed`.
    set: RegexSet,
}

impl RegexSanitizer {
    /// Build a sanitizer with no rules. Use [`RegexSanitizer::with_rule`] to extend.
    pub fn empty() -> Self {
        Self {
            rules: Vec::new(),
            set: RegexSet::empty(),
        }
    }

    /// Add a rule mapping regex matches to a replacement tag.
    pub fn with_rule(mut self, pattern: &str, replacement: &str) -> Result<Self, regex::Error> {
        self.rules
            .push((Regex::new(pattern)?, replacement.to_string()));
        // Rebuild the RegexSet with all accumulated patterns.
        let patterns: Vec<&str> = self.rules.iter().map(|(r, _)| r.as_str()).collect();
        self.set = RegexSet::new(patterns)?;
        Ok(self)
    }

    /// A curated rule set targeting the secrets a Lightning Network node operator would
    /// most regret leaking in log output.
    ///
    /// Covers: BIP39 mnemonics; BOLT11/BOLT12 invoices; LNURL; extended keys
    /// (xprv/xpub/yprv/ypub/zprv/zpub and their testnet variants); WIF private keys;
    /// secp256k1 compressed node pubkeys; Tor v3 onion addresses; bech32 and bech32m
    /// Bitcoin addresses; base58 Bitcoin addresses; IPv4 / IPv6; email addresses; and
    /// 32-byte hex values (transaction IDs, payment hashes, preimages, raw API keys).
    ///
    /// Ordering matters. This constructor places specific / long-prefix patterns first
    /// so, e.g., the last bech32 segment of a BOLT11 is redacted as `[BOLT11]` rather
    /// than sniped piecewise by downstream rules.
    pub fn lightning_defaults() -> Self {
        Self::empty()
            // 12 or 24 BIP39 words — must run first so its constituent 3-8-letter tokens
            // aren't individually eaten by narrower rules (there aren't narrow rules for
            // those today, but future rules should not be order-fragile).
            .with_rule(
                r"\b(?:[a-z]{3,8}[ \t]+){11,23}[a-z]{3,8}\b",
                "[SEED_PHRASE]",
            )
            .expect("seed phrase regex compiles")
            // BOLT11 invoices: HRP is ln(bc|tb|tbs|bcrt|sb) + optional amount + "1" separator
            // + bech32 data. Intentionally permissive about the post-separator charset: log
            // redaction should catch anything that looks like an invoice, even if malformed.
            // Requires 100+ trailing chars to avoid over-matching short random strings.
            .with_rule(
                r"\bln(?:bcrt|bc|tbs|tb|sb)[0-9]*[munp]?1[a-z0-9]{100,}\b",
                "[BOLT11]",
            )
            .expect("bolt11 regex compiles")
            // BOLT12 offers / invoices / invoice_requests.
            .with_rule(r"\bln[oir]1[a-z0-9]{50,}\b", "[BOLT12]")
            .expect("bolt12 regex compiles")
            // LNURL (both lowercase and uppercase bech32 variants).
            .with_rule(r"(?i)\blnurl1[a-z0-9]{50,}\b", "[LNURL]")
            .expect("lnurl regex compiles")
            // Extended private keys (BIP32).
            .with_rule(
                r"\b(?:xprv|yprv|zprv|tprv|uprv|vprv)[1-9A-HJ-NP-Za-km-z]{107}\b",
                "[XPRV]",
            )
            .expect("xprv regex compiles")
            // Extended public keys.
            .with_rule(
                r"\b(?:xpub|ypub|zpub|tpub|upub|vpub)[1-9A-HJ-NP-Za-km-z]{107}\b",
                "[XPUB]",
            )
            .expect("xpub regex compiles")
            // WIF private keys — compressed mainnet (K/L + 51 base58) and uncompressed (5 + 50).
            .with_rule(r"\b[KL][1-9A-HJ-NP-Za-km-z]{51}\b", "[WIF_KEY]")
            .expect("wif compressed regex compiles")
            .with_rule(r"\b5[1-9A-HJ-NP-Za-km-z]{50}\b", "[WIF_KEY]")
            .expect("wif uncompressed regex compiles")
            // Secp256k1 compressed node pubkey: 33 bytes, hex-encoded = 66 chars,
            // prefix 02 or 03.
            .with_rule(r"\b0[23][0-9a-fA-F]{64}\b", "[NODE_ID]")
            .expect("node id regex compiles")
            // Tor v3 onion: 56 lowercase base32 chars + ".onion".
            .with_rule(r"\b[a-z2-7]{56}\.onion\b", "[ONION]")
            .expect("tor onion regex compiles")
            // Bech32/bech32m Bitcoin addresses (P2WPKH 42 chars, P2WSH 62, P2TR 62).
            .with_rule(
                r"\b(?:bcrt|bc|tb|sb)1[ac-hj-np-z02-9]{38,87}\b",
                "[BTC_ADDR]",
            )
            .expect("bech32 regex compiles")
            // IPv6: match 4..8 colon-separated hex groups, allowing `::` compression (an
            // empty-hex group). The `{3,7}` colon lower bound avoids matching `HH:MM:SS`
            // timestamps. Very short compressed forms like `::1` are not matched — an
            // acceptable trade-off since such addresses rarely identify an operator.
            .with_rule(r"\b(?:[0-9a-fA-F]{0,4}:){3,7}[0-9a-fA-F]{1,4}\b", "[IP]")
            .expect("ipv6 regex compiles")
            // IPv4.
            .with_rule(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", "[IP]")
            .expect("ipv4 regex compiles")
            // Emails.
            .with_rule(
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                "[EMAIL]",
            )
            .expect("email regex compiles")
            // Base58 Bitcoin addresses (P2PKH starts with 1, P2SH with 3). Must come AFTER
            // WIF / xprv / xpub rules so those more specific leaders win.
            .with_rule(r"\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b", "[BTC_ADDR]")
            .expect("base58 address regex compiles")
            // Generic 32-byte hex: TXIDs, payment hashes, preimages, raw API keys, etc.
            // Lives last — collisions are acceptable because the Lightning rule of thumb
            // is "if a 64-hex string leaks into a log the operator should share, redact it."
            .with_rule(r"\b[0-9a-fA-F]{64}\b", "[TXID]")
            .expect("hex-32 regex compiles")
    }
}

impl Sanitizer for RegexSanitizer {
    fn sanitize<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.rules.is_empty() || !self.set.is_match(input) {
            return Cow::Borrowed(input);
        }

        // Apply each matching rule in order. `Regex::replace_all` returns `Cow`, so we
        // only re-allocate when a rule actually rewrites the string.
        let mut current: Cow<'a, str> = Cow::Borrowed(input);
        for (idx, (re, replacement)) in self.rules.iter().enumerate() {
            // Skip rules the `RegexSet` told us don't match the original input. A rule
            // might newly match the rewritten string, but our invariant is "redaction
            // tags don't themselves look like PII", so it's safe to only run original
            // matchers.
            if !self.set.matches(input).iter().any(|i| i == idx) {
                continue;
            }
            match re.replace_all(&current, replacement.as_str()) {
                Cow::Borrowed(_) => {} // no-op on this pass
                Cow::Owned(rewritten) => current = Cow::Owned(rewritten),
            }
        }
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_sanitizer_is_identity() {
        let s = RegexSanitizer::empty();
        assert_eq!(s.sanitize("anything at all").as_ref(), "anything at all");
    }

    #[test]
    fn no_match_returns_borrowed() {
        let s = RegexSanitizer::lightning_defaults();
        let input = "plain text with no secrets";
        match s.sanitize(input) {
            Cow::Borrowed(b) => assert_eq!(b, input),
            Cow::Owned(_) => panic!("expected Cow::Borrowed on no-match input"),
        }
    }

    #[test]
    fn custom_rule_applied() {
        let s = RegexSanitizer::empty()
            .with_rule(r"\bfoo\b", "[REDACTED]")
            .expect("regex compiles");
        assert_eq!(
            s.sanitize("foo bar foo").as_ref(),
            "[REDACTED] bar [REDACTED]"
        );
    }
}
