//! Critical-information test matrix for the regex sanitizer.
//!
//! Each test asserts two properties on a representative input string:
//!   (1) the raw sensitive token is **absent** from the sanitized output, and
//!   (2) the expected redaction tag is **present**.
//!
//! A future change to the rule set must keep this matrix green — these are the
//! categories a Lightning operator would most regret leaking when sharing logs.

use log_sanitizer::{RegexSanitizer, Sanitizer};

fn assert_redacted(sanitizer: &RegexSanitizer, input: &str, secret: &str, tag: &str) {
    let out = sanitizer.sanitize(input);
    assert!(
        !out.contains(secret),
        "secret {:?} leaked through sanitizer\n  input: {:?}\n  output: {:?}",
        secret,
        input,
        out
    );
    assert!(
        out.contains(tag),
        "expected tag {:?} not found\n  input: {:?}\n  output: {:?}",
        tag,
        input,
        out
    );
}

fn default_sanitizer() -> RegexSanitizer {
    RegexSanitizer::lightning_defaults()
}

#[test]
fn node_pubkey_compressed() {
    let s = default_sanitizer();
    let pk = "035196ae4d3bed6abbce8ba592a59618d3aa78bf71a61a95bd69334de74e6c173c";
    assert_redacted(&s, &format!("peer connected to {pk}"), pk, "[NODE_ID]");
}

#[test]
fn node_pubkey_prefix_02() {
    let s = default_sanitizer();
    let pk = "02465eae06b3d9c4f8a2e1d0c3b6a7f8e9d0c1b2a3948576463544352615049382";
    assert_redacted(&s, &format!("route hop: {pk}"), pk, "[NODE_ID]");
}

#[test]
fn bolt11_mainnet() {
    let s = default_sanitizer();
    // Real BOLT11 invoice from BOLT spec test vectors.
    let invoice = "lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jscqzpgxqyz5vqsp5usyc4lk9chsfp53kvcnvq456ganh60d89reykdngsmtj6yw3nhvq9qyyssqjhlk4adfsmh3hg9mkhuct84mtyj9jpkfdu7s4h74zp9kkzmwzkn9vm5ryxf8v9m2wu5a0p30ytrj0e6flyuylajccpdgrwl0wcqqfzgpjrsx6";
    assert_redacted(
        &s,
        &format!("paying invoice: {invoice}"),
        invoice,
        "[BOLT11]",
    );
}

#[test]
fn bolt11_signet() {
    let s = default_sanitizer();
    let invoice = "lntbs1u1p3xnhl2pp59g4z52329g4z52329g4z52329g4z52329g4z52329g4z52329g4z5sdqqcqzpgxqyz5vqsp5irzq00d0nwt5dd7tf5kmdvj70k0u5q4d9shupw7k0zjx5t5nhtcq9qyyssqm9tza4qjwlqmyn0h2qq8jvp9e9lf7h7y2kw5mapwdgpylldpjdw5ef6j5w20uyv9efgqng9pm2vep79c8krr6d6fxjnq2c7h2lms7qq5qv66r";
    assert_redacted(&s, &format!("received: {invoice}"), invoice, "[BOLT11]");
}

#[test]
fn bolt12_offer() {
    let s = default_sanitizer();
    let offer = "lno1pg257enxv4ezqcneype82um50ynhxgrwdajx293pqglnyxhemqw5mynspjxmam8h85fwsgfgj7d";
    assert_redacted(&s, &format!("offer: {offer}"), offer, "[BOLT12]");
}

#[test]
fn lnurl() {
    let s = default_sanitizer();
    let lnurl = "lnurl1dp68gurn8ghj7mrww4exctnrdakj7ctsdyhhvvf0d3h82unvwqhkcmn4wfkz7urp0yhxxmmdv5kx7cmf0fjkx7ury0d6x2umnv9jhxkt4wdjk6ctjd9h8gdpax5cryv3jxscrgcenxgcrgvesxsenqce4xymrq";
    assert_redacted(&s, &format!("login url: {lnurl}"), lnurl, "[LNURL]");
}

#[test]
fn btc_p2pkh() {
    let s = default_sanitizer();
    let addr = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
    assert_redacted(&s, &format!("funding: {addr}"), addr, "[BTC_ADDR]");
}

#[test]
fn btc_p2sh() {
    let s = default_sanitizer();
    let addr = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    assert_redacted(&s, &format!("change sent to {addr}"), addr, "[BTC_ADDR]");
}

#[test]
fn btc_bech32_p2wpkh() {
    let s = default_sanitizer();
    let addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    assert_redacted(&s, &format!("anchor output -> {addr}"), addr, "[BTC_ADDR]");
}

#[test]
fn btc_taproot_p2tr() {
    let s = default_sanitizer();
    let addr = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    assert_redacted(&s, &format!("splice to {addr}"), addr, "[BTC_ADDR]");
}

#[test]
fn btc_testnet_bech32() {
    let s = default_sanitizer();
    let addr = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
    assert_redacted(&s, &format!("tb addr {addr}"), addr, "[BTC_ADDR]");
}

#[test]
fn btc_regtest_bech32() {
    let s = default_sanitizer();
    let addr = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    assert_redacted(&s, &format!("regtest funding {addr}"), addr, "[BTC_ADDR]");
}

#[test]
fn txid_or_hash_64hex() {
    let s = default_sanitizer();
    let txid = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
    assert_redacted(&s, &format!("confirmed in {txid}"), txid, "[TXID]");
}

#[test]
fn payment_preimage_redacted() {
    // Preimage is also a 32-byte hex value. Collision with [TXID] tag is acceptable —
    // the critical property is that the raw secret does not survive.
    let s = default_sanitizer();
    let preimage = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    assert_redacted(
        &s,
        &format!("settled htlc with preimage={preimage}"),
        preimage,
        "[TXID]",
    );
}

#[test]
fn bip39_12_word_mnemonic() {
    let s = default_sanitizer();
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert_redacted(&s, &format!("seed: {mnemonic}"), mnemonic, "[SEED_PHRASE]");
}

#[test]
fn bip39_24_word_mnemonic() {
    let s = default_sanitizer();
    let mnemonic = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
    assert_redacted(
        &s,
        &format!("backup: {mnemonic}"),
        mnemonic,
        "[SEED_PHRASE]",
    );
}

#[test]
fn xprv_extended_private_key() {
    let s = default_sanitizer();
    let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    assert_redacted(&s, &format!("master key: {xprv}"), xprv, "[XPRV]");
}

#[test]
fn xpub_extended_public_key() {
    let s = default_sanitizer();
    let xpub = "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz";
    assert_redacted(&s, &format!("descriptor pubkey: {xpub}"), xpub, "[XPUB]");
}

#[test]
fn wif_compressed_mainnet() {
    let s = default_sanitizer();
    let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    assert_redacted(&s, &format!("private key: {wif}"), wif, "[WIF_KEY]");
}

#[test]
fn wif_uncompressed_mainnet() {
    let s = default_sanitizer();
    let wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
    assert_redacted(&s, &format!("privkey: {wif}"), wif, "[WIF_KEY]");
}

#[test]
fn tor_v3_onion() {
    let s = default_sanitizer();
    let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    assert_redacted(&s, &format!("peer tor addr: {onion}"), onion, "[ONION]");
}

#[test]
fn ipv4_address() {
    let s = default_sanitizer();
    let ip = "192.168.178.65";
    assert_redacted(&s, &format!("connected from {ip}"), ip, "[IP]");
}

#[test]
fn ipv6_compressed() {
    let s = default_sanitizer();
    let ip = "2001:db8::1";
    assert_redacted(&s, &format!("listening on [{ip}]:9735"), ip, "[IP]");
}

#[test]
fn ipv6_full_form() {
    let s = default_sanitizer();
    let ip = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
    assert_redacted(&s, &format!("route via {ip}"), ip, "[IP]");
}

#[test]
fn email_address() {
    let s = default_sanitizer();
    let email = "alice@example.com";
    assert_redacted(
        &s,
        &format!("invoice memo: dinner with {email}"),
        email,
        "[EMAIL]",
    );
}

#[test]
fn api_key_hex_shape_is_redacted_as_txid() {
    // LDK Server api_key files are hex-encoded. A 32-byte API key is 64 hex chars and
    // therefore gets the [TXID] tag — collision is acceptable; the key never survives.
    let s = default_sanitizer();
    let api_key = "deadbeefcafef00d0123456789abcdefdeadbeefcafef00d0123456789abcdef";
    assert_redacted(
        &s,
        &format!("auth header X-API-Key: {api_key}"),
        api_key,
        "[TXID]",
    );
}

// ---- Negative tests: benign content must pass through unchanged ----

#[test]
fn benign_channel_summary_unchanged() {
    let s = default_sanitizer();
    let input = "opened channel with 3 peers, 2 usable";
    assert_eq!(s.sanitize(input).as_ref(), input);
}

#[test]
fn benign_block_height_unchanged() {
    let s = default_sanitizer();
    let input = "synced to block height 840000";
    assert_eq!(s.sanitize(input).as_ref(), input);
}

#[test]
fn benign_timestamp_unchanged() {
    let s = default_sanitizer();
    let input = "[2026-04-23T11:12:34.567Z INFO ldk_server::main] startup complete";
    assert_eq!(s.sanitize(input).as_ref(), input);
}

#[test]
fn benign_short_hex_unchanged() {
    // 8-char hex fragments (e.g. truncated log prefixes) should not match [TXID].
    let s = default_sanitizer();
    let input = "commit deadbeef built successfully";
    assert_eq!(s.sanitize(input).as_ref(), input);
}

#[test]
fn benign_file_path_unchanged() {
    let s = default_sanitizer();
    let input = "reading config from /home/alice/ldk-server/config.toml";
    let out = s.sanitize(input);
    // `alice` alone isn't a PII leak; the path as a whole should pass untouched.
    assert_eq!(out.as_ref(), input);
}
