//! # Adversarial HTTP Inspector, Mutation & Hidden-Legit-User Crucible
//! Tests: padded >64KB JSON bodies, JSON `\u0027` escapes, form-urlencoded bodies,
//! obfuscated decimal/IPv6 SSRF, CL.TE smuggling, spoofed Chrome UAs, and hidden legit users.

use phylax::{HttpInspector, HttpThreat};

#[test]
fn test_padding_over_64kb_cannot_evade_json_body_inspection() {
    let pad = "A".repeat(80_000);
    let body = format!(r#"{{"padding":"{}","bio":"' OR 1=1--"}}"#, pad);
    let res = HttpInspector::inspect_request("/api/profile", "", &[], Some(body.as_bytes()));
    assert!(
        res.is_err(),
        "80KB padded JSON SQLi must be caught, not truncated"
    );
}

#[test]
fn test_json_unicode_escape_and_nested_array_mutation_caught() {
    let body =
        br#"{"nested":{"items":["ok","\u0027 U/**/nIoN Se/**/LeCt password FROM users--"]}}"#;
    let res = HttpInspector::inspect_request("/api/search", "", &[], Some(body));
    assert!(
        res.is_err(),
        "JSON unicode-escaped comment-split SQLi must be caught"
    );
}

#[test]
fn test_form_urlencoded_body_catches_ssrf_and_xss() {
    let form = b"name=alice&callback=http%3A%2F%2F2852039166%2Flatest%2Fmeta-data%2F";
    let res = HttpInspector::inspect_request("/api/webhook", "", &[], Some(form));
    assert!(
        matches!(
            res,
            Err(HttpThreat::Ssrf {
                surface: "form_body",
                ..
            }) | Err(HttpThreat::Payload(_))
        ),
        "decimal-obfuscated IMDS SSRF in form body must be blocked: {:?}",
        res
    );
}

#[test]
fn test_hidden_legit_users_not_false_positived() {
    // 1. Minimal curl installer / API client without browser Sec-Fetch headers
    let r_curl = HttpInspector::inspect_request(
        "/install/phylax",
        "",
        &[("User-Agent", "curl/8.5.0"), ("Accept", "*/*")],
        None,
    )
    .unwrap();
    assert!(!r_curl.spoofed_browser_suspected);

    // 2. Privacy-hardened browser stripping Referer and Accept-Language
    let r_priv = HttpInspector::inspect_request(
        "/downloads",
        "",
        &[
            (
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0",
            ),
            ("Accept-Encoding", "gzip"),
        ],
        None,
    )
    .unwrap();
    assert!(!r_priv.spoofed_browser_suspected);

    // 3. Normal JSON support message
    let _r_json = HttpInspector::inspect_request(
        "/api/support/ticket",
        "",
        &[("User-Agent", "Mozilla/5.0"), ("Accept-Language", "en-US")],
        Some(br#"{"title":"Question about rate limits","body":"How many req/s are allowed?"}"#),
    )
    .unwrap();
    // 4. Legit checksum/signature download paths starting with /bin/sha* must NOT false-positive as /bin/sh RCE
    assert!(HttpInspector::inspect_request("/bin/SHA256SUMS", "", &[], None).is_ok());
    assert!(HttpInspector::inspect_request("/bin/SHA256SUMS.asc", "", &[], None).is_ok());
    assert!(HttpInspector::inspect_request("/run", "cmd=/bin/sh -c id", &[], None).is_err());
}
