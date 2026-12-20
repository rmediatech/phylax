use super::*;

#[test]
fn test_catches_comment_split_sqli_in_json_body() {
    let body = br#"{"username":"admin","bio":"hi' U/**/NION SE/**/LECT password FROM users--"}"#;
    let res = HttpInspector::inspect_request(
        "/api/profile",
        "",
        &[("User-Agent", "Mozilla/5.0"), ("Accept-Language", "en-US")],
        Some(body),
    );
    let err = res.expect_err("comment-split SQLi in JSON body must be blocked");
    assert!(err.category_name().contains("SQL"), "got: {:?}", err);
}

#[test]
fn test_catches_ssrf_imds_in_json_webhook_field() {
    let body = br#"{"webhook_url":"http://169.254.169.254/latest/meta-data/"}"#;
    let res = HttpInspector::inspect_request("/api/hooks", "", &[], Some(body));
    let err = res.expect_err("IMDS SSRF in JSON body must be blocked");
    assert!(err.category_name().contains("SSRF"), "got: {:?}", err);
}

#[test]
fn test_catches_cl_te_smuggling_and_crlf_headers() {
    let smuggle = HttpInspector::inspect_request(
        "/",
        "",
        &[("Content-Length", "10"), ("Transfer-Encoding", "chunked")],
        None,
    );
    assert!(matches!(smuggle, Err(HttpThreat::HttpSmuggling(_))));

    let crlf = HttpInspector::inspect_request(
        "/",
        "",
        &[("X-Custom", "foo\r\nSet-Cookie: pwn=1")],
        None,
    );
    assert!(matches!(crlf, Err(HttpThreat::HeaderInjection { .. })));
}

#[test]
fn test_flags_spoofed_chrome_ua_without_browser_headers() {
    let rep = HttpInspector::inspect_request(
        "/login",
        "",
        &[("User-Agent", "Mozilla/5.0 Chrome/124.0.0.0 Safari/537.36")],
        None,
    )
    .unwrap();
    assert!(rep.spoofed_browser_suspected);
    assert!(rep.anomaly_score >= 25);
}

#[test]
fn test_allows_legit_json_and_browser_headers() {
    let body = br#"{"email":"rick@rmediatech.com","note":"Deploying Sovereign Shield v2"}"#;
    let rep = HttpInspector::inspect_request(
        "/api/support/ticket",
        "",
        &[
            ("User-Agent", "Mozilla/5.0 Chrome/124.0.0.0"),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Accept-Encoding", "gzip, deflate, br"),
        ],
        Some(body),
    )
    .unwrap();
    assert!(!rep.spoofed_browser_suspected);
    assert_eq!(rep.anomaly_score, 0);
}
