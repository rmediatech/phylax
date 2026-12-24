//! HTTP L7 inspection helpers for Phylax reverse proxy (BotGuard, PayloadGuard, SQLi, SSRF, Form/JSON extraction).

use axum::http::header::HeaderMap;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use phylax::bot_guard::{BotGuard, BotVerdict};
use phylax::canonicalize::Canonicalizer;
use phylax::payload_guard::PayloadGuard;
use phylax::sqli_tokenizer::SqliTokenizer;
use phylax::ssrf_shield::{SsrfShield, SsrfVerdict};

pub fn extract_fields(uri: &Uri, headers: &HeaderMap, body: &[u8]) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    if let Some(q) = uri.query() {
        parse_form_pairs(q, &mut fields);
    }
    let is_form = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.to_ascii_lowercase()
                .contains("application/x-www-form-urlencoded")
        });
    if is_form {
        if let Ok(s) = std::str::from_utf8(body) {
            parse_form_pairs(s, &mut fields);
        }
    } else if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        collect_json_fields("", &json, &mut fields, 0);
    }
    fields
}

fn parse_form_pairs(raw: &str, out: &mut Vec<(String, String)>) {
    for pair in raw.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let k_clean = Canonicalizer::canonicalize(&k.replace('+', " "))
                .text
                .into_owned();
            let v_clean = Canonicalizer::canonicalize(&v.replace('+', " "))
                .text
                .into_owned();
            out.push((k_clean, v_clean));
        }
    }
}

fn collect_json_fields(
    prefix: &str,
    val: &serde_json::Value,
    out: &mut Vec<(String, String)>,
    depth: usize,
) {
    if depth > 16 || out.len() >= 512 {
        return;
    }
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                collect_json_fields(k, v, out, depth + 1);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                collect_json_fields(prefix, v, out, depth + 1);
            }
        }
        serde_json::Value::String(s) => out.push((prefix.to_string(), s.clone())),
        serde_json::Value::Number(n) => out.push((prefix.to_string(), n.to_string())),
        serde_json::Value::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        serde_json::Value::Null => {}
    }
}

pub fn inspect_l7(
    uri: &Uri,
    user_agent: Option<&str>,
    fields: &[(String, String)],
) -> Option<Response> {
    if let BotVerdict::Blocked {
        category,
        matched_token,
    } = BotGuard::default().evaluate_perimeter(user_agent, uri.path())
    {
        return Some(block_json(format!(
            "Blocked automated client ({}: {})",
            category.name(),
            matched_token
        )));
    }
    let raw_query = uri.query().unwrap_or("");
    if let Err(err) = PayloadGuard::inspect(uri.path(), raw_query) {
        return Some(block_json(err.description()));
    }
    let canon_query = Canonicalizer::canonicalize(raw_query);
    if canon_query.is_evasion_attempt() {
        return Some(block_json(
            "Nested encoding evasion attempt detected".to_string(),
        ));
    }
    if let Some(det) = SqliTokenizer::inspect(&canon_query.text) {
        return Some(block_json(format!("SQL injection detected ({:?})", det)));
    }
    for (k, v) in fields {
        let canon = Canonicalizer::canonicalize(v);
        if canon.is_evasion_attempt() {
            return Some(block_json(format!(
                "Field '{k}': nested encoding evasion detected"
            )));
        }
        if let Err(err) = PayloadGuard::inspect_body_field(&canon.text) {
            return Some(block_json(format!("Field '{k}': {}", err.description())));
        }
        if let Some(det) = SqliTokenizer::inspect(&canon.text) {
            return Some(block_json(format!("SQL injection in '{k}' ({:?})", det)));
        }
        if v.contains("://") || canon.text.contains("://") {
            let verdict = SsrfShield::inspect_url_candidate(&canon.text);
            if verdict != SsrfVerdict::Allow {
                return Some(block_json(format!("SSRF blocked in '{k}' ({:?})", verdict)));
            }
        }
    }
    None
}

fn block_json(reason: String) -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "status": "BLOCKED",
            "error": reason,
            "engine": "Phylax Sovereign Edge Defense"
        })),
    )
        .into_response()
}
