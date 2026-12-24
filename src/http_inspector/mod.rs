//! # Unified Deep HTTP Request & Behavioral Anomaly Inspector (`http_inspector`)
//! Inspects URI path, query, headers, and JSON/form/text bodies through:
//! `Canonicalizer` -> `PayloadGuard` -> `SqliTokenizer` -> `SsrfShield`,
//! plus HTTP smuggling & spoofed-browser header-anomaly scoring.

use crate::canonicalize::Canonicalizer;
use crate::payload_guard::{AdversarialPayload, PayloadGuard};
use crate::sqli_tokenizer::SqliTokenizer;
use crate::ssrf_shield::{SsrfShield, SsrfVerdict};

const MAX_JSON_DEPTH: usize = 16;
const MAX_JSON_STRINGS: usize = 256;
const MAX_BODY_INSPECT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpThreat {
    Payload(AdversarialPayload),
    SqlInjection {
        pattern: String,
        surface: &'static str,
    },
    Ssrf {
        reason: String,
        surface: &'static str,
    },
    HttpSmuggling(&'static str),
    HeaderInjection {
        header: String,
    },
}

impl HttpThreat {
    pub fn category_name(&self) -> &'static str {
        match self {
            Self::Payload(p) => p.category_name(),
            Self::SqlInjection { .. } => "SQL Injection (Tokenizer)",
            Self::Ssrf { .. } => "SSRF / IMDS Probe",
            Self::HttpSmuggling(_) => "HTTP Request Smuggling",
            Self::HeaderInjection { .. } => "CRLF Header Injection",
        }
    }

    pub fn description(&self) -> String {
        match self {
            Self::Payload(p) => p.description(),
            Self::SqlInjection { pattern, surface } => {
                format!("SQLi pattern '{}' detected on {}", pattern, surface)
            }
            Self::Ssrf { reason, surface } => {
                format!("SSRF target '{}' detected on {}", reason, surface)
            }
            Self::HttpSmuggling(msg) => (*msg).to_string(),
            Self::HeaderInjection { header } => {
                format!("CRLF / NUL injection in header '{}'", header)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpInspectionReport {
    pub anomaly_score: u32,
    pub spoofed_browser_suspected: bool,
}

pub struct HttpInspector;

impl HttpInspector {
    /// Inspects URI path, raw query, headers `(name, value)`, and optional request body.
    pub fn inspect_request(
        path: &str,
        raw_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpInspectionReport, HttpThreat> {
        let mut report = Self::inspect_headers(headers)?;

        let canon_path = Canonicalizer::canonicalize(path);
        let canon_query = Canonicalizer::canonicalize(raw_query);

        PayloadGuard::inspect(&canon_path.text, &canon_query.text).map_err(HttpThreat::Payload)?;

        if let Some(det) = SqliTokenizer::inspect(&canon_query.text) {
            return Err(HttpThreat::SqlInjection {
                pattern: format!("{:?}", det),
                surface: "query",
            });
        }
        if let Some(det) = SqliTokenizer::inspect(&canon_path.text) {
            return Err(HttpThreat::SqlInjection {
                pattern: format!("{:?}", det),
                surface: "path",
            });
        }
        Self::check_ssrf_candidate(&canon_query.text, "query")?;

        if canon_path.decode_rounds >= 2
            || canon_query.decode_rounds >= 2
            || canon_path.contains_null_byte
            || canon_query.contains_null_byte
            || canon_path.used_iis_unicode
            || canon_query.used_iis_unicode
        {
            report.anomaly_score = report.anomaly_score.saturating_add(30);
        }

        if let Some(raw_body) = body {
            let slice = &raw_body[..raw_body.len().min(MAX_BODY_INSPECT_BYTES)];
            if let Ok(text) = std::str::from_utf8(slice) {
                Self::inspect_body_text(text)?;
            }
        }

        Ok(report)
    }

    fn inspect_headers(headers: &[(&str, &str)]) -> Result<HttpInspectionReport, HttpThreat> {
        let mut has_te = false;
        let mut content_lengths: Option<&str> = None;
        let mut ua: Option<&str> = None;
        let mut has_accept_lang = false;
        let mut has_accept_enc = false;

        for &(name, val) in headers {
            if val.contains('\r') || val.contains('\n') || val.contains('\0') {
                return Err(HttpThreat::HeaderInjection {
                    header: name.to_string(),
                });
            }
            let lname = name.to_ascii_lowercase();
            match lname.as_str() {
                "transfer-encoding" => has_te = true,
                "content-length" => {
                    if let Some(prev) = content_lengths {
                        if prev.trim() != val.trim() {
                            return Err(HttpThreat::HttpSmuggling(
                                "Conflicting duplicate Content-Length headers",
                            ));
                        }
                    }
                    content_lengths = Some(val);
                }
                "user-agent" => ua = Some(val),
                "accept-language" => has_accept_lang = true,
                "accept-encoding" => has_accept_enc = true,
                "referer" | "origin" | "x-forwarded-host" => {
                    let canon = Canonicalizer::canonicalize(val);
                    PayloadGuard::inspect("/", &canon.text).map_err(HttpThreat::Payload)?;
                    if let Some(det) = SqliTokenizer::inspect(&canon.text) {
                        return Err(HttpThreat::SqlInjection {
                            pattern: format!("{:?}", det),
                            surface: "header",
                        });
                    }
                }
                _ => {}
            }
        }

        if has_te && content_lengths.is_some() {
            return Err(HttpThreat::HttpSmuggling(
                "CL.TE smuggling attempt: both Content-Length and Transfer-Encoding present",
            ));
        }

        let mut anomaly_score = 0u32;
        let mut spoofed = false;
        if let Some(ua_str) = ua {
            if ua_str.contains("Mozilla/5.0") && !has_accept_lang && !has_accept_enc {
                anomaly_score += 25;
                spoofed = true;
            }
        }

        Ok(HttpInspectionReport {
            anomaly_score,
            spoofed_browser_suspected: spoofed,
        })
    }

    fn inspect_body_text(text: &str) -> Result<(), HttpThreat> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                let mut count = 0usize;
                return Self::inspect_json_value(&val, 0, &mut count);
            }
        }
        if trimmed.contains('=') && !trimmed.contains('\n') {
            for pair in trimmed.split('&').take(MAX_JSON_STRINGS) {
                if let Some((k, v)) = pair.split_once('=') {
                    Self::inspect_scalar_field(k, "form_key")?;
                    Self::inspect_scalar_field(v, "form_body")?;
                }
            }
            return Ok(());
        }
        Self::inspect_scalar_field(trimmed, "body")
    }

    fn inspect_json_value(
        val: &serde_json::Value,
        depth: usize,
        seen: &mut usize,
    ) -> Result<(), HttpThreat> {
        if depth > MAX_JSON_DEPTH || *seen >= MAX_JSON_STRINGS {
            return Ok(());
        }
        match val {
            serde_json::Value::String(s) => {
                *seen += 1;
                Self::inspect_scalar_field(s, "json_body")?;
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    Self::inspect_json_value(item, depth + 1, seen)?;
                }
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    *seen += 1;
                    Self::inspect_scalar_field(k, "json_key")?;
                    Self::inspect_json_value(v, depth + 1, seen)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn inspect_scalar_field(raw: &str, surface: &'static str) -> Result<(), HttpThreat> {
        let canon = Canonicalizer::canonicalize(raw);
        PayloadGuard::inspect_body_field(&canon.text).map_err(HttpThreat::Payload)?;
        if let Some(det) = SqliTokenizer::inspect(&canon.text) {
            return Err(HttpThreat::SqlInjection {
                pattern: format!("{:?}", det),
                surface,
            });
        }
        Self::check_ssrf_candidate(&canon.text, surface)?;
        Ok(())
    }

    fn check_ssrf_candidate(text: &str, surface: &'static str) -> Result<(), HttpThreat> {
        let lower = text.to_ascii_lowercase();
        if lower.contains("http://") || lower.contains("https://") {
            for tok in text.split(|c: char| c.is_whitespace() || c == '&' || c == '=') {
                let t = tok.trim_matches(|c: char| c == '"' || c == '\'');
                if t.to_ascii_lowercase().starts_with("http://")
                    || t.to_ascii_lowercase().starts_with("https://")
                {
                    match SsrfShield::inspect_url_candidate(t) {
                        SsrfVerdict::Allow => {}
                        verdict => {
                            return Err(HttpThreat::Ssrf {
                                reason: format!("{:?}", verdict),
                                surface,
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
