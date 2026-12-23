//! # Sovereign Adversarial Payload Guard (`payload_guard.rs`)
//! Zero-allocation inspection and immediate deflection of adversarial injection payloads:
//! Directory Traversal, SQL Injection (SQLi), Remote Code Execution (RCE), XSS, and Null-Byte attacks.
//! Single Job (`OJP`): Universal threat pattern recognition across request URIs, headers, and query strings.

use std::borrow::Cow;

/// Adversarial payload classification
mod rules;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdversarialPayload {
    PathTraversal(&'static str),
    SqlInjection(&'static str),
    CommandInjection(&'static str),
    CrossSiteScripting(&'static str),
    SsrfProbe(&'static str),
    TemplateInjection(&'static str),
    NoSqlInjection(&'static str),
    NullByteInjection,
    UriLengthBomb { len: usize, max: usize },
}

impl AdversarialPayload {
    pub fn description(&self) -> String {
        match self {
            AdversarialPayload::PathTraversal(pat) => {
                format!("Directory traversal vector detected ('{}')", pat)
            }
            AdversarialPayload::SqlInjection(pat) => {
                format!("SQL injection signature detected ('{}')", pat)
            }
            AdversarialPayload::CommandInjection(pat) => {
                format!(
                    "Command execution / shell meta-character detected ('{}')",
                    pat
                )
            }
            AdversarialPayload::CrossSiteScripting(pat) => {
                format!(
                    "Cross-site scripting / script injection detected ('{}')",
                    pat
                )
            }
            AdversarialPayload::SsrfProbe(pat) => {
                format!(
                    "SSRF / Cloud metadata reconnaissance vector detected ('{}')",
                    pat
                )
            }
            AdversarialPayload::TemplateInjection(pat) => {
                format!(
                    "Server-Side Template Injection (SSTI) signature detected ('{}')",
                    pat
                )
            }
            AdversarialPayload::NoSqlInjection(pat) => {
                format!("NoSQL / Operator injection vector detected ('{}')", pat)
            }
            AdversarialPayload::NullByteInjection => "Null byte injection detected".to_string(),
            AdversarialPayload::UriLengthBomb { len, max } => {
                format!("URI length bomb detected ({} > {} bytes)", len, max)
            }
        }
    }

    pub fn category_name(&self) -> &'static str {
        match self {
            AdversarialPayload::PathTraversal(_) => "Path Traversal / LFI",
            AdversarialPayload::SqlInjection(_) => "SQL Injection",
            AdversarialPayload::CommandInjection(_) => "Remote Code Execution",
            AdversarialPayload::CrossSiteScripting(_) => "Cross-Site Scripting",
            AdversarialPayload::SsrfProbe(_) => "SSRF / Metadata Probe",
            AdversarialPayload::TemplateInjection(_) => "Server-Side Template Injection",
            AdversarialPayload::NoSqlInjection(_) => "NoSQL Injection",
            AdversarialPayload::NullByteInjection => "Null Byte Poisoning",
            AdversarialPayload::UriLengthBomb { .. } => "Resource Exhaustion",
        }
    }
}

pub struct PayloadGuard;

impl PayloadGuard {
    pub const MAX_PATH_LEN: usize = 2048;
    pub const MAX_QUERY_LEN: usize = 8192;

    /// Inspect incoming request path and query string for malicious payloads.
    /// Checks both raw input and percent-decoded representation.
    pub fn inspect(path: &str, query: &str) -> Result<(), AdversarialPayload> {
        if path.len() > Self::MAX_PATH_LEN {
            return Err(AdversarialPayload::UriLengthBomb {
                len: path.len(),
                max: Self::MAX_PATH_LEN,
            });
        }
        if query.len() > Self::MAX_QUERY_LEN {
            return Err(AdversarialPayload::UriLengthBomb {
                len: query.len(),
                max: Self::MAX_QUERY_LEN,
            });
        }

        // Check path
        Self::inspect_text(path, true)?;

        // Check query
        Self::inspect_text(query, false)?;

        Ok(())
    }

    /// Inspect an HTTP request body field value (JSON string or form value) without applying
    /// the 8 KB URI query-string length limit; callers bound total body size separately.
    pub fn inspect_body_field(value: &str) -> Result<(), AdversarialPayload> {
        Self::inspect_text(value, false)
    }

    fn inspect_text(input: &str, is_path: bool) -> Result<(), AdversarialPayload> {
        if input.is_empty() {
            return Ok(());
        }

        // 1. Raw string inspection
        Self::check_patterns(input, is_path)?;

        // 2. Multi-round recursive canonicalization (peels up to 5 rounds of %XX, %uXXXX, &#x..;, and \..)
        let canonical = crate::canonicalize::Canonicalizer::canonicalize(input);
        if canonical.contains_null_byte {
            return Err(AdversarialPayload::NullByteInjection);
        }
        if canonical.text.as_ref() != input {
            Self::check_patterns(&canonical.text, is_path)?;
        }

        // 3. Pure-Rust Structural SQLi Tokenizer & Comment De-obfuscator (replaces C libinjection)
        if let Some(sqli) = crate::sqli_tokenizer::SqliTokenizer::inspect(&canonical.text) {
            let reason = match sqli {
                crate::sqli_tokenizer::SqliDetection::BooleanTautology(r) => r,
                crate::sqli_tokenizer::SqliDetection::UnionExtraction(r) => r,
                crate::sqli_tokenizer::SqliDetection::StackedQuery(r) => r,
                crate::sqli_tokenizer::SqliDetection::BlindTimeDelay(r) => r,
                crate::sqli_tokenizer::SqliDetection::CommentObfuscation(r) => r,
                crate::sqli_tokenizer::SqliDetection::CatalogOrFileProbe(r) => r,
            };
            return Err(AdversarialPayload::SqlInjection(reason));
        }

        // 4. Hardware SSRF, IMDSv1/v2 & Obfuscated Decimal/Hex/Octal IP Shield
        match crate::ssrf_shield::SsrfShield::inspect_url_candidate(&canonical.text) {
            crate::ssrf_shield::SsrfVerdict::Allow => {}
            crate::ssrf_shield::SsrfVerdict::CloudMetadataTarget(label) => {
                return Err(AdversarialPayload::SsrfProbe(label));
            }
            crate::ssrf_shield::SsrfVerdict::PrivateOrLoopbackIp(_, label) => {
                return Err(AdversarialPayload::SsrfProbe(label));
            }
            crate::ssrf_shield::SsrfVerdict::ObfuscatedIpEncoding(_, label) => {
                return Err(AdversarialPayload::SsrfProbe(label));
            }
            crate::ssrf_shield::SsrfVerdict::ForbiddenScheme(label) => {
                return Err(AdversarialPayload::SsrfProbe(label));
            }
            crate::ssrf_shield::SsrfVerdict::DnsRebindingDetected { .. } => {
                return Err(AdversarialPayload::SsrfProbe("dns_rebinding_detected"));
            }
        }

        Ok(())
    }

    fn check_patterns(text: &str, is_path: bool) -> Result<(), AdversarialPayload> {
        rules::check_patterns(text, is_path)
    }
    pub fn percent_decode(input: &str) -> Cow<'_, str> {
        if !input.contains('%') {
            return Cow::Borrowed(input);
        }

        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(h1), Some(h2)) =
                    (from_hex_digit(bytes[i + 1]), from_hex_digit(bytes[i + 2]))
                {
                    out.push((h1 << 4) | h2);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }

        String::from_utf8(out)
            .map(Cow::Owned)
            .unwrap_or_else(|_| Cow::Borrowed(input))
    }
}

#[inline]
fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}


#[cfg(test)]
mod tests;
