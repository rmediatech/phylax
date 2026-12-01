//! # Sovereign Boundary Sanitization & Injection Neutralization (`sanitize.rs`)
//!
//! Single Job: Scrub raw ANSI CSI/OSC escape sequences and unprintable control bytes from
//! untrusted network headers, banners, User-Agents, URIs, and forensic dossiers, and
//! neutralize spreadsheet/table formula injection payloads (`=`, `+`, `-`, `@`, `\t`, `\r`).

/// Maximum allowed length for a sanitized single-line header or banner field
pub const MAX_SANITIZED_FIELD_LEN: usize = 1024;

/// Scrubs raw ANSI escape sequences (CSI `\x1b[...`, OSC `\x1b]...`, two-byte escapes)
/// and unprintable ASCII/Unicode control characters from a single-line string.
/// Replaces `\r`, `\n`, and `\t` with spaces to prevent log line forging.
pub fn scrub_ansi_and_control(input: &str) -> String {
    sovereign_sanitize::scrub_ansi_bounded(input, false, MAX_SANITIZED_FIELD_LEN)
}

/// Scrubs raw ANSI escape sequences and unprintable control characters while preserving
/// newline (`\n`) characters for structured multi-line forensic notes.
pub fn scrub_multiline_text(input: &str, max_len: usize) -> String {
    sovereign_sanitize::scrub_ansi_bounded(input, true, max_len)
}

/// Neutralizes spreadsheet and CSV formula injection payloads (`=`, `+`, `-`, `@`, `\t`, `\r`).
pub fn neutralize_formula_injection(input: &str) -> String {
    let raw_trimmed = input.trim_start_matches(' ');
    let raw_tab_or_cr = raw_trimmed.starts_with('\t') || raw_trimmed.starts_with('\r');
    let cleaned = scrub_ansi_and_control(input);
    let trimmed = cleaned.trim_start();
    if raw_tab_or_cr || trimmed.starts_with(['=', '+', '-', '@']) {
        format!("'{cleaned}")
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrub_ansi_csi_and_osc_sequences() {
        let poisoned =
            "Mozilla/5.0 \x1b[31m\x1b[2JEvilBot\x1b]0;PwnedTitle\x07/1.0\r\nInjected: true";
        let clean = scrub_ansi_and_control(poisoned);
        assert_eq!(clean, "Mozilla/5.0 EvilBot/1.0  Injected: true");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
    }

    #[test]
    fn test_neutralize_formula_injection_vectors() {
        assert_eq!(
            neutralize_formula_injection("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(neutralize_formula_injection("+1+1"), "'+1+1");
        assert_eq!(neutralize_formula_injection("-2+3"), "'-2+3");
        assert_eq!(neutralize_formula_injection("@SUM(1,2)"), "'@SUM(1,2)");
        assert_eq!(neutralize_formula_injection("\t=1+1"), "' =1+1");
        assert_eq!(neutralize_formula_injection("\r=1+1"), "' =1+1");
        assert_eq!(neutralize_formula_injection("SafeValue"), "SafeValue");
    }
}
