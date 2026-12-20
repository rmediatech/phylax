use super::AdversarialPayload;

pub(super) fn check_patterns(text: &str, is_path: bool) -> Result<(), AdversarialPayload> {
    // Null byte check
    if text.contains('\0') || text.contains("%00") {
        return Err(AdversarialPayload::NullByteInjection);
    }

    let lower = text.to_ascii_lowercase();

    // 1. Path Traversal & LFI
    const TRAVERSAL_PATTERNS: &[&str] = &[
        "..",
        "%2e%2e",
        "..%2f",
        "%2f..",
        "..%5c",
        "%5c..",
        "%2e%2e%2f",
        "%2e%2e%5c",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/hosts",
        "/proc/self",
        "boot.ini",
        "win.ini",
        "file://",
        "php://",
        "data://",
    ];
    for &pat in TRAVERSAL_PATTERNS {
        if lower.contains(pat) {
            return Err(AdversarialPayload::PathTraversal(pat));
        }
    }

    // 2. SQL Injection
    const SQLI_PATTERNS: &[&str] = &[
        "union select",
        "union all select",
        "union distinct select",
        "' or '1'='1",
        "' or 1=1",
        "\" or 1=1",
        "' or ''='",
        "' or true",
        "\" or true",
        "select * from",
        "select 1 from",
        "select @@version",
        "information_schema",
        "waitfor delay",
        "benchmark(",
        "sleep(",
        "pg_sleep(",
        "into outfile",
        "load_file(",
        "xp_cmdshell",
        "drop table",
        "truncate table",
    ];
    for &pat in SQLI_PATTERNS {
        if lower.contains(pat) {
            return Err(AdversarialPayload::SqlInjection(pat));
        }
    }

    // 3. Command Injection & Shell Metacharacters
    const RCE_PATTERNS: &[&str] = &[
        "; cat ",
        "; id",
        "; whoami",
        "; uname",
        "; ls ",
        "; sleep ",
        "; curl ",
        "; wget ",
        "| cat ",
        "| id",
        "| whoami",
        "| uname",
        "| ls ",
        "| sleep ",
        "| curl ",
        "| wget ",
        "&& id",
        "&& whoami",
        "&& uname",
        "&& cat ",
        "$(id)",
        "$(whoami)",
        "`id`",
        "`whoami`",
        "/bin/sh",
        "/bin/bash",
        "powershell",
        "nc -e ",
    ];
    for &pat in RCE_PATTERNS {
        if pat == "/bin/sh" || pat == "/bin/bash" {
            if let Some(pos) = lower.find(pat) {
                let rest = &lower[pos + pat.len()..];
                if rest.is_empty() || !rest.chars().next().unwrap().is_alphanumeric() {
                    return Err(AdversarialPayload::CommandInjection(pat));
                }
            }
        } else if lower.contains(pat) {
            return Err(AdversarialPayload::CommandInjection(pat));
        }
    }

    // In query strings, check for command substitution triggers
    if !is_path && (text.contains('`') || text.contains("$(")) {
        return Err(AdversarialPayload::CommandInjection("command substitution"));
    }

    // 4. Cross-Site Scripting (XSS)
    const XSS_PATTERNS: &[&str] = &[
        "<script",
        "</script>",
        "javascript:",
        "vbscript:",
        "onerror=",
        "onload=",
        "onclick=",
        "<svg/onload",
        "<img src=x onerror=",
    ];
    for &pat in XSS_PATTERNS {
        if lower.contains(pat) {
            return Err(AdversarialPayload::CrossSiteScripting(pat));
        }
    }

    // 5. SSRF & Cloud Metadata Trapping
    const SSRF_PATTERNS: &[&str] = &[
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
        "latest/meta-data",
        "latest/user-data",
        "latest/api/token",
        "gopher://",
        "dict://",
        "ldap://",
    ];
    for &pat in SSRF_PATTERNS {
        if lower.contains(pat) {
            return Err(AdversarialPayload::SsrfProbe(pat));
        }
    }

    // 6. Server-Side Template Injection (SSTI)
    const SSTI_PATTERNS: &[&str] = &[
        "{{7*7}}",
        "${7*7}",
        "#{7*7}",
        "<%= 7*7 %>",
        "{{class.module",
        "{{lipsum",
        "{{cycler",
        "{{joiner",
        "{{namespace",
        "{{config",
        "{{self",
        "__globals__",
        "__builtins__",
        "__import__",
        "__mro__",
        "__subclasses__",
    ];
    for &pat in SSTI_PATTERNS {
        if lower.contains(pat) {
            return Err(AdversarialPayload::TemplateInjection(pat));
        }
    }

    // 7. NoSQL & Object Operator Injection
    const NOSQL_PATTERNS: &[&str] = &[
        "{\"$gt\"",
        "{\"$ne\"",
        "{\"$where\"",
        "{\"$regex\"",
        "[$ne]=",
        "[$gt]=",
        "[$gte]=",
        "[$lte]=",
        "[$regex]=",
        "[$where]=",
        "[$exists]=",
        "db.collection",
    ];
    for &pat in NOSQL_PATTERNS {
        if lower.contains(pat) {
            return Err(AdversarialPayload::NoSqlInjection(pat));
        }
    }

    Ok(())
}
