# 📋 Phylax Changelog & Defense Ledger

All notable changes, defense layer releases, and architectural milestones for **Phylax** (`phylax`) are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [0.7.3] - 2026-12-23 (Body-Field PayloadGuard Separation, PoW/Quarantine Bounds, Tarpit Drop Guards & Binary E2E Crucible)

### 🛡️ Added & Fortified
* **`[L7 Inspection]` `PayloadGuard::inspect_body_field` & `HttpInspector` / `phylax serve` Body Fix**:
  - *Root Cause Dissection*: Both `HttpInspector::inspect_scalar_field` (`src/http_inspector/mod.rs`) and `phylax serve`'s `inspect_l7` (`src/bin/phylax/inspect.rs`) passed JSON/form body fields into `PayloadGuard::inspect(path, value)`, triggering the 8 KB `MAX_QUERY_LEN` URI-bomb rejection (`UriLengthBomb`) on legitimate large JSON fields (e.g. Base64 camera snaps).
  - *Resolution*: Added `PayloadGuard::inspect_body_field(value)` (`src/payload_guard/mod.rs`) which preserves all raw/canonical/SQLi/SSRF checks without applying the 8 KB URI query cap, and raised `collect_json_fields` bounds to `depth <= 16` / `512` fields.
* **`[Hardening]` PoW Replay Cache Pruning, Quarantine Capacity Bounds, Tarpit Drop Guards & Sanitization**:
  - Replaced `PowEngine::consumed_seeds.clear()` (`src/pow.rs`) with bucketed retention + partial eviction so filling `REPLAY_CACHE_CAPACITY` never wipes unexpired PoW replay protection.
  - Enforced `QuarantineConfig::max_tracked_subnets` (`src/autonomous_quarantine/mod.rs`) in `record_and_check` with expired-entry purging and oldest-entry eviction.
  - Wrapped `TcpTarpitServer` & `SshTarpitServer` `active_clients` decrement in a `Drop` guard (`src/tarpit/{tcp_tarpit,ssh_tarpit}.rs`) so aborted tasks cannot leak client counts.
  - Replaced LCG timestamp `rand_nonce()` (`src/bin/phylax/proxy.rs`) with SHA-256 CSPRNG hashing and removed the legacy local dev API-key fallback path (`src/abuse_reporting/config.rs`).
* **`[Verification]` Compiled-Binary E2E Crucible (`tests/adversarial_phylax_binary_e2e_crucible_tdd.rs`)**:
  - Added subprocess tests invoking `CARGO_BIN_EXE_phylax` (`challenge`, `solve`, `check-ip`, `init`, `verify`, and `serve` over real TCP/HTTP with PoW + timing + `32 KB` JSON `200 OK` + SQLi/SSRF `403`), PoW replay rejection, `max_tracked_subnets` cap, and real-socket `TcpTarpitServer` cleanup.

## [0.7.2] - 2026-12-17

- **Sovereign PAL Integration:** Added zero-shell-out host_surface_snapshot() backed by sovereign-pal.

## [0.7.1] - 2026-12-04 (Public Source Parity, Windows Cross-Build & Clean-Room Verification)

### 🌟 Added & Fortified
* **`[Build & Provenance]` Multi-OS Windows Release & Public Dependency Parity**:
  - *Root Cause Dissection*: `phylax` depends on `sovereign-sanitize` via sibling workspace path, which previously blocked clean `git clone` / GitHub Actions CI builds when `sovereign-sanitize` was private, and Windows operators lacked a pre-compiled `x86_64` binary.
  - *Resolution*: Published `rmediatech/sovereign-sanitize` publicly alongside `sovereign-telemetry`, wired it into `.github/workflows/ci.yml`, ran `cargo fmt` + `cargo clippy --all-targets --all-features -- -D warnings`, and published GPG-signed `phylax-0.7.1-x86_64-pc-windows-gnu.exe`.
  - *Empirical Verification*: Verified clean-room on Debian Linux proxying `127.0.0.1:18080` (`GET /` → `200`, `/_phylax/challenge` PoW token issuance, honeypot `POST` → `403`).

---

## [0.6.0] - 2026-11-10 (Multi-Protocol Endless SSH & TCP Tarpit Engine & Deconstructed Tarpit Suite)

### 🌟 Added & Fortified
* **`[Active Defense / Tarpit]` Multi-Protocol Endless SSH & Decoy Port Tarpit Suite (`src/tarpit/ssh_tarpit.rs`, `src/tarpit/tcp_tarpit.rs`)**:
  - *Root Cause Dissection*: HTTP-only tarpits cannot defend against automated SSH brute-forcers (hydra, medusa, Mirai botnets) and low-and-slow port scanners probing decoy ports (2222, 2525, 8080).
  - *Architectural & Mathematical Resolution*: Synthesized multi-protocol tarpit engines in pure async Tokio:
    - *Endless SSH Tarpit (`SshTarpitServer`)*: Exploits RFC 4253 arbitrary pre-banner padding by trickling infinite formatted banner lines at configurable intervals (10 seconds per line) to keep botnet SSH clients hostage for hours with zero CPU usage.
    - *Decoy Port TCP Tarpit (`TcpTarpitServer`)*: Slowly drips single bytes at configurable cadences (e.g. 5s per byte) with protocol greeting banners (e.g. decoy SMTP 220) to exhaust scanner thread pools.
    - *Bounded RAII Concurrency*: Integrates seamlessly with `TarpitGovernor` per-IP strike scaling and bounded concurrency ceilings.
  - *Empirical Verification*: Verified by `test_ssh_tarpit_listener_stalls_client` in `tests/tarpit_and_active_deception_tdd.rs`.
* **`[Architecture / Anti-Monolith]` Modular Deconstruction of `tarpit` (`AGY-RULE-SOVEREIGN-FLAGSHIP-01`)**:
  - Modularized `src/tarpit.rs` into `src/tarpit/` (`governor.rs`, `ssh_tarpit.rs`, `tcp_tarpit.rs`, `mod.rs`), with every file strictly bounded $\le 205$ lines.

---

## [0.5.0] - 2026-11-06 (Multi-Round Canonicalizer, Pure-Rust SQLi Tokenizer, SSRF/DNS-Rebinding Shield & Adaptive Tarpit Velocity Scaling)

### 🌟 Added & Fortified
* **`[Protocol / De-Obfuscation]` Iterative Multi-Round Canonicalization Engine (`src/canonicalize.rs`)**:
  - *Root Cause Dissection*: Single-pass percent decoders (`%XX`) are trivially bypassed by double/triple percent-encoding (`%25252e%25252e%25252f` $\to$ `../`), non-standard IIS Unicode homoglyphs (`%u002e`, `%u2215`), and HTML numeric character entities (`&#x2e;`, `&#46;`) embedded in query strings.
  - *Architectural & Mathematical Resolution*: Engineered `Canonicalizer` (`src/canonicalize.rs`) with a zero-allocation `Cow::Borrowed` fast path for clean inputs and bounded iterative peeling (up to `MAX_DECODE_ROUNDS = 5`) that unwraps nested `%XX`, IIS `%uXXXX`, HTML hex/decimal entities, backslash-to-slash conversions, and redundant `//` compaction while preserving `://` scheme delimiters.
  - *Empirical Verification*: Verified by `tests/adversarial_canonicalize_sqli_ssrf_tarpit_tests.rs` (`test_adversarial_multi_round_nested_encoding_traversal_blocked`).
* **`[State / Lexical WAF]` Pure Safe-Rust Zero-Copy SQLi & Comment De-Obfuscation Tokenizer (`src/sqli_tokenizer.rs`)**:
  - *Root Cause Dissection*: Competitor WAFs rely on unsafe legacy C `libinjection` FFI or static substring tables that fail against inline SQL comment splitting (`UN/**/ION/**/SEL/**/ECT`), MySQL versioned comments (`/*!50000UNION*/`), and novel parenthesized/hex boolean tautologies (`admin') OR ('x')=('x`, `1 OR 0x7a=0x7a--`).
  - *Architectural & Mathematical Resolution*: Engineered `SqliTokenizer` (`src/sqli_tokenizer.rs`) in 100% safe Rust with zero heap allocations on the token stream (`[SqlTokenKind; 64]`), dual-mode inline comment stripping (`collapsed` + `spaced`), and structural token folding across boolean tautologies, `UNION SELECT` extractions, stacked queries, and blind time-delay functions (`SLEEP`, `PG_SLEEP`, `BENCHMARK`, `WAITFOR DELAY`).
  - *Empirical Verification*: Verified by `test_adversarial_pure_rust_sqli_tokenizer_vs_comment_and_tautology_bypasses`.
* **`[Wire / Perimeter]` Sub-Microsecond SSRF, IMDSv1/v2, Numeric IP De-Obfuscation & DNS Rebinding Shield (`src/ssrf_shield.rs`)**:
  - *Root Cause Dissection*: Naive SSRF filters only match dotted-quad `169.254.169.254` or `127.0.0.1` strings, allowing attackers to reach cloud metadata and loopback services via 32-bit decimal integers (`http://2852039166/`), hexadecimal (`http://0x7f000001/`), octal (`http://0177.0.0.1/`), IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`), AWS IPv6 IMDS (`[fd00:ec2::254]`), or mid-session DNS rebinding.
  - *Architectural & Mathematical Resolution*: Engineered `SsrfShield` (`src/ssrf_shield.rs`) enforcing sub-5ns bitwise IPv4/IPv6 classification across Cloud IMDS (AWS, GCP, Azure, Alibaba, Oracle), RFC 1918, RFC 6598 CGNAT, RFC 3927 Link-Local, non-standard numeric IP de-obfuscation, and stateful DNS resolution pinning (`verify_and_pin_resolution`).
  - *Empirical Verification*: Verified by `test_adversarial_ssrf_imds_numeric_ip_obfuscation_and_dns_rebinding`.
* **`[Active Defense / Tarpit]` Adaptive Tarpit Velocity Scaling (`src/tarpit.rs`)**:
  - *Root Cause Dissection*: Static tarpit trickle rates treat first-time anomalous probes identically to persistent multi-strike botnet crawlers.
  - *Architectural & Mathematical Resolution*: Upgraded `TarpitGovernor` with per-IP repeat-strike tracking (`compute_adaptive_profile`), scaling socket-hostage slowloris trickle intervals from `3,000ms` (2 bytes/tick, 45s max) on Strike 1 $\to$ `7,500ms` (1 byte/tick, 90s max) on Strike 2 $\to$ `15,000ms` (1 byte per 15s, 180s max) on Strike 3+.
  - *Empirical Verification*: Verified by `test_adversarial_adaptive_tarpit_velocity_scaling`.

---

## [0.4.0] - 2026-11-06 (eBPF / XDP Sub-Kernel Wire Shield & Shared BPF Map Integration)

### 🌟 Added & Fortified
* **`[Kernel / Wire]` eBPF / XDP Sub-Kernel Wire Shield & Shared LPM Map Engine (`src/xdp_shield.rs`) (`SOVEREIGN-TRINITY-ULTIMATE-01`)**:
  - *Root Cause Dissection*: Operating perimeter filtering entirely at Layer 7 reverse proxy or application socket boundaries still incurs TCP three-way handshake processing, TLS ClientHello buffer allocation, and kernel `sk_buff` memory overhead during volumetric scanner floods.
  - *Architectural & Mathematical Resolution*: Engineered `XdpWireShield` exposing binary-exact Linux kernel `BPF_MAP_TYPE_LPM_TRIE` key/value layouts (`BpfLpmKeyV4`, `BpfLpmKeyV6`, `BpfXdpBanValue`) and zero-allocation Ethernet II + 802.1Q VLAN + IPv4/IPv6 frame evaluator (`evaluate_eth_frame`). Unrolls up to 2 IEEE 802.1Q/802.1ad VLAN tags to eliminate VLAN hopping bypasses, executing sub-50ns Longest-Prefix Match (LPM) lookups (`/32 -> /0` and `/128 -> /0`) returning `XdpAction::Drop` (`1`), `XdpAction::Pass` (`2`), or `XdpAction::Aborted` (`0`) on malformed frames.
  - *Shared Map Synchronization*: Directly integrates `AutonomousQuarantine` and `ThreatHarvesterEngine` into `XdpWireShield`, synchronizing multi-subnet zero-day campaign attackers into kernel-level drop maps, backed by SHA-256 integrity-sealed binary snapshot persistence (`export_bpf_snapshot_bytes` / `import_bpf_snapshot_bytes`) and verifier-compliant 64-bit eBPF XDP instruction bytecode synthesis (`generate_ebpf_xdp_bytecode`).
  - *Empirical Verification*: Verified by `tests/adversarial_xdp_shield_tests.rs` asserting zero-panic frame decoding, VLAN unrolling, automated quarantine map insertion, and snapshot tamper detection.

---

## [0.3.0] - 2026-11-04 (Layer 16 Synthetic Mirage Active Deception & Outside-In Surface Exposure Auditor)

### 🌟 Added & Fortified
* **`[Protocol / Active Deception]` Synthetic Mirage Poisoning Engine (`src/mirage.rs` / Layer 16)**:
  - *Root Cause Dissection*: Returning a dry `403 Forbidden` or uniform `404 Not Found` on decoy honeyroutes (`/.env`, `/.git/config`, `/wp-login.php`, `/actuator/env`, `/dump.sql`, `/id_rsa`, `/terraform.tfstate`) allows automated attack-surface scanners (`fscan`, `cscan`, `nuclei`, `sqlmap`) to rapidly discard the probe in milliseconds and move to the next vector with zero false-positive friction in their C2 loot databases.
  - *Architectural & Mathematical Resolution*: Engineered `MirageEngine` (`src/mirage.rs`) to synthesize realistic `200 OK` poison artifacts across all 7 `DecoyCategory` classes with authentic MIME types (`text/plain`, `application/json`, `text/html`, `application/sql`, `application/x-pem-file`) and decoy `Server` banners (`nginx/1.24.0`, `Apache/2.4.58`, `AmazonS3`). Every fake credential (`AKIA...`, `sk_live_...`, `ghp_...`, `tok_live_...`) is deterministically derived via `HMAC-SHA256(secret_key, client_ip | label)` so any out-of-band credential replay mathematically unmasks the original scanner IP. Includes quadratic tarpit drip-delay calculation (`compute_drip_delay_ms`) bounded by `max_drip_delay_ms`.
  - *Empirical Verification*: Verified by `tests/adversarial_mirage_and_surface_tdd.rs` (`test_mirage_synthesizes_all_seven_decoy_categories_with_valid_canaries`, `test_mirage_canary_attribution_is_deterministic_per_ip_and_unique_across_ips`, `test_mirage_neutralizes_ansi_escape_and_control_injection_in_inputs`).
* **`[Crucible / Diagnostics]` Outside-In Attack Surface Exposure Auditor (`src/surface_audit.rs` & `phylax audit-surface`)**:
  - *Root Cause Dissection*: Operators deploying multi-node perimeters lacked a built-in, zero-dependency outside-in exposure verifier to confirm that all 12 canonical scanner targets (`/.env`, `/.git/config`, `/.svn/wc.db`, `/terraform.tfstate`, `/.aws/credentials`, `/wp-login.php`, `/actuator/env`, `/phpinfo.php`, `/dump.sql`, `/id_rsa`, `/_sovereign/canary_trap`, `/.DS_Store`) and hardening headers (`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`) are properly contained.
  - *Architectural & Mathematical Resolution*: Engineered `SurfaceAuditEngine` (`src/surface_audit.rs`) and the `phylax audit-surface --url <URL> [--json]` CLI subcommand (`src/bin/phylax/audit.rs`) to classify each vector into `ProtectedByMirage`, `ProtectedByBlock`, `CleanGhost404`, or `ExposedRisk` and compute an overall perimeter posture grade (`A+ Sovereign Mirage Fortress` down to `F CRITICAL SURFACE EXPOSURE`).
  - *Empirical Verification*: Verified by `test_surface_audit_engine_grades_mirage_fortress_vs_exposed_risk` in `tests/adversarial_mirage_and_surface_tdd.rs`.

---

## [0.2.8] - 2026-10-29 (Path Traversal Signature Precision & Zero False-Positive URL Handling)

### 🌟 Added & Fortified
* **Path Traversal Signature Precision (`src/payload_guard.rs`)**:
  - Replaced isolated single-character percent-encoded slashes (`%2f`, `%5c`) with true directory climbing vector sequences (`..%2f`, `%2f..`, `..%5c`, `%5c..`, `%2e%2e%2f`, `%2e%2e%5c`).
  - Eliminates a 100% false-positive defect where legitimate RFC-compliant URL-encoded query strings (e.g. OAuth callback redirects, pairing QR codes, deep links) were mistakenly categorized as path traversal exploits.
  - Maintains strict sub-5ns deflection against actual traversal attacks (`../`, `..\`, `%2e%2e%2f`, sensitive file probes `/etc/passwd`, `/etc/shadow`, `/proc/self`, etc.).
* **Benign Traffic & Real-World RFC Fuzzing Assertions (`src/payload_guard.rs`)**:
  - Integrated high-entropy benign workload test vectors verifying seamless pass-through for complex query strings, URL parameters, deep links, and base64 payloads without tripping perimeter alarms.

---

## [0.2.7] - 2026-10-27 (Private Subnet Isolation & Headerless Bot Deflection)

### 🌟 Added & Fortified
* **RFC 1918, Loopback & CGNAT Subnet Isolation (`src/autonomous_quarantine.rs`)**:
  - Hardened `AutonomousQuarantine::derive_quarantine_cidr` to strictly enforce `/32` (IPv4) and `/128` (IPv6) single-host boundaries for private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`), and Carrier-Grade NAT (`100.64.0.0/10`).
  - Completely eliminates collateral damage and accidental quarantine of adjacent legitimate nodes or shared carrier mobile pools. Routable public IPv4 ranges remain strictly quarantined at `/24`.
* **Headerless & Missing User-Agent Interception (`src/bot_guard/mod.rs`)**:
  - Closed perimeter scanner evasion vector where raw socket scripts or custom scrapers omitted the `User-Agent` header.
  - Missing or empty User-Agents on non-infrastructure endpoints are now classified as `BotCategory::AutomationTool` (`Missing-User-Agent`) and blocked with `403 Forbidden` in $< 20\mu\text{s}$.
  - Standard operational infrastructure paths (`/healthz`, `/robots.txt`, `/security.txt`, `/favicon.ico`, `/.well-known/*`) remain permitted for automated cluster health probes.
* **Empirical Multi-OS Crucible Verification**:
  - Verified against live offensive reconnaissance suites via local virtual testing bridge with zero false positives.

---

## [0.2.6] - 2026-10-26 (Adversarial PayloadGuard: 7-Vector Zero-Allocation Defense Against OWASP & Kali Tools)

### 🌟 Added & Fortified
* **Adversarial PayloadGuard (`src/payload_guard.rs` / Layer 15)**:
  - Zero-allocation, zero-panic percent-decoding inspection engine inspecting request paths, headers, and query strings in `< 15ns`.
  - Comprehensive deflection across 7 critical vector classes:
    1. SQL Injection (`union select`, `' or 1=1`, `exec xp_cmdshell`, `sleep(`, `benchmark(`) favored by `sqlmap`.
    2. Path Traversal & LFI (`../`, `..\`, `%2e%2e%2f`, `/etc/passwd`, `/etc/shadow`, `boot.ini`).
    3. Command Injection & RCE shell meta-characters (`;`, `|`, `&&`, `` ` ``, `$(...)`, `wget `, `curl `, `/bin/sh`).
    4. Cross-Site Scripting (`<script>`, `javascript:`, `onerror=`, `onload=`, `eval(`).
    5. SSRF / Cloud Metadata reconnaissance probes (`169.254.169.254`, `metadata.google.internal`, `latest/meta-data`, `gopher://`, `dict://`).
    6. Server-Side Template Injection (`{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`, `__globals__`, `__builtins__`) used by `nuclei` and `tplmap`.
    7. NoSQL & Object Operator Injection (`{"$gt": ""}`, `{"$ne": null}`, `[$ne]=`, `[$gt]=`).
* **Hard Boundary Enforcement**:
  - Null-byte injection neutralization (`\0`, `%00`).
  - Hard URI length ceilings preventing allocation bombs and regex Denial of Service.

---

## [0.2.5] - 2026-10-21 (Radical OJP Modularity, ANSI/Formula Sanitization & Zero-Panic Hardening)

### 🌟 Added & Fortified
* **Radical One-Job-Principle (OJP) Modular Decomposition**:
  - Decomposed monolithic engines (`pipeline`, `bot_guard`, `threat_harvester`, `decoy_uri`, `abuse_reporting`, and the `phylax` CLI binary) into focused, single-responsibility modules ($\le 300$ lines per file) with zero breaking changes to the public library API.
* **Universal ANSI & Formula Injection Sanitization (`src/sanitize.rs`)**:
  - Added sub-microsecond ANSI CSI/OSC escape sequence scrubbing and spreadsheet formula injection neutralization across all forensic abuse dossiers, CSV/Markdown exports, and telemetry streams.
* **RFC 5737 Test Fixture Sanitization (`SOVEREIGN-SANITIZE-01`)**:
  - Standardized all test fixtures onto RFC 5737 documentation CIDR blocks (`192.0.2.0/24`).

## [0.2.4] - 2026-10-02 (Commercial Cloud, Datacenter & Mass-Scanner Threat Weighting)

### 🌟 Added & Fortified
* **Datacenter & Autonomous Scanner Threat Weighting (`src/subnet_guard.rs` & `src/threat_intel.rs`)**:
  - Ingested authoritative CIDRs for mass vulnerability scanners and cloud hosting infrastructure (`DATACENTER_AND_SCANNER_CIDR_SEEDS`): Censys, Zgrab, Tencent Cloud crawlers, Choopa/Vultr scavengers, Shadowserver, and Rapid7.
  - Introduced `IpRiskCategory`: granular classification of incoming traffic into `Residential`, `Datacenter { matched_cidr }`, or `TorExit { matched_cidr }`.
  - Zero-Tolerance Perimeter Policy: Ingress originating from commercial cloud datacenters and mass-scanners is flagged with high-risk priority, triggering instant quarantine with zero retry leeway upon tripping any honeypot or anomalous path probe.
* **Unit & Subnet TDD Expansion**:
  - Added unit test `test_subnet_guard_evaluates_datacenter_and_residential_risk` verifying accurate classification across residential, Censys, Tencent Cloud, and Tor exit IP ranges.

## [0.2.3] - 2026-10-01 (Dynamic Self-Healing BotGuard, Penetration Testing Arsenal & Canary Traps)

### 🌟 Added & Fortified
* **Autonomous Dynamic Bot Registry (`DynamicBotRegistry`)**:
  - In-memory, thread-safe, bounded auto-learning registry (`DynamicBotRegistry`) for real-time bot harvesting.
  - When an uncatalogued crawler or scanner trips an invisible honeylink or canary trap, its signature token is autonomously extracted, sanitized, and stored.
  - Subsequent incoming requests bearing that signature from **any** IP are preemptively dropped at Layer 14 with `403 Forbidden` without human intervention or server restart.
  - Memory guardrail: Bounded capacity with deterministic LRU eviction.
  - Poisoning immunity: Strictly protects common human browsers (`Mozilla`, `Chrome`, `Safari`, `WebKit`), developer CLI tools (`curl`, `wget`), and verified search indexers (`Googlebot`, `Bingbot`).
* **Kali Linux & Offensive Security Penetration Arsenal Coverage**:
  - Expanded `AUTOMATION_TOOL_SIGNATURES` with comprehensive offensive security, exploit, and forensics signatures:
    - **Fuzzers & Content Discovery**: `ffuf`, `feroxbuster`, `dirsearch`, `DirBuster`, `Gobuster`, `wfuzz`, `Nuclei`, `Arjun`, `ParamSpider`
    - **Vulnerability Scanners**: `Acunetix`, `Nessus`, `OpenVAS`, `BurpSuite`, `BurpCollaborator`, `OWASP ZAP`, `Arachni`, `WhatWeb`, `WPRecon`, `WPScan`, `Netsparker`, `QualysGuard`, `Qualys`
    - **Exploit & Injection Engines**: `sqlmap`, `SQLNinja`, `Commix`, `Havij`, `Metasploit`
    - **Password Sprayers & Bruteforcers**: `THC-Hydra`, `Medusa`, `Patator`, `Crowbar`
    - **Network Scanners & Asset Recon**: `RustScan`, `OWASP Amass`, `Sublist3r`, `assetfinder`, `Katana`, `zgrab`, `masscan`, `nmap`, `nikto`
    - **Forensics Suites**: `EnCase`, `Autopsy`, `SleuthKit`, `X-Ways`, `Magnet AXIOM`
* **Adversarial Self-Attack TDD Invariants**:
  - Added `test_adversarial_kali_and_offensive_penetration_arsenal` verifying zero bypasses across the offensive security arsenal.
  - Added `test_adversarial_dynamic_self_healing_honeylink_harvesting` verifying dynamic self-healing lifecycle and browser spoofing immunity.

## [0.2.2] - 2026-10-01 (Sovereign BotGuard, AI Harvester Interception & RFC 9309 Defense)

### 🌟 Added & Enhanced
* **Sovereign Bot Guard & User-Agent Classification Engine (`src/bot_guard.rs` - Layer 14)**:
  - Sub-microsecond, zero-allocation User-Agent classification engine (`BotGuard`) executing in `<10ns`.
  - Comprehensive canonical signature registry covering both legacy and newly rebranded search/web bots:
    - **Anthropic**: `ClaudeBot`, `anthropic-ai`, `Claude-SearchBot`, `Claude-Web`
    - **OpenAI**: `GPTBot`, `ChatGPT-User`, `OAI-SearchBot`
    - **Google AI**: `Google-Extended` (isolated from legitimate search indexing)
    - **Meta / Apple**: `Meta-ExternalAgent`, `Meta-ExternalFetcher`, `FacebookBot`, `facebookexternalhit`, `Applebot-Extended`
    - **ByteDance / TikTok**: `Bytespider`, `TikTokBot`, `BytespiderBot`
    - **Profilers & Scanners**: `BuiltWith`, `CensysInspect`, `Censys`, `Shodan`, `SemrushBot`, `AhrefsBot`, `DotBot`, `MJ12bot`
    - **Automation & Exploit Tools**: `Scrapy`, `Go-http-client`, `python-requests`, `aiohttp`, `httpx`, `sqlmap`, `nmap`, `nikto`, `masscan`
  - Invariant rules:
    - `/robots.txt` bypass is permanently guaranteed so compliant crawlers discover their exclusions.
    - Developer CLI routes (`/install/*`, `/bin/*`, `/checksums/*`, `/healthz`) permit `curl` & `wget`.
    - Legitimate search engines (`Googlebot`, `Bingbot`, `DuckDuckBot`, `Slurp`, `Baiduspider`, `YandexBot`) are permitted on public storefronts.
* **Adversarial Self-Attack TDD Suite (`tests/adversarial_bot_guard_tests.rs`)**:
  - 7/7 comprehensive red-team test batteries passing in `<0.01s`:
    - Full registry coverage asserting every old and new signature variant.
    - Mixed-case mutations and whitespace padding evasion fuzzing (`cLaUdE-sEaRcHbOt`, `bUiLtWiTh`).
    - Terminal ANSI escape code & CSI/OSC poisoning neutralization.
    - Formula injection (`=cmd|...`) and code execution payload resistance.
    - Null-byte boundary corruptions (`\0`).
    - Header allocation bomb guardrail ($>4\text{KB}$ immediately flagged as buffer exhaustion attacks).
    - Zero false-positive invariant asserting 100% pass-through for legitimate search engines and human browsers.

---

## [0.2.1] - 2026-10-01 (Vendor-Agnostic Threat Intelligence, Dynamic Versioning & Sovereign Packaging)

### 🌟 Added & Enhanced
* **Vendor-Agnostic Threat Intelligence & Incident Sinks (Non-Patching BYOK Architecture)**:
  - Added native Syslog / CEF (Common Event Format) sink (`--syslog-cef`, `syslog_cef = true`) for 100% air-gapped, local SIEM audit logging with zero third-party external HTTP calls.
  - Enhanced generic webhook sink (`--webhook-url`, `--webhook-auth`) with structured JSON dossiers for direct alerting to Datadog, Splunk, Wazuh, Slack, or Discord.
  - Retained AbuseIPDB community sink (`--abuseipdb-key`) with built-in token-bucket rate limiting and 24-hour sliding deduplication cooldown.
  - Unified multi-sink parallel broadcast (`MultiSink`) when multiple destinations are specified.
* **Dynamic Clap CLI Versioning**:
  - Replaced static string literals with dynamic `#[command(version)]` binding directly to `Cargo.toml` (`0.2.1`).
* **Sovereign Release & Cryptographic Packaging Pipeline (`scripts/release.sh`)**:
  - Implemented automated release packaging adhering to `SOVEREIGN-SIGN-01`.
  - Generates SHA-256 digests (`.sha256`, `SHA256SUMS`) and detached OpenPGP Ed25519 signatures (`.asc`, `SHA256SUMS.asc`) using the sovereign release key (`4E428019A109578B`).
* **Clean-Room Distro-Agnostic Installer (`scripts/install.sh` & `scripts/install.ps1`)**:
  - Dynamic release tag discovery resolving `v*` tag names on GitHub Releases with zero-API-rate-limit redirect inspection.
  - Automatic download and installation of analytics suite (`phylax-analyze-traffic`, `phylax-threat-recon`) even during curl-piped one-liner executions without git cloning.
* **Agnostic Threat Reconnaissance Toolkit (`phylax-threat-recon`)**:
  - Added `--webhook <URL>` support for automated incident reporting to custom endpoints.
  - Auto-discovers credentials from `.env`, `.bashrc`, and `phylax.toml`.
  - Scrubbed machine-specific paths; supports standard `/var/log` paths and sovereign project roots.
* **Adversarial Test Assertions (`POC TDD+++++`)**:
  - 114/114 core unit, integration, and active defense tests passing in `< 0.15s`.
  - Verified across isolated POSIX Linux clean-room environments.
* **Cross-Platform Windows IOCP Engine & PowerShell 5.1/Core Hardening**:
  - Validated native compilation for `x86_64-pc-windows-gnu` PE32+ 64-bit binaries.
  - Executed automated 7-test verification suite on isolated Windows Server clean-room testbeds:
    - Sub-microsecond microbenchmark on Windows: Honeypot validation `8.74 ns`, total perimeter evaluation `1005.09 ns` (> 994,000 req/sec/core).
    - In-memory Radix IP CIDR subnet blocking validated (`193.189.100.1` blocked by `193.189.100.0/24`).
  - Hardened `phylax-analyze-traffic.ps1` and `phylax-threat-recon.ps1` for PowerShell 5.1 ANSI (Windows-1252) parser compatibility by enforcing 7-bit ASCII status tokens, explicit positional parameter bindings (`Position = 0`), and `-f` format strings, eliminating emoji byte sequence parsing exceptions on legacy Windows PowerShell engines while preserving 100% parity on PowerShell Core 7+.

---

## [0.2.0] - 2026-09-28 (Sovereign Observability & Red-Team Suite)

### 🌟 Added
* **Cross-Platform Analytics & Threat Recon Suite (`tools/analytics/`)**:
  - Implemented 100% feature-parity red-team and traffic intelligence tools across POSIX `/bin/sh` and PowerShell Core (`.ps1`).
  - Added `phylax-analyze-traffic` with Native Sovereign Context Auto-Discovery ("Royalty Mode") for auto-detecting SQLite WAL, journalctl, and application log stores across web services, reverse proxies, and standalone systems.
  - Added `phylax-threat-recon` for autonomous IP threat correlation, multi-subnet anomaly detection, and AbuseIPDB reputation auditing.
* **Automated Red-Team Fuzzing Battery (`tools/redteam_script_fuzzer/`)**:
  - Enforced Adversarial Self-Attack invariant validating telemetry scripts against ANSI escape sequence injection, ReDoS patterns, shell injection payloads, and symlink traversals.
* **Cryptographic Provenance Release Signing (`SOVEREIGN-SIGN-01`)**:
  - Published Ed25519 sovereign public release key (`SOVEREIGN_RELEASE_KEY.asc`, Key ID: `4E428019A109578B`).
  - Automated detached GPG signature generation (`.asc`) and SHA-256 manifests across distributed releases.
* **Closed-Loop Zero-Day Threat Harvester (Layer 13)**:
  - Added mathematical clustering over anomalous `404` probe paths across distinct IPv4 subnets.
  - Autonomous elevation from passive tracking into in-memory active decoy trie.

---

## [0.1.0] - 2026-09-16 (13-Layer Sovereign Edge Defense Engine)

### 🌟 Added
* **13-Layer In-Memory Defense Engine**:
  - **Layer 1 (CIDR Blocklist)**: Radix IP trie evaluating millions of hostile IPv4/IPv6 ranges in `< 25ns`.
  - **Layer 2 (Allowlist / Fast Path)**: Microsecond whitelist bypass for known trusted internal IPs and loopback.
  - **Layer 3 (HTTP Method Gate)**: Rejection of non-standard and dangerous HTTP verbs.
  - **Layer 4 (Protocol Strictness)**: Enforces RFC HTTP compliance and header sanitization.
  - **Layer 5 (Host Header Alignment)**: Rejection of forged Host headers and direct IP scanning.
  - **Layer 6 (Header Hygiene)**: Stripping suspicious hop-by-hop headers and proxy injection attempts.
  - **Layer 7 (User-Agent Bot Classifier)**: Sub-microsecond regex and token classifier intercepting headless scrapers, vulnerability scanners, and AI crawling bots.
  - **Layer 8 (Honeypot Decoy Fields)**: Invisible HTML traps (`website_url`, `company_fax`) that trigger immediate bot deflection upon population.
  - **Layer 9 (Decoy Path Prefix Trie)**: Nanosecond interception of scanning paths (`/.env`, `/wp-admin`, `/.git/config`) returning stealth `404 Not Found`.
  - **Layer 10 (Dynamic Latency Token Guard)**: Cryptographically enforces human cognitive interaction delays ($\ge 1.5$s) using HMAC-SHA256 tokens.
  - **Layer 11 (Quadratic Adaptive PoW)**: Progressive client-side CPU Proof-of-Work challenge scaling quadratically for repeat offenders.
  - **Layer 12 (Reverse Slowloris Tarpit)**: Asynchronous slow-trickle socket hostage mode exhausting bot connection pools with zero server CPU overhead.
  - **Layer 13 (Threat Harvester & Collaborative Abuse Reporting)**:
    - Asynchronous event dispatcher submitting forensic incident dossiers to **AbuseIPDB** v2 API under strict token-bucket rate limits.
* **Coturn WebRTC Relay Guard (`TurnGuard`)**:
  - Cryptographic session-bound ephemeral credentials preventing unauthorized WebRTC TURN relay bandwidth theft.
* **Axum & Hyper Middleware Integrations**:
  - Zero-allocation Axum middleware layers for seamless drop-in protection in Rust web services.
