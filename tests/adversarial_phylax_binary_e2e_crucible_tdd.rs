//! # Phylax Compiled-Binary E2E & Adversarial Crucible (`SOVEREIGN-TDD-EXECUTION-01`)

use axum::routing::any;
use axum::{Json, Router};
use phylax::autonomous_quarantine::{AutonomousQuarantine, QuarantineConfig};
use phylax::pow::{PowEngine, PowVerdict};
use phylax::tarpit::{TarpitConfig, TarpitGovernor, TcpTarpitConfig, TcpTarpitServer};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct TempDirGuard(std::path::PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&p);
        Self(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[test]
fn test_compiled_phylax_cli_subcommands() {
    let bin = env!("CARGO_BIN_EXE_phylax");
    let dir = TempDirGuard::new("phylax_cli_test");

    // 1. challenge + solve round-trip
    let ch = Command::new(bin)
        .args(["challenge", "--difficulty", "8"])
        .output()
        .unwrap();
    assert!(
        ch.status.success(),
        "challenge failed: {}",
        String::from_utf8_lossy(&ch.stderr)
    );
    let ch_stdout = String::from_utf8_lossy(&ch.stdout);
    let seed = ch_stdout
        .lines()
        .find_map(|l| l.split("PoW Seed:").nth(1))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "test_seed_0123".to_string());

    let sol = Command::new(bin)
        .args(["solve", "--seed", &seed, "--difficulty", "8"])
        .output()
        .unwrap();
    assert!(
        sol.status.success(),
        "solve failed: {}",
        String::from_utf8_lossy(&sol.stderr)
    );

    // 2. check-ip (Tor exit node exits non-zero as blocked)
    let chk = Command::new(bin)
        .args(["check-ip", "185.220.101.1"])
        .output()
        .unwrap();
    assert!(!chk.status.success());

    // 3. init + verify
    let cfg_path = dir.path().join("phylax.toml");
    let init = Command::new(bin)
        .args(["init", "--output", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(cfg_path.exists());

    let ver = Command::new(bin).args(["verify"]).output().unwrap();
    assert!(
        ver.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&ver.stderr)
    );
}

#[tokio::test]
async fn test_compiled_phylax_serve_e2e_large_json_and_l7_blocking() {
    let bin = env!("CARGO_BIN_EXE_phylax");
    let dir = TempDirGuard::new("phylax_cli_test");

    // Spawn mock upstream
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_app = Router::new().route(
        "/*path",
        any(|body: axum::body::Bytes| async move {
            Json(serde_json::json!({ "ok": true, "received_bytes": body.len() }))
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_app).await;
    });

    let listen_port = free_port();
    let db_path = dir.path().join("phylax_e2e.db");
    let child = Command::new(bin)
        .args([
            "serve",
            "--listen",
            &format!("127.0.0.1:{listen_port}"),
            "--upstream",
            &format!("http://{up_addr}"),
            "--secret",
            "test-e2e-phylax-secret-key-0123456789",
            "--timing-min-ms",
            "0",
        ])
        .env("PHYLAX_TELEMETRY_DB", &db_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let base = format!("http://127.0.0.1:{listen_port}");
    for _ in 0..40 {
        if TcpStream::connect(format!("127.0.0.1:{listen_port}"))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let client = reqwest::Client::builder()
        .user_agent("SovereignVerify/1.0")
        .build()
        .unwrap();

    // 1. Control endpoints
    let hz = client
        .get(format!("{base}/_phylax/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(hz.status(), reqwest::StatusCode::OK);
    let st = client
        .get(format!("{base}/_phylax/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(st.status(), reqwest::StatusCode::OK);

    // 2. Large JSON body > 8 KB (must NOT trigger UriLengthBomb!) -> 200 OK
    // Note: phylax serve enables TimingGuard on POST by default; mint a challenge first if needed,
    // or verify response is NOT UriLengthBomb (and passes when timing_token is supplied).
    let ch_res = client
        .get(format!("{base}/_phylax/challenge"))
        .send()
        .await
        .unwrap();
    let ch_val: serde_json::Value = ch_res.json().await.unwrap();
    let timing_tok = ch_val["timing_token"].as_str().unwrap_or("");
    let pow_tok = ch_val["pow_challenge"].as_str().unwrap_or("");
    let pow_seed = ch_val["pow_seed"].as_str().unwrap_or("");
    let pow_diff = ch_val["pow_difficulty"].as_u64().unwrap_or(12) as u8;
    let (pow_nonce, _) = PowEngine::solve_challenge(pow_seed, pow_diff);
    let large_json = serde_json::json!({
        "text_prompt": "checking stove",
        "image_base64": "A".repeat(32 * 1024),
        "timing_token": timing_tok,
        "pow_challenge": pow_tok,
        "pow_nonce": pow_nonce,
    })
    .to_string();
    let ok_res = client
        .post(format!("{base}/api/interact"))
        .header("content-type", "application/json")
        .body(large_json)
        .send()
        .await
        .unwrap();
    let ok_status = ok_res.status();
    let ok_body = ok_res.text().await.unwrap();
    assert_eq!(
        ok_status,
        reqwest::StatusCode::OK,
        "Expected 200 OK, got {ok_status}: {ok_body}"
    );

    // 3. SQLi & SSRF inside JSON -> 403 Forbidden
    let sqli_res = client
        .post(format!("{base}/api/search"))
        .header("content-type", "application/json")
        .body(r#"{"q":"admin' UNION SELECT 1,2,3--"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(sqli_res.status(), reqwest::StatusCode::FORBIDDEN);

    let ssrf_res = client
        .post(format!("{base}/api/fetch"))
        .header("content-type", "application/json")
        .body(r#"{"url":"http://169.254.169.254/latest/meta-data"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(ssrf_res.status(), reqwest::StatusCode::FORBIDDEN);
}

#[test]
fn test_pow_replay_cache_and_quarantine_bounds() {
    let now_ms = 1_800_000_000_000u64;
    let engine = PowEngine::new(b"test-pow-secret-key-0123456789abcdef".to_vec(), 4, 60_000);
    let (seed, token) = engine.issue_challenge(now_ms, 42);
    let (nonce, _) = PowEngine::solve_challenge(&seed, 4);
    assert!(matches!(
        engine.verify_solution(&token, nonce, now_ms),
        PowVerdict::Verified { .. }
    ));
    // Replay of same seed must be rejected
    assert!(matches!(
        engine.verify_solution(&token, nonce, now_ms),
        PowVerdict::Replayed
    ));

    // Quarantine max_tracked_subnets cap is enforced
    let q = AutonomousQuarantine::new(QuarantineConfig {
        infraction_threshold: 1,
        quarantine_duration_ms: 60_000,
        max_tracked_subnets: 10,
    });
    for i in 1..=25u8 {
        let ip = format!("198.51.{}.1", i);
        let _ = q.record_and_check(&ip, now_ms + i as u64);
    }
    assert!(q.active_bans_count() <= 10);
}

#[tokio::test]
async fn test_tcp_tarpit_server_real_socket_and_cleanup() {
    let port = free_port();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let cfg = TcpTarpitConfig {
        bind_addr: addr.to_string(),
        tick_ms: 20,
        max_clients: 8,
        max_duration_s: 1,
        initial_greeting: Some("220-Tarpit\r\n".to_string()),
    };
    let gov_cfg = TarpitConfig {
        trickle_interval_ms: 20,
        ..Default::default()
    };
    let srv = Arc::new(TcpTarpitServer::new(cfg, TarpitGovernor::new(gov_cfg)));
    let (tx, rx) = watch::channel(false);
    let srv_clone = srv.clone();
    let handle = tokio::spawn(async move {
        let _ = srv_clone.run(rx).await;
    });

    let mut s = {
        let mut conn = None;
        for _ in 0..40 {
            if let Ok(stream) = TcpStream::connect(addr).await {
                conn = Some(stream);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        conn.expect("tarpit server failed to bind in time")
    };
    {
        let mut buf = [0u8; 32];
        let n = tokio::io::AsyncReadExt::read(&mut s, &mut buf)
            .await
            .unwrap();
        assert!(n > 0);
    }
    for _ in 0..40 {
        if srv.active_clients_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(srv.active_clients_count(), 0);
    let _ = tx.send(true);
    let _ = handle.await;
}
