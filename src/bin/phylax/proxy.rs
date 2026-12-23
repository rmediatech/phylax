//! # Phylax Reverse Proxy Request Handlers
//! One-Job: Handle incoming HTTP requests, evaluate Phylax defense layers, and forward clean traffic upstream.

use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::header::HeaderMap;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use phylax::mirage::MirageEngine;
use phylax::pipeline::{DenialReason, PhylaxPipeline, PhylaxRequest, ShieldVerdict};
use sovereign_telemetry::{
    classify_asset, classify_os, RetentionTier, Severity, TelemetryEngine, TelemetryEvent,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub struct ProxyState {
    pub pipeline: Arc<PhylaxPipeline>,
    pub mirage: Arc<MirageEngine>,
    pub http_client: reqwest::Client,
    pub upstream: String,
    pub start_time: Instant,
    pub telemetry: Option<Arc<TelemetryEngine>>,
}

pub async fn handle_challenge(State(state): State<ProxyState>) -> impl IntoResponse {
    let now_ms = current_timestamp_ms();
    let seed_nonce = rand_nonce();
    let ctx = state.pipeline.issue_client_context(now_ms, seed_nonce);
    (StatusCode::OK, axum::Json(ctx))
}

pub async fn handle_healthz(State(state): State<ProxyState>) -> impl IntoResponse {
    let uptime_s = state.start_time.elapsed().as_secs();
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "status": "HEALTHY",
            "uptime_seconds": uptime_s,
            "engine": "Phylax Sovereign Edge Defense",
            "version": env!("CARGO_PKG_VERSION")
        })),
    )
}

pub async fn handle_status(State(state): State<ProxyState>) -> impl IntoResponse {
    let now_ms = current_timestamp_ms();
    let report = state.pipeline.run_maintenance(now_ms);
    let telemetry_count = state.telemetry.as_ref().map(|t| t.ring.len()).unwrap_or(0);
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "maintenance_report": report,
            "active_quarantined_subnets": state.pipeline.quarantine().active_bans_count(),
            "active_pow_records": state.pipeline.adaptive_pow().tracked_ips_count(),
            "telemetry_ring_events": telemetry_count,
            "uptime_seconds": state.start_time.elapsed().as_secs()
        })),
    )
}

pub async fn handle_proxy(
    State(state): State<ProxyState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now_ms = current_timestamp_ms();

    let client_ip = if addr.ip().is_loopback() {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(|s| s.trim().to_string())
            .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
            .unwrap_or_else(|| addr.ip().to_string())
    } else {
        addr.ip().to_string()
    };

    let mut submitted_fields = Vec::new();
    let mut timing_token = None;
    let mut pow_challenge = None;
    let mut pow_nonce = None;

    for (k, v) in crate::inspect::extract_fields(&uri, &headers, &body) {
        if k == "timing_token" || k == "phylax_timing" {
            timing_token = Some(v);
        } else if k == "pow_challenge" || k == "phylax_challenge" {
            pow_challenge = Some(v);
        } else if k == "pow_nonce" || k == "phylax_nonce" {
            pow_nonce = v.parse::<u64>().ok();
        } else {
            submitted_fields.push((k, v));
        }
    }

    let target_uri = uri.path();
    let http_method = method.as_str();
    let user_agent = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let req_started = Instant::now();

    let req = PhylaxRequest {
        client_ip: &client_ip,
        submitted_fields: &submitted_fields,
        timing_token: timing_token.as_deref(),
        pow_challenge_token: pow_challenge.as_deref(),
        pow_nonce,
        email: None,
        target_uri: Some(target_uri),
        http_method: Some(http_method),
        user_agent,
        sibling_proof: phylax::sibling::SiblingProof::extract_from_headers(|k| {
            headers.get(k).and_then(|v| v.to_str().ok())
        }),
        now_ms,
    };

    let verdict = if method == Method::GET || method == Method::HEAD || method == Method::OPTIONS {
        state.pipeline.evaluate_perimeter(&req)
    } else {
        state.pipeline.evaluate(&req)
    };

    if let ShieldVerdict::Deny(reason) = verdict {
        if let Some(ref sst) = state.telemetry {
            let ns = if matches!(reason, DenialReason::DecoyUriTrapped { .. }) {
                "waf.mirage"
            } else {
                "waf.block"
            };
            let trace_id = format!("phx-{}", now_ms);
            let span_id = format!("{:x}", rand_nonce());
            let action = format!("{} {}", http_method, target_uri);
            let meta = serde_json::json!({
                "os": classify_os(user_agent.unwrap_or("")),
                "reason": reason.public_message(),
                "asset_class": classify_asset(target_uri),
            })
            .to_string();
            let ev = TelemetryEvent::new(
                "phylax",
                ns,
                "edge",
                &trace_id,
                &span_id,
                &action,
                Severity::Warn,
                RetentionTier::Forensic,
            )
            .with_actor(&client_ip)
            .with_timing(Some(403), req_started.elapsed().as_nanos() as u64)
            .with_metadata(&meta);
            sst.record(ev);
        }
        if let DenialReason::DecoyUriTrapped { ref category, .. } = reason {
            if state.mirage.config().enabled {
                let cat = phylax::decoy_uri::DecoyCategory::from_name(category);
                let payload = state.mirage.synthesize(cat, target_uri, &client_ip, 1);
                println!(
                    "  🎭 [PHYLAX MIRAGE] Poisoned scanner: {} | Probe: {} {} | Canary: {}",
                    client_ip, http_method, target_uri, payload.canary_fingerprint
                );
                let mut builder = Response::builder()
                    .status(StatusCode::from_u16(payload.status_code).unwrap_or(StatusCode::OK))
                    .header("Content-Type", payload.content_type)
                    .header("Server", payload.decoy_server_header);
                for (k, v) in &payload.extra_headers {
                    builder = builder.header(k.as_str(), v.as_str());
                }
                return builder
                    .body(axum::body::Body::from(payload.body))
                    .unwrap_or_else(|_| StatusCode::NOT_FOUND.into_response());
            }
        }

        println!(
            "  🛡️  [PHYLAX BLOCKED] Source: {} | Endpoint: {} {} | Reason: {}",
            client_ip,
            http_method,
            target_uri,
            reason.public_message()
        );

        let status = match &reason {
            DenialReason::DecoyUriTrapped { .. } => StatusCode::NOT_FOUND,
            _ => StatusCode::FORBIDDEN,
        };

        return (
            status,
            axum::Json(serde_json::json!({
                "status": "BLOCKED",
                "error": reason.public_message(),
                "engine": "Phylax Sovereign Edge Defense"
            })),
        )
            .into_response();
    }

    if !matches!(verdict, ShieldVerdict::AllowSibling { .. }) {
        if let Some(blocked_resp) = crate::inspect::inspect_l7(&uri, user_agent, &submitted_fields) {
            return blocked_resp;
        }
    }

    let upstream_url = format!(
        "{}{}",
        state.upstream,
        uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("")
    );

    let mut forward_req = state.http_client.request(method, &upstream_url);

    for (name, val) in &headers {
        let name_str = name.as_str().to_lowercase();
        if !matches!(
            name_str.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "x-original-url"
                | "x-rewrite-url"
                | "x-forwarded-host"
                | "forwarded"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "upgrade"
        ) {
            forward_req = forward_req.header(name.clone(), val.clone());
        }
    }

    forward_req = forward_req.header("X-Forwarded-For", &client_ip);
    forward_req = forward_req.header("X-Shield-By", concat!("Phylax-", env!("CARGO_PKG_VERSION")));

    if !body.is_empty() {
        forward_req = forward_req.body(body);
    }

    match forward_req.send().await {
        Ok(upstream_resp) => {
            let status = StatusCode::from_u16(upstream_resp.status().as_u16())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let mut resp_builder = Response::builder().status(status);
            for (name, val) in upstream_resp.headers() {
                resp_builder = resp_builder.header(name, val);
            }
            let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
            resp_builder
                .body(axum::body::Body::from(resp_bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(err) => {
            println!(
                "  ❌ [UPSTREAM ERROR] Failed to connect to upstream ({}): {}",
                upstream_url, err
            );
            (
                StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({
                    "error": "Upstream service unreachable"
                })),
            )
                .into_response()
        }
    }
}

pub fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn rand_nonce() -> u64 {
    use sha2::{Digest, Sha256};
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(current_timestamp_ms().to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let digest = hasher.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}
