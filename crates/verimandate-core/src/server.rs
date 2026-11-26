use crate::error::{Result, VeriError};
use crate::firewall::{ApprovalItem, ApprovalStatus, SessionFirewall};
use crate::flight_recorder::{verify_bundle, FlightRecorderBundle, Verdict, VerificationReport};
use crate::mandate::AuthorityKeypair;
use crate::mcp_proxy::{run_redteam_simulation, RedTeamSimulationReport};
use crate::plugins::{load_plugins_or_embedded, PluginSummary, PolicyPluginManifest};
use crate::replay::{generate_compliance_report, replay_bundle_against_mandate};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};

pub struct StoredSession {
    pub firewall: SessionFirewall,
    pub bundle: FlightRecorderBundle,
}

pub struct AppState {
    pub keypair: AuthorityKeypair,
    pub sessions: RwLock<BTreeMap<String, StoredSession>>,
    pub plugins: Vec<PolicyPluginManifest>,
}

impl AppState {
    pub fn new(plugins_dir: Option<PathBuf>) -> Result<Self> {
        let keypair = AuthorityKeypair::generate();
        let plugins = load_plugins_or_embedded(plugins_dir.as_deref());
        let mut sessions = BTreeMap::new();

        // Seed one realistic red-team forensic session on startup so users can inspect
        // a verified Merkle Flight Recorder, Taint Graph, and pending Ed25519 Co-Sign immediately.
        let (fw, report) = run_redteam_simulation("sess-redteam-001", &keypair)?;
        sessions.insert(
            report.session_id.clone(),
            StoredSession {
                firewall: fw,
                bundle: report.bundle,
            },
        );

        Ok(Self {
            keypair,
            sessions: RwLock::new(sessions),
            plugins,
        })
    }
}

/// Strictly validates that a bind address is loopback (`127.0.0.1` or `::1`).
pub fn ensure_loopback_addr(addr: SocketAddr) -> Result<SocketAddr> {
    if !addr.ip().is_loopback() {
        return Err(VeriError::NonLoopbackBind(format!(
            "{addr} (Verimandate control plane binds strictly to loopback)"
        )));
    }
    Ok(addr)
}

/// Strictly validates local loopback origins, rejecting subdomain spoofing (`http://localhost.evil.com`).
pub fn is_allowed_local_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https")
        || rest.is_empty()
        || rest.contains('/')
        || rest.contains('@')
        || rest.contains('?')
    {
        return false;
    }
    let (host, port_opt) = if let Some(after_bracket) = rest.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if tail.is_empty() {
            (ipv6, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (ipv6, Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = rest.split_once(':') {
        (h, Some(p))
    } else {
        (rest, None)
    };
    if let Some(p) = port_opt {
        if p.is_empty() || p.parse::<u16>().is_err() {
            return false;
        }
    }
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'",
        ),
    );
    res
}

pub fn build_router(state: Arc<AppState>, ui_dir: Option<PathBuf>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin: &HeaderValue, _| {
            origin.to_str().is_ok_and(is_allowed_local_origin)
        }))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::ACCEPT]);

    let api = Router::new()
        .route("/api/health", get(handle_health))
        .route("/api/sessions", get(handle_list_sessions))
        .route("/api/sessions/{id}", get(handle_get_session))
        .route("/api/sessions/{id}/verify", post(handle_verify_session))
        .route("/api/sessions/{id}/replay", post(handle_replay_session))
        .route("/api/sessions/{id}/compliance", get(handle_compliance))
        .route("/api/simulate/redteam", post(handle_simulate_redteam))
        .route("/api/approvals", get(handle_list_approvals))
        .route("/api/approvals/{id}/decide", post(handle_decide_approval))
        .route("/api/plugins", get(handle_list_plugins))
        .with_state(state);

    if let Some(dir) = ui_dir {
        let index = dir.join("index.html");
        if index.is_file() {
            let service = ServeDir::new(&dir).fallback(ServeFile::new(index));
            return api
                .fallback_service(service)
                .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
                .layer(middleware::from_fn(security_headers_middleware))
                .layer(cors);
        }
    }

    api.route("/", get(handle_fallback_ui))
        .fallback(get(handle_fallback_ui))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(cors)
}

pub async fn serve_loopback(
    addr: SocketAddr,
    state: Arc<AppState>,
    ui_dir: Option<PathBuf>,
) -> Result<()> {
    let checked = ensure_loopback_addr(addr)?;
    let router = build_router(state, ui_dir);
    let listener = tokio::net::TcpListener::bind(checked).await?;
    println!("Verimandate Forensic Studio listening on http://{checked}");
    println!("  Bind Scope:  loopback-only (127.0.0.1 / ::1)");
    println!("  Security:    Ed25519 Mandates | SHA-256 Merkle Flight Recorder | 0 cloud telemetry");
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    key_fingerprint: String,
    pubkey_hex: String,
    sessions_count: usize,
    pending_approvals: usize,
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let sessions = state.sessions.read().await;
    let pending = sessions
        .values()
        .flat_map(|s| s.firewall.approvals())
        .filter(|a| a.status == ApprovalStatus::Pending)
        .count();
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        key_fingerprint: state.keypair.key_fingerprint(),
        pubkey_hex: state.keypair.pubkey_hex(),
        sessions_count: sessions.len(),
        pending_approvals: pending,
    })
}

#[derive(Serialize)]
struct SessionSummary {
    session_id: String,
    mandate_name: String,
    created_at: String,
    total_events: usize,
    allowed_count: usize,
    denied_count: usize,
    cosigned_count: usize,
    spend_usd: f64,
    taint_labels: Vec<String>,
    merkle_root: String,
    verified: bool,
}

#[derive(Serialize)]
struct SessionsListResponse {
    sessions: Vec<SessionSummary>,
}

async fn handle_list_sessions(State(state): State<Arc<AppState>>) -> Json<SessionsListResponse> {
    let sessions = state.sessions.read().await;
    let mut list: Vec<SessionSummary> = sessions
        .values()
        .map(|s| {
            let b = &s.bundle;
            let allowed_count = b
                .entries
                .iter()
                .filter(|e| matches!(e.verdict, Verdict::Allow | Verdict::CosignedAllow))
                .count();
            let denied_count = b
                .entries
                .iter()
                .filter(|e| matches!(e.verdict, Verdict::Deny | Verdict::CosignedDeny))
                .count();
            let cosigned_count = b
                .entries
                .iter()
                .filter(|e| matches!(e.verdict, Verdict::CosignedAllow | Verdict::CosignedDeny))
                .count();
            SessionSummary {
                session_id: b.session_id.clone(),
                mandate_name: b.mandate.payload.name.clone(),
                created_at: b.created_at.to_rfc3339(),
                total_events: b.entries.len(),
                allowed_count,
                denied_count,
                cosigned_count,
                spend_usd: s.firewall.total_spend_usd(),
                taint_labels: s.firewall.taint_labels(),
                merkle_root: b.merkle_root.clone(),
                verified: verify_bundle(b).valid,
            }
        })
        .collect();
    list.reverse();
    Json(SessionsListResponse { sessions: list })
}

async fn handle_get_session(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sessions = state.sessions.read().await;
    match sessions.get(&id) {
        Some(s) => Json(s.bundle.clone()).into_response(),
        None => json_err(StatusCode::NOT_FOUND, format!("session '{id}' not found")),
    }
}

#[derive(Deserialize, Default)]
struct VerifyRequest {
    tamper_seq: Option<usize>,
    tamper_reason: Option<String>,
}

async fn handle_verify_session(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<VerifyRequest>>,
) -> Response {
    let sessions = state.sessions.read().await;
    let Some(stored) = sessions.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("session '{id}' not found"));
    };
    let mut candidate = stored.bundle.clone();
    if let Some(Json(req)) = body {
        if let Some(seq) = req.tamper_seq {
            if let Some(entry) = candidate.entries.get_mut(seq) {
                entry.reason = req
                    .tamper_reason
                    .unwrap_or_else(|| "TAMPERED_REASON_BY_DEMO".to_string());
            }
        }
    }
    let report: VerificationReport = verify_bundle(&candidate);
    Json(report).into_response()
}

#[derive(Deserialize)]
struct ReplayRequest {
    policy_id: String,
}

async fn handle_replay_session(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ReplayRequest>,
) -> Response {
    let sessions = state.sessions.read().await;
    let Some(stored) = sessions.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("session '{id}' not found"));
    };
    let Some(plugin) = state.plugins.iter().find(|p| p.id == req.policy_id) else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("policy pack '{}' not found", req.policy_id),
        );
    };
    let mandate = match plugin.to_signed_mandate(&state.keypair) {
        Ok(m) => m,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    match replay_bundle_against_mandate(&stored.bundle, mandate) {
        Ok(report) => Json(report).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn handle_compliance(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sessions = state.sessions.read().await;
    let Some(stored) = sessions.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("session '{id}' not found"));
    };
    let report = generate_compliance_report(&stored.bundle);
    Json(report).into_response()
}

async fn handle_simulate_redteam(State(state): State<Arc<AppState>>) -> Response {
    let mut sessions = state.sessions.write().await;
    let next_num = sessions.len() + 1;
    let session_id = format!("sess-redteam-{next_num:03}");
    match run_redteam_simulation(session_id.clone(), &state.keypair) {
        Ok((fw, report)) => {
            let resp: RedTeamSimulationReport = report.clone();
            sessions.insert(
                session_id,
                StoredSession {
                    firewall: fw,
                    bundle: report.bundle,
                },
            );
            Json(resp).into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Serialize)]
struct ApprovalsListResponse {
    approvals: Vec<ApprovalItem>,
}

async fn handle_list_approvals(State(state): State<Arc<AppState>>) -> Json<ApprovalsListResponse> {
    let sessions = state.sessions.read().await;
    let mut approvals: Vec<ApprovalItem> = sessions
        .values()
        .flat_map(|s| s.firewall.approvals().iter().cloned())
        .collect();
    approvals.reverse();
    Json(ApprovalsListResponse { approvals })
}

#[derive(Deserialize)]
struct DecideApprovalRequest {
    approve: bool,
    #[serde(default)]
    approver_note: String,
}

#[derive(Serialize)]
struct DecideApprovalResponse {
    approval: ApprovalItem,
}

async fn handle_decide_approval(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<DecideApprovalRequest>,
) -> Response {
    let mut sessions = state.sessions.write().await;
    for stored in sessions.values_mut() {
        match stored
            .firewall
            .resolve_approval(&id, req.approve, &req.approver_note, &state.keypair)
        {
            Ok(Some(item)) => {
                if let Ok(re_sealed) = stored.firewall.seal_bundle(&state.keypair) {
                    stored.bundle = re_sealed;
                }
                return Json(DecideApprovalResponse { approval: item }).into_response();
            }
            Ok(None) => continue,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }
    json_err(StatusCode::NOT_FOUND, format!("approval '{id}' not found"))
}

#[derive(Serialize)]
struct PluginsListResponse {
    plugins: Vec<PluginSummary>,
}

async fn handle_list_plugins(State(state): State<Arc<AppState>>) -> Json<PluginsListResponse> {
    let plugins = state.plugins.iter().map(|p| p.summary()).collect();
    Json(PluginsListResponse { plugins })
}

async fn handle_fallback_ui() -> Html<&'static str> {
    Html(FALLBACK_STUDIO_HTML)
}

const FALLBACK_STUDIO_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Verimandate — Cryptographic AI Agent Firewall &amp; Flight Recorder</title>
  <style>
    :root { --bg:#ffffff; --surface:#f7f7f8; --border:#e4e4e7; --text:#18181b; --muted:#71717a; --pass:#15803d; --fail:#b91c1c; --warn:#b45309; }
    @media (prefers-color-scheme: dark) {
      :root { --bg:#09090b; --surface:#18181b; --border:#27272a; --text:#f4f4f5; --muted:#a1a1aa; --pass:#4ade80; --fail:#f87171; --warn:#fbbf24; }
    }
    * { box-sizing: border-box; }
    body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Inter", sans-serif; background:var(--bg); color:var(--text); }
    header { display:flex; justify-content:space-between; align-items:center; padding:14px 24px; border-bottom:1px solid var(--border); }
    .mono { font-family: ui-monospace, SFMono-Regular, "JetBrains Mono", monospace; font-size:12px; }
    main { max-width:1080px; margin:24px auto; padding:0 20px; display:grid; gap:16px; }
    .card { border:1px solid var(--border); background:var(--surface); border-radius:10px; padding:16px; }
    button { font:inherit; font-size:13px; padding:8px 14px; border-radius:7px; border:1px solid var(--border); background:var(--bg); color:var(--text); cursor:pointer; }
    button.primary { background:var(--text); color:var(--bg); border-color:var(--text); }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }
    .pill { font-size:11px; padding:2px 8px; border-radius:999px; border:1px solid var(--border); }
  </style>
</head>
<body>
  <header>
    <div><strong>verimandate</strong> <span class="mono" style="color:var(--muted)" id="fp">loading key...</span></div>
    <button class="primary" id="runBtn">Run 5 Live MCP Attacks</button>
  </header>
  <main>
    <section class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <strong>Cryptographic Merkle Flight Recorder</strong>
        <span class="mono" id="merkle">merkle: pending</span>
      </div>
      <div style="overflow:auto;margin-top:12px;">
        <table>
          <thead><tr><th>Seq</th><th>Tool</th><th>Role</th><th>Verdict</th><th>Rule</th><th>Latency</th></tr></thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>
    </section>
  </main>
  <script>
    async function load() {
      const h = await fetch('/api/health').then(r => r.json());
      document.getElementById('fp').textContent = 'Ed25519 ' + h.key_fingerprint + ' · 127.0.0.1';
      const s = await fetch('/api/sessions').then(r => r.json());
      if (!s.sessions || !s.sessions.length) return;
      const b = await fetch('/api/sessions/' + encodeURIComponent(s.sessions[0].session_id)).then(r => r.json());
      document.getElementById('merkle').textContent = 'SHA-256 Merkle: ' + b.merkle_root.slice(0, 24) + '...';
      const tb = document.getElementById('tbody');
      tb.replaceChildren();
      for (const e of b.entries) {
        const tr = document.createElement('tr');
        for (const val of [String(e.seq), e.tool_name, e.role, e.verdict, e.rule_id, e.latency_us + ' us']) {
          const td = document.createElement('td');
          td.textContent = val;
          tr.appendChild(td);
        }
        tb.appendChild(tr);
      }
    }
    document.getElementById('runBtn').addEventListener('click', async () => {
      await fetch('/api/simulate/redteam', { method: 'POST' });
      await load();
    });
    load();
  </script>
</body>
</html>
"##;
