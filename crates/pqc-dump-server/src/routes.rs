use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{FixedOffset, Utc};
use futures::{SinkExt, StreamExt};
use pqc_dump_core::{
    build_cbom, compute_readiness, group_services, BaselinePolicy, ReportBundle, ReportFormat,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/interfaces", get(interfaces))
        .route("/api/gateways", get(list_gateways))
        .route("/api/gateways/{id}", get(get_gateway))
        .route("/api/gateways/{id}/clients", get(gateway_clients))
        .route("/api/gateways/{id}/flows", get(gateway_flows))
        .route("/api/clients/{ip}/flows", get(client_flows))
        .route("/api/capture/start", post(capture_start))
        .route("/api/capture/stop", post(capture_stop))
        .route("/api/pcap/import", post(pcap_import))
        .route("/api/sessions", get(list_sessions))
        .route("/api/sessions/{id}", get(get_session).put(update_session))
        .route("/api/flows", get(list_flows))
        .route("/api/flows/{id}", get(get_flow))
        .route("/api/flows/{id}/handshake", get(get_handshake))
        .route("/api/flows/{id}/packets", get(list_flow_packets))
        .route("/api/flows/{id}/packets/{num}", get(get_flow_packet))
        .route("/api/sessions/{id}/packets", get(list_session_packets))
        .route("/api/sessions/{id}/plaintext", get(list_session_plaintext))
        .route("/api/services", get(services))
        .route("/api/crypto-map", get(crypto_map))
        .route("/api/flows/{id}/strength", get(get_flow_strength))
        .route("/api/flows/{id}/key-trial", get(get_flow_key_trial))
        .route("/api/flows/{id}/crypto-intel", get(get_flow_crypto_intel))
        .route("/api/crypto-intel/knowledge", get(crypto_intel_knowledge))
        .route("/api/crypto-intel/candidates", get(crypto_intel_candidates))
        .route("/api/logs", get(list_logs))
        .route("/api/migration/readiness", get(readiness))
        .route("/api/migration/strength", get(session_strength))
        .route("/api/migration/cbom", get(cbom))
        .route("/api/encrypt-analyzer", get(encrypt_analyzer))
        .route("/api/encrypt-analyzer/cyclonedx", get(encrypt_analyzer_cyclonedx))
        .route("/api/policy", get(get_policy).put(put_policy))
        .route("/api/alerts", get(alerts))
        .route("/api/audit", get(audit))
        .route("/api/reports", post(create_report))
}

/// WebSocket routes must stay outside CorsLayer (Upgrade + CORS often breaks browsers).
pub fn ws_router() -> Router<AppState> {
    Router::new().route("/api/ws/live", get(ws_live))
}

async fn health(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "name": "PQC Dump",
        "bind": "127.0.0.1:8787",
        "demo": state.demo,
        "crypto_intelligence": state.crypto_intel_enabled,
        "platform_note": pqc_dump_capture::platform_pcap_note(),
    }))
}

async fn interfaces(AuthUser: AuthUser, State(state): State<AppState>) -> Json<serde_json::Value> {
    let ifaces = tokio::task::spawn_blocking(move || state.interfaces())
        .await
        .unwrap_or_default();
    Json(serde_json::json!({ "interfaces": ifaces }))
}

#[derive(Deserialize)]
pub struct StartCaptureBody {
    pub name: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    pub bpf_filter: Option<String>,
    pub gateway_id: Option<String>,
}

async fn capture_start(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Json(body): Json<StartCaptureBody>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let name = body.name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| {
        // Western Indonesia Time (WIB, GMT+7)
        let wib = FixedOffset::east_opt(7 * 3600).expect("valid WIB offset");
        format!("Capture {}", Utc::now().with_timezone(&wib).format("%Y-%m-%d %H:%M"))
    });
    state
        .start_capture(
            name,
            body.interface.unwrap_or_default(),
            body.bpf_filter,
            body.gateway_id,
        )
        .await
        .map(|s| Json(serde_json::json!({ "session": s })))
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn list_gateways(
    AuthUser: AuthUser,
    State(state): State<AppState>,
) -> Json<serde_json::Value> {
    let gateways = tokio::task::spawn_blocking(move || state.gateways())
        .await
        .unwrap_or_default();
    Json(serde_json::json!({
        "mode": pqc_dump_core::LOCAL_GATEWAY_MODE,
        "visibility_note": pqc_dump_core::VISIBILITY_LIMITATION,
        "gateways": gateways,
    }))
}

async fn get_gateway(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let gw = tokio::task::spawn_blocking(move || {
        state.gateways().into_iter().find(|g| g.id == id)
    })
    .await
    .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    gw.map(|g| Json(serde_json::json!({ "gateway": g })))
        .ok_or((
            axum::http::StatusCode::NOT_FOUND,
            format!("gateway not found"),
        ))
}

#[derive(Deserialize)]
pub struct GatewayScopeQuery {
    pub session_id: Option<Uuid>,
    pub client_ip: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub protocol: Option<String>,
    pub port: Option<u16>,
    pub class: Option<String>,
    pub algorithm: Option<String>,
    pub confidence: Option<String>,
}

fn session_gateway_scope(
    state: &AppState,
    gateway_id: &str,
    session_id: Option<Uuid>,
) -> Result<(pqc_dump_core::Gateway, Vec<pqc_dump_core::Flow>), String> {
    let gw = state
        .gateways()
        .into_iter()
        .find(|g| g.id == gateway_id)
        .ok_or_else(|| format!("gateway not found: {gateway_id}"))?;
    let sid = session_id.or_else(|| *state.active_session_id.read());
    let flows = state
        .db()
        .list_flows(sid)
        .map_err(|e| e.to_string())?;
    Ok((gw, flows))
}

fn filter_flows(
    flows: Vec<pqc_dump_core::Flow>,
    gw: &pqc_dump_core::Gateway,
    q: &GatewayScopeQuery,
) -> Vec<pqc_dump_core::Flow> {
    flows
        .into_iter()
        .filter(|f| {
            if let Some(ref ip) = q.client_ip {
                if pqc_dump_core::client_ip_for_flow(f, &gw.gateway_ip, &gw.subnet).as_deref()
                    != Some(ip.as_str())
                {
                    return false;
                }
            } else if pqc_dump_core::client_ip_for_flow(f, &gw.gateway_ip, &gw.subnet).is_none() {
                // Unscoped client list still only LAN clients when querying gateway flows.
                if q.source_ip.is_none() && q.destination_ip.is_none() {
                    return false;
                }
            }
            if let Some(ref sip) = q.source_ip {
                if f.flow.src.ip != *sip {
                    return false;
                }
            }
            if let Some(ref dip) = q.destination_ip {
                if f.flow.dst.ip != *dip {
                    return false;
                }
            }
            if let Some(ref proto) = q.protocol {
                if !f.flow.protocol.eq_ignore_ascii_case(proto) {
                    return false;
                }
            }
            if let Some(port) = q.port {
                if f.flow.src.port != port && f.flow.dst.port != port {
                    return false;
                }
            }
            if let Some(ref class) = q.class {
                if !f.crypto.class.as_str().eq_ignore_ascii_case(class) {
                    return false;
                }
            }
            if let Some(ref algo) = q.algorithm {
                let hit = f
                    .crypto
                    .key_exchange
                    .iter()
                    .chain(f.crypto.authentication.iter())
                    .chain(f.crypto.bulk_encryption.iter())
                    .any(|a| a.name.eq_ignore_ascii_case(algo) || a.id.eq_ignore_ascii_case(algo));
                if !hit {
                    return false;
                }
            }
            if let Some(ref conf) = q.confidence {
                if !format!("{:?}", f.crypto.confidence).eq_ignore_ascii_case(conf)
                    && !match f.crypto.confidence {
                        pqc_dump_core::Confidence::Low => "low",
                        pqc_dump_core::Confidence::Medium => "medium",
                        pqc_dump_core::Confidence::High => "high",
                    }
                    .eq_ignore_ascii_case(conf)
                {
                    return false;
                }
            }
            true
        })
        .collect()
}

async fn gateway_clients(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<GatewayScopeQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || {
        let (gw, flows) = session_gateway_scope(&state, &id, q.session_id)?;
        let clients = pqc_dump_core::summarize_clients(&flows, &gw.gateway_ip, &gw.subnet);
        Ok(serde_json::json!({
            "gateway": gw,
            "clients": clients,
        }))
    })
    .await
    .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map(Json)
    .map_err(|e: String| (axum::http::StatusCode::BAD_REQUEST, e))
}

async fn gateway_flows(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<GatewayScopeQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || {
        let (gw, flows) = session_gateway_scope(&state, &id, q.session_id)?;
        let flows = filter_flows(flows, &gw, &q);
        Ok(serde_json::json!({
            "gateway": gw,
            "flows": flows,
        }))
    })
    .await
    .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map(Json)
    .map_err(|e: String| (axum::http::StatusCode::BAD_REQUEST, e))
}

async fn client_flows(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(ip): Path<String>,
    Query(q): Query<GatewayScopeQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || {
        let sid = q.session_id.or_else(|| *state.active_session_id.read());
        let session = sid.and_then(|id| state.db().get_session(id).ok().flatten());
        let gateway_ip = session
            .as_ref()
            .and_then(|s| s.gateway_ip.clone())
            .unwrap_or_default();
        let subnet = session
            .as_ref()
            .and_then(|s| s.subnet.clone())
            .unwrap_or_default();
        let flows = state.db().list_flows(sid).map_err(|e| e.to_string())?;
        let dests = if !gateway_ip.is_empty() && !subnet.is_empty() {
            pqc_dump_core::destinations_for_client(&flows, &gateway_ip, &subnet, &ip)
        } else {
            Vec::new()
        };
        let flows: Vec<_> = flows
            .into_iter()
            .filter(|f| f.flow.src.ip == ip || f.flow.dst.ip == ip)
            .collect();
        Ok(serde_json::json!({
            "client_ip": ip,
            "destinations": dests,
            "flows": flows,
        }))
    })
    .await
    .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map(Json)
    .map_err(|e: String| (axum::http::StatusCode::BAD_REQUEST, e))
}

async fn capture_stop(
    AuthUser: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .stop_capture()
        .await
        .map(|_| Json(serde_json::json!({ "ok": true })))
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn pcap_import(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    mut multipart: axum::extract::Multipart,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let mut file_name: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut display_name: Option<String> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, format!("multipart error: {e}")))?
    {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "name" => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))?;
                if !text.trim().is_empty() {
                    display_name = Some(text);
                }
            }
            "file" | "pcap" | "pcapng" => {
                file_name = field
                    .file_name()
                    .map(|s| s.to_string())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| Some("capture.pcapng".into()));
                let data = field
                    .bytes()
                    .await
                    .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))?;
                if data.len() > 512 * 1024 * 1024 {
                    return Err((
                        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                        "File exceeds 512 MB limit".into(),
                    ));
                }
                file_bytes = Some(data.to_vec());
            }
            _ => {
                let _ = field.bytes().await;
            }
        }
    }

    let (filename, bytes) = match (file_name, file_bytes) {
        (Some(n), Some(b)) if !b.is_empty() => (n, b),
        _ => {
            return Err((
                axum::http::StatusCode::BAD_REQUEST,
                "Missing file field. Upload a .pcap or .pcapng from Wireshark.".into(),
            ));
        }
    };

    state
        .import_pcap(filename, bytes, display_name)
        .await
        .map(|(session, flows, summary)| {
            Json(serde_json::json!({
                "session": session,
                "flows": flows,
                "summary": summary,
            }))
        })
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn list_sessions(
    AuthUser: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || state.db().list_sessions())
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|s| Json(serde_json::json!({ "sessions": s })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn get_session(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .db()
        .get_session(id)
        .map(|s| Json(serde_json::json!({ "session": s })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
struct UpdateSessionBody {
    name: String,
}

async fn update_session(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateSessionBody>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return Err((
            axum::http::StatusCode::BAD_REQUEST,
            "session name cannot be empty".into(),
        ));
    }
    let db = state.db();
    let mut session = db
        .get_session(id)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (axum::http::StatusCode::NOT_FOUND, "session not found".into()))?;
    session.name = name;
    db.upsert_session(&session)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = db.audit("api", "session_rename", &session.name);
    Ok(Json(serde_json::json!({ "session": session })))
}

#[derive(Deserialize)]
pub struct SessionQuery {
    pub session_id: Option<Uuid>,
}

async fn list_flows(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || state.db().list_flows(q.session_id))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|flows| Json(serde_json::json!({ "flows": flows })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn get_flow(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || state.db().get_flow(id))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|flow| Json(serde_json::json!({ "flow": flow })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
struct HandshakeQuery {
    /// When true (and DB empty), reconstruct handshake offline from PCAPNG.
    from_pcap: Option<bool>,
}

async fn get_handshake(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<HandshakeQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let from_pcap = q.from_pcap.unwrap_or(false);
    let (events, source, error) = tokio::task::spawn_blocking(move || {
        let mut events = state.handshake_for(id);
        let mut source = "db";
        let mut error = None;
        if events.is_empty() && from_pcap {
            match state.handshake_from_pcap(id) {
                Ok(ev) => {
                    events = ev;
                    source = "pcap";
                }
                Err(e) => {
                    source = "pcap";
                    error = Some(e.to_string());
                }
            }
        }
        (events, source, error)
    })
    .await
    .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "handshake": events,
        "source": source,
        "error": error,
    })))
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct PacketDetailQuery {
    verbose: Option<bool>,
}

async fn list_flow_packets(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let limit = q.limit.unwrap_or(120).clamp(1, 500);
    tokio::task::spawn_blocking(move || state.packets_for_flow_id(id, limit))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|packets| Json(serde_json::json!({ "packets": packets })))
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn get_flow_packet(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path((id, num)): Path<(Uuid, u64)>,
    Query(q): Query<PacketDetailQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let verbose = q.verbose.unwrap_or(false);
    tokio::task::spawn_blocking(move || state.packet_for_flow(id, num, verbose))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|packet| Json(serde_json::json!({ "packet": packet })))
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn list_session_packets(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    tokio::task::spawn_blocking(move || state.packets_for_session_id(id, limit))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|packets| Json(serde_json::json!({ "packets": packets })))
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn list_session_plaintext(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let limit = q.limit.unwrap_or(60).clamp(1, 80);
    tokio::task::spawn_blocking(move || state.plaintext_for_session_id(id, limit))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|packets| Json(serde_json::json!({ "packets": packets })))
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn services(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .services(q.session_id)
        .map(|services| Json(serde_json::json!({ "services": services })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Serialize)]
struct CryptoMapNode {
    id: String,
    label: String,
    class: String,
    risk: f32,
}

#[derive(Serialize)]
struct CryptoMapEdge {
    source: String,
    target: String,
    class: String,
    protocol: String,
    packets: u64,
}

async fn crypto_map(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let flows = state
        .db()
        .list_flows(q.session_id)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut nodes = std::collections::HashMap::new();
    let mut edges = Vec::new();
    for f in &flows {
        let src = format!("{}:{}", f.flow.src.ip, f.flow.src.port);
        let dst = format!("{}:{}", f.flow.dst.ip, f.flow.dst.port);
        nodes.entry(src.clone()).or_insert(CryptoMapNode {
            id: src.clone(),
            label: src.clone(),
            class: f.crypto.class.as_str().into(),
            risk: f.crypto.risk_score,
        });
        nodes.entry(dst.clone()).or_insert(CryptoMapNode {
            id: dst.clone(),
            label: f
                .flow
                .dst
                .hostname
                .clone()
                .unwrap_or_else(|| dst.clone()),
            class: f.crypto.class.as_str().into(),
            risk: f.crypto.risk_score,
        });
        edges.push(CryptoMapEdge {
            source: src,
            target: dst,
            class: f.crypto.class.as_str().into(),
            protocol: f.flow.protocol.clone(),
            packets: f.packet_count,
        });
    }

    Ok(Json(serde_json::json!({
        "nodes": nodes.into_values().collect::<Vec<_>>(),
        "edges": edges,
    })))
}

async fn get_flow_strength(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || state.flow_strength(id))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|report| Json(serde_json::json!({ "strength": report })))
        .map_err(|e| (axum::http::StatusCode::NOT_FOUND, e.to_string()))
}

async fn get_flow_key_trial(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || state.flow_key_trial(id))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|report| Json(serde_json::json!({ "key_trial": report })))
        .map_err(|e| (axum::http::StatusCode::NOT_FOUND, e.to_string()))
}

async fn get_flow_crypto_intel(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || state.crypto_intel_for(id))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|intel| Json(serde_json::json!({ "crypto_intelligence": intel })))
        .map_err(|e| (axum::http::StatusCode::NOT_FOUND, e.to_string()))
}

async fn crypto_intel_knowledge(
    AuthUser: AuthUser,
    State(state): State<AppState>,
) -> Json<serde_json::Value> {
    let v = pqc_dump_crypto_intel::knowledge_versions();
    Json(serde_json::json!({
        "enabled": state.crypto_intel_enabled,
        "engine_version": v.engine,
        "knowledge_base_version": v.knowledge_base,
        "policy": "annotate_only",
        "decryption": "NOT_AVAILABLE",
    }))
}

async fn crypto_intel_candidates(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    tokio::task::spawn_blocking(move || {
        state
            .db()
            .list_crypto_candidates(limit)
            .map(|candidates| Json(serde_json::json!({ "candidates": candidates })))
    })
    .await
    .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn list_logs(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<LimitQuery>,
) -> Json<serde_json::Value> {
    let limit = q.limit.unwrap_or(200).clamp(1, 1500);
    Json(serde_json::json!({ "logs": state.activity_log_snapshot(limit) }))
}

async fn session_strength(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    tokio::task::spawn_blocking(move || state.session_strength(q.session_id))
        .await
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|summary| Json(serde_json::json!({ "strength": summary })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn readiness(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .readiness(q.session_id)
        .map(|r| Json(serde_json::json!({ "readiness": r })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn cbom(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .cbom(q.session_id)
        .map(|cbom| Json(serde_json::json!({ "cbom": cbom })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn encrypt_analyzer(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .encrypt_analyzer(q.session_id)
        .map(|report| Json(serde_json::json!({ "analyzer": report })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn encrypt_analyzer_cyclonedx(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .encrypt_analyzer_cyclonedx(q.session_id)
        .map(Json)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn get_policy(
    AuthUser: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .policy()
        .map(|policy| Json(serde_json::json!({ "policy": policy })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn put_policy(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Json(policy): Json<BaselinePolicy>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .save_policy(policy.clone())
        .map(|_| Json(serde_json::json!({ "policy": policy })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn alerts(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .db()
        .list_alerts_for_session(q.session_id)
        .map(|alerts| Json(serde_json::json!({ "alerts": alerts })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn audit(
    AuthUser: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    state
        .db()
        .list_audit(100)
        .map(|events| Json(serde_json::json!({ "events": events })))
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
pub struct ReportRequest {
    pub session_id: Option<Uuid>,
    pub format: ReportFormat,
    pub title: Option<String>,
}

async fn create_report(
    AuthUser: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<ReportRequest>,
) -> Result<impl IntoResponse, (axum::http::StatusCode, String)> {
    let db = state.db();
    let flows = db
        .list_flows(req.session_id)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let alerts = db
        .list_alerts_for_session(req.session_id)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let readiness = compute_readiness(&flows);
    let services = group_services(&flows);
    let cbom = build_cbom(&flows);
    let bundle = ReportBundle {
        title: req
            .title
            .unwrap_or_else(|| "PQC Dump Quantum Readiness Report".into()),
        generated_at: Utc::now().to_rfc3339(),
        session_id: req
            .session_id
            .map(|i| i.to_string())
            .unwrap_or_else(|| "all".into()),
        readiness,
        services,
        cbom,
        alert_count: alerts.len(),
    };

    let _ = db.audit("api", "report_generate", format!("{:?}", req.format));

    match req.format {
        ReportFormat::Json => Ok((
            [
                ("content-type", "application/json; charset=utf-8"),
                (
                    "content-disposition",
                    "attachment; filename=\"pqc-dump-report.json\"",
                ),
            ],
            bundle.to_json().unwrap_or_default(),
        )
            .into_response()),
        ReportFormat::Csv => Ok((
            [
                ("content-type", "text/csv; charset=utf-8"),
                (
                    "content-disposition",
                    "attachment; filename=\"pqc-dump-report.csv\"",
                ),
            ],
            bundle.to_csv(),
        )
            .into_response()),
        ReportFormat::Html => Ok((
            [
                ("content-type", "text/html; charset=utf-8"),
                (
                    "content-disposition",
                    "attachment; filename=\"pqc-dump-report.html\"",
                ),
            ],
            bundle.to_html(),
        )
            .into_response()),
        ReportFormat::Pdf => {
            let bytes = bundle.to_pdf();
            Ok((
                [
                    ("content-type", "application/pdf"),
                    (
                        "content-disposition",
                        "attachment; filename=\"pqc-dump-report.pdf\"",
                    ),
                ],
                bytes,
            )
                .into_response())
        }
    }
}

#[derive(Deserialize)]
struct WsQuery {
    token: Option<String>,
}

async fn ws_live(
    State(state): State<AppState>,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, (axum::http::StatusCode, &'static str)> {
    let token = q.token.unwrap_or_default();
    if !state.verify_token(&token) {
        return Err((axum::http::StatusCode::UNAUTHORIZED, "invalid token"));
    }
    Ok(ws.on_upgrade(move |socket| handle_ws(socket, state)))
}

async fn handle_ws(socket: WebSocket, state: AppState) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.live_tx.subscribe();

    // Confirm upgrade immediately so the UI knows the socket is live
    let hello = serde_json::json!({
        "type": "hello",
        "message": "websocket connected"
    })
    .to_string();
    if sender.send(Message::Text(hello.into())).await.is_err() {
        return;
    }

    let send_task = tokio::spawn(async move {
        loop {
            let ev = match rx.recv().await {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            let payload = match serde_json::to_string(&ev) {
                Ok(s) => s,
                Err(_) => continue,
            };
            if sender.send(Message::Text(payload.into())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }
    send_task.abort();
}
