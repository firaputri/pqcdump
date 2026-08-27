use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::Utc;
use parking_lot::RwLock;
use pqc_dump_capture::{
    analyze_pcap_file, handshake_for_flow, list_interfaces, packet_detail, packets_for_flow,
    packets_for_session, prepare_pcap_path, seed_demo_flows, session_plaintext, tshark_available,
    validate_pcap_bytes, which_capture_backend, CaptureBackend, CaptureConfig, CaptureHandle,
    FlowEvent, PacketLayerSummary, PacketView, TsharkCapture,
};
use pqc_dump_core::{
    analyze_encrypt, analyze_flow_strength, analyze_session_strength, build_cbom, compute_readiness,
    cyclonedx_cbom, evaluate_flow_policy, group_services, run_key_trial, BaselinePolicy,
    CryptoClass, EncryptAnalyzerReport, Flow,
    HandshakeEvent, KeyTrialReport, Session, SessionStatus,
};
use pqc_dump_db::Database;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    /// `std::sync::Mutex` keeps rusqlite `Connection` (`!Sync`) compatible with Axum state.
    pub db: Arc<Mutex<Database>>,
    pub token_hash: String,
    pub demo: bool,
    /// Additive Crypto Intelligence Layer (annotate-only). Safe if false.
    pub crypto_intel_enabled: bool,
    pub capture_cfg: CaptureConfig,
    pub active_capture: Arc<RwLock<Option<CaptureHandle>>>,
    pub handshakes: Arc<RwLock<HashMap<Uuid, Vec<HandshakeEvent>>>>,
    pub live_tx: tokio::sync::broadcast::Sender<LiveEvent>,
    pub active_session_id: Arc<RwLock<Option<Uuid>>>,
    pub activity_logs: Arc<RwLock<VecDeque<ActivityLog>>>,
    gateway_cache: Arc<RwLock<Option<(Instant, Vec<pqc_dump_core::Gateway>)>>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ActivityLog {
    pub ts: String,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    Flow { flow: Flow },
    Status { message: String },
    Packet {
        number: u64,
        summary: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        length: Option<u32>,
        #[serde(default)]
        content_kind: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        preview: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timestamp: Option<String>,
    },
    Log {
        level: String,
        message: String,
    },
    CaptureStats {
        received: u64,
        dropped: u64,
        captured: u64,
        receive_pct: f32,
        loss_pct: f32,
    },
}

fn capture_pct(received: u64, dropped: u64, captured: u64) -> (f32, f32) {
    let base = if received > 0 { received } else { captured };
    if base == 0 {
        return (0.0, 0.0);
    }
    let dropped = dropped.min(base);
    let kept = base.saturating_sub(dropped);
    (
        (kept as f32 / base as f32) * 100.0,
        (dropped as f32 / base as f32) * 100.0,
    )
}

impl AppState {
    pub fn new(data_dir: PathBuf, token: String, demo: bool) -> Result<Self> {
        let db = Database::open(&data_dir)?;
        db.audit("system", "startup", format!("data_dir={}", data_dir.display()))?;

        let crypto_intel_enabled = std::env::var("CRYPTO_INTELLIGENCE_ENABLED")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(true);

        let (live_tx, _) = tokio::sync::broadcast::channel(8192);
        let state = Self {
            db: Arc::new(Mutex::new(db)),
            token_hash: hash_token(&token),
            demo,
            crypto_intel_enabled,
            capture_cfg: CaptureConfig::default(),
            active_capture: Arc::new(RwLock::new(None)),
            handshakes: Arc::new(RwLock::new(HashMap::new())),
            live_tx,
            active_session_id: Arc::new(RwLock::new(None)),
            activity_logs: Arc::new(RwLock::new(VecDeque::with_capacity(512))),
            gateway_cache: Arc::new(RwLock::new(None)),
        };

        state.emit_log(
            "info",
            "system",
            format!(
                "PQC Dump API ready · crypto_intel={}",
                if crypto_intel_enabled { "on" } else { "off" }
            ),
        );

        state.reload_handshakes_from_db()?;
        let _ = state.finalize_orphaned_captures();

        if demo {
            state.seed_demo_session()?;
        }

        Ok(state)
    }

    pub fn verify_token(&self, presented: &str) -> bool {
        hash_token(presented) == self.token_hash
    }

    pub(crate) fn db(&self) -> std::sync::MutexGuard<'_, Database> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn emit_log(&self, level: &str, source: &str, message: impl Into<String>) {
        let message = message.into();
        let line = ActivityLog {
            ts: Utc::now().to_rfc3339(),
            level: level.into(),
            source: source.into(),
            message: message.clone(),
        };
        {
            let mut q = self.activity_logs.write();
            q.push_front(line);
            while q.len() > 1500 {
                q.pop_back();
            }
        }
        let _ = self.live_tx.send(LiveEvent::Log {
            level: level.into(),
            message: if source == "live" {
                message
            } else {
                format!("[{source}] {message}")
            },
        });
    }

    pub fn activity_log_snapshot(&self, limit: usize) -> Vec<ActivityLog> {
        self.activity_logs
            .read()
            .iter()
            .take(limit.clamp(1, 1500))
            .cloned()
            .collect()
    }

    /// After process restart, no tshark child remains — close stuck Capturing sessions.
    fn finalize_orphaned_captures(&self) -> Result<()> {
        let db = self.db();
        for mut s in db.list_sessions()? {
            if s.status != SessionStatus::Capturing {
                continue;
            }
            s.status = SessionStatus::Ready;
            s.ended_at = Some(Utc::now());
            if let Ok(flows) = db.list_flows(Some(s.id)) {
                s.flow_count = flows.len() as u64;
                s.packet_count = flows.iter().map(|f| f.packet_count).sum();
                s.quantum_readiness = Some(compute_readiness(&flows).score);
            }
            db.upsert_session(&s)?;
            db.audit("system", "capture_orphan_closed", format!("session={}", s.id))?;
        }
        Ok(())
    }

    fn reload_handshakes_from_db(&self) -> Result<()> {
        let rows = self.db().list_handshakes()?;
        let mut map = self.handshakes.write();
        map.clear();
        for (id, events) in rows {
            map.insert(id, events);
        }
        Ok(())
    }

    pub fn seed_demo_session(&self) -> Result<()> {
        let db = self.db();
        let sessions = db.list_sessions()?;
        if let Some(existing) = sessions.iter().find(|s| s.name == "Demo Session") {
            let flows = db.list_flows(Some(existing.id))?;
            let hs = db.list_handshakes()?;
            let flow_ids: std::collections::HashSet<_> = flows.iter().map(|f| f.id).collect();
            let has_hs = hs.iter().any(|(id, _)| flow_ids.contains(id));
            if has_hs {
                drop(db);
                self.reload_handshakes_from_db()?;
                *self.active_session_id.write() = Some(existing.id);
                return Ok(());
            }
            // Legacy demo without persisted handshakes — replace with a fresh seed
            db.delete_session(existing.id)?;
        }
        drop(db);

        let db = self.db();
        let id = Uuid::new_v4();
        let (flows, handshakes) = seed_demo_flows(id);
        let readiness = compute_readiness(&flows);
        let session = Session {
            id,
            name: "Demo Session".into(),
            interface: Some("demo".into()),
            bpf_filter: None,
            started_at: Utc::now(),
            ended_at: Some(Utc::now()),
            status: SessionStatus::Ready,
            pcapng_path: None,
            flow_count: flows.len() as u64,
            packet_count: flows.iter().map(|f| f.packet_count).sum(),
            quantum_readiness: Some(readiness.score),
            gateway_id: None,
            gateway_ip: None,
            subnet: None,
            host_ip: None,
            capture_source: Some("demo".into()),
        };
        db.upsert_session(&session)?;

        let policy = db.load_policy()?;
        for f in &flows {
            db.upsert_flow(f)?;
            let algs: Vec<String> = f
                .crypto
                .key_exchange
                .iter()
                .chain(f.crypto.authentication.iter())
                .chain(f.crypto.bulk_encryption.iter())
                .map(|a| a.name.clone())
                .collect();
            for a in evaluate_flow_policy(
                &policy,
                f.service_name.as_deref().unwrap_or("unknown"),
                f.crypto.class,
                &algs,
                &f.id.to_string(),
            ) {
                db.insert_alert(Some(id), &a)?;
            }
        }
        for (fid, events) in &handshakes {
            db.upsert_handshake(*fid, Some(id), events)?;
        }
        db.audit("system", "seed_demo", format!("session={id}"))?;
        drop(db);

        let mut hs = self.handshakes.write();
        for (fid, events) in handshakes {
            hs.insert(fid, events);
        }
        *self.active_session_id.write() = Some(id);
        Ok(())
    }

    pub async fn start_capture(
        &self,
        name: String,
        interface: String,
        bpf: Option<String>,
        gateway_id: Option<String>,
    ) -> Result<Session> {
        let mut interface = interface;
        let mut gateway_meta: Option<pqc_dump_core::Gateway> = None;
        if let Some(gid) = gateway_id.as_deref().filter(|s| !s.is_empty()) {
            let gw = self
                .gateways()
                .into_iter()
                .find(|g| g.id == gid)
                .ok_or_else(|| anyhow::anyhow!("gateway not found: {gid}"))?;
            if gw.capture_interface_id.trim().is_empty() {
                anyhow::bail!(
                    "No capture interface for gateway {} ({}). {}",
                    gw.gateway_ip,
                    gw.subnet,
                    gw.reason.unwrap_or_else(|| "TShark interface missing".into())
                );
            }
            if gw.status == "capture_unavailable" {
                anyhow::bail!(
                    "{}",
                    gw.reason.unwrap_or_else(|| "TShark/Npcap unavailable".into())
                );
            }
            interface = gw.capture_interface_id.clone();
            gateway_meta = Some(gw);
        }

        if interface.trim().is_empty() {
            anyhow::bail!("Select a gateway (or an interface in Advanced / Developer Mode)");
        }

        let backend = which_capture_backend(&self.capture_cfg).await;
        if matches!(backend, CaptureBackend::Unavailable) {
            anyhow::bail!(
                "TShark/Npcap unavailable — install Wireshark + Npcap and ensure tshark runs. No dummy capture is used."
            );
        }

        if gateway_meta.is_none() {
            let known = list_interfaces(&self.capture_cfg.tshark_path);
            if !known.is_empty() && !known.iter().any(|i| i.name == interface) {
                anyhow::bail!("Capture interface is not available to TShark: {interface}");
            }
        }

        let mut bpf = bpf;
        // Gateway monitoring must not inherit Advanced/Developer BPF presets
        // (e.g. "DNS only") — those drop host HTTPS that an unfiltered Wireshark
        // capture on the same NIC would still see.
        if gateway_meta.is_some() {
            bpf = None;
        }
        if bpf.as_deref().map(str::trim).unwrap_or("").is_empty() {
            if let Some(ref gw) = gateway_meta {
                bpf = Some(format!("net {}", gw.subnet));
            }
        }

        tracing::info!(
            interface = %interface,
            bpf = bpf.as_deref().unwrap_or("(none)"),
            gateway = gateway_meta.as_ref().map(|g| g.gateway_ip.as_str()).unwrap_or("-"),
            host_ip = gateway_meta.as_ref().and_then(|g| g.host_ip.as_deref()).unwrap_or("-"),
            "[CAPTURE] start"
        );

        // Replace any prior capture cleanly (avoids stuck Capturing sessions).
        let _ = self.stop_capture().await;

        let id = Uuid::new_v4();
        let pcap_path = { self.db().pcap_path_for(id) };

        let session = Session {
            id,
            name,
            interface: Some(interface.clone()),
            bpf_filter: bpf.clone(),
            started_at: Utc::now(),
            ended_at: None,
            status: SessionStatus::Capturing,
            pcapng_path: Some(pcap_path.to_string_lossy().to_string()),
            flow_count: 0,
            packet_count: 0,
            quantum_readiness: None,
            gateway_id: gateway_meta.as_ref().map(|g| g.id.clone()),
            gateway_ip: gateway_meta.as_ref().map(|g| g.gateway_ip.clone()),
            subnet: gateway_meta.as_ref().map(|g| g.subnet.clone()),
            host_ip: gateway_meta.as_ref().and_then(|g| g.host_ip.clone()),
            capture_source: Some(
                gateway_meta
                    .as_ref()
                    .map(|g| g.capture_interface_label.clone())
                    .unwrap_or_else(|| interface.clone()),
            ),
        };

        {
            let db = self.db();
            db.upsert_session(&session)?;
            db.audit(
                "api",
                "capture_start",
                format!(
                    "session={id} if={interface} gw={} backend={backend:?}",
                    gateway_meta
                        .as_ref()
                        .map(|g| g.gateway_ip.as_str())
                        .unwrap_or("-")
                ),
            )?;
        }
        *self.active_session_id.write() = Some(id);

        let engine = TsharkCapture::new(self.capture_cfg.clone());
        let bpf_label = bpf.clone();
        let (handle, mut rx) = engine
            .start(pqc_dump_capture::CaptureRequest {
                session_id: id,
                interface: interface.clone(),
                bpf_filter: bpf,
                pcapng_path: pcap_path,
            })
            .await
            .map_err(|e| {
                {
                    let db = self.db();
                    if let Ok(Some(mut sess)) = db.get_session(id) {
                        sess.status = SessionStatus::Error;
                        sess.ended_at = Some(Utc::now());
                        let _ = db.upsert_session(&sess);
                    }
                }
                e
            })?;

        let live_tx = self.live_tx.clone();
        let db = self.db.clone();
        let handshakes = self.handshakes.clone();
        let log_state = self.clone();
        tokio::spawn(async move {
            let mut seen_flows = std::collections::HashSet::<Uuid>::new();
            let mut flow_log_emits = 0u32;
            let mut last_received = 0u64;
            let mut last_dropped = 0u64;
            let mut last_captured = 0u64;
            loop {
                let ev = match rx.recv().await {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "live ingest lagged; continuing");
                        let _ = live_tx.send(LiveEvent::Status {
                            message: "resync".into(),
                        });
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                match ev {
                    FlowEvent::Flow { flow, handshake } => {
                        let db_bg = db.clone();
                        let flow_db = flow.clone();
                        let handshake_db = handshake.clone();
                        let sid = id;
                        let seen_insert = seen_flows.insert(flow.id);
                        tokio::task::spawn_blocking(move || {
                            let db = db_bg.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = db.upsert_flow(&flow_db);
                            if !handshake_db.is_empty() {
                                let _ = db.upsert_handshake(flow_db.id, Some(sid), &handshake_db);
                            }
                            if seen_insert {
                                if let Ok(Some(mut s)) = db.get_session(sid) {
                                    s.flow_count = s.flow_count.saturating_add(1);
                                    let _ = db.upsert_session(&s);
                                }
                                if let Ok(policy) = db.load_policy() {
                                    let algs: Vec<String> = flow_db
                                        .crypto
                                        .key_exchange
                                        .iter()
                                        .chain(flow_db.crypto.authentication.iter())
                                        .chain(flow_db.crypto.bulk_encryption.iter())
                                        .map(|a| a.name.clone())
                                        .collect();
                                    for a in evaluate_flow_policy(
                                        &policy,
                                        flow_db.service_name.as_deref().unwrap_or("unknown"),
                                        flow_db.crypto.class,
                                        &algs,
                                        &flow_db.id.to_string(),
                                    ) {
                                        let _ = db.insert_alert(Some(sid), &a);
                                    }
                                }
                            }
                        });
                        if !handshake.is_empty() {
                            handshakes.write().insert(flow.id, handshake.clone());
                        }
                        let _ = live_tx.send(LiveEvent::Flow { flow: flow.clone() });
                        // Additive intel — never blocks capture; never mutates primary class.
                        if log_state.crypto_intel_enabled {
                            let st = log_state.clone();
                            let f = flow.clone();
                            let hs = handshake.clone();
                            tokio::task::spawn_blocking(move || {
                                let _ = st.persist_crypto_intel(&f, &hs);
                            });
                        }
                        flow_log_emits = flow_log_emits.saturating_add(1);
                        let sample_log = flow_log_emits <= 25 || flow_log_emits % 30 == 0;
                        if sample_log
                            && (flow.crypto.class != pqc_dump_core::CryptoClass::Unknown
                                || !flow.crypto.key_exchange.is_empty()
                                || flow.crypto.class == pqc_dump_core::CryptoClass::Unencrypted)
                        {
                            let algs: Vec<_> = flow
                                .crypto
                                .key_exchange
                                .iter()
                                .chain(flow.crypto.authentication.iter())
                                .chain(flow.crypto.bulk_encryption.iter())
                                .map(|a| a.name.as_str())
                                .collect();
                            log_state.emit_log(
                                "info",
                                "live",
                                format!(
                                    "flow {} · {} · {}",
                                    flow.crypto.class.as_str(),
                                    flow.service_name.as_deref().unwrap_or(&flow.flow.protocol),
                                    if algs.is_empty() {
                                        "no algorithms".into()
                                    } else {
                                        algs.join(", ")
                                    }
                                ),
                            );
                        }
                    }
                    FlowEvent::PacketMeta {
                        number,
                        summary,
                        length,
                        content_kind,
                        preview,
                        timestamp,
                    } => {
                        // Do not lock SQLite per packet — that stalls the Tokio runtime
                        // and makes /api/health look "offline" during live capture.
                        if number == 1 || number % 25 == 0 {
                            let db_bg = db.clone();
                            tokio::task::spawn_blocking(move || {
                                let db = db_bg.lock().unwrap_or_else(|e| e.into_inner());
                                if let Ok(Some(mut s)) = db.get_session(id) {
                                    if number > s.packet_count {
                                        s.packet_count = number;
                                        let _ = db.upsert_session(&s);
                                    }
                                }
                            });
                        }
                        let _ = live_tx.send(LiveEvent::Packet {
                            number,
                            summary: summary.clone(),
                            length,
                            content_kind: content_kind.clone(),
                            preview: preview.clone(),
                            timestamp,
                        });
                        if content_kind == "plaintext"
                            || content_kind == "encrypted" && (number <= 120 || number % 10 == 0)
                            || number == 1
                            || number % 20 == 0
                        {
                            let outcome = if content_kind == "plaintext" {
                                "plaintext recovered"
                            } else if content_kind == "encrypted" {
                                "remains ciphertext"
                            } else {
                                "metadata only"
                            };
                            let detail = preview.unwrap_or(summary);
                            log_state.emit_log(
                                if content_kind == "plaintext" {
                                    "ok"
                                } else if content_kind == "encrypted" {
                                    "cipher"
                                } else {
                                    "info"
                                },
                                "live",
                                format!("#{number} {outcome} — {detail}"),
                            );
                        }
                    }
                    FlowEvent::Status(message) => {
                        let _ = live_tx.send(LiveEvent::Status { message });
                    }
                    FlowEvent::Error(message) => {
                        let _ = live_tx.send(LiveEvent::Status { message });
                    }
                    FlowEvent::CaptureStats {
                        received,
                        dropped,
                        captured,
                    } => {
                        if received > 0 {
                            last_received = received;
                            last_dropped = dropped;
                        }
                        last_captured = last_captured.max(captured);
                        let (receive_pct, loss_pct) =
                            capture_pct(last_received, last_dropped, last_captured);
                        let _ = live_tx.send(LiveEvent::CaptureStats {
                            received: last_received,
                            dropped: last_dropped,
                            captured: last_captured,
                            receive_pct,
                            loss_pct,
                        });
                    }
                }
            }
        });

        *self.active_capture.write() = Some(handle);
        self.emit_log(
            "info",
            "capture",
            format!(
                "collecting started · iface={} · bpf={}",
                interface,
                bpf_label.as_deref().unwrap_or("(none)")
            ),
        );
        Ok(session)
    }

    pub async fn stop_capture(&self) -> Result<()> {
        let handle = self.active_capture.write().take();
        if let Some(h) = handle {
            TsharkCapture::stop(&h).await?;
            let db = self.db();
            if let Ok(Some(mut s)) = db.get_session(h.session_id) {
                s.status = SessionStatus::Ready;
                s.ended_at = Some(Utc::now());
                let flows = db.list_flows(Some(h.session_id))?;
                s.flow_count = flows.len() as u64;
                let flow_pkts: u64 = flows.iter().map(|f| f.packet_count).sum();
                s.packet_count = s.packet_count.max(flow_pkts);
                s.quantum_readiness = Some(compute_readiness(&flows).score);
                db.upsert_session(&s)?;
                // Handshake/packet detail is reconstructed on demand from PCAPNG
                // (see handshake_for / packets_for_flow_id) — avoid blocking Stop.
            }
            db.audit("api", "capture_stop", format!("session={}", h.session_id))?;
            drop(db);
            self.emit_log("info", "capture", format!("collecting stopped · session={}", h.session_id));
        }
        Ok(())
    }

    /// Import a Wireshark PCAP/PCAPNG as a **new** session (does not stop or alter live capture).
    pub async fn import_pcap(
        &self,
        original_filename: String,
        bytes: Vec<u8>,
        display_name: Option<String>,
    ) -> Result<(Session, Vec<Flow>, serde_json::Value)> {
        validate_pcap_bytes(&original_filename, &bytes)?;
        if bytes.len() as u64 > self.capture_cfg.max_pcap_bytes {
            anyhow::bail!(
                "File too large ({} bytes). Max is {} bytes.",
                bytes.len(),
                self.capture_cfg.max_pcap_bytes
            );
        }
        if !tshark_available(&self.capture_cfg) {
            anyhow::bail!(
                "TShark unavailable — install Wireshark/TShark to analyze PCAP/PCAPNG offline."
            );
        }

        let id = Uuid::new_v4();
        let pcap_path = { self.db().pcap_path_for(id) };
        prepare_pcap_path(&pcap_path)?;
        std::fs::write(&pcap_path, &bytes).map_err(|e| {
            anyhow::anyhow!("Failed to store capture file: {e}")
        })?;

        let safe_name = original_filename
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&original_filename)
            .trim();
        let safe_name = if safe_name.is_empty() {
            "capture.pcapng"
        } else {
            safe_name
        };
        let session_name = display_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("PCAP Import · {safe_name}"));

        let mut session = Session {
            id,
            name: session_name,
            interface: None,
            bpf_filter: None,
            started_at: Utc::now(),
            ended_at: None,
            status: SessionStatus::Analyzing,
            pcapng_path: Some(pcap_path.to_string_lossy().to_string()),
            flow_count: 0,
            packet_count: 0,
            quantum_readiness: None,
            gateway_id: None,
            gateway_ip: None,
            subnet: None,
            host_ip: None,
            capture_source: Some(format!("PCAP Import · {safe_name}")),
        };
        {
            let db = self.db();
            db.upsert_session(&session)?;
            let _ = db.audit("api", "pcap_import_start", format!("session={id} file={safe_name}"));
        }

        let tshark = self.capture_cfg.tshark_path.clone();
        let analyze_path = pcap_path.clone();
        let analyzed = match tokio::task::spawn_blocking(move || {
            analyze_pcap_file(&tshark, &analyze_path, id)
        })
        .await
        {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => {
                let db = self.db();
                if let Ok(Some(mut s)) = db.get_session(id) {
                    s.status = SessionStatus::Error;
                    s.ended_at = Some(Utc::now());
                    let _ = db.upsert_session(&s);
                }
                let _ = std::fs::remove_file(&pcap_path);
                return Err(e);
            }
            Err(e) => {
                let db = self.db();
                if let Ok(Some(mut s)) = db.get_session(id) {
                    s.status = SessionStatus::Error;
                    s.ended_at = Some(Utc::now());
                    let _ = db.upsert_session(&s);
                }
                let _ = std::fs::remove_file(&pcap_path);
                anyhow::bail!("Offline analysis task failed: {e}");
            }
        };

        let flows: Vec<Flow> = {
            let db = self.db();
            for (flow, handshake) in &analyzed.flows {
                let _ = db.upsert_flow(flow);
                if !handshake.is_empty() {
                    let _ = db.upsert_handshake(flow.id, Some(id), handshake);
                }
                if !handshake.is_empty() {
                    self.handshakes.write().insert(flow.id, handshake.clone());
                }
            }
            let flows = analyzed.flows.iter().map(|(f, _)| f.clone()).collect::<Vec<_>>();
            session.status = SessionStatus::Ready;
            session.ended_at = Some(Utc::now());
            session.flow_count = flows.len() as u64;
            session.packet_count = analyzed.packet_count;
            session.quantum_readiness = Some(compute_readiness(&flows).score);
            db.upsert_session(&session)?;
            let _ = db.audit(
                "api",
                "pcap_import_done",
                format!(
                    "session={id} packets={} flows={}",
                    analyzed.packet_count,
                    flows.len()
                ),
            );
            flows
        };

        if self.crypto_intel_enabled {
            let st = self.clone();
            let pairs = analyzed.flows.clone();
            tokio::task::spawn_blocking(move || {
                for (flow, hs) in pairs {
                    let _ = st.persist_crypto_intel(&flow, &hs);
                }
            });
        }

        self.emit_log(
            "info",
            "pcap",
            format!(
                "PCAP import ready · {} · {} packets · {} flows",
                safe_name,
                analyzed.packet_count,
                flows.len()
            ),
        );

        let summary = serde_json::json!({
            "filename": safe_name,
            "packet_count": analyzed.packet_count,
            "flow_count": flows.len(),
            "pqc": analyzed.pqc,
            "hybrid": analyzed.hybrid,
            "classical": analyzed.classical,
            "unencrypted": analyzed.unencrypted,
            "unknown": analyzed.unknown,
        });
        Ok((session, flows, summary))
    }

    fn live_pcap_snapshot(&self) -> bool {
        self.active_capture.read().is_some()
    }

    pub fn packets_for_flow_id(&self, flow_id: Uuid, limit: usize) -> Result<Vec<PacketView>> {
        let (flow, path) = {
            let db = self.db();
            let flow = db
                .get_flow(flow_id)?
                .ok_or_else(|| anyhow::anyhow!("flow not found"))?;
            let session = db
                .get_session(flow.session_id)?
                .ok_or_else(|| anyhow::anyhow!("session not found"))?;
            let path = session
                .pcapng_path
                .map(PathBuf::from)
                .unwrap_or_else(|| db.pcap_path_for(flow.session_id));
            (flow, path)
        };
        let snapshot = self.live_pcap_snapshot();
        match packets_for_flow(&self.capture_cfg.tshark_path, &path, &flow, limit, snapshot) {
            Ok(pkts) if !pkts.is_empty() => {
                self.emit_log(
                    "info",
                    "inspect",
                    format!(
                        "flow {} · {} packet(s) dissected from pcap",
                        flow_id,
                        pkts.len()
                    ),
                );
                Ok(pkts)
            }
            other => {
                let fallback = packets_from_evidence(&flow);
                if fallback.is_empty() {
                    other
                } else {
                    self.emit_log(
                        "info",
                        "inspect",
                        format!(
                            "flow {} · pcap empty · {} evidence packet(s)",
                            flow_id,
                            fallback.len()
                        ),
                    );
                    Ok(fallback)
                }
            }
        }
    }

    pub fn packet_for_flow(
        &self,
        flow_id: Uuid,
        frame_number: u64,
        verbose: bool,
    ) -> Result<Option<PacketView>> {
        let path = {
            let db = self.db();
            let flow = db
                .get_flow(flow_id)?
                .ok_or_else(|| anyhow::anyhow!("flow not found"))?;
            let session = db
                .get_session(flow.session_id)?
                .ok_or_else(|| anyhow::anyhow!("session not found"))?;
            session
                .pcapng_path
                .map(PathBuf::from)
                .unwrap_or_else(|| db.pcap_path_for(flow.session_id))
        };
        packet_detail(
            &self.capture_cfg.tshark_path,
            &path,
            frame_number,
            self.live_pcap_snapshot(),
            verbose,
        )
        .map(|pkt| {
            if let Some(ref p) = pkt {
                self.emit_log(
                    if p.content_kind == "plaintext" {
                        "ok"
                    } else if p.content_kind == "encrypted" {
                        "cipher"
                    } else {
                        "info"
                    },
                    "inspect",
                    format!(
                        "pkt #{} · {} · {} · {}",
                        p.number,
                        p.protocol,
                        p.content_kind,
                        p.summary
                    ),
                );
            }
            pkt
        })
    }

    pub fn packets_for_session_id(&self, session_id: Uuid, limit: usize) -> Result<Vec<PacketView>> {
        let path = {
            let db = self.db();
            let session = db
                .get_session(session_id)?
                .ok_or_else(|| anyhow::anyhow!("session not found"))?;
            session
                .pcapng_path
                .map(PathBuf::from)
                .unwrap_or_else(|| db.pcap_path_for(session_id))
        };
        packets_for_session(
            &self.capture_cfg.tshark_path,
            &path,
            limit,
            self.live_pcap_snapshot(),
        )
    }

    pub fn plaintext_for_session_id(&self, session_id: Uuid, limit: usize) -> Result<Vec<PacketView>> {
        let path = {
            let db = self.db();
            let session = db
                .get_session(session_id)?
                .ok_or_else(|| anyhow::anyhow!("session not found"))?;
            session
                .pcapng_path
                .map(PathBuf::from)
                .unwrap_or_else(|| db.pcap_path_for(session_id))
        };
        session_plaintext(
            &self.capture_cfg.tshark_path,
            &path,
            limit,
            self.live_pcap_snapshot(),
        )
    }

    pub fn interfaces(&self) -> Vec<pqc_dump_capture::CaptureInterface> {
        list_interfaces(&self.capture_cfg.tshark_path)
    }

    pub fn gateways(&self) -> Vec<pqc_dump_core::Gateway> {
        {
            let cache = self.gateway_cache.read();
            if let Some((at, list)) = cache.as_ref() {
                if at.elapsed() < Duration::from_secs(120) {
                    return list.clone();
                }
            }
        }
        let list = pqc_dump_capture::discover_gateways(&self.capture_cfg);
        *self.gateway_cache.write() = Some((Instant::now(), list.clone()));
        list
    }

    pub fn services(&self, session_id: Option<Uuid>) -> Result<Vec<pqc_dump_core::ServiceSummary>> {
        let flows = self.db().list_flows(session_id)?;
        Ok(group_services(&flows))
    }

    pub fn readiness(&self, session_id: Option<Uuid>) -> Result<pqc_dump_core::QuantumReadiness> {
        let flows = self.db().list_flows(session_id)?;
        Ok(compute_readiness(&flows))
    }

    pub fn cbom(&self, session_id: Option<Uuid>) -> Result<Vec<pqc_dump_core::CbomEntry>> {
        let flows = self.db().list_flows(session_id)?;
        Ok(build_cbom(&flows))
    }

    pub fn encrypt_analyzer(&self, session_id: Option<Uuid>) -> Result<EncryptAnalyzerReport> {
        let flows = self.db().list_flows(session_id)?;
        Ok(analyze_encrypt(&flows))
    }

    pub fn encrypt_analyzer_cyclonedx(
        &self,
        session_id: Option<Uuid>,
    ) -> Result<serde_json::Value> {
        let report = self.encrypt_analyzer(session_id)?;
        let sid = session_id.map(|id| id.to_string());
        Ok(cyclonedx_cbom(&report, sid.as_deref()))
    }

    pub fn flow_strength(&self, flow_id: Uuid) -> Result<pqc_dump_core::EncryptionStrengthReport> {
        let (flow, policy) = {
            let db = self.db();
            let flow = db
                .get_flow(flow_id)?
                .ok_or_else(|| anyhow::anyhow!("flow not found"))?;
            let policy = db.load_policy()?;
            (flow, policy)
        };
        let handshake = self.handshake_for(flow_id);
        Ok(analyze_flow_strength(&flow, &policy, &handshake))
    }

    pub fn flow_key_trial(&self, flow_id: Uuid) -> Result<KeyTrialReport> {
        let flow = {
            let db = self.db();
            db.get_flow(flow_id)?
                .ok_or_else(|| anyhow::anyhow!("flow not found"))?
        };
        let handshake = self.handshake_for(flow_id);
        let report = run_key_trial(&flow, &handshake);
        for line in &report.logs {
            self.emit_log("info", "key-trial", line.clone());
        }
        Ok(report)
    }

    pub fn session_strength(
        &self,
        session_id: Option<Uuid>,
    ) -> Result<pqc_dump_core::SessionStrengthSummary> {
        let (flows, policy) = {
            let db = self.db();
            let flows = db.list_flows(session_id)?;
            let policy = db.load_policy()?;
            (flows, policy)
        };
        Ok(analyze_session_strength(&flows, &policy))
    }

    pub fn policy(&self) -> Result<BaselinePolicy> {
        self.db().load_policy()
    }

    pub fn save_policy(&self, p: BaselinePolicy) -> Result<()> {
        let db = self.db();
        db.save_policy(&p)?;
        // Re-evaluate alerts against current flows with new policy
        let flows = db.list_flows(None)?;
        for f in &flows {
            let algs: Vec<String> = f
                .crypto
                .key_exchange
                .iter()
                .chain(f.crypto.authentication.iter())
                .chain(f.crypto.bulk_encryption.iter())
                .map(|a| a.name.clone())
                .collect();
            for a in evaluate_flow_policy(
                &p,
                f.service_name.as_deref().unwrap_or("unknown"),
                f.crypto.class,
                &algs,
                &f.id.to_string(),
            ) {
                let _ = db.insert_alert(Some(f.session_id), &a);
            }
        }
        db.audit("api", "policy_update", &p.name)?;
        Ok(())
    }

    pub fn handshake_for(&self, flow_id: Uuid) -> Vec<HandshakeEvent> {
        if let Some(events) = self.handshakes.read().get(&flow_id).cloned() {
            if !events.is_empty() {
                return events;
            }
        }
        self.db().get_handshake(flow_id).unwrap_or_default()
    }

    /// Additive crypto intelligence for a flow. Never changes primary classification.
    pub fn persist_crypto_intel(&self, flow: &Flow, handshake: &[HandshakeEvent]) -> Result<()> {
        if !self.crypto_intel_enabled {
            return Ok(());
        }
        let (result, candidate) =
            pqc_dump_crypto_intel::analyze_flow_full(flow, handshake, true);
        let json = serde_json::to_string(&result)?;
        {
            let db = self.db();
            db.upsert_crypto_intel(flow.id, Some(flow.session_id), &json)?;
            if let Some(c) = candidate {
                let _ = db.upsert_crypto_candidate(
                    &c.id,
                    "candidate",
                    c.confidence.as_str(),
                    c.protocol.as_deref(),
                    &c.summary,
                    &c.evidence_json,
                    c.flow_id,
                    c.session_id,
                    &c.created_at.to_rfc3339(),
                );
            }
        }
        Ok(())
    }

    pub fn crypto_intel_for(
        &self,
        flow_id: Uuid,
    ) -> Result<pqc_dump_crypto_intel::CryptoIntelligenceResult> {
        let flow = self
            .db()
            .get_flow(flow_id)?
            .ok_or_else(|| anyhow::anyhow!("flow not found"))?;
        let handshake = self.handshake_for(flow_id);

        if let Ok(Some(cached)) = self.db().get_crypto_intel_json(flow_id) {
            if let Ok(parsed) =
                serde_json::from_str::<pqc_dump_crypto_intel::CryptoIntelligenceResult>(&cached)
            {
                let stale_proto = parsed
                    .protocol
                    .as_deref()
                    .map(|p| {
                        let u = p.to_ascii_uppercase();
                        u.contains("PQ-PTT") || u.contains("PQPTT")
                    })
                    .unwrap_or(false);
                if parsed.enabled == self.crypto_intel_enabled && !stale_proto {
                    return Ok(parsed);
                }
            }
        }

        let (result, candidate) =
            pqc_dump_crypto_intel::analyze_flow_full(&flow, &handshake, self.crypto_intel_enabled);
        if self.crypto_intel_enabled {
            if let Ok(json) = serde_json::to_string(&result) {
                let _ = self
                    .db()
                    .upsert_crypto_intel(flow.id, Some(flow.session_id), &json);
            }
            if let Some(c) = candidate {
                let _ = self.db().upsert_crypto_candidate(
                    &c.id,
                    "candidate",
                    c.confidence.as_str(),
                    c.protocol.as_deref(),
                    &c.summary,
                    &c.evidence_json,
                    c.flow_id,
                    c.session_id,
                    &c.created_at.to_rfc3339(),
                );
            }
        }
        Ok(result)
    }

    /// Offline PCAP reconstruct for inspector (explicit, not on every handshake GET).
    pub fn handshake_from_pcap(&self, flow_id: Uuid) -> Result<Vec<HandshakeEvent>> {
        let db = self.db();
        let flow = db
            .get_flow(flow_id)?
            .ok_or_else(|| anyhow::anyhow!("flow not found"))?;
        let session = db
            .get_session(flow.session_id)?
            .ok_or_else(|| anyhow::anyhow!("session not found"))?;
        let path = session
            .pcapng_path
            .map(PathBuf::from)
            .unwrap_or_else(|| db.pcap_path_for(flow.session_id));
        drop(db);
        let events = handshake_for_flow(
            &self.capture_cfg.tshark_path,
            &path,
            &flow,
            80,
            self.live_pcap_snapshot(),
        )?;
        if !events.is_empty() {
            let _ = self
                .db()
                .upsert_handshake(flow_id, Some(flow.session_id), &events);
            self.handshakes.write().insert(flow_id, events.clone());
        }
        Ok(events)
    }
}

fn packets_from_evidence(flow: &Flow) -> Vec<PacketView> {
    let src = format!("{}:{}", flow.flow.src.ip, flow.flow.src.port);
    let dst = format!("{}:{}", flow.flow.dst.ip, flow.flow.dst.port);
    let proto = flow.flow.protocol.clone();
    let kind = match flow.crypto.class {
        CryptoClass::Unencrypted => "plaintext",
        CryptoClass::Unknown => "metadata",
        _ => "encrypted",
    };
    flow.crypto
        .evidence
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let number = e.packet_number.unwrap_or(i as u64 + 1);
            let fields: Vec<(String, String)> = e
                .fields
                .iter()
                .map(|f| (f.name.clone(), f.value.clone()))
                .collect();
            PacketView {
                number,
                timestamp: e.frame_time.map(|t| t.to_rfc3339()),
                length: None,
                protocol: proto.clone(),
                src: src.clone(),
                dst: dst.clone(),
                summary: e.summary.clone(),
                layers: vec![PacketLayerSummary {
                    name: "Evidence".into(),
                    fields: fields.clone(),
                }],
                content_kind: kind.into(),
                content_text: Some(e.summary.clone()),
                encryption_note: Some(
                    "From flow evidence — full pcap dissection was skipped or empty.".into(),
                ),
                tree: vec![pqc_dump_capture::ProtoTreeNode {
                    label: e.summary.clone(),
                    children: fields
                        .into_iter()
                        .map(|(k, v)| pqc_dump_capture::ProtoTreeNode {
                            label: format!("{k}: {v}"),
                            children: vec![],
                        })
                        .collect(),
                }],
                hex_dump: vec![],
            }
        })
        .collect()
}

fn hash_token(t: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(t.as_bytes());
    hex_encode(hasher.finalize().as_slice())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
