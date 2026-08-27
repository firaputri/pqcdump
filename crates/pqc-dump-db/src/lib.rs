//! SQLite persistence for sessions, flows, alerts, and audit events.
//! Raw packets live in PCAPNG files referenced by `sessions.pcapng_path`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use pqc_dump_core::{
    apply_primary_class, backfill_session_algorithms, has_crypto_algorithms, inherit_handshake_crypto,
    handshake_peer_key, merge_crypto_algorithms, Alert, BaselinePolicy, Flow, HandshakeEvent,
    Session, SessionStatus,
};
use rusqlite::{params, Connection};
use uuid::Uuid;

pub struct Database {
    conn: Connection,
    data_dir: PathBuf,
}

impl Database {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(data_dir.join("captures"))?;
        std::fs::create_dir_all(data_dir.join("reports"))?;

        let db_path = data_dir.join("sessions.db");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("open sqlite {}", db_path.display()))?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        let db = Self { conn, data_dir };
        db.migrate()?;
        Ok(db)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                interface TEXT,
                bpf_filter TEXT,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                status TEXT NOT NULL,
                pcapng_path TEXT,
                flow_count INTEGER NOT NULL DEFAULT 0,
                packet_count INTEGER NOT NULL DEFAULT 0,
                quantum_readiness REAL
            );

            CREATE TABLE IF NOT EXISTS flows (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                session_id TEXT,
                json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT
            );

            CREATE TABLE IF NOT EXISTS policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS handshakes (
                flow_id TEXT PRIMARY KEY,
                session_id TEXT,
                json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS crypto_intel_results (
                flow_id TEXT PRIMARY KEY,
                session_id TEXT,
                json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS crypto_intel_candidates (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                confidence TEXT NOT NULL,
                protocol TEXT,
                summary TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                flow_id TEXT,
                session_id TEXT,
                created_at TEXT NOT NULL
            );
            "#,
        )?;
        self.ensure_session_gateway_columns()?;
        Ok(())
    }

    fn ensure_session_gateway_columns(&self) -> Result<()> {
        let existing = self.session_columns()?;
        for (col, decl) in [
            ("gateway_id", "TEXT"),
            ("gateway_ip", "TEXT"),
            ("subnet", "TEXT"),
            ("host_ip", "TEXT"),
            ("capture_source", "TEXT"),
        ] {
            if !existing.iter().any(|c| c.eq_ignore_ascii_case(col)) {
                self.conn
                    .execute(&format!("ALTER TABLE sessions ADD COLUMN {col} {decl}"), [])?;
            }
        }
        Ok(())
    }

    fn session_columns(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(sessions)")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn upsert_session(&self, s: &Session) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO sessions
               (id, name, interface, bpf_filter, started_at, ended_at, status, pcapng_path, flow_count, packet_count, quantum_readiness, gateway_id, gateway_ip, subnet, host_ip, capture_source)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
               ON CONFLICT(id) DO UPDATE SET
                 name=excluded.name,
                 interface=excluded.interface,
                 bpf_filter=excluded.bpf_filter,
                 ended_at=excluded.ended_at,
                 status=excluded.status,
                 pcapng_path=excluded.pcapng_path,
                 flow_count=excluded.flow_count,
                 packet_count=excluded.packet_count,
                 quantum_readiness=excluded.quantum_readiness,
                 gateway_id=excluded.gateway_id,
                 gateway_ip=excluded.gateway_ip,
                 subnet=excluded.subnet,
                 host_ip=excluded.host_ip,
                 capture_source=excluded.capture_source
            "#,
            params![
                s.id.to_string(),
                s.name,
                s.interface,
                s.bpf_filter,
                s.started_at.to_rfc3339(),
                s.ended_at.map(|t| t.to_rfc3339()),
                status_str(s.status),
                s.pcapng_path,
                s.flow_count as i64,
                s.packet_count as i64,
                s.quantum_readiness,
                s.gateway_id,
                s.gateway_ip,
                s.subnet,
                s.host_ip,
                s.capture_source,
            ],
        )?;
        Ok(())
    }

    pub fn list_sessions(&self) -> Result<Vec<Session>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, interface, bpf_filter, started_at, ended_at, status, pcapng_path, flow_count, packet_count, quantum_readiness, gateway_id, gateway_ip, subnet, host_ip, capture_source FROM sessions ORDER BY started_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Session {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                name: row.get(1)?,
                interface: row.get(2)?,
                bpf_filter: row.get(3)?,
                started_at: parse_dt(&row.get::<_, String>(4)?),
                ended_at: row
                    .get::<_, Option<String>>(5)?
                    .as_deref()
                    .map(parse_dt),
                status: parse_status(&row.get::<_, String>(6)?),
                pcapng_path: row.get(7)?,
                flow_count: row.get::<_, i64>(8)? as u64,
                packet_count: row.get::<_, i64>(9)? as u64,
                quantum_readiness: row.get(10)?,
                gateway_id: row.get(11)?,
                gateway_ip: row.get(12)?,
                subnet: row.get(13)?,
                host_ip: row.get(14)?,
                capture_source: row.get(15)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn get_session(&self, id: Uuid) -> Result<Option<Session>> {
        Ok(self
            .list_sessions()?
            .into_iter()
            .find(|s| s.id == id))
    }

    pub fn upsert_flow(&self, flow: &Flow) -> Result<()> {
        let mut flow = flow.clone();
        apply_primary_class(&mut flow);
        if let Ok(Some(existing)) = self.get_flow(flow.id) {
            merge_crypto_algorithms(&mut flow, &existing);
            apply_primary_class(&mut flow);
        }
        if !has_crypto_algorithms(&flow) {
            let needs_peer = self.get_flow(flow.id)?.is_none();
            if needs_peer {
                if let Some(key) = handshake_peer_key(&flow) {
                    if let Ok(siblings) = self.decode_session_flows(flow.session_id) {
                        if let Some(donor) = siblings
                            .iter()
                            .filter(|s| {
                                s.id != flow.id
                                    && has_crypto_algorithms(s)
                                    && handshake_peer_key(s).as_deref() == Some(key.as_str())
                            })
                            .max_by_key(|s| {
                                s.crypto.key_exchange.len()
                                    + s.crypto.authentication.len()
                                    + s.crypto.bulk_encryption.len()
                            })
                        {
                            inherit_handshake_crypto(&mut flow, donor);
                        }
                    }
                }
            }
        }
        let json = serde_json::to_string(&flow)?;
        self.conn.execute(
            r#"INSERT INTO flows (id, session_id, json) VALUES (?1,?2,?3)
               ON CONFLICT(id) DO UPDATE SET json=excluded.json"#,
            params![flow.id.to_string(), flow.session_id.to_string(), json],
        )?;
        Ok(())
    }

    pub fn list_flows(&self, session_id: Option<Uuid>) -> Result<Vec<Flow>> {
        let mut out: Vec<Flow> = Vec::new();
        if let Some(sid) = session_id {
            let mut stmt = self
                .conn
                .prepare("SELECT json FROM flows WHERE session_id = ?1")?;
            let rows = stmt.query_map(params![sid.to_string()], |row| {
                let json: String = row.get(0)?;
                Ok(json)
            })?;
            for r in rows.flatten() {
                if let Ok(f) = decode_flow(&r) {
                    out.push(f);
                }
            }
        } else {
            let mut stmt = self.conn.prepare("SELECT json FROM flows")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for r in rows.flatten() {
                if let Ok(f) = decode_flow(&r) {
                    out.push(f);
                }
            }
        }
        out.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        backfill_session_algorithms(&mut out);
        Ok(out)
    }

    fn decode_session_flows(&self, session_id: Uuid) -> Result<Vec<Flow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT json FROM flows WHERE session_id = ?1")?;
        let rows = stmt.query_map(params![session_id.to_string()], |row| {
            let json: String = row.get(0)?;
            Ok(json)
        })?;
        let mut out = Vec::new();
        for r in rows.flatten() {
            if let Ok(f) = decode_flow(&r) {
                out.push(f);
            }
        }
        Ok(out)
    }

    pub fn get_flow(&self, id: Uuid) -> Result<Option<Flow>> {
        let mut stmt = self.conn.prepare("SELECT json FROM flows WHERE id = ?1")?;
        let mut rows = stmt.query(params![id.to_string()])?;
        if let Some(row) = rows.next()? {
            let json: String = row.get(0)?;
            return Ok(decode_flow(&json).ok());
        }
        Ok(None)
    }

    pub fn insert_alert(&self, session_id: Option<Uuid>, alert: &Alert) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO alerts (id, session_id, json, created_at) VALUES (?1,?2,?3,?4)",
            params![
                alert.id,
                session_id.map(|i| i.to_string()),
                serde_json::to_string(alert)?,
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_alerts(&self) -> Result<Vec<Alert>> {
        let mut stmt = self
            .conn
            .prepare("SELECT json FROM alerts ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows
            .flatten()
            .filter_map(|j| serde_json::from_str(&j).ok())
            .collect())
    }

    pub fn audit(&self, actor: &str, action: &str, detail: impl AsRef<str>) -> Result<()> {
        self.conn.execute(
            "INSERT INTO audit_log (ts, actor, action, detail) VALUES (?1,?2,?3,?4)",
            params![
                Utc::now().to_rfc3339(),
                actor,
                action,
                detail.as_ref()
            ],
        )?;
        Ok(())
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT ts, actor, action, detail FROM audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(AuditEvent {
                ts: row.get(0)?,
                actor: row.get(1)?,
                action: row.get(2)?,
                detail: row.get(3)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn save_policy(&self, policy: &BaselinePolicy) -> Result<()> {
        self.conn.execute(
            "INSERT INTO policy (id, json) VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET json=excluded.json",
            params![serde_json::to_string(policy)?],
        )?;
        Ok(())
    }

    pub fn load_policy(&self) -> Result<BaselinePolicy> {
        let mut stmt = self.conn.prepare("SELECT json FROM policy WHERE id = 1")?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            let json: String = row.get(0)?;
            return Ok(serde_json::from_str(&json).unwrap_or_default());
        }
        let p = BaselinePolicy::default();
        self.save_policy(&p)?;
        Ok(p)
    }

    pub fn pcap_path_for(&self, session_id: Uuid) -> PathBuf {
        self.data_dir
            .join("captures")
            .join(format!("{session_id}.pcapng"))
    }

    pub fn upsert_handshake(
        &self,
        flow_id: Uuid,
        session_id: Option<Uuid>,
        events: &[HandshakeEvent],
    ) -> Result<()> {
        // Merge with existing so thinner live emits don't wipe richer history.
        let mut merged = self.get_handshake(flow_id).unwrap_or_default();
        for ev in events {
            let dup = merged.iter().any(|e| {
                e.packet_number == ev.packet_number
                    && e.message == ev.message
                    && e.seq == ev.seq
            });
            if !dup {
                merged.push(ev.clone());
            }
        }
        merged.sort_by(|a, b| {
            a.seq
                .cmp(&b.seq)
                .then_with(|| a.packet_number.cmp(&b.packet_number))
        });
        // Re-number seq for display stability
        for (i, ev) in merged.iter_mut().enumerate() {
            ev.seq = (i + 1) as u32;
        }

        self.conn.execute(
            r#"INSERT INTO handshakes (flow_id, session_id, json) VALUES (?1,?2,?3)
               ON CONFLICT(flow_id) DO UPDATE SET json=excluded.json, session_id=COALESCE(excluded.session_id, handshakes.session_id)"#,
            params![
                flow_id.to_string(),
                session_id.map(|i| i.to_string()),
                serde_json::to_string(&merged)?,
            ],
        )?;
        Ok(())
    }

    pub fn get_handshake(&self, flow_id: Uuid) -> Result<Vec<HandshakeEvent>> {
        let mut stmt = self
            .conn
            .prepare("SELECT json FROM handshakes WHERE flow_id = ?1")?;
        let mut rows = stmt.query(params![flow_id.to_string()])?;
        if let Some(row) = rows.next()? {
            let json: String = row.get(0)?;
            return Ok(serde_json::from_str(&json).unwrap_or_default());
        }
        Ok(vec![])
    }

    pub fn list_handshakes(&self) -> Result<Vec<(Uuid, Vec<HandshakeEvent>)>> {
        let mut stmt = self.conn.prepare("SELECT flow_id, json FROM handshakes")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows.flatten() {
            if let (Ok(id), Ok(events)) = (
                Uuid::parse_str(&row.0),
                serde_json::from_str::<Vec<HandshakeEvent>>(&row.1),
            ) {
                out.push((id, events));
            }
        }
        Ok(out)
    }

    pub fn delete_session(&self, id: Uuid) -> Result<()> {
        let sid = id.to_string();
        self.conn
            .execute("DELETE FROM handshakes WHERE session_id = ?1", params![sid])?;
        self.conn
            .execute("DELETE FROM alerts WHERE session_id = ?1", params![sid])?;
        self.conn
            .execute("DELETE FROM flows WHERE session_id = ?1", params![sid])?;
        self.conn
            .execute("DELETE FROM sessions WHERE id = ?1", params![sid])?;
        Ok(())
    }

    pub fn list_alerts_for_session(&self, session_id: Option<Uuid>) -> Result<Vec<Alert>> {
        if let Some(sid) = session_id {
            let mut stmt = self.conn.prepare(
                "SELECT json FROM alerts WHERE session_id = ?1 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map(params![sid.to_string()], |row| row.get::<_, String>(0))?;
            return Ok(rows
                .flatten()
                .filter_map(|j| serde_json::from_str(&j).ok())
                .collect());
        }
        self.list_alerts()
    }

    /// Additive Crypto Intelligence cache (JSON blob). Does not alter flows table.
    pub fn upsert_crypto_intel(&self, flow_id: Uuid, session_id: Option<Uuid>, json: &str) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO crypto_intel_results (flow_id, session_id, json, updated_at)
               VALUES (?1, ?2, ?3, ?4)
               ON CONFLICT(flow_id) DO UPDATE SET
                 json=excluded.json,
                 session_id=COALESCE(excluded.session_id, crypto_intel_results.session_id),
                 updated_at=excluded.updated_at"#,
            params![
                flow_id.to_string(),
                session_id.map(|i| i.to_string()),
                json,
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn get_crypto_intel_json(&self, flow_id: Uuid) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT json FROM crypto_intel_results WHERE flow_id=?1")?;
        let mut rows = stmt.query(params![flow_id.to_string()])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn upsert_crypto_candidate(
        &self,
        id: &str,
        status: &str,
        confidence: &str,
        protocol: Option<&str>,
        summary: &str,
        evidence_json: &str,
        flow_id: Option<Uuid>,
        session_id: Option<Uuid>,
        created_at: &str,
    ) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO crypto_intel_candidates
               (id, status, confidence, protocol, summary, evidence_json, flow_id, session_id, created_at)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
               ON CONFLICT(id) DO UPDATE SET
                 status=excluded.status,
                 confidence=excluded.confidence,
                 summary=excluded.summary,
                 evidence_json=excluded.evidence_json,
                 flow_id=COALESCE(excluded.flow_id, crypto_intel_candidates.flow_id),
                 session_id=COALESCE(excluded.session_id, crypto_intel_candidates.session_id)"#,
            params![
                id,
                status,
                confidence,
                protocol,
                summary,
                evidence_json,
                flow_id.map(|i| i.to_string()),
                session_id.map(|i| i.to_string()),
                created_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_crypto_candidates(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, status, confidence, protocol, summary, evidence_json, flow_id, session_id, created_at
             FROM crypto_intel_candidates ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "status": row.get::<_, String>(1)?,
                "confidence": row.get::<_, String>(2)?,
                "protocol": row.get::<_, Option<String>>(3)?,
                "summary": row.get::<_, String>(4)?,
                "evidence_json": row.get::<_, String>(5)?,
                "flow_id": row.get::<_, Option<String>>(6)?,
                "session_id": row.get::<_, Option<String>>(7)?,
                "created_at": row.get::<_, String>(8)?,
            }))
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AuditEvent {
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub detail: Option<String>,
}

fn decode_flow(json: &str) -> Result<Flow, serde_json::Error> {
    let mut flow: Flow = serde_json::from_str(json)?;
    apply_primary_class(&mut flow);
    Ok(flow)
}

fn status_str(s: SessionStatus) -> &'static str {
    match s {
        SessionStatus::Capturing => "capturing",
        SessionStatus::Stopped => "stopped",
        SessionStatus::Analyzing => "analyzing",
        SessionStatus::Ready => "ready",
        SessionStatus::Error => "error",
    }
}

fn parse_status(s: &str) -> SessionStatus {
    match s {
        "capturing" => SessionStatus::Capturing,
        "analyzing" => SessionStatus::Analyzing,
        "ready" => SessionStatus::Ready,
        "error" => SessionStatus::Error,
        _ => SessionStatus::Stopped,
    }
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}
