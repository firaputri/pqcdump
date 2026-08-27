use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Algorithm, Confidence, CryptoClass, Evidence};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub ip: String,
    pub port: u16,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowId {
    pub src: Endpoint,
    pub dst: Endpoint,
    pub protocol: String,
}

impl FlowId {
    pub fn display(&self) -> String {
        format!(
            "{}:{} → {}:{} ({})",
            self.src.ip, self.src.port, self.dst.ip, self.dst.port, self.protocol
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoProfile {
    pub class: CryptoClass,
    pub confidence: Confidence,
    pub key_exchange: Vec<Algorithm>,
    pub authentication: Vec<Algorithm>,
    pub bulk_encryption: Vec<Algorithm>,
    pub evidence: Vec<Evidence>,
    pub risk_score: f32,
}

impl CryptoProfile {
    pub fn unknown() -> Self {
        crate::profile_from_parts(
            vec![],
            vec![],
            vec![],
            vec![],
            true,
            crate::ClassifyHints::default(),
        )
    }

    pub fn classify(
        key_exchange: Vec<Algorithm>,
        authentication: Vec<Algorithm>,
        bulk_encryption: Vec<Algorithm>,
        evidence: Vec<Evidence>,
        unencrypted: bool,
    ) -> Self {
        Self::classify_with_hints(
            key_exchange,
            authentication,
            bulk_encryption,
            evidence,
            unencrypted,
            crate::ClassifyHints::default(),
        )
    }

    pub fn classify_with_hints(
        key_exchange: Vec<Algorithm>,
        authentication: Vec<Algorithm>,
        bulk_encryption: Vec<Algorithm>,
        evidence: Vec<Evidence>,
        unencrypted: bool,
        hints: crate::ClassifyHints,
    ) -> Self {
        crate::profile_from_parts(
            key_exchange,
            authentication,
            bulk_encryption,
            evidence,
            unencrypted,
            hints,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub id: Uuid,
    pub session_id: Uuid,
    pub flow: FlowId,
    pub service_name: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub packet_count: u64,
    pub byte_count: u64,
    pub latency_ms: Option<f64>,
    pub crypto: CryptoProfile,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeEvent {
    pub seq: u32,
    pub timestamp: DateTime<Utc>,
    pub direction: Direction,
    pub message: String,
    pub details: Vec<(String, String)>,
    pub packet_number: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    ClientToServer,
    ServerToClient,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: Uuid,
    pub name: String,
    pub interface: Option<String>,
    pub bpf_filter: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub status: SessionStatus,
    pub pcapng_path: Option<String>,
    pub flow_count: u64,
    pub packet_count: u64,
    pub quantum_readiness: Option<f32>,
    #[serde(default)]
    pub gateway_id: Option<String>,
    #[serde(default)]
    pub gateway_ip: Option<String>,
    #[serde(default)]
    pub subnet: Option<String>,
    #[serde(default)]
    pub host_ip: Option<String>,
    #[serde(default)]
    pub capture_source: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Capturing,
    Stopped,
    Analyzing,
    Ready,
    Error,
}
