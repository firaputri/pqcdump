use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Parallel to primary Flow.crypto.class — annotation only in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EncryptionState {
    Plaintext,
    Handshake,
    Encrypted,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IntelConfidence {
    High,
    Medium,
    Low,
    Unknown,
}

impl IntelConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HandshakeStatus {
    Complete,
    Partial,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KnowledgeStatus {
    Verified,
    Validated,
    Candidate,
    Unverified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelEvidenceItem {
    pub id: String,
    pub summary: String,
    pub packet_number: Option<u64>,
    pub field: Option<String>,
    pub length: Option<u64>,
    pub protocol: Option<String>,
    pub algorithm: Option<String>,
    pub category: Option<String>,
    pub confidence: IntelConfidence,
    pub provenance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeTimelineItem {
    pub seq: u32,
    pub message: String,
    pub packet_number: Option<u64>,
    pub timestamp: Option<DateTime<Utc>>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintHit {
    pub id: String,
    pub name: String,
    pub status: KnowledgeStatus,
    pub confidence: IntelConfidence,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgorithmRef {
    pub id: String,
    pub name: String,
    pub category: String,
    pub family: String,
    pub role: String,
}

/// Full additive intelligence result for one flow. Never mutates primary class.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoIntelligenceResult {
    pub flow_id: Uuid,
    pub session_id: Uuid,
    pub engine_version: String,
    pub knowledge_base_version: String,
    pub enabled: bool,
    /// Echo of existing primary classification (not recomputed as source of truth).
    pub primary_class: String,
    pub encryption_state: EncryptionState,
    pub confidence: IntelConfidence,
    pub confidence_reasons: Vec<String>,
    pub protocol: Option<String>,
    pub handshake_status: HandshakeStatus,
    pub handshake_timeline: Vec<HandshakeTimelineItem>,
    pub key_exchange: Vec<AlgorithmRef>,
    pub pqc_algorithms: Vec<AlgorithmRef>,
    pub classical_algorithms: Vec<AlgorithmRef>,
    pub bulk_encryption: Vec<AlgorithmRef>,
    pub authentication: Vec<AlgorithmRef>,
    pub fingerprints: Vec<FingerprintHit>,
    pub evidence: Vec<IntelEvidenceItem>,
    pub decryption_status: String,
    pub decryption_reason: String,
    pub candidate_fingerprint_id: Option<String>,
    pub analyzed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateFingerprint {
    pub id: String,
    pub status: KnowledgeStatus,
    pub confidence: IntelConfidence,
    pub protocol: Option<String>,
    pub summary: String,
    pub evidence_json: String,
    pub flow_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}
