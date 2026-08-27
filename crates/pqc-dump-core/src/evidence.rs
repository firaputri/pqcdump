use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Confidence;

/// Packet or field-level evidence backing a classification decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub kind: EvidenceKind,
    pub summary: String,
    pub packet_number: Option<u64>,
    pub frame_time: Option<DateTime<Utc>>,
    pub fields: Vec<EvidenceField>,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Handshake,
    CipherSuite,
    KeyShare,
    Certificate,
    CleartextBanner,
    Heuristic,
    Plugin,
    Policy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceField {
    pub name: String,
    pub value: String,
}

impl Evidence {
    pub fn cleartext(summary: impl Into<String>, packet: Option<u64>) -> Self {
        Self {
            id: uuid_like(),
            kind: EvidenceKind::CleartextBanner,
            summary: summary.into(),
            packet_number: packet,
            frame_time: None,
            fields: vec![],
            confidence: Confidence::High,
        }
    }

    pub fn cipher_suite(name: &str, packet: Option<u64>) -> Self {
        Self {
            id: uuid_like(),
            kind: EvidenceKind::CipherSuite,
            summary: format!("Negotiated cipher suite: {name}"),
            packet_number: packet,
            frame_time: None,
            fields: vec![EvidenceField {
                name: "cipher_suite".into(),
                value: name.into(),
            }],
            confidence: Confidence::High,
        }
    }

    pub fn key_share(group: &str, packet: Option<u64>) -> Self {
        Self {
            id: uuid_like(),
            kind: EvidenceKind::KeyShare,
            summary: format!("Key share group: {group}"),
            packet_number: packet,
            frame_time: None,
            fields: vec![EvidenceField {
                name: "named_group".into(),
                value: group.into(),
            }],
            confidence: Confidence::High,
        }
    }

    pub fn insufficient(summary: impl Into<String>) -> Self {
        Self {
            id: uuid_like(),
            kind: EvidenceKind::Heuristic,
            summary: summary.into(),
            packet_number: None,
            frame_time: None,
            fields: vec![],
            confidence: Confidence::Low,
        }
    }
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("ev-{t:x}")
}
