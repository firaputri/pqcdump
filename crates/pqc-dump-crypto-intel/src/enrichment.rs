use chrono::Utc;
use pqc_dump_core::Flow;
use sha2::{Digest, Sha256};

use crate::models::{
    CandidateFingerprint, EncryptionState, IntelConfidence, KnowledgeStatus,
};

/// Build an unverified candidate when encrypted/unknown with no verified fingerprint.
pub fn maybe_candidate(
    flow: &Flow,
    encryption_state: EncryptionState,
    primary_unknown: bool,
    has_verified_fp: bool,
    protocol: Option<&str>,
    summary: &str,
) -> Option<CandidateFingerprint> {
    if has_verified_fp {
        return None;
    }
    if !matches!(
        encryption_state,
        EncryptionState::Encrypted | EncryptionState::Unknown | EncryptionState::Handshake
    ) && !primary_unknown
    {
        return None;
    }
    if !primary_unknown && !matches!(encryption_state, EncryptionState::Encrypted) {
        return None;
    }

    let material = format!(
        "{}|{}|{}:{}|{}:{}|{}",
        flow.flow.protocol,
        protocol.unwrap_or("-"),
        flow.flow.src.ip,
        flow.flow.src.port,
        flow.flow.dst.ip,
        flow.flow.dst.port,
        summary
    );
    let mut hasher = Sha256::new();
    hasher.update(material.as_bytes());
    let digest = hasher.finalize();
    let id = format!(
        "CF-{:04}",
        u16::from_be_bytes([digest[0], digest[1]]) % 10000
    );

    Some(CandidateFingerprint {
        id,
        status: KnowledgeStatus::Candidate,
        confidence: IntelConfidence::Low,
        protocol: protocol.map(|s| s.to_string()),
        summary: summary.to_string(),
        evidence_json: serde_json::json!({
            "protocol": flow.flow.protocol,
            "class": flow.crypto.class.as_str(),
            "packet_count": flow.packet_count,
            "note": "UNVERIFIED candidate — not used as primary knowledge"
        })
        .to_string(),
        flow_id: Some(flow.id),
        session_id: Some(flow.session_id),
        created_at: Utc::now(),
    })
}
