use crate::models::{
    EncryptionState, FingerprintHit, HandshakeStatus, IntelConfidence, KnowledgeStatus,
};

pub struct ConfidenceInput<'a> {
    pub encryption_state: EncryptionState,
    pub handshake_status: HandshakeStatus,
    pub fingerprint_hits: &'a [FingerprintHit],
    pub has_algorithm_evidence: bool,
    pub has_protocol: bool,
    pub primary_unknown: bool,
}

pub fn evaluate(input: ConfidenceInput<'_>) -> (IntelConfidence, Vec<String>) {
    let mut reasons = Vec::new();
    let mut score = 0i32;

    if input.has_protocol {
        score += 2;
        reasons.push("Protocol context identified".into());
    }
    match input.handshake_status {
        HandshakeStatus::Complete => {
            score += 3;
            reasons.push("Handshake timeline complete".into());
        }
        HandshakeStatus::Partial => {
            score += 1;
            reasons.push("Handshake timeline partial".into());
        }
        HandshakeStatus::None => {
            reasons.push("No handshake events".into());
        }
    }
    if input.has_algorithm_evidence {
        score += 3;
        reasons.push("Algorithm evidence present on flow".into());
    }
    let verified_fp = input
        .fingerprint_hits
        .iter()
        .any(|h| matches!(h.status, KnowledgeStatus::Verified | KnowledgeStatus::Validated));
    if verified_fp {
        score += 3;
        reasons.push("Verified fingerprint match".into());
    } else if !input.fingerprint_hits.is_empty() {
        score += 1;
        reasons.push("Fingerprint candidate match".into());
    }
    match input.encryption_state {
        EncryptionState::Encrypted | EncryptionState::Handshake => {
            score += 1;
            reasons.push(format!("Encryption state {:?}", input.encryption_state));
        }
        EncryptionState::Plaintext => {
            score += 1;
            reasons.push("Cleartext / plaintext state".into());
        }
        EncryptionState::Unknown => {}
    }

    if input.primary_unknown && !input.has_algorithm_evidence {
        reasons.push("Primary class UNKNOWN — no forced algorithm claim".into());
        return (IntelConfidence::Low, reasons);
    }

    let conf = if score >= 8 {
        IntelConfidence::High
    } else if score >= 5 {
        IntelConfidence::Medium
    } else if score >= 2 {
        IntelConfidence::Low
    } else {
        IntelConfidence::Unknown
    };
    (conf, reasons)
}
