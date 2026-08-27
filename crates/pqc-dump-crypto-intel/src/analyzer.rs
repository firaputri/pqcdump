use chrono::Utc;
use pqc_dump_core::{CryptoClass, Flow, HandshakeEvent};

use crate::confidence::{evaluate, ConfidenceInput};
use crate::enrichment::maybe_candidate;
use crate::fingerprint::{
    collect_aliases, collect_sizes_from_handshake, match_fingerprints, FingerprintContext,
};
use crate::handshake_intel::{analyze_handshake, messages_for_fingerprint};
use crate::knowledge::{KnowledgeBase, AlgorithmEntry};
use crate::models::{
    AlgorithmRef, CryptoIntelligenceResult, EncryptionState, HandshakeStatus, IntelConfidence,
    IntelEvidenceItem, KnowledgeStatus,
};
use crate::{ENGINE_VERSION, KB_VERSION};

#[derive(Debug, Clone)]
pub struct KnowledgeBaseVersion {
    pub knowledge_base: String,
    pub engine: String,
}

/// Analyze a flow + handshake without mutating primary classification.
pub fn analyze_flow(
    flow: &Flow,
    handshake: &[HandshakeEvent],
    enabled: bool,
) -> CryptoIntelligenceResult {
    analyze_flow_full(flow, handshake, enabled).0
}

/// Same as [`analyze_flow`], also returning an optional unverified candidate.
pub fn analyze_flow_full(
    flow: &Flow,
    handshake: &[HandshakeEvent],
    enabled: bool,
) -> (CryptoIntelligenceResult, Option<crate::models::CandidateFingerprint>) {
    let kb = KnowledgeBase::bundled();
    if !enabled {
        return (disabled_result(flow), None);
    }

    let (handshake_status, timeline) = analyze_handshake(handshake);
    let proto_hint = flow
        .service_name
        .clone()
        .unwrap_or_else(|| flow.flow.protocol.clone());
    // Port-based KB hits (e.g. 5005/5006) must not rename the observed transport.
    let protocol_entry =
        kb.find_protocol(&proto_hint, flow.flow.src.port, flow.flow.dst.port);
    let transport = flow.flow.protocol.clone();
    let transport_upper = transport.to_ascii_uppercase();
    // Display protocol = observed transport. KB names (e.g. PQ-PTT) stay on fingerprints only.
    let protocol_name = if transport_upper.contains("PQ-PTT") || transport_upper.contains("PQPTT") {
        Some("UDP".into())
    } else if matches!(
        transport_upper.as_str(),
        "UDP" | "TCP" | "IP" | "IPV6" | "DATA"
    ) || transport_upper.contains("UDP")
        || transport_upper.contains("TCP")
    {
        Some(if transport_upper == "DATA" {
            "UDP".into()
        } else {
            transport
        })
    } else {
        protocol_entry
            .map(|p| p.name.clone())
            .or_else(|| {
                if !transport.is_empty() {
                    Some(transport)
                } else if !proto_hint.is_empty() {
                    Some(proto_hint.clone())
                } else {
                    None
                }
            })
    };

    let aliases = collect_aliases(flow);
    let hs_msgs = messages_for_fingerprint(handshake);
    let sizes = collect_sizes_from_handshake(handshake);
    let ctx = FingerprintContext {
        aliases: aliases.clone(),
        handshake_messages: hs_msgs,
        protocol_id: protocol_entry.map(|p| p.id.as_str()),
        sizes,
    };
    let fingerprints = match_fingerprints(&kb, &ctx);

    let encryption_state = derive_encryption_state(flow, handshake_status);
    let primary_unknown = matches!(flow.crypto.class, CryptoClass::Unknown);

    let mut key_exchange = Vec::new();
    let mut pqc_algorithms = Vec::new();
    let mut classical_algorithms = Vec::new();
    let mut bulk_encryption = Vec::new();
    let mut authentication = Vec::new();
    let mut evidence = Vec::new();

    for a in &flow.crypto.key_exchange {
        push_alg(
            &kb,
            a.name.as_str(),
            "key_exchange",
            &mut key_exchange,
            &mut pqc_algorithms,
            &mut classical_algorithms,
        );
    }
    for a in &flow.crypto.authentication {
        push_alg(
            &kb,
            a.name.as_str(),
            "authentication",
            &mut authentication,
            &mut pqc_algorithms,
            &mut classical_algorithms,
        );
    }
    for a in &flow.crypto.bulk_encryption {
        push_alg(
            &kb,
            a.name.as_str(),
            "bulk_encryption",
            &mut bulk_encryption,
            &mut pqc_algorithms,
            &mut classical_algorithms,
        );
    }

    // Enrich from verified fingerprints (annotation only — no class overwrite).
    for hit in fingerprints.iter().filter(|h| {
        matches!(
            h.status,
            KnowledgeStatus::Verified | KnowledgeStatus::Validated
        )
    }) {
        if let Some(fp) = kb.fingerprints.iter().find(|f| f.id == hit.id) {
            for cid in &fp.candidate_algorithms {
                if let Some(entry) = kb.algorithm(cid) {
                    let role = entry.family.as_str();
                    let bucket = match role {
                        "key_exchange" => &mut key_exchange,
                        "bulk_encryption" => &mut bulk_encryption,
                        "authentication" => &mut authentication,
                        _ => &mut key_exchange,
                    };
                    push_entry(entry, role, bucket, &mut pqc_algorithms, &mut classical_algorithms);
                }
            }
            evidence.push(IntelEvidenceItem {
                id: format!("ev-fp-{}", hit.id),
                summary: format!("Fingerprint match: {}", hit.name),
                packet_number: None,
                field: Some("fingerprint".into()),
                length: None,
                protocol: protocol_name.clone(),
                algorithm: None,
                category: Some("fingerprint".into()),
                confidence: hit.confidence,
                provenance: "fingerprint".into(),
            });
        }
    }

    for e in &flow.crypto.evidence {
        evidence.push(IntelEvidenceItem {
            id: e.id.clone(),
            summary: e.summary.clone(),
            packet_number: e.packet_number,
            field: e.fields.first().map(|f| f.name.clone()),
            length: None,
            protocol: protocol_name.clone(),
            algorithm: e.fields.iter().find(|f| {
                f.name == "named_group" || f.name == "cipher_suite" || f.name == "algorithm"
            }).map(|f| f.value.clone()),
            category: Some(format!("{:?}", e.kind).to_ascii_lowercase()),
            confidence: map_conf(&e.confidence),
            provenance: "existing_parser".into(),
        });
    }

    let has_alg = !key_exchange.is_empty()
        || !bulk_encryption.is_empty()
        || !authentication.is_empty()
        || !flow.crypto.key_exchange.is_empty();

    let (confidence, confidence_reasons) = evaluate(ConfidenceInput {
        encryption_state,
        handshake_status,
        fingerprint_hits: &fingerprints,
        has_algorithm_evidence: has_alg,
        has_protocol: protocol_name.is_some(),
        primary_unknown,
    });

    let has_verified_fp = fingerprints.iter().any(|h| {
        matches!(
            h.status,
            KnowledgeStatus::Verified | KnowledgeStatus::Validated
        )
    });

    let candidate = maybe_candidate(
        flow,
        encryption_state,
        primary_unknown,
        has_verified_fp,
        protocol_name.as_deref(),
        &format!(
            "unknown crypto pattern · class={} · proto={}",
            flow.crypto.class.as_str(),
            flow.flow.protocol
        ),
    );

    if let Some(ref c) = candidate {
        evidence.push(IntelEvidenceItem {
            id: format!("ev-{}", c.id),
            summary: format!("Unknown crypto fingerprint candidate {}", c.id),
            packet_number: None,
            field: None,
            length: None,
            protocol: protocol_name.clone(),
            algorithm: Some("UNKNOWN".into()),
            category: Some("candidate".into()),
            confidence: IntelConfidence::Low,
            provenance: "enrichment".into(),
        });
    }

    let result = CryptoIntelligenceResult {
        flow_id: flow.id,
        session_id: flow.session_id,
        engine_version: ENGINE_VERSION.into(),
        knowledge_base_version: kb.version.clone(),
        enabled: true,
        primary_class: flow.crypto.class.as_str().into(),
        encryption_state,
        confidence,
        confidence_reasons,
        protocol: protocol_name,
        handshake_status,
        handshake_timeline: timeline,
        key_exchange,
        pqc_algorithms,
        classical_algorithms,
        bulk_encryption,
        authentication,
        fingerprints,
        evidence,
        decryption_status: "NOT_AVAILABLE".into(),
        decryption_reason: "Session key unavailable - PQC Dump detects and explains, does not decrypt".into(),
        candidate_fingerprint_id: candidate.as_ref().map(|c| c.id.clone()),
        analyzed_at: Utc::now(),
    };
    (result, candidate)
}

pub fn knowledge_versions() -> KnowledgeBaseVersion {
    KnowledgeBaseVersion {
        knowledge_base: KB_VERSION.into(),
        engine: ENGINE_VERSION.into(),
    }
}

fn disabled_result(flow: &Flow) -> CryptoIntelligenceResult {
    CryptoIntelligenceResult {
        flow_id: flow.id,
        session_id: flow.session_id,
        engine_version: ENGINE_VERSION.into(),
        knowledge_base_version: KB_VERSION.into(),
        enabled: false,
        primary_class: flow.crypto.class.as_str().into(),
        encryption_state: EncryptionState::Unknown,
        confidence: IntelConfidence::Unknown,
        confidence_reasons: vec!["Crypto Intelligence disabled by feature flag".into()],
        protocol: None,
        handshake_status: HandshakeStatus::None,
        handshake_timeline: vec![],
        key_exchange: vec![],
        pqc_algorithms: vec![],
        classical_algorithms: vec![],
        bulk_encryption: vec![],
        authentication: vec![],
        fingerprints: vec![],
        evidence: vec![],
        decryption_status: "NOT_AVAILABLE".into(),
        decryption_reason: "Crypto Intelligence disabled".into(),
        candidate_fingerprint_id: None,
        analyzed_at: Utc::now(),
    }
}

fn derive_encryption_state(flow: &Flow, hs: HandshakeStatus) -> EncryptionState {
    match flow.crypto.class {
        CryptoClass::Unencrypted => EncryptionState::Plaintext,
        CryptoClass::Unknown => {
            if matches!(hs, HandshakeStatus::Partial | HandshakeStatus::Complete) {
                EncryptionState::Handshake
            } else {
                EncryptionState::Encrypted
            }
        }
        CryptoClass::Classical | CryptoClass::Hybrid | CryptoClass::Pqc => {
            if matches!(hs, HandshakeStatus::Partial) && flow.packet_count < 4 {
                EncryptionState::Handshake
            } else {
                EncryptionState::Encrypted
            }
        }
    }
}

fn map_conf(c: &pqc_dump_core::Confidence) -> IntelConfidence {
    match c {
        pqc_dump_core::Confidence::High => IntelConfidence::High,
        pqc_dump_core::Confidence::Medium => IntelConfidence::Medium,
        pqc_dump_core::Confidence::Low => IntelConfidence::Low,
    }
}

fn push_alg(
    kb: &KnowledgeBase,
    name: &str,
    role: &str,
    primary: &mut Vec<AlgorithmRef>,
    pqc: &mut Vec<AlgorithmRef>,
    classical: &mut Vec<AlgorithmRef>,
) {
    if let Some(entry) = kb.find_algorithm_by_alias(name) {
        push_entry(entry, role, primary, pqc, classical);
    } else {
        let r = AlgorithmRef {
            id: format!("raw-{}", name.to_ascii_lowercase()),
            name: name.into(),
            category: "unknown".into(),
            family: role.into(),
            role: role.into(),
        };
        if !primary.iter().any(|x| x.name.eq_ignore_ascii_case(name)) {
            primary.push(r);
        }
    }
}

fn push_entry(
    entry: &AlgorithmEntry,
    role: &str,
    primary: &mut Vec<AlgorithmRef>,
    pqc: &mut Vec<AlgorithmRef>,
    classical: &mut Vec<AlgorithmRef>,
) {
    let r = AlgorithmRef {
        id: entry.id.clone(),
        name: entry.name.clone(),
        category: entry.category.clone(),
        family: entry.family.clone(),
        role: role.into(),
    };
    if !primary.iter().any(|x| x.id == r.id) {
        primary.push(r.clone());
    }
    if entry.is_pqc && !pqc.iter().any(|x| x.id == r.id) {
        pqc.push(r.clone());
    }
    if entry.is_classical && !classical.iter().any(|x| x.id == r.id) {
        classical.push(r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use pqc_dump_core::{
        Algorithm, AlgorithmFamily, Confidence, CryptoProfile, Endpoint, Evidence, FlowId,
    };
    use uuid::Uuid;

    fn sample_flow(class: CryptoClass, kex: &[&str]) -> Flow {
        let algs: Vec<Algorithm> = kex
            .iter()
            .map(|n| Algorithm {
                id: n.to_ascii_lowercase(),
                name: (*n).into(),
                family: AlgorithmFamily::KeyExchange,
                is_pqc: n.to_ascii_lowercase().contains("mlkem")
                    || n.to_ascii_lowercase().contains("kyber"),
                is_classical: n.to_ascii_lowercase().contains("x25519")
                    && !n.to_ascii_lowercase().contains("mlkem"),
                is_hybrid: n.to_ascii_lowercase().contains("x25519mlkem"),
            })
            .collect();
        Flow {
            id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            flow: FlowId {
                src: Endpoint {
                    ip: "172.16.23.166".into(),
                    port: 50000,
                    hostname: None,
                },
                dst: Endpoint {
                    ip: "1.2.3.4".into(),
                    port: 443,
                    hostname: None,
                },
                protocol: "TLS".into(),
            },
            service_name: Some("HTTPS".into()),
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            packet_count: 10,
            byte_count: 1000,
            latency_ms: None,
            crypto: CryptoProfile {
                class,
                confidence: Confidence::High,
                key_exchange: algs,
                authentication: vec![],
                bulk_encryption: vec![],
                evidence: vec![Evidence::key_share(kex.first().copied().unwrap_or("x25519"), Some(1))],
                risk_score: 0.2,
            },
            tags: vec![],
        }
    }

    #[test]
    fn hybrid_fingerprint_annotates_without_changing_class() {
        let flow = sample_flow(CryptoClass::Hybrid, &["X25519MLKEM768"]);
        let r = analyze_flow(&flow, &[], true);
        assert!(r.enabled);
        assert_eq!(r.primary_class, "HYBRID");
        assert!(!r.fingerprints.is_empty() || !r.key_exchange.is_empty());
        assert_eq!(r.decryption_status, "NOT_AVAILABLE");
    }

    #[test]
    fn disabled_flag_returns_safe_stub() {
        let flow = sample_flow(CryptoClass::Classical, &["x25519"]);
        let r = analyze_flow(&flow, &[], false);
        assert!(!r.enabled);
        assert!(r.fingerprints.is_empty());
    }
}
