//! Automated encryption strength assessment from observed algorithms and evidence.
//!
//! Current engine: heuristic rules (v1). Structured output is designed for a future
//! AI module that can replace or augment `score_algorithm` without API changes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    Algorithm, BaselinePolicy, Confidence, CryptoClass, EvidenceKind, Flow, HandshakeEvent,
};

pub const ENGINE_VERSION: &str = "1.1.0";
pub const ENGINE_MODE: &str = "heuristic_v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrengthTier {
    Critical,
    Weak,
    Moderate,
    Strong,
    QuantumSafe,
}

impl StrengthTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Weak => "weak",
            Self::Moderate => "moderate",
            Self::Strong => "strong",
            Self::QuantumSafe => "quantum_safe",
        }
    }

    pub fn base_score(&self) -> f32 {
        match self {
            Self::Critical => 10.0,
            Self::Weak => 32.0,
            Self::Moderate => 58.0,
            Self::Strong => 78.0,
            Self::QuantumSafe => 95.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrengthRole {
    KeyExchange,
    Authentication,
    BulkEncryption,
    Protocol,
}

impl StrengthRole {
    fn as_str(&self) -> &'static str {
        match self {
            Self::KeyExchange => "key_exchange",
            Self::Authentication => "authentication",
            Self::BulkEncryption => "bulk_encryption",
            Self::Protocol => "protocol",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgorithmStrengthFinding {
    pub algorithm: String,
    pub role: String,
    pub tier: StrengthTier,
    pub score: f32,
    pub quantum_vulnerable: bool,
    pub effective_bits: Option<u16>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrengthContext {
    pub packet_count: u64,
    pub evidence_count: usize,
    pub handshake_events: usize,
    pub confidence: Confidence,
    pub crypto_class: CryptoClass,
    pub service: Option<String>,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionStrengthReport {
    pub engine_version: String,
    pub engine_mode: String,
    pub flow_id: String,
    pub overall_score: f32,
    pub overall_grade: String,
    pub weakest_link: Option<String>,
    pub findings: Vec<AlgorithmStrengthFinding>,
    pub context: StrengthContext,
    pub recommendations: Vec<String>,
    pub stages: Vec<InspectionStage>,
    pub factors: Vec<ScoreFactor>,
    pub content_outcome: String,
    pub content_preview: Option<String>,
    /// Structured payload reserved for future AI augmentation.
    pub ai_ready: bool,
    pub tested_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionStage {
    pub step: u8,
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreFactor {
    pub name: String,
    pub weight: f32,
    pub score: f32,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStrengthSummary {
    pub engine_version: String,
    pub engine_mode: String,
    pub session_id: Option<String>,
    pub flow_count: usize,
    pub overall_score: f32,
    pub overall_grade: String,
    pub weakest_flow_id: Option<String>,
    pub weakest_flow_score: f32,
    pub tier_counts: TierCounts,
    pub top_findings: Vec<AlgorithmStrengthFinding>,
    pub recommendations: Vec<String>,
    pub ai_ready: bool,
    pub tested_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TierCounts {
    pub critical: usize,
    pub weak: usize,
    pub moderate: usize,
    pub strong: usize,
    pub quantum_safe: usize,
}

struct AlgoScore {
    tier: StrengthTier,
    score: f32,
    quantum_vulnerable: bool,
    effective_bits: Option<u16>,
    notes: Vec<String>,
}

/// Run automated strength test for a single flow.
pub fn analyze_flow_strength(
    flow: &Flow,
    policy: &BaselinePolicy,
    handshake: &[HandshakeEvent],
) -> EncryptionStrengthReport {
    let mut findings = Vec::new();

    for a in &flow.crypto.key_exchange {
        findings.push(finding_from_algo(a, StrengthRole::KeyExchange, policy));
    }
    for a in &flow.crypto.authentication {
        findings.push(finding_from_algo(a, StrengthRole::Authentication, policy));
    }
    for a in &flow.crypto.bulk_encryption {
        findings.push(finding_from_algo(a, StrengthRole::BulkEncryption, policy));
    }

    if findings.is_empty() {
        findings.push(protocol_finding(&flow.crypto.class, &flow.flow.protocol, policy));
    }

    // Evidence-based adjustments (cipher suite / key share context).
    for ev in &flow.crypto.evidence {
        if let Some(extra) = evidence_adjustment(&ev.summary, &ev.kind) {
            if let Some(f) = findings.iter_mut().find(|f| f.algorithm.eq_ignore_ascii_case(&extra.0))
            {
                f.notes.extend(extra.1);
                if extra.2 > f.score {
                    f.score = extra.2;
                    f.tier = tier_from_score(extra.2);
                }
            }
        }
    }

    let confidence_penalty = match flow.crypto.confidence {
        Confidence::High => 0.0,
        Confidence::Medium => 4.0,
        Confidence::Low => 10.0,
    };

    let (overall, weakest, factors) =
        compute_dynamic_score(flow, handshake, &findings, policy, confidence_penalty);

    let recommendations = build_recommendations(&findings, &flow.crypto.class, policy, overall);
    let (stages, content_outcome, content_preview) =
        build_inspection_pipeline(flow, handshake, &findings);

    EncryptionStrengthReport {
        engine_version: ENGINE_VERSION.into(),
        engine_mode: ENGINE_MODE.into(),
        flow_id: flow.id.to_string(),
        overall_grade: grade_from_score(overall),
        overall_score: (overall * 10.0).round() / 10.0,
        weakest_link: weakest,
        findings,
        context: StrengthContext {
            packet_count: flow.packet_count,
            evidence_count: flow.crypto.evidence.len(),
            handshake_events: handshake.len(),
            confidence: flow.crypto.confidence,
            crypto_class: flow.crypto.class,
            service: flow.service_name.clone(),
            protocol: flow.flow.protocol.clone(),
        },
        recommendations,
        stages,
        factors,
        content_outcome,
        content_preview,
        ai_ready: true,
        tested_at: Utc::now(),
    }
}

/// Aggregate strength across all flows in a session.
pub fn analyze_session_strength(
    flows: &[Flow],
    policy: &BaselinePolicy,
) -> SessionStrengthSummary {
    if flows.is_empty() {
        return SessionStrengthSummary {
            engine_version: ENGINE_VERSION.into(),
            engine_mode: ENGINE_MODE.into(),
            session_id: None,
            flow_count: 0,
            overall_score: 0.0,
            overall_grade: "F".into(),
            weakest_flow_id: None,
            weakest_flow_score: 0.0,
            tier_counts: TierCounts::default(),
            top_findings: vec![],
            recommendations: vec!["No flows to analyze.".into()],
            ai_ready: true,
            tested_at: Utc::now(),
        };
    }

    let reports: Vec<EncryptionStrengthReport> = flows
        .iter()
        .map(|f| analyze_flow_strength(f, policy, &[]))
        .collect();

    let mut tier_counts = TierCounts::default();
    let mut all_findings: Vec<AlgorithmStrengthFinding> = Vec::new();

    for r in &reports {
        for f in &r.findings {
            match f.tier {
                StrengthTier::Critical => tier_counts.critical += 1,
                StrengthTier::Weak => tier_counts.weak += 1,
                StrengthTier::Moderate => tier_counts.moderate += 1,
                StrengthTier::Strong => tier_counts.strong += 1,
                StrengthTier::QuantumSafe => tier_counts.quantum_safe += 1,
            }
            if !all_findings.iter().any(|x| {
                x.algorithm.eq_ignore_ascii_case(&f.algorithm) && x.role == f.role
            }) {
                all_findings.push(f.clone());
            }
        }
    }

    all_findings.sort_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal));
    let top_findings: Vec<_> = all_findings.into_iter().take(12).collect();

    let avg_score = reports.iter().map(|r| r.overall_score).sum::<f32>() / reports.len() as f32;
    let (weakest_flow_id, weakest_flow_score) = reports
        .iter()
        .min_by(|a, b| {
            a.overall_score
                .partial_cmp(&b.overall_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .map(|r| (Some(r.flow_id.clone()), r.overall_score))
        .unwrap_or((None, 0.0));

    let mut recommendations = Vec::new();
    if tier_counts.critical > 0 {
        recommendations.push(format!(
            "Replace {} critical-strength algorithm(s) immediately (RC4, 3DES, RSA-1024, NULL).",
            tier_counts.critical
        ));
    }
    if tier_counts.weak > 0 {
        recommendations.push(format!(
            "{} weak algorithm(s) detected — prioritize migration to AES-256-GCM / X25519MLKEM768.",
            tier_counts.weak
        ));
    }
    if tier_counts.quantum_safe == 0 && tier_counts.strong + tier_counts.moderate > 0 {
        recommendations.push(
            "No quantum-safe algorithms in session — plan hybrid KEM rollout.".into(),
        );
    }
    if recommendations.is_empty() {
        recommendations.push("Encryption posture is healthy — maintain CBOM monitoring.".into());
    }

    SessionStrengthSummary {
        engine_version: ENGINE_VERSION.into(),
        engine_mode: ENGINE_MODE.into(),
        session_id: flows.first().map(|f| f.session_id.to_string()),
        flow_count: flows.len(),
        overall_score: (avg_score * 10.0).round() / 10.0,
        overall_grade: grade_from_score(avg_score),
        weakest_flow_id,
        weakest_flow_score,
        tier_counts,
        top_findings,
        recommendations,
        ai_ready: true,
        tested_at: Utc::now(),
    }
}

fn compute_dynamic_score(
    flow: &Flow,
    handshake: &[HandshakeEvent],
    findings: &[AlgorithmStrengthFinding],
    policy: &BaselinePolicy,
    confidence_penalty: f32,
) -> (f32, Option<String>, Vec<ScoreFactor>) {
    let mean = |role: &str, default: f32| -> f32 {
        let xs: Vec<f32> = findings
            .iter()
            .filter(|f| f.role == role)
            .map(|f| f.score)
            .collect();
        if xs.is_empty() {
            default
        } else {
            xs.iter().sum::<f32>() / xs.len() as f32
        }
    };

    let kex = mean("key_exchange", 42.0);
    let auth = mean("authentication", 50.0);
    let bulk = mean("bulk_encryption", 48.0);

    let quantum = match flow.crypto.class {
        CryptoClass::Pqc => 96.0,
        CryptoClass::Hybrid => 90.0,
        CryptoClass::Classical => 38.0,
        CryptoClass::Unencrypted => 0.0,
        CryptoClass::Unknown => 28.0,
    };

    let offered_hybrid = findings.iter().any(|f| f.tier == StrengthTier::QuantumSafe);
    let selected_classical = findings.iter().any(|f| {
        f.role == "key_exchange"
            && !f.quantum_vulnerable == false
            && f.tier != StrengthTier::QuantumSafe
    }) || (offered_hybrid
        && matches!(flow.crypto.class, CryptoClass::Classical));
    let downgrade = if offered_hybrid && matches!(flow.crypto.class, CryptoClass::Classical) {
        25.0
    } else if offered_hybrid {
        88.0
    } else if selected_classical {
        40.0
    } else {
        55.0
    };

    let tls13 = flow.crypto.evidence.iter().any(|e| {
        let u = e.summary.to_uppercase();
        u.contains("TLS_AES") || u.contains("TLS 1.3") || u.contains("TLS_CHACHA")
    }) || findings.iter().any(|f| {
        matches!(
            f.algorithm.as_str(),
            "AES-256-GCM" | "AES-128-GCM" | "ChaCha20-Poly1305"
        )
    });
    let hygiene = if flow.crypto.class == CryptoClass::Unencrypted {
        5.0
    } else if tls13 {
        82.0
    } else if findings.iter().any(|f| f.tier == StrengthTier::Critical) {
        18.0
    } else {
        58.0
    };

    let fs = if findings.iter().any(|f| {
        f.role == "key_exchange"
            && (f.algorithm.contains("X25519")
                || f.algorithm.contains("ML-KEM")
                || f.algorithm.contains("ECDHE")
                || f.algorithm.contains("X448"))
    }) {
        86.0
    } else if flow.crypto.class == CryptoClass::Unencrypted {
        0.0
    } else {
        45.0
    };

    let completeness = {
        let mut s: f32 = 40.0;
        if !handshake.is_empty() {
            s += 20.0;
        }
        if flow.crypto.evidence.len() >= 2 {
            s += 15.0;
        }
        if flow.packet_count >= 8 {
            s += 10.0;
        }
        if flow.crypto.confidence == Confidence::High {
            s += 10.0;
        }
        s.min(100.0)
    };

    let policy_fit = if policy
        .banned_algorithms
        .iter()
        .any(|b| findings.iter().any(|f| f.algorithm.to_lowercase().contains(b)))
    {
        8.0
    } else if flow.crypto.class == CryptoClass::Unencrypted && !policy.allow_unencrypted {
        5.0
    } else {
        72.0
    };

    let mut factors = vec![
        ScoreFactor {
            name: "Key exchange".into(),
            weight: 0.22,
            score: kex,
            note: "Negotiated / offered KEX algorithms".into(),
        },
        ScoreFactor {
            name: "Bulk cipher".into(),
            weight: 0.14,
            score: bulk,
            note: "AEAD preferred over CBC/stream ciphers".into(),
        },
        ScoreFactor {
            name: "Authentication".into(),
            weight: 0.10,
            score: auth,
            note: "Signature / certificate algorithms".into(),
        },
        ScoreFactor {
            name: "Quantum posture".into(),
            weight: 0.20,
            score: quantum,
            note: "PQC / hybrid vs classical-only".into(),
        },
        ScoreFactor {
            name: "Hybrid negotiation".into(),
            weight: 0.10,
            score: downgrade,
            note: "Whether offered hybrid groups were actually selected".into(),
        },
        ScoreFactor {
            name: "Forward secrecy".into(),
            weight: 0.08,
            score: fs,
            note: "Ephemeral KEX present".into(),
        },
        ScoreFactor {
            name: "Protocol hygiene".into(),
            weight: 0.08,
            score: hygiene,
            note: "TLS 1.3 / AEAD vs legacy suites".into(),
        },
        ScoreFactor {
            name: "Evidence completeness".into(),
            weight: 0.05,
            score: completeness,
            note: "Handshake events, packets, and confidence".into(),
        },
        ScoreFactor {
            name: "Policy fit".into(),
            weight: 0.03,
            score: policy_fit,
            note: "Baseline banned algorithms and cleartext policy".into(),
        },
    ];

    let weight_sum: f32 = factors.iter().map(|f| f.weight).sum();
    let mut overall = factors.iter().map(|f| f.score * f.weight).sum::<f32>() / weight_sum;
    overall = (overall - confidence_penalty * 0.4).clamp(0.0, 100.0);

    if flow.crypto.class == CryptoClass::Unencrypted {
        overall = (overall * 0.15).min(12.0);
    }

    let weakest = factors
        .iter()
        .min_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
        .map(|f| format!("{} ({:.0})", f.name, f.score));

    for f in &mut factors {
        f.score = (f.score * 10.0).round() / 10.0;
    }

    (overall, weakest, factors)
}

fn finding_from_algo(
    algo: &Algorithm,
    role: StrengthRole,
    policy: &BaselinePolicy,
) -> AlgorithmStrengthFinding {
    let scored = score_algorithm(&algo.id, &algo.name, algo, role, policy);
    AlgorithmStrengthFinding {
        algorithm: algo.name.clone(),
        role: role.as_str().into(),
        tier: scored.tier,
        score: scored.score,
        quantum_vulnerable: scored.quantum_vulnerable,
        effective_bits: scored.effective_bits,
        notes: scored.notes,
    }
}

fn protocol_finding(
    class: &CryptoClass,
    protocol: &str,
    policy: &BaselinePolicy,
) -> AlgorithmStrengthFinding {
    let (tier, score, notes) = match class {
        CryptoClass::Unencrypted => (
            StrengthTier::Critical,
            0.0,
            vec!["Traffic is not encrypted.".into()],
        ),
        CryptoClass::Unknown => (
            StrengthTier::Weak,
            28.0,
            vec![
                "No algorithms identified — strength estimated from protocol metadata only.".into(),
            ],
        ),
        CryptoClass::Pqc => (
            StrengthTier::QuantumSafe,
            92.0,
            vec!["Post-quantum class detected without granular algorithm list.".into()],
        ),
        CryptoClass::Hybrid => (
            StrengthTier::Strong,
            80.0,
            vec!["Hybrid class detected without granular algorithm list.".into()],
        ),
        CryptoClass::Classical => (
            StrengthTier::Moderate,
            55.0,
            vec!["Classical encryption inferred — quantum-vulnerable.".into()],
        ),
    };

    let mut notes = notes;
    if policy.banned_algorithms.iter().any(|b| protocol.to_lowercase().contains(b)) {
        notes.push("Protocol matches a banned policy entry.".into());
    }

    AlgorithmStrengthFinding {
        algorithm: protocol.to_string(),
        role: StrengthRole::Protocol.as_str().into(),
        tier,
        score,
        quantum_vulnerable: !matches!(class, CryptoClass::Pqc | CryptoClass::Hybrid),
        effective_bits: None,
        notes,
    }
}

fn build_inspection_pipeline(
    flow: &Flow,
    handshake: &[HandshakeEvent],
    findings: &[AlgorithmStrengthFinding],
) -> (Vec<InspectionStage>, String, Option<String>) {
    let proto = flow.flow.protocol.to_uppercase();
    let banners: Vec<String> = flow
        .crypto
        .evidence
        .iter()
        .filter(|e| matches!(e.kind, EvidenceKind::CleartextBanner | EvidenceKind::CipherSuite | EvidenceKind::KeyShare))
        .map(|e| e.summary.clone())
        .collect();

    let captured = InspectionStage {
        step: 1,
        name: "Capture".into(),
        status: if flow.packet_count > 0 { "ok" } else { "blocked" }.into(),
        detail: format!(
            "{} packets, {} bytes, service {}",
            flow.packet_count,
            flow.byte_count,
            flow.service_name.as_deref().unwrap_or(&flow.flow.protocol)
        ),
    };

    let dissected = InspectionStage {
        step: 2,
        name: "Dissect".into(),
        status: if handshake.is_empty() && flow.crypto.evidence.is_empty() {
            "partial"
        } else {
            "ok"
        }
        .into(),
        detail: format!(
            "protocol {} · {} handshake event(s) · {} evidence field(s)",
            flow.flow.protocol,
            handshake.len(),
            flow.crypto.evidence.len()
        ),
    };

    let alg_names: Vec<String> = findings.iter().map(|f| f.algorithm.clone()).collect();
    let identified = InspectionStage {
        step: 3,
        name: "Identify algorithms".into(),
        status: if alg_names.is_empty() { "partial" } else { "ok" }.into(),
        detail: if alg_names.is_empty() {
            "No named algorithms yet — waiting for a complete handshake.".into()
        } else {
            alg_names.join(", ")
        },
    };

    let encrypted_transport = proto.contains("TLS")
        || proto.contains("SSL")
        || proto.contains("QUIC")
        || proto.contains("SSH")
        || matches!(
            flow.crypto.class,
            CryptoClass::Classical | CryptoClass::Hybrid | CryptoClass::Pqc
        );

    let (content_outcome, content_preview, inspect_status, inspect_detail) =
        if flow.crypto.class == CryptoClass::Unencrypted || !banners.is_empty() && !encrypted_transport
        {
            let preview = banners.first().cloned().or_else(|| {
                flow.crypto
                    .evidence
                    .first()
                    .map(|e| e.summary.clone())
            });
            (
                "plaintext".to_string(),
                preview.clone(),
                "ok",
                format!(
                    "Payload readable as plaintext. {}",
                    preview.unwrap_or_default()
                ),
            )
        } else if encrypted_transport {
            let cipher = findings
                .iter()
                .find(|f| f.role == "bulk_encryption")
                .map(|f| f.algorithm.as_str())
                .unwrap_or("encrypted record");
            (
                "ciphertext".to_string(),
                Some(format!("[cipher] {cipher} — application data not decrypted")),
                "blocked",
                format!(
                    "Encrypted transport ({proto}). Payload remains ciphertext; keys are not available and TLS is not decrypted."
                ),
            )
        } else {
            (
                "unavailable".to_string(),
                None,
                "partial",
                "No application payload extracted from this flow.".into(),
            )
        };

    let inspect = InspectionStage {
        step: 4,
        name: "Inspect payload".into(),
        status: inspect_status.into(),
        detail: inspect_detail,
    };

    let scored = InspectionStage {
        step: 5,
        name: "Score strength".into(),
        status: "ok".into(),
        detail: format!(
            "class {} · {} finding(s) · weakest {}",
            flow.crypto.class.as_str(),
            findings.len(),
            findings
                .iter()
                .min_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
                .map(|f| f.algorithm.as_str())
                .unwrap_or("—")
        ),
    };

    (
        vec![captured, dissected, identified, inspect, scored],
        content_outcome,
        content_preview,
    )
}

fn score_algorithm(
    id: &str,
    name: &str,
    algo: &Algorithm,
    role: StrengthRole,
    policy: &BaselinePolicy,
) -> AlgoScore {
    let norm = Algorithm::normalize_name(id);
    let mut notes = Vec::new();

    if policy
        .banned_algorithms
        .iter()
        .any(|b| norm.contains(b) || name.to_lowercase().contains(b))
    {
        notes.push("Listed in baseline policy banned_algorithms.".into());
        return AlgoScore {
            tier: StrengthTier::Critical,
            score: 5.0,
            quantum_vulnerable: true,
            effective_bits: None,
            notes,
        };
    }

    if algo.is_hybrid {
        notes.push("Hybrid classical+PQC — strong quantum migration posture.".into());
        return AlgoScore {
            tier: StrengthTier::QuantumSafe,
            score: 94.0,
            quantum_vulnerable: false,
            effective_bits: Some(768),
            notes,
        };
    }

    if algo.is_pqc {
        notes.push("Post-quantum algorithm — resistant to Shor's algorithm.".into());
        return AlgoScore {
            tier: StrengthTier::QuantumSafe,
            score: 96.0,
            quantum_vulnerable: false,
            effective_bits: effective_bits_for(&norm),
            notes,
        };
    }

    let (tier, score, bits, qvuln) = match norm.as_str() {
        // Critical
        "rc4" | "3des" | "null" | "rsa1024" | "md5" => (
            StrengthTier::Critical,
            8.0,
            Some(64),
            true,
        ),
        "sha1" if matches!(role, StrengthRole::Authentication) => {
            (StrengthTier::Critical, 15.0, Some(80), true)
        }
        // Weak
        "rsa" | "rsa2048" | "dhe" | "rsakex" => (StrengthTier::Weak, 35.0, Some(112), true),
        "aes128cbc" | "aes256cbc" | "sect163k1" | "sect163r1" | "sect163r2" => {
            (StrengthTier::Weak, 38.0, Some(128), true)
        }
        // Moderate
        "ecdhe" | "secp256r1" | "x25519" | "aes128gcm" | "aes128ccm" | "aes128ccm8"
        | "aes128ctr" | "ecdsa" | "ffdhe2048" | "ffdhe3072" => {
            (StrengthTier::Moderate, 62.0, Some(128), true)
        }
        // Strong
        "aes256gcm" | "chacha20poly1305" | "ed25519" | "ed448" | "x448" | "rsa3072"
        | "rsa4096" | "secp384r1" | "secp521r1" | "ffdhe4096" | "ffdhe6144" | "ffdhe8192"
        | "aes256ctr" => (StrengthTier::Strong, 82.0, Some(256), true),
        _ => {
            if name.to_uppercase().contains("TLS 1.3") || name.contains("TLS_AES") {
                notes.push("TLS 1.3 cipher suite — forward secrecy enabled.".into());
                (StrengthTier::Strong, 80.0, Some(256), true)
            } else {
                notes.push("Algorithm not in strength catalog — conservative score applied.".into());
                (StrengthTier::Moderate, 50.0, None, true)
            }
        }
    };

    if qvuln && !algo.is_pqc {
        notes.push("Vulnerable to future quantum attacks (Grover/Shor).".into());
    }
    if matches!(role, StrengthRole::KeyExchange) && tier.base_score() >= 58.0 {
        notes.push("Key exchange provides forward secrecy.".into());
    }

    AlgoScore {
        tier,
        score,
        quantum_vulnerable: qvuln,
        effective_bits: bits,
        notes,
    }
}

fn effective_bits_for(id: &str) -> Option<u16> {
    if id.contains("1024") {
        Some(1024)
    } else if id.contains("768") {
        Some(768)
    } else if id.contains("512") {
        Some(512)
    } else {
        None
    }
}

fn evidence_adjustment(summary: &str, kind: &EvidenceKind) -> Option<(String, Vec<String>, f32)> {
    let u = summary.to_uppercase();
    match kind {
        EvidenceKind::CipherSuite if u.contains("TLS_AES") => Some((
            if u.contains("256") {
                "AES-256-GCM".into()
            } else {
                "AES-128-GCM".into()
            },
            vec!["TLS 1.3 negotiated — modern AEAD cipher.".into()],
            85.0,
        )),
        EvidenceKind::KeyShare if u.contains("MLKEM") || u.contains("KYBER") => Some((
            "ML-KEM-768".into(),
            vec!["PQC key share observed in handshake.".into()],
            95.0,
        )),
        _ => None,
    }
}

fn tier_from_score(score: f32) -> StrengthTier {
    match score {
        s if s >= 88.0 => StrengthTier::QuantumSafe,
        s if s >= 72.0 => StrengthTier::Strong,
        s if s >= 48.0 => StrengthTier::Moderate,
        s if s >= 25.0 => StrengthTier::Weak,
        _ => StrengthTier::Critical,
    }
}

fn grade_from_score(score: f32) -> String {
    match score {
        s if s >= 90.0 => "A+",
        s if s >= 82.0 => "A",
        s if s >= 74.0 => "B",
        s if s >= 62.0 => "C",
        s if s >= 48.0 => "D",
        s if s >= 30.0 => "E",
        _ => "F",
    }
    .to_string()
}

fn build_recommendations(
    findings: &[AlgorithmStrengthFinding],
    class: &CryptoClass,
    policy: &BaselinePolicy,
    overall: f32,
) -> Vec<String> {
    let mut recs = Vec::new();

    if *class == CryptoClass::Unencrypted {
        recs.push("Enable TLS 1.3 immediately — traffic is fully cleartext.".into());
        return recs;
    }

    if findings.iter().any(|f| f.tier == StrengthTier::Critical) {
        recs.push("Remove critical algorithms (RC4, 3DES, RSA-1024, NULL cipher).".into());
    }
    if findings.iter().any(|f| f.tier == StrengthTier::Weak) {
        recs.push("Upgrade weak RSA/DHE/CBC suites to ECDHE + AES-256-GCM or ChaCha20.".into());
    }
    if findings.iter().all(|f| f.quantum_vulnerable) && !matches!(class, CryptoClass::Hybrid | CryptoClass::Pqc) {
        recs.push(
            "All observed algorithms are quantum-vulnerable — evaluate hybrid KEM (X25519MLKEM768)."
                .into(),
        );
    }
    if overall < policy.min_readiness_score {
        recs.push(format!(
            "Strength score {:.0} is below policy baseline {:.0}.",
            overall, policy.min_readiness_score
        ));
    }
    if *class == CryptoClass::Unknown {
        recs.push("Capture full TLS handshake to improve strength test accuracy.".into());
    }
    if recs.is_empty() {
        recs.push("Encryption strength is acceptable — schedule periodic re-tests.".into());
    }
    recs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Endpoint, FlowId, CryptoProfile};
    use uuid::Uuid;

    fn sample_flow(class: CryptoClass, kex: Vec<Algorithm>) -> Flow {
        Flow {
            id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            flow: FlowId {
                src: Endpoint {
                    ip: "10.0.0.1".into(),
                    port: 1234,
                    hostname: None,
                },
                dst: Endpoint {
                    ip: "10.0.0.2".into(),
                    port: 443,
                    hostname: None,
                },
                protocol: "TLS".into(),
            },
            service_name: Some("https".into()),
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            packet_count: 10,
            byte_count: 5000,
            latency_ms: Some(12.0),
            crypto: CryptoProfile {
                class,
                confidence: Confidence::High,
                key_exchange: kex,
                authentication: vec![],
                bulk_encryption: vec![Algorithm::known("aes256gcm").unwrap()],
                evidence: vec![],
                risk_score: 0.3,
            },
            tags: vec![],
        }
    }

    #[test]
    fn hybrid_scores_high() {
        let flow = sample_flow(
            CryptoClass::Hybrid,
            vec![Algorithm::known("x25519mlkem768").unwrap()],
        );
        let report = analyze_flow_strength(&flow, &BaselinePolicy::default(), &[]);
        assert!(report.overall_score >= 80.0);
        assert_eq!(report.findings[0].tier, StrengthTier::QuantumSafe);
    }

    #[test]
    fn rc4_scores_critical() {
        let flow = sample_flow(CryptoClass::Classical, vec![]);
        let mut flow = flow;
        flow.crypto.bulk_encryption = vec![Algorithm::known("rc4").unwrap()];
        let report = analyze_flow_strength(&flow, &BaselinePolicy::default(), &[]);
        assert!(report.findings.iter().any(|f| f.tier == StrengthTier::Critical));
    }

    #[test]
    fn unencrypted_scores_zero() {
        let mut flow = sample_flow(CryptoClass::Unencrypted, vec![]);
        flow.crypto.bulk_encryption.clear();
        let report = analyze_flow_strength(&flow, &BaselinePolicy::default(), &[]);
        assert!(report.overall_score <= 12.0);
    }
}
