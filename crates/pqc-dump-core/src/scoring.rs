use serde::{Deserialize, Serialize};

use crate::{CryptoClass, Flow};

/// Quantum Readiness Score (0–100) and CBOM inventory entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantumReadiness {
    pub score: f32,
    pub grade: String,
    pub classical_pct: f32,
    pub hybrid_pct: f32,
    pub pqc_pct: f32,
    pub unencrypted_pct: f32,
    pub unknown_pct: f32,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomEntry {
    pub component: String,
    pub algorithm: String,
    pub family: String,
    pub quantum_safe: bool,
    pub hybrid: bool,
    pub occurrences: usize,
    pub risk: f32,
}

pub fn compute_readiness(flows: &[Flow]) -> QuantumReadiness {
    let n = flows.len().max(1) as f32;
    let mut counts = [0f32; 5]; // U C H P Unk
    for f in flows {
        let i = match f.crypto.class {
            CryptoClass::Unencrypted => 0,
            CryptoClass::Classical => 1,
            CryptoClass::Hybrid => 2,
            CryptoClass::Pqc => 3,
            CryptoClass::Unknown => 4,
        };
        counts[i] += 1.0;
    }

    let unencrypted_pct = counts[0] / n * 100.0;
    let classical_pct = counts[1] / n * 100.0;
    let hybrid_pct = counts[2] / n * 100.0;
    let pqc_pct = counts[3] / n * 100.0;
    let unknown_pct = counts[4] / n * 100.0;

    // Weighted readiness: PQC & Hybrid raise score; classical/unencrypted lower it.
    let score = (pqc_pct * 1.0 + hybrid_pct * 0.85 + classical_pct * 0.35 + unknown_pct * 0.25
        - unencrypted_pct * 0.5)
        .clamp(0.0, 100.0);

    let grade = match score {
        s if s >= 85.0 => "A",
        s if s >= 70.0 => "B",
        s if s >= 55.0 => "C",
        s if s >= 40.0 => "D",
        _ => "F",
    }
    .to_string();

    let mut recommendations = Vec::new();
    if unencrypted_pct > 0.0 {
        recommendations.push("Encrypt remaining cleartext services (TLS 1.3+)".into());
    }
    if classical_pct > 20.0 {
        recommendations.push(
            "Plan hybrid KEM migration (e.g. X25519MLKEM768) for classical key exchanges".into(),
        );
    }
    if hybrid_pct + pqc_pct < 50.0 {
        recommendations.push("Increase share of hybrid/PQC handshakes toward policy baseline".into());
    }
    if unknown_pct > 10.0 {
        recommendations.push("Improve protocol plugins / TShark dissectors for UNKNOWN flows".into());
    }
    if recommendations.is_empty() {
        recommendations.push("Maintain CBOM inventory and watch for downgrade alerts".into());
    }

    QuantumReadiness {
        score,
        grade,
        classical_pct,
        hybrid_pct,
        pqc_pct,
        unencrypted_pct,
        unknown_pct,
        recommendations,
    }
}

pub fn build_cbom(flows: &[Flow]) -> Vec<CbomEntry> {
    use std::collections::HashMap;
    let mut map: HashMap<String, CbomEntry> = HashMap::new();

    for f in flows {
        let component = f
            .service_name
            .clone()
            .unwrap_or_else(|| f.flow.protocol.clone());
        for a in f
            .crypto
            .key_exchange
            .iter()
            .chain(f.crypto.authentication.iter())
            .chain(f.crypto.bulk_encryption.iter())
        {
            let key = format!("{}::{}", component, a.id);
            let entry = map.entry(key).or_insert(CbomEntry {
                component: component.clone(),
                algorithm: a.name.clone(),
                family: format!("{:?}", a.family),
                quantum_safe: a.is_pqc,
                hybrid: a.is_hybrid,
                occurrences: 0,
                risk: f.crypto.risk_score,
            });
            entry.occurrences += 1;
            entry.risk = entry.risk.max(f.crypto.risk_score);
        }
        if f.crypto.key_exchange.is_empty()
            && f.crypto.authentication.is_empty()
            && f.crypto.bulk_encryption.is_empty()
            && f.crypto.class == CryptoClass::Unencrypted
        {
            let key = format!("{component}::cleartext");
            let entry = map.entry(key).or_insert(CbomEntry {
                component: component.clone(),
                algorithm: "NONE".into(),
                family: "Other".into(),
                quantum_safe: false,
                hybrid: false,
                occurrences: 0,
                risk: 1.0,
            });
            entry.occurrences += 1;
        }
    }

    let mut out: Vec<_> = map.into_values().collect();
    out.sort_by(|a, b| b.risk.partial_cmp(&a.risk).unwrap_or(std::cmp::Ordering::Equal));
    out
}
