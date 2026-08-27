//! Encrypt Analyzer — Quantum Readiness & Risk Assessment from CBOM inventory.
//!
//! Classifies each cryptographic inventory entry (from [`build_cbom`]) into:
//! Vulnerable, At Risk / Reduced, Safe, or Quantum-Ready, then aggregates
//! counts/percentages and emits a CycloneDX 1.6 cryptographic BOM.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{build_cbom, Algorithm, CbomEntry, Flow};

/// Quantum risk class for a CBOM algorithm occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumRiskClass {
    Vulnerable,
    AtRisk,
    Safe,
    QuantumReady,
}

impl QuantumRiskClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vulnerable => "vulnerable",
            Self::AtRisk => "at_risk",
            Self::Safe => "safe",
            Self::QuantumReady => "quantum_ready",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Vulnerable => "Vulnerable",
            Self::AtRisk => "At Risk / Reduced",
            Self::Safe => "Safe",
            Self::QuantumReady => "Quantum-Ready",
        }
    }

    fn readiness_weight(self) -> f32 {
        match self {
            Self::QuantumReady => 100.0,
            Self::Safe => 80.0,
            Self::AtRisk => 40.0,
            Self::Vulnerable => 8.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptAnalyzerItem {
    pub component: String,
    pub algorithm: String,
    pub family: String,
    pub occurrences: usize,
    pub risk: f32,
    pub quantum_safe: bool,
    pub hybrid: bool,
    pub quantum_class: QuantumRiskClass,
    pub quantum_class_label: String,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantumClassCounts {
    pub vulnerable: usize,
    pub at_risk: usize,
    pub safe: usize,
    pub quantum_ready: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantumClassPercents {
    pub vulnerable: f32,
    pub at_risk: f32,
    pub safe: f32,
    pub quantum_ready: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptAnalyzerReport {
    pub score: f32,
    pub grade: String,
    pub total_occurrences: usize,
    pub unique_algorithms: usize,
    pub counts: QuantumClassCounts,
    pub percents: QuantumClassPercents,
    pub items: Vec<EncryptAnalyzerItem>,
    pub recommendations: Vec<String>,
    pub source: String,
}

pub fn analyze_encrypt(flows: &[Flow]) -> EncryptAnalyzerReport {
    analyze_cbom(&build_cbom(flows))
}

pub fn analyze_cbom(cbom: &[CbomEntry]) -> EncryptAnalyzerReport {
    let mut items: Vec<EncryptAnalyzerItem> = cbom
        .iter()
        .map(|e| {
            let (quantum_class, rationale) = classify_cbom_entry(e);
            EncryptAnalyzerItem {
                component: e.component.clone(),
                algorithm: e.algorithm.clone(),
                family: e.family.clone(),
                occurrences: e.occurrences,
                risk: e.risk,
                quantum_safe: e.quantum_safe,
                hybrid: e.hybrid,
                quantum_class,
                quantum_class_label: quantum_class.label().into(),
                rationale,
            }
        })
        .collect();

    items.sort_by(|a, b| {
        class_rank(a.quantum_class)
            .cmp(&class_rank(b.quantum_class))
            .then_with(|| b.occurrences.cmp(&a.occurrences))
            .then_with(|| a.algorithm.cmp(&b.algorithm))
    });

    let total = items.iter().map(|i| i.occurrences).sum::<usize>();
    let n = total.max(1) as f32;

    let mut counts = QuantumClassCounts {
        vulnerable: 0,
        at_risk: 0,
        safe: 0,
        quantum_ready: 0,
    };
    let mut weighted = 0.0f32;
    for i in &items {
        weighted += i.quantum_class.readiness_weight() * i.occurrences as f32;
        match i.quantum_class {
            QuantumRiskClass::Vulnerable => counts.vulnerable += i.occurrences,
            QuantumRiskClass::AtRisk => counts.at_risk += i.occurrences,
            QuantumRiskClass::Safe => counts.safe += i.occurrences,
            QuantumRiskClass::QuantumReady => counts.quantum_ready += i.occurrences,
        }
    }

    let percents = QuantumClassPercents {
        vulnerable: counts.vulnerable as f32 / n * 100.0,
        at_risk: counts.at_risk as f32 / n * 100.0,
        safe: counts.safe as f32 / n * 100.0,
        quantum_ready: counts.quantum_ready as f32 / n * 100.0,
    };

    let score = if total == 0 {
        0.0
    } else {
        (weighted / n).clamp(0.0, 100.0)
    };

    let grade = match score {
        s if s >= 85.0 => "A",
        s if s >= 70.0 => "B",
        s if s >= 55.0 => "C",
        s if s >= 40.0 => "D",
        _ => "F",
    }
    .to_string();

    let unique_algorithms = {
        let mut names: Vec<&str> = items.iter().map(|i| i.algorithm.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        names.len()
    };

    let recs = recommendations(&counts, total);

    EncryptAnalyzerReport {
        score,
        grade,
        total_occurrences: total,
        unique_algorithms,
        counts,
        percents,
        recommendations: recs,
        items,
        source: "cbom".into(),
    }
}

fn class_rank(c: QuantumRiskClass) -> u8 {
    match c {
        QuantumRiskClass::Vulnerable => 0,
        QuantumRiskClass::AtRisk => 1,
        QuantumRiskClass::Safe => 2,
        QuantumRiskClass::QuantumReady => 3,
    }
}

fn classify_cbom_entry(entry: &CbomEntry) -> (QuantumRiskClass, String) {
    if entry.hybrid || entry.quantum_safe {
        if entry.hybrid {
            return (
                QuantumRiskClass::QuantumReady,
                "Hybrid classical+PQC key establishment — quantum-ready migration posture.".into(),
            );
        }
        return (
            QuantumRiskClass::QuantumReady,
            "Post-quantum algorithm (NIST PQC / equivalent) — resistant to Shor's algorithm."
                .into(),
        );
    }

    let id = Algorithm::normalize_name(&entry.algorithm);
    let family = entry.family.to_ascii_lowercase();

    if matches!(id.as_str(), "none" | "null") || entry.algorithm.eq_ignore_ascii_case("NONE") {
        return (
            QuantumRiskClass::Vulnerable,
            "No cryptography — cleartext is immediately exploitable.".into(),
        );
    }

    match id.as_str() {
        "rc4" | "3des" | "md5" | "sha1" | "rsa1024" | "dsa" => {
            return (
                QuantumRiskClass::Vulnerable,
                "Broken or deprecated algorithm — replace immediately.".into(),
            );
        }
        "mlkem512" | "mlkem768" | "mlkem1024" | "mldsa44" | "mldsa65" | "mldsa87" | "slhdsa"
        | "falcon512" | "ntru" | "bike" | "hqc" | "frodo" | "sntrup761"
        | "x25519mlkem768" | "x25519mlkem1024" | "secp256r1mlkem768" | "secp384r1mlkem1024"
        | "x448mlkem1024" => {
            return (
                QuantumRiskClass::QuantumReady,
                "Post-quantum or hybrid algorithm.".into(),
            );
        }
        "aes256gcm" | "aes256ctr" | "sha384" | "sha512" => {
            return (
                QuantumRiskClass::Safe,
                "Symmetric/hash with ~256-bit classical strength; Grover still leaves a high margin."
                    .into(),
            );
        }
        "chacha20poly1305" => {
            return (
                QuantumRiskClass::Safe,
                "256-bit AEAD; Grover reduces security but remains above 128-bit equivalent.".into(),
            );
        }
        "aes128gcm" | "aes128ccm" | "aes128ccm8" | "aes128ctr" | "aes128cbc" | "aes256cbc"
        | "sha256" => {
            return (
                QuantumRiskClass::AtRisk,
                "Classically acceptable but Grover-reduced (AES-128 / SHA-256 / CBC) — plan upgrade."
                    .into(),
            );
        }
        "rsa" | "rsa2048" | "rsa3072" | "rsa4096" | "rsa8192" | "rsakex" | "ecdsa" | "ecdhe"
        | "dhe" | "x25519" | "x448" | "ed25519" | "ed448" | "secp256r1" | "secp384r1"
        | "secp521r1" | "ffdhe2048" | "ffdhe3072" | "ffdhe4096" | "ffdhe6144" | "ffdhe8192" => {
            return (
                QuantumRiskClass::Vulnerable,
                "Public-key primitive broken by Shor's algorithm on a cryptographically relevant quantum computer."
                    .into(),
            );
        }
        _ => {}
    }

    if id.starts_with("sect") || id.starts_with("brainpool") || id.starts_with("secp") {
        return (
            QuantumRiskClass::Vulnerable,
            "Elliptic-curve group — Shor-vulnerable.".into(),
        );
    }

    if family.contains("keyexchange") || family.contains("authentication") {
        return (
            QuantumRiskClass::Vulnerable,
            "Classical public-key family — treat as Shor-vulnerable until a PQC/hybrid replacement is confirmed."
                .into(),
        );
    }
    if family.contains("bulk") {
        return (
            QuantumRiskClass::AtRisk,
            "Uncatalogued bulk cipher — Grover may reduce effective strength.".into(),
        );
    }
    if family.contains("hash") {
        return (
            QuantumRiskClass::AtRisk,
            "Uncatalogued hash — assume Grover-reduced until identified.".into(),
        );
    }

    (
        QuantumRiskClass::AtRisk,
        "Insufficient catalog match — conservative At Risk / Reduced classification.".into(),
    )
}

fn recommendations(counts: &QuantumClassCounts, total: usize) -> Vec<String> {
    let mut rec = Vec::new();
    if total == 0 {
        rec.push("Capture traffic or select a session so CBOM inventory can be assessed.".into());
        return rec;
    }
    if counts.vulnerable > 0 {
        rec.push(format!(
            "Replace {} Vulnerable occurrence(s): cleartext, broken ciphers, and Shor-vulnerable public-key (RSA/ECC/DH) with hybrid or PQC.",
            counts.vulnerable
        ));
    }
    if counts.at_risk > 0 {
        rec.push(format!(
            "Upgrade {} At Risk / Reduced occurrence(s) (typically AES-128, SHA-256, CBC) toward AES-256-GCM and SHA-384/512.",
            counts.at_risk
        ));
    }
    if counts.quantum_ready == 0 {
        rec.push(
            "No Quantum-Ready algorithms in inventory — introduce ML-KEM / ML-DSA or hybrid groups such as X25519MLKEM768."
                .into(),
        );
    }
    if counts.quantum_ready > 0 && counts.vulnerable == 0 && counts.at_risk == 0 {
        rec.push("Inventory is Quantum-Ready or Safe — keep CBOM/CycloneDX exports in the change-control loop.".into());
    }
    rec
}

/// CycloneDX 1.6 Cryptographic BOM derived from Encrypt Analyzer CBOM items.
pub fn cyclonedx_cbom(report: &EncryptAnalyzerReport, session_id: Option<&str>) -> serde_json::Value {
    let serial = format!("urn:uuid:{}", Uuid::new_v4());
    let timestamp = Utc::now().to_rfc3339();

    let components: Vec<serde_json::Value> = report
        .items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let bom_ref = format!("crypto-{}-{}", i, slug(&item.algorithm));
            let (primitive, asset_type) = cyclonedx_primitive(&item.family);
            let nist_level = nist_level(item.quantum_class, &item.algorithm);
            serde_json::json!({
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": item.algorithm,
                "description": format!("{} · {}", item.component, item.quantum_class_label),
                "cryptoProperties": {
                    "assetType": asset_type,
                    "algorithmProperties": {
                        "primitive": primitive,
                        "parameterSetIdentifier": item.algorithm,
                        "executionEnvironment": "unknown",
                        "implementationPlatform": "generic",
                        "nistQuantumSecurityLevel": nist_level,
                    }
                },
                "properties": [
                    { "name": "pqcdump:component", "value": item.component },
                    { "name": "pqcdump:family", "value": item.family },
                    { "name": "pqcdump:quantumClass", "value": item.quantum_class.as_str() },
                    { "name": "pqcdump:occurrences", "value": item.occurrences.to_string() },
                    { "name": "pqcdump:hybrid", "value": item.hybrid.to_string() },
                    { "name": "pqcdump:quantumSafe", "value": item.quantum_safe.to_string() },
                    { "name": "pqcdump:rationale", "value": item.rationale },
                ]
            })
        })
        .collect();

    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "name": "PQC Dump",
                "description": "Encrypt Analyzer cryptographic inventory (CBOM)"
            },
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "PQC Dump Encrypt Analyzer",
                    "version": "0.1.0"
                }]
            },
            "properties": [
                { "name": "pqcdump:sessionId", "value": session_id.unwrap_or("") },
                { "name": "pqcdump:score", "value": format!("{:.1}", report.score) },
                { "name": "pqcdump:grade", "value": report.grade },
                { "name": "pqcdump:source", "value": "cryptographic-inventory-cbom" }
            ]
        },
        "components": components
    })
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn cyclonedx_primitive(family: &str) -> (&'static str, &'static str) {
    match family {
        "KeyExchange" => ("kem", "algorithm"),
        "Authentication" => ("signature", "algorithm"),
        "BulkEncryption" => ("ae", "algorithm"),
        "Hash" => ("hash", "algorithm"),
        _ => ("other", "algorithm"),
    }
}

fn nist_level(class: QuantumRiskClass, algorithm: &str) -> u8 {
    let id = Algorithm::normalize_name(algorithm);
    match id.as_str() {
        "mlkem512" | "mldsa44" => 1,
        "mlkem768" | "mldsa65" | "x25519mlkem768" | "secp256r1mlkem768" => 3,
        "mlkem1024" | "mldsa87" | "slhdsa" | "x25519mlkem1024" | "secp384r1mlkem1024"
        | "x448mlkem1024" => 5,
        _ => match class {
            QuantumRiskClass::QuantumReady => 3,
            QuantumRiskClass::Safe => 2,
            QuantumRiskClass::AtRisk => 1,
            QuantumRiskClass::Vulnerable => 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(algo: &str, family: &str, qs: bool, hybrid: bool) -> CbomEntry {
        CbomEntry {
            component: "https".into(),
            algorithm: algo.into(),
            family: family.into(),
            quantum_safe: qs,
            hybrid,
            occurrences: 2,
            risk: 0.4,
        }
    }

    #[test]
    fn classifies_hybrid_as_quantum_ready() {
        let r = analyze_cbom(&[entry("X25519MLKEM768", "KeyExchange", true, true)]);
        assert_eq!(r.items[0].quantum_class, QuantumRiskClass::QuantumReady);
        assert_eq!(r.counts.quantum_ready, 2);
        assert!((r.percents.quantum_ready - 100.0).abs() < f32::EPSILON);
    }

    #[test]
    fn classifies_x25519_as_vulnerable() {
        let r = analyze_cbom(&[entry("X25519", "KeyExchange", false, false)]);
        assert_eq!(r.items[0].quantum_class, QuantumRiskClass::Vulnerable);
    }

    #[test]
    fn classifies_aes256_as_safe_and_aes128_at_risk() {
        let r = analyze_cbom(&[
            entry("AES-256-GCM", "BulkEncryption", false, false),
            entry("AES-128-GCM", "BulkEncryption", false, false),
        ]);
        let classes: Vec<_> = r.items.iter().map(|i| (i.algorithm.as_str(), i.quantum_class)).collect();
        assert!(classes.contains(&("AES-256-GCM", QuantumRiskClass::Safe)));
        assert!(classes.contains(&("AES-128-GCM", QuantumRiskClass::AtRisk)));
        assert_eq!(r.total_occurrences, 4);
        assert_eq!(r.percents.safe + r.percents.at_risk, 100.0);
    }

    #[test]
    fn cyclonedx_is_spec_1_6() {
        let r = analyze_cbom(&[entry("ML-KEM-768", "KeyExchange", true, false)]);
        let bom = cyclonedx_cbom(&r, Some("sess-1"));
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.6");
        assert_eq!(bom["components"][0]["type"], "cryptographic-asset");
    }
}
