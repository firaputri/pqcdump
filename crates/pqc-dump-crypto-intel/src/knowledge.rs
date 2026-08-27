use serde::Deserialize;

use crate::models::KnowledgeStatus;

const ALGORITHMS_JSON: &str = include_str!("../knowledge/algorithms.json");
const PROTOCOLS_JSON: &str = include_str!("../knowledge/protocols.json");
const FINGERPRINTS_JSON: &str = include_str!("../knowledge/fingerprints.json");

#[derive(Debug, Clone, Deserialize)]
pub struct AlgorithmEntry {
    pub id: String,
    pub name: String,
    pub aliases: Vec<String>,
    pub category: String,
    pub family: String,
    #[serde(default)]
    pub is_pqc: bool,
    #[serde(default)]
    pub is_classical: bool,
    #[serde(default)]
    pub is_hybrid: bool,
    #[serde(default)]
    pub key_bytes: Option<u32>,
    #[serde(default)]
    pub public_key_bytes: Option<u32>,
    #[serde(default)]
    pub ciphertext_bytes: Option<u32>,
    #[serde(default)]
    pub signature_bytes: Option<u32>,
    #[serde(default)]
    pub nonce_bytes: Option<u32>,
    #[serde(default)]
    pub tag_bytes: Option<u32>,
    #[serde(default)]
    pub protocol_context: Vec<String>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProtocolEntry {
    pub id: String,
    pub name: String,
    pub aliases: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub handshake_messages: Vec<String>,
    #[serde(default)]
    pub supports_pqc: bool,
    #[serde(default)]
    pub supports_hybrid: bool,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FingerprintEntry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub protocol_ids: Vec<String>,
    #[serde(default)]
    pub required_aliases: Vec<String>,
    #[serde(default)]
    pub required_aliases_any: Vec<String>,
    #[serde(default)]
    pub exclude_aliases_any: Vec<String>,
    #[serde(default)]
    pub handshake_sequence: Vec<String>,
    #[serde(default)]
    pub supporting_sizes: Vec<u32>,
    #[serde(default)]
    pub candidate_algorithms: Vec<String>,
    #[serde(default)]
    pub classification_hint: Option<String>,
    #[serde(default)]
    pub confidence: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AlgorithmsFile {
    version: String,
    algorithms: Vec<AlgorithmEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct ProtocolsFile {
    #[allow(dead_code)]
    version: String,
    protocols: Vec<ProtocolEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct FingerprintsFile {
    #[allow(dead_code)]
    version: String,
    fingerprints: Vec<FingerprintEntry>,
}

#[derive(Debug, Clone)]
pub struct KnowledgeBase {
    pub version: String,
    pub algorithms: Vec<AlgorithmEntry>,
    pub protocols: Vec<ProtocolEntry>,
    pub fingerprints: Vec<FingerprintEntry>,
}

impl KnowledgeBase {
    pub fn bundled() -> Self {
        let algs: AlgorithmsFile =
            serde_json::from_str(ALGORITHMS_JSON).expect("bundled algorithms.json");
        let protos: ProtocolsFile =
            serde_json::from_str(PROTOCOLS_JSON).expect("bundled protocols.json");
        let fps: FingerprintsFile =
            serde_json::from_str(FINGERPRINTS_JSON).expect("bundled fingerprints.json");
        Self {
            version: algs.version.clone(),
            algorithms: algs.algorithms,
            protocols: protos.protocols,
            fingerprints: fps.fingerprints,
        }
    }

    pub fn find_algorithm_by_alias(&self, raw: &str) -> Option<&AlgorithmEntry> {
        let n = normalize(raw);
        self.algorithms.iter().find(|a| {
            normalize(&a.name) == n
                || a.aliases.iter().any(|al| normalize(al) == n)
                || normalize(&a.id) == n
        })
    }

    pub fn find_protocol(&self, hint: &str, src_port: u16, dst_port: u16) -> Option<&ProtocolEntry> {
        let h = normalize(hint);
        if let Some(p) = self.protocols.iter().find(|p| {
            normalize(&p.name) == h
                || p.aliases.iter().any(|a| normalize(a) == h || h.contains(&normalize(a)))
        }) {
            return Some(p);
        }
        // Port is supporting evidence only when unique-ish.
        self.protocols.iter().find(|p| {
            !p.ports.is_empty()
                && (p.ports.contains(&src_port) || p.ports.contains(&dst_port))
                && p.ports.iter().all(|port| *port != 443 || h.contains("tls") || h.contains("quic") || h.contains("https") || h.is_empty())
        })
    }

    pub fn algorithm(&self, id: &str) -> Option<&AlgorithmEntry> {
        self.algorithms.iter().find(|a| a.id == id)
    }
}

pub fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

pub fn parse_status(s: Option<&str>) -> KnowledgeStatus {
    match s.map(|x| x.to_ascii_lowercase()).as_deref() {
        Some("verified") => KnowledgeStatus::Verified,
        Some("validated") => KnowledgeStatus::Validated,
        Some("candidate") => KnowledgeStatus::Candidate,
        _ => KnowledgeStatus::Unverified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_kb_loads() {
        let kb = KnowledgeBase::bundled();
        assert!(!kb.algorithms.is_empty());
        assert!(kb.find_algorithm_by_alias("x25519mlkem768").is_some());
        assert!(kb.find_algorithm_by_alias("ML-KEM-768").is_some());
    }
}
