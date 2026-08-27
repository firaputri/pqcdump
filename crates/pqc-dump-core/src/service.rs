use serde::{Deserialize, Serialize};

use crate::{Algorithm, CryptoClass, Flow};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSummary {
    pub name: String,
    pub protocol: String,
    pub port: Option<u16>,
    pub endpoints: usize,
    pub flow_count: usize,
    pub dominant_class: CryptoClass,
    pub avg_risk: f32,
    pub algorithms: Vec<String>,
}

pub fn group_services(flows: &[Flow]) -> Vec<ServiceSummary> {
    use std::collections::HashMap;

    let mut map: HashMap<String, Vec<&Flow>> = HashMap::new();
    for f in flows {
        let key = service_group_key(f);
        map.entry(key).or_default().push(f);
    }

    let mut out: Vec<ServiceSummary> = map
        .into_iter()
        .map(|(name, group)| {
            let mut class_counts = [
                (CryptoClass::Unencrypted, 0usize),
                (CryptoClass::Classical, 0),
                (CryptoClass::Hybrid, 0),
                (CryptoClass::Pqc, 0),
                (CryptoClass::Unknown, 0),
            ];
            let mut risk = 0.0f32;
            let mut algs = Vec::new();
            let mut endpoints = std::collections::HashSet::new();
            let mut port_counts: HashMap<u16, usize> = HashMap::new();

            for f in &group {
                endpoints.insert(format!("{}:{}", f.flow.dst.ip, f.flow.dst.port));
                *port_counts.entry(f.flow.dst.port).or_default() += 1;
                risk += f.crypto.risk_score;
                for a in f
                    .crypto
                    .key_exchange
                    .iter()
                    .chain(f.crypto.authentication.iter())
                    .chain(f.crypto.bulk_encryption.iter())
                {
                    if !algs.contains(&a.name) {
                        algs.push(a.name.clone());
                    }
                }
                if let Some((_, c)) = class_counts
                    .iter_mut()
                    .find(|(c, _)| *c == f.crypto.class)
                {
                    *c += 1;
                }
            }

            let dominant = dominant_service_class(&class_counts, &algs);
            let n = group.len().max(1) as f32;
            let port = port_counts
                .into_iter()
                .max_by_key(|(_, c)| *c)
                .map(|(p, _)| p)
                .or_else(|| group.first().map(|f| f.flow.dst.port));

            let protocol = group
                .first()
                .map(|f| normalize_transport_label(&f.flow.protocol))
                .unwrap_or_else(|| name.clone());

            ServiceSummary {
                name,
                protocol,
                port,
                endpoints: endpoints.len(),
                flow_count: group.len(),
                dominant_class: dominant,
                avg_risk: risk / n,
                algorithms: algs,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        b.avg_risk
            .partial_cmp(&a.avg_risk)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

/// Group by observed transport / classic app service — never by crypto fingerprint nicknames.
fn service_group_key(f: &Flow) -> String {
    let transport = normalize_transport_label(&f.flow.protocol);
    match f.service_name.as_deref() {
        None | Some("") => transport,
        Some(svc) if is_fingerprint_nickname(svc) => transport,
        Some(svc) if svc.eq_ignore_ascii_case(&transport) => transport,
        Some(svc) => svc.to_string(),
    }
}

fn normalize_transport_label(protocol: &str) -> String {
    let u = protocol.to_ascii_uppercase();
    if u.contains("PQ-PTT") || u.contains("PQPTT") || u == "DATA" {
        "UDP".into()
    } else if protocol.is_empty() {
        "UDP".into()
    } else {
        protocol.to_string()
    }
}

fn is_fingerprint_nickname(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("pq-ptt") || l.contains("pqptt")
}

/// Pick the service crypto group: never let UNKNOWN bury real classes; fall back to algorithms.
fn dominant_service_class(
    class_counts: &[(CryptoClass, usize); 5],
    algorithms: &[String],
) -> CryptoClass {
    // Algorithms are strong evidence for the service's crypto group (e.g. X25519MLKEM768 → HYBRID),
    // even when most sibling flows are still UNKNOWN/CLASSICAL from incomplete handshakes.
    if let Some(inferred) = class_from_algorithms(algorithms) {
        if matches!(
            inferred,
            CryptoClass::Hybrid | CryptoClass::Pqc | CryptoClass::Unencrypted
        ) {
            return inferred;
        }
    }

    let mut concrete: Vec<(CryptoClass, usize)> = class_counts
        .iter()
        .copied()
        .filter(|(c, n)| *n > 0 && *c != CryptoClass::Unknown)
        .collect();

    if !concrete.is_empty() {
        concrete.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| class_specificity(b.0).cmp(&class_specificity(a.0)))
        });
        return concrete[0].0;
    }

    class_from_algorithms(algorithms).unwrap_or(CryptoClass::Unencrypted)
}

fn class_specificity(c: CryptoClass) -> u8 {
    match c {
        CryptoClass::Pqc => 4,
        CryptoClass::Hybrid => 3,
        CryptoClass::Classical => 2,
        CryptoClass::Unencrypted => 2,
        CryptoClass::Unknown => 0,
    }
}

fn class_from_algorithms(algorithms: &[String]) -> Option<CryptoClass> {
    if algorithms.is_empty() {
        return None;
    }

    let mut any_pqc = false;
    let mut any_classical = false;
    let mut any_hybrid = false;

    for name in algorithms {
        let id = Algorithm::normalize_name(name);
        if let Some(a) = Algorithm::known(&id) {
            any_pqc |= a.is_pqc;
            any_classical |= a.is_classical;
            any_hybrid |= a.is_hybrid;
            continue;
        }
        let u = name.to_uppercase();
        if u.contains("MLKEM")
            || u.contains("KYBER")
            || u.contains("DILITHIUM")
            || u.contains("ML-DSA")
            || u.contains("SPHINCS")
            || u.contains("FALCON")
        {
            any_pqc = true;
            if u.contains("X25519")
                || u.contains("X448")
                || u.contains("P256")
                || u.contains("SECP")
            {
                any_hybrid = true;
                any_classical = true;
            }
        } else if u.contains("X25519")
            || u.contains("X448")
            || u.contains("AES")
            || u.contains("CHACHA")
            || u.contains("RSA")
            || u.contains("ECDSA")
            || u.contains("SECP")
        {
            any_classical = true;
        }
    }

    if any_hybrid || (any_pqc && any_classical) {
        Some(CryptoClass::Hybrid)
    } else if any_pqc {
        Some(CryptoClass::Pqc)
    } else if any_classical {
        Some(CryptoClass::Classical)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Confidence, CryptoProfile, Endpoint, FlowId};
    use chrono::Utc;
    use uuid::Uuid;

    fn flow(proto: &str, service: Option<&str>, port: u16) -> Flow {
        Flow {
            id: Uuid::nil(),
            session_id: Uuid::nil(),
            flow: FlowId {
                src: Endpoint {
                    ip: "10.0.0.1".into(),
                    port: 50000,
                    hostname: None,
                },
                dst: Endpoint {
                    ip: "10.0.0.2".into(),
                    port,
                    hostname: None,
                },
                protocol: proto.into(),
            },
            service_name: service.map(str::to_string),
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            packet_count: 1,
            byte_count: 1,
            latency_ms: None,
            crypto: CryptoProfile {
                class: CryptoClass::Hybrid,
                confidence: Confidence::High,
                key_exchange: vec![],
                authentication: vec![],
                bulk_encryption: vec![],
                evidence: vec![],
                risk_score: 0.2,
            },
            tags: vec![],
        }
    }

    #[test]
    fn fingerprint_nickname_groups_as_udp_transport() {
        let flows = vec![
            flow("UDP", Some("pq-ptt"), 5005),
            flow("PQ-PTT", Some("pq-ptt"), 5005),
        ];
        let services = group_services(&flows);
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "UDP");
        assert_eq!(services[0].protocol, "UDP");
        assert_eq!(services[0].port, Some(5005));
        assert_eq!(services[0].flow_count, 2);
    }

    #[test]
    fn classic_https_service_name_preserved() {
        let flows = vec![flow("TLS", Some("https"), 443)];
        let services = group_services(&flows);
        assert_eq!(services[0].name, "https");
        assert_eq!(services[0].protocol, "TLS");
    }
}
