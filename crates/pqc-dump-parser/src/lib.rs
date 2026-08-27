//! Parse TShark `-T json` / `-T ek` output into flows and crypto evidence.
//!
//! MVP strategy: shell out to TShark (or accept pre-exported JSON) rather than
//! reimplementing full dissectors. Raw payloads are never decrypted.

mod classify;
mod pq_ptt;
mod tshark;

pub use classify::classify_from_layers;
pub use pq_ptt::{detect_pq_ptt, PQ_PTT_FINGERPRINT_ID};
pub use tshark::{parse_ek_line, parse_tshark_json, TsharkFrame};

use pqc_dump_core::{
    Algorithm, ClassifyHints, Confidence, CryptoProfile, Direction, Endpoint, Evidence,
    EvidenceField, EvidenceKind, Flow, FlowId, HandshakeEvent,
};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("invalid json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing field: {0}")]
    Missing(&'static str),
}

/// Aggregate frames sharing a 5-tuple into a Flow with crypto profile.
pub fn frames_to_flow(session_id: Uuid, frames: &[TsharkFrame]) -> Option<Flow> {
    frames_to_flow_with_id(session_id, None, frames)
}

/// Same as [`frames_to_flow`], but allows a stable id so live updates merge in the UI/DB.
pub fn frames_to_flow_with_id(
    session_id: Uuid,
    flow_id: Option<Uuid>,
    frames: &[TsharkFrame],
) -> Option<Flow> {
    let first = frames.first()?;
    let src = Endpoint {
        ip: first.src_ip.clone()?,
        port: first.src_port.unwrap_or(0),
        hostname: first.sni.clone(),
    };
    let dst = Endpoint {
        ip: first.dst_ip.clone()?,
        port: first.dst_port.unwrap_or(0),
        hostname: None,
    };
    let protocol = preferred_protocol(frames);

    let mut kex = Vec::new();
    let mut auth = Vec::new();
    let mut bulk = Vec::new();
    let mut evidence = Vec::new();
    let mut extra_names = Vec::new();
    let mut unencrypted = false;
    let mut encrypted_hint = false;
    let mut bytes = 0u64;

    for f in frames {
        bytes += f.length.unwrap_or(0) as u64;
        encrypted_hint |= f.encrypted_hint;
        let group_iter = f
            .tls_groups
            .iter()
            .chain(f.tls_group.iter());
        for g in group_iter {
            extra_names.push(g.clone());
            if let Some(a) = Algorithm::from_detected(g) {
                evidence.push(Evidence::key_share(&a.name, f.number));
                match a.family {
                    pqc_dump_core::AlgorithmFamily::BulkEncryption => {
                        if !bulk.iter().any(|x: &Algorithm| x.id == a.id) {
                            bulk.push(a);
                        }
                    }
                    pqc_dump_core::AlgorithmFamily::Authentication => {
                        if !auth.iter().any(|x: &Algorithm| x.id == a.id) {
                            auth.push(a);
                        }
                    }
                    _ => {
                        if !kex.iter().any(|x: &Algorithm| x.id == a.id) {
                            kex.push(a);
                        }
                    }
                }
            }
        }
        if let Some(ref cs) = f.cipher_suite {
            extra_names.push(cs.clone());
            if let Some(a) = Algorithm::from_detected(cs) {
                evidence.push(Evidence::cipher_suite(&a.name, f.number));
                match a.family {
                    pqc_dump_core::AlgorithmFamily::BulkEncryption => {
                        if !bulk.iter().any(|x: &Algorithm| x.id == a.id) {
                            bulk.push(a);
                        }
                    }
                    pqc_dump_core::AlgorithmFamily::KeyExchange => {
                        if !kex.iter().any(|x: &Algorithm| x.id == a.id) {
                            kex.push(a);
                        }
                    }
                    _ => {
                        if !auth.iter().any(|x: &Algorithm| x.id == a.id) {
                            auth.push(a);
                        }
                    }
                }
            } else {
                evidence.push(Evidence::cipher_suite(cs, f.number));
            }
        }
        if f.cleartext_hint && !f.encrypted_hint {
            unencrypted = true;
            evidence.push(Evidence::cleartext(
                f.banner.clone().unwrap_or_else(|| "cleartext".into()),
                f.number,
            ));
        }
        if f.handshake_details.iter().any(|(k, v)| {
            let vl = v.to_ascii_lowercase();
            (k == "pattern" && vl.contains("pq-ptt"))
                || (k == "fingerprint" && vl.contains("pqptt"))
        }) {
            let score = f
                .handshake_details
                .iter()
                .find(|(k, _)| k == "detection_score")
                .and_then(|(_, v)| v.parse::<u32>().ok())
                .unwrap_or(0);
            let hybrid = f.handshake_details.iter().any(|(k, v)| {
                k == "classification_hint" && v.eq_ignore_ascii_case("HYBRID")
            });
            let mut fields = vec![
                EvidenceField {
                    name: "transport".into(),
                    value: "UDP".into(),
                },
                EvidenceField {
                    name: "fingerprint".into(),
                    value: crate::pq_ptt::PQ_PTT_FINGERPRINT_ID.into(),
                },
            ];
            for (k, v) in &f.handshake_details {
                if matches!(
                    k.as_str(),
                    "header_magic"
                        | "message_type"
                        | "pattern"
                        | "x25519_public_key_bytes"
                        | "mlkem768_ciphertext_bytes"
                        | "hmac_sha256_bytes"
                        | "handshake_size"
                ) {
                    // Avoid bare integers (e.g. "30"/"32") which Algorithm::from_detected
                    // may treat as TLS named-group codes.
                    let value = if v.chars().all(|c| c.is_ascii_digit()) {
                        format!("{v} bytes")
                    } else {
                        v.clone()
                    };
                    fields.push(EvidenceField {
                        name: k.clone(),
                        value,
                    });
                }
            }
            evidence.push(Evidence {
                id: format!("ev-pqptt-{}", f.number.unwrap_or(0)),
                kind: EvidenceKind::Heuristic,
                summary: if hybrid {
                    "Detected hybrid crypto pattern on UDP: X25519 + ML-KEM-768 (evidence-based)"
                        .into()
                } else {
                    "Detected UDP crypto handshake candidate (partial evidence)".into()
                },
                packet_number: f.number,
                frame_time: None,
                fields,
                confidence: if score >= 80 {
                    Confidence::High
                } else if score >= 40 {
                    Confidence::Medium
                } else {
                    Confidence::Low
                },
            });
        }
    }

    let has_tls = encrypted_hint
        || frames.iter().any(|fr| {
            fr.protocol
                .as_deref()
                .map(|p| {
                    let u = p.to_ascii_uppercase();
                    u.contains("TLS")
                        || u.contains("SSL")
                        || u.contains("QUIC")
                        || u.contains("SSH")
                })
                .unwrap_or(false)
                || fr.tls_group.is_some()
                || !fr.tls_groups.is_empty()
                || fr.cipher_suite.is_some()
                || fr.handshake_details.iter().any(|(k, v)| {
                    (k == "fingerprint" || k == "pattern") && v.to_ascii_lowercase().contains("pq")
                })
        });
    if unencrypted && has_tls {
        unencrypted = false;
        encrypted_hint = true;
    }

    let service = guess_service(&protocol, src.port, dst.port, first.sni.as_deref());
    let crypto = CryptoProfile::classify_with_hints(
        kex,
        auth,
        bulk,
        evidence,
        unencrypted,
        ClassifyHints {
            protocol: protocol.clone(),
            service: service.clone(),
            src_port: src.port,
            dst_port: dst.port,
            encrypted_hint: encrypted_hint || has_tls,
            extra_names,
        },
    );

    Some(Flow {
        id: flow_id.unwrap_or_else(Uuid::new_v4),
        session_id,
        flow: FlowId {
            src,
            dst,
            protocol,
        },
        service_name: service,
        first_seen: first.timestamp.unwrap_or_else(chrono::Utc::now),
        last_seen: frames
            .last()
            .and_then(|f| f.timestamp)
            .unwrap_or_else(chrono::Utc::now),
        packet_count: frames.len() as u64,
        byte_count: bytes,
        latency_ms: estimate_latency(frames),
        crypto,
        tags: vec![],
    })
}

pub fn extract_handshake(frames: &[TsharkFrame]) -> Vec<HandshakeEvent> {
    let mut events = Vec::new();
    let mut seq = 0u32;
    for f in frames {
        if let Some(ref msg) = f.handshake_message {
            seq += 1;
            let direction = match f.direction.as_deref() {
                Some("c2s") => Direction::ClientToServer,
                Some("s2c") => Direction::ServerToClient,
                _ => Direction::Unknown,
            };
            let mut details = Vec::new();
            if let Some(ref g) = f.tls_group {
                details.push(("group".into(), g.clone()));
            }
            if let Some(ref cs) = f.cipher_suite {
                details.push(("cipher".into(), cs.clone()));
            }
            if let Some(ref sni) = f.sni {
                details.push(("sni".into(), sni.clone()));
            }
            for (k, v) in &f.handshake_details {
                details.push((k.clone(), v.clone()));
            }
            events.push(HandshakeEvent {
                seq,
                timestamp: f.timestamp.unwrap_or_else(chrono::Utc::now),
                direction,
                message: msg.clone(),
                details,
                packet_number: f.number,
            });
        }
    }
    events
}

fn preferred_protocol(frames: &[TsharkFrame]) -> String {
    let rank = |p: &str| -> u8 {
        let u = p.to_ascii_uppercase();
        if u.contains("QUIC") {
            6
        } else if u.contains("TLS") || u.contains("SSL") {
            5
        } else if u.contains("SSH") {
            4
        } else if u.contains("HTTP") {
            3
        } else if u.contains("DNS") || u.contains("MDNS") {
            3
        } else if u == "TCP" || u == "UDP" {
            1
        } else if u == "UNKNOWN" || u.is_empty() {
            0
        } else {
            2
        }
    };
    frames
        .iter()
        .filter_map(|f| f.protocol.as_deref())
        .max_by_key(|p| rank(p))
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty() && s.to_ascii_uppercase() != "UNKNOWN")
        .unwrap_or_else(|| {
            if frames.iter().any(|f| f.encrypted_hint) {
                "TLS".into()
            } else {
                "TCP".into()
            }
        })
}

fn guess_service(proto: &str, src_port: u16, dst_port: u16, sni: Option<&str>) -> Option<String> {
    if let Some(sni) = sni {
        return Some(format!("tls:{sni}"));
    }
    let port = [dst_port, src_port]
        .into_iter()
        .find(|p| {
            matches!(
                *p,
                80 | 8080
                    | 443
                    | 853
                    | 22
                    | 53
                    | 5353
                    | 5355
                    | 25
                    | 587
                    | 3306
                    | 5432
                    | 993
                    | 995
                    | 8443
            )
        })
        .unwrap_or(dst_port);
    let p = proto.to_uppercase();
    if p.contains("TLS") || p.contains("SSL") {
        return Some(match port {
            443 | 8443 => "https".into(),
            853 => "dot".into(),
            _ => "tls".into(),
        });
    }
    Some(match port {
        80 | 8080 => "http".into(),
        443 => "https".into(),
        22 => "ssh".into(),
        53 => "dns".into(),
        5353 => "mdns".into(),
        5355 => "llmnr".into(),
        25 | 587 => "smtp".into(),
        3306 => "mysql".into(),
        5432 => "postgres".into(),
        _ => proto.to_lowercase(),
    })
}

fn estimate_latency(frames: &[TsharkFrame]) -> Option<f64> {
    let client_hello = frames.iter().find(|f| {
        f.handshake_message
            .as_deref()
            .map(|m| m.to_lowercase().contains("client hello"))
            .unwrap_or(false)
    })?;
    let server_hello = frames.iter().find(|f| {
        f.handshake_message
            .as_deref()
            .map(|m| m.to_lowercase().contains("server hello"))
            .unwrap_or(false)
    })?;
    let t0 = client_hello.timestamp?;
    let t1 = server_hello.timestamp?;
    Some((t1 - t0).num_microseconds()? as f64 / 1000.0)
}

#[cfg(test)]
mod flow_tests {
    use super::*;
    use pqc_dump_core::CryptoClass;

    fn frame(proto: &str, sport: u16, dport: u16, encrypted: bool, clear: bool) -> TsharkFrame {
        TsharkFrame {
            src_ip: Some("10.0.0.1".into()),
            dst_ip: Some("10.0.0.2".into()),
            src_port: Some(sport),
            dst_port: Some(dport),
            protocol: Some(proto.into()),
            encrypted_hint: encrypted,
            cleartext_hint: clear,
            ..Default::default()
        }
    }

    #[test]
    fn https_tls_without_parsed_algs_is_unknown() {
        let flow = frames_to_flow(Uuid::nil(), &[frame("TLS", 49152, 443, true, false)]).unwrap();
        assert_eq!(flow.crypto.class, CryptoClass::Unknown);
        assert_ne!(flow.crypto.class, CryptoClass::Pqc);
        assert_ne!(flow.crypto.class, CryptoClass::Unencrypted);
    }

    #[test]
    fn http_is_unencrypted() {
        let flow = frames_to_flow(Uuid::nil(), &[frame("HTTP", 1, 80, false, true)]).unwrap();
        assert_eq!(flow.crypto.class, CryptoClass::Unencrypted);
    }

    #[test]
    fn dns_is_unencrypted() {
        let flow = frames_to_flow(Uuid::nil(), &[frame("DNS", 53000, 53, false, true)]).unwrap();
        assert_eq!(flow.crypto.class, CryptoClass::Unencrypted);
    }

    #[test]
    fn hybrid_groups_and_cipher_are_listed() {
        let mut f = frame("TLS", 1, 443, true, false);
        f.tls_groups = vec![
            "x25519mlkem768".into(),
            "x25519".into(),
            "secp256r1".into(),
        ];
        f.tls_group = Some("x25519mlkem768".into());
        f.cipher_suite = Some("TLS_AES_256_GCM_SHA384".into());
        let flow = frames_to_flow(Uuid::nil(), &[f]).unwrap();
        assert_eq!(flow.crypto.class, CryptoClass::Hybrid);
        let names: Vec<_> = flow
            .crypto
            .key_exchange
            .iter()
            .chain(flow.crypto.bulk_encryption.iter())
            .map(|a| a.name.as_str())
            .collect();
        assert!(names.contains(&"X25519MLKEM768"));
        assert!(names.contains(&"X25519"));
        assert!(names.contains(&"secp256r1"));
        assert!(names.contains(&"AES-256-GCM"));
    }

    #[test]
    fn pq_ptt_hybrid_hs1_is_hybrid_not_pqc_only() {
        let mut hello = frame("UDP", 5006, 5005, false, false);
        hello.encrypted_hint = true;
        hello.handshake_message = Some("HELLO".into());
        hello.handshake_details = vec![
            ("pattern".into(), "pq-ptt-x25519-mlkem768".into()),
            ("header_magic".into(), "D150".into()),
            ("message_type".into(), "msg-0x02".into()),
            ("detection_score".into(), "40".into()),
        ];

        let mut hs1 = frame("UDP", 5006, 5005, false, false);
        hs1.number = Some(12);
        hs1.encrypted_hint = true;
        hs1.handshake_message = Some("HS1".into());
        hs1.tls_groups = vec![
            "x25519".into(),
            "mlkem768".into(),
            "x25519mlkem768".into(),
        ];
        hs1.tls_group = Some("x25519mlkem768".into());
        hs1.cipher_suite = Some("HMAC-SHA256".into());
        hs1.handshake_details = vec![
            ("pattern".into(), "pq-ptt-x25519-mlkem768".into()),
            ("fingerprint".into(), "fp-pqptt-x25519-mlkem768".into()),
            ("header_magic".into(), "D150".into()),
            ("message_type".into(), "msg-0x04".into()),
            ("detection_score".into(), "100".into()),
            ("classification_hint".into(), "HYBRID".into()),
            ("x25519_public_key_bytes".into(), "32".into()),
            ("mlkem768_ciphertext_bytes".into(), "1088".into()),
            ("hmac_sha256_bytes".into(), "32".into()),
            ("handshake_size".into(), "1180".into()),
            ("payload_len".into(), "1180".into()),
        ];

        let flow = frames_to_flow(Uuid::nil(), &[hello, hs1]).unwrap();
        assert_eq!(flow.flow.protocol, "UDP");
        assert_eq!(flow.crypto.class, CryptoClass::Hybrid);
        assert!(flow
            .crypto
            .key_exchange
            .iter()
            .any(|a| a.name == "X25519" || a.id == "x25519"));
        assert!(flow
            .crypto
            .key_exchange
            .iter()
            .any(|a| a.name == "ML-KEM-768" || a.id == "mlkem768"));
        assert!(flow
            .crypto
            .authentication
            .iter()
            .any(|a| a.name == "HMAC-SHA256"));
        assert!(flow
            .crypto
            .evidence
            .iter()
            .any(|e| e.summary.to_ascii_lowercase().contains("hybrid")
                || e.summary.to_ascii_lowercase().contains("x25519")));
    }

    #[test]
    fn farizki_ek_dump_detects_pq_ptt_hybrid_when_present() {
        let path = std::path::Path::new(r"c:\PQCDump\PQCDump\tmp-farizki-ek.jsonl");
        if !path.exists() {
            eprintln!("skip: farizki EK dump not present at {}", path.display());
            return;
        }
        let raw = std::fs::read_to_string(path).expect("read ek");
        let mut buckets: std::collections::HashMap<String, Vec<TsharkFrame>> =
            std::collections::HashMap::new();
        for line in raw.lines() {
            let Ok(Some(f)) = parse_ek_line(line) else {
                continue;
            };
            let (Some(a), Some(b), Some(ap), Some(bp)) =
                (f.src_ip.clone(), f.dst_ip.clone(), f.src_port, f.dst_port)
            else {
                continue;
            };
            let key = if (&a, ap) <= (&b, bp) {
                format!("UDP|{a}:{ap}|{b}:{bp}")
            } else {
                format!("UDP|{b}:{bp}|{a}:{ap}")
            };
            buckets.entry(key).or_default().push(f);
        }
        assert!(!buckets.is_empty());
        let mut saw_hybrid_udp = false;
        for (_k, mut frames) in buckets {
            frames.sort_by_key(|f| f.number.unwrap_or(0));
            let Some(flow) = frames_to_flow_with_id(Uuid::nil(), None, &frames) else {
                continue;
            };
            let ports_match = matches!(flow.flow.src.port, 5005 | 5006)
                || matches!(flow.flow.dst.port, 5005 | 5006);
            if !ports_match {
                continue;
            }
            assert!(
                flow.flow.protocol.eq_ignore_ascii_case("UDP"),
                "transport must stay UDP, got {}",
                flow.flow.protocol
            );
            if flow.crypto.class == CryptoClass::Hybrid {
                saw_hybrid_udp = true;
                assert!(flow.crypto.key_exchange.iter().any(|a| {
                    a.id.contains("x25519") || a.name.contains("X25519")
                }));
                assert!(flow.crypto.key_exchange.iter().any(|a| {
                    a.id.contains("mlkem") || a.name.contains("ML-KEM")
                }));
            }
        }
        assert!(
            saw_hybrid_udp,
            "expected UDP HYBRID (X25519+ML-KEM) on farizki evidence"
        );
    }
}
