//! Centralized cryptographic classification for every analyzed flow.
//!
//! Primary classes (priority): HYBRID → PQC → CLASSICAL → UNENCRYPTED → UNKNOWN.
//! Port numbers alone never imply PQC or Classical. Encrypted traffic without
//! parsed algorithm evidence is UNKNOWN with low confidence.

use crate::{
    Algorithm, AlgorithmFamily, Confidence, CryptoClass, CryptoProfile, Evidence, EvidenceKind, Flow,
};

#[derive(Debug, Clone, Default)]
pub struct ClassifyHints {
    pub protocol: String,
    pub service: Option<String>,
    pub src_port: u16,
    pub dst_port: u16,
    pub encrypted_hint: bool,
    pub extra_names: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AlgoFlags {
    hybrid: bool,
    pqc: bool,
    classical_kex_or_auth: bool,
    classical_bulk_or_hash: bool,
    classical: bool,
}

/// Recompute the primary crypto class on a stored/live flow (same engine everywhere).
pub fn apply_primary_class(flow: &mut Flow) {
    normalize_transport_labels(flow);
    attach_detected_algorithms(flow);
    let extra = extra_names_from_flow(flow);
    let encrypted_hint = looks_encrypted(
        &flow.flow.protocol,
        flow.service_name.as_deref(),
        flow.flow.src.port,
        flow.flow.dst.port,
        false,
        &flow.crypto.evidence,
        &extra,
    );
    let class = decide_class(
        &flow.crypto.key_exchange,
        &flow.crypto.authentication,
        &flow.crypto.bulk_encryption,
        &flow.crypto.evidence,
        false,
        &ClassifyHints {
            protocol: flow.flow.protocol.clone(),
            service: flow.service_name.clone(),
            src_port: flow.flow.src.port,
            dst_port: flow.flow.dst.port,
            encrypted_hint,
            extra_names: extra,
        },
    );
    let has_algs = has_crypto_algorithms(flow);
    let conf_score = if class == CryptoClass::Unknown {
        0.28
    } else if has_algs {
        0.86
    } else if class == CryptoClass::Unencrypted {
        0.7
    } else {
        0.55
    };
    flow.crypto.class = class;
    flow.crypto.confidence = Confidence::from_score(conf_score);
    flow.crypto.risk_score = class.risk_weight() * (1.5 - conf_score * 0.5);
}

/// Keep transport labels dynamic (UDP/TCP/TLS…). Never promote fingerprint nicknames
/// such as "PQ-PTT" / "pq-ptt" into Flow.protocol or service_name.
pub fn normalize_transport_labels(flow: &mut Flow) {
    let u = flow.flow.protocol.to_ascii_uppercase();
    if u.contains("PQ-PTT") || u.contains("PQPTT") || u == "DATA" {
        flow.flow.protocol = "UDP".into();
    }
    if let Some(ref svc) = flow.service_name {
        let l = svc.to_ascii_lowercase();
        if l.contains("pq-ptt") || l.contains("pqptt") {
            flow.service_name = Some(flow.flow.protocol.to_ascii_lowercase());
        }
    }
}

pub fn has_crypto_algorithms(flow: &Flow) -> bool {
    !flow.crypto.key_exchange.is_empty()
        || !flow.crypto.authentication.is_empty()
        || !flow.crypto.bulk_encryption.is_empty()
}

/// Stable key for inheriting parsed handshake algorithms across connections to the
/// same server (different client ports / HTTP/2 vs HTTP/3). Never used to invent a class.
pub fn handshake_peer_key(flow: &Flow) -> Option<String> {
    let extra = extra_names_from_flow(flow);
    let encrypted = looks_encrypted(
        &flow.flow.protocol,
        flow.service_name.as_deref(),
        flow.flow.src.port,
        flow.flow.dst.port,
        false,
        &flow.crypto.evidence,
        &extra,
    );
    if !encrypted {
        return None;
    }
    let a = flow.flow.src.port;
    let b = flow.flow.dst.port;
    let server = [a, b]
        .into_iter()
        .find(|p| encrypted_port(*p))
        .or_else(|| [a, b].into_iter().find(|p| *p > 0 && *p < 1024))?;
    let (lo, hi) = if flow.flow.src.ip <= flow.flow.dst.ip {
        (flow.flow.src.ip.as_str(), flow.flow.dst.ip.as_str())
    } else {
        (flow.flow.dst.ip.as_str(), flow.flow.src.ip.as_str())
    };
    Some(format!("{lo}|{hi}|{server}"))
}

/// Copy parsed algorithms from a handshake on the same host pair + service port.
pub fn inherit_handshake_crypto(target: &mut Flow, donor: &Flow) {
    if has_crypto_algorithms(target) || !has_crypto_algorithms(donor) {
        return;
    }
    merge_crypto_algorithms(target, donor);
    target.crypto.evidence.retain(|e| {
        !e.summary
            .to_ascii_lowercase()
            .contains("insufficient packet evidence")
    });
    apply_primary_class(target);
}

/// Attach handshake algorithms onto encrypted flows in the same session that lack them.
pub fn backfill_session_algorithms(flows: &mut [Flow]) {
    use std::collections::HashMap;
    let mut donor_idx: HashMap<String, usize> = HashMap::new();
    for (i, flow) in flows.iter().enumerate() {
        let Some(key) = handshake_peer_key(flow) else {
            continue;
        };
        if !has_crypto_algorithms(flow) {
            continue;
        }
        let n = flow.crypto.key_exchange.len()
            + flow.crypto.authentication.len()
            + flow.crypto.bulk_encryption.len();
        match donor_idx.get(&key).copied() {
            Some(j) => {
                let other = &flows[j];
                let other_n = other.crypto.key_exchange.len()
                    + other.crypto.authentication.len()
                    + other.crypto.bulk_encryption.len();
                if n > other_n {
                    donor_idx.insert(key, i);
                }
            }
            None => {
                donor_idx.insert(key, i);
            }
        }
    }
    let jobs: Vec<(usize, usize)> = flows
        .iter()
        .enumerate()
        .filter_map(|(i, flow)| {
            if has_crypto_algorithms(flow) {
                return None;
            }
            let key = handshake_peer_key(flow)?;
            let d = *donor_idx.get(&key)?;
            if d == i {
                return None;
            }
            Some((i, d))
        })
        .collect();
    for (i, d) in jobs {
        let donor = flows[d].clone();
        inherit_handshake_crypto(&mut flows[i], &donor);
    }
}

pub fn decide_class(
    key_exchange: &[Algorithm],
    authentication: &[Algorithm],
    bulk_encryption: &[Algorithm],
    evidence: &[Evidence],
    cleartext_hint: bool,
    hints: &ClassifyHints,
) -> CryptoClass {
    let flags = scan_algorithms(key_exchange, authentication, bulk_encryption, &hints.extra_names);

    // 1) HYBRID — hybrid KEM/group or classical + PQC in the same handshake/flow.
    if flags.hybrid || (flags.pqc && flags.classical_kex_or_auth) {
        return CryptoClass::Hybrid;
    }
    // 2) PQC — post-quantum KEM/signature without classical public-key mix.
    if flags.pqc {
        return CryptoClass::Pqc;
    }
    // 3) CLASSICAL — identified classical algorithms only (never port 443 alone).
    if flags.classical {
        return CryptoClass::Classical;
    }
    // 4) UNKNOWN — encrypted-looking traffic without parsed algorithms.
    //    Do not infer Classical/PQC from port 443 or a TLS label alone.
    if looks_encrypted(
        &hints.protocol,
        hints.service.as_deref(),
        hints.src_port,
        hints.dst_port,
        hints.encrypted_hint,
        evidence,
        &hints.extra_names,
    ) {
        return CryptoClass::Unknown;
    }
    // 5) UNENCRYPTED — genuine plaintext protocols.
    if cleartext_hint
        || looks_plaintext(
            &hints.protocol,
            hints.service.as_deref(),
            hints.src_port,
            hints.dst_port,
        )
        || evidence.iter().any(|e| matches!(e.kind, EvidenceKind::CleartextBanner))
    {
        return CryptoClass::Unencrypted;
    }

    CryptoClass::Unknown
}

fn scan_algorithms(
    kex: &[Algorithm],
    auth: &[Algorithm],
    bulk: &[Algorithm],
    extra_names: &[String],
) -> AlgoFlags {
    let mut flags = AlgoFlags {
        hybrid: false,
        pqc: false,
        classical_kex_or_auth: false,
        classical_bulk_or_hash: false,
        classical: false,
    };

    for a in kex.iter().chain(auth.iter()).chain(bulk.iter()) {
        apply_known(&mut flags, a);
    }
    for raw in extra_names {
        apply_raw_name(&mut flags, raw);
    }
    flags.classical = flags.classical_kex_or_auth || flags.classical_bulk_or_hash;
    flags
}

fn apply_known(flags: &mut AlgoFlags, a: &Algorithm) {
    flags.hybrid |= a.is_hybrid;
    flags.pqc |= a.is_pqc && !a.is_hybrid;
    match a.family {
        AlgorithmFamily::KeyExchange | AlgorithmFamily::Authentication => {
            if a.is_classical && !a.is_hybrid {
                flags.classical_kex_or_auth = true;
            }
        }
        AlgorithmFamily::BulkEncryption | AlgorithmFamily::Hash | AlgorithmFamily::Other => {
            if a.is_classical && !a.is_pqc {
                flags.classical_bulk_or_hash = true;
            }
        }
    }
}

fn apply_raw_name(flags: &mut AlgoFlags, raw: &str) {
    let id = Algorithm::normalize_name(raw);
    if let Some(a) = Algorithm::known(&id) {
        apply_known(flags, &a);
        return;
    }
    let compact = compact_token(raw);
    if hybrid_name(&compact) {
        flags.hybrid = true;
        flags.pqc = true;
        flags.classical_kex_or_auth = true;
        return;
    }
    if pqc_name(&compact) {
        flags.pqc = true;
        return;
    }
    if classical_pubkey_name(&compact) {
        flags.classical_kex_or_auth = true;
        return;
    }
    if classical_bulk_name(&compact) {
        flags.classical_bulk_or_hash = true;
    }
}

fn compact_token(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace([' ', '-', '_', '.', ':', ',', ';', '/', '(', ')'], "")
}

fn hybrid_name(s: &str) -> bool {
    let has_pqc = s.contains("mlkem")
        || s.contains("kyber")
        || s.contains("ml-dsa")
        || s.contains("mldsa")
        || s.contains("dilithium");
    let has_classical = s.contains("x25519")
        || s.contains("x448")
        || s.contains("secp")
        || s.contains("p256")
        || s.contains("p384")
        || s.contains("p521")
        || s.contains("prime256");
    (has_pqc && has_classical)
        || s.contains("x25519mlkem")
        || s.contains("x25519kyber")
        || s.contains("secp256r1mlkem")
        || s.contains("secp384r1mlkem")
        || s.contains("x448mlkem")
}

fn pqc_name(s: &str) -> bool {
    s.contains("mlkem")
        || s.contains("kyber")
        || s.contains("mldsa")
        || s.contains("dilithium")
        || s.contains("slhdsa")
        || s.contains("sphincs")
        || s.contains("falcon")
        || s.contains("ntru")
        || s.contains("bike")
        || s.contains("frodo")
        || s.contains("hqc")
        || s.contains("sntrup")
}

fn classical_pubkey_name(s: &str) -> bool {
    s.contains("x25519")
        || s.contains("x448")
        || s.contains("ecdhe")
        || s.contains("ecdh")
        || s.contains("ecdsa")
        || s.contains("ed25519")
        || s.contains("ed448")
        || s.contains("rsa")
        || s == "dhe"
        || s.starts_with("dhe")
        || s.contains("ffdhe")
        || s.contains("secp")
        || s.contains("brainpool")
        || s == "dsa"
        || s.contains("diffiehellman")
}

fn classical_bulk_name(s: &str) -> bool {
    s.contains("aes")
        || s.contains("chacha")
        || s.contains("poly1305")
        || s.contains("3des")
        || s.contains("gcm")
        || s.contains("ccm")
}

pub fn looks_encrypted(
    protocol: &str,
    service: Option<&str>,
    src_port: u16,
    dst_port: u16,
    encrypted_hint: bool,
    evidence: &[Evidence],
    extra_names: &[String],
) -> bool {
    if encrypted_hint {
        return true;
    }
    let blob = format!(
        "{} {}",
        protocol,
        service.unwrap_or("")
    )
    .to_ascii_lowercase();
    if blob.contains("tls")
        || blob.contains("ssl")
        || blob.contains("https")
        || blob.contains("quic")
        || blob.contains("ssh")
        || blob.contains("dtls")
        || blob.contains("ipsec")
        || blob.contains("wireguard")
        || blob.contains("pq-ptt")
        || blob.contains("pqptt")
        || blob.contains("dot")
        || blob.contains("doq")
        || blob.contains("http2")
        || blob.contains("http/2")
        || blob.contains("http3")
        || blob.contains("spdy")
    {
        return true;
    }
    if evidence.iter().any(|e| {
        matches!(
            e.kind,
            EvidenceKind::CipherSuite | EvidenceKind::KeyShare | EvidenceKind::Certificate
        )
    }) {
        return true;
    }
    if extra_names.iter().any(|n| {
        let u = n.to_ascii_uppercase();
        u.contains("TLS_") || u.contains("AES") || u.contains("CHACHA") || u.contains("MLKEM")
    }) {
        return true;
    }
    encrypted_port(src_port) || encrypted_port(dst_port)
}

fn encrypted_port(port: u16) -> bool {
    matches!(
        port,
        22 | 443 | 465 | 563 | 585 | 614 | 636 | 853 | 989 | 990 | 992 | 993 | 994 | 995 | 8443
            | 9443 | 10443
    )
}

pub fn looks_plaintext(protocol: &str, service: Option<&str>, src_port: u16, dst_port: u16) -> bool {
    let blob = format!("{} {}", protocol, service.unwrap_or("")).to_ascii_lowercase();
    if blob.contains("https")
        || blob.contains("tls")
        || blob.contains("ssl")
        || blob.contains("quic")
        || blob.contains("ssh")
    {
        return false;
    }
    let tokens = [
        "http", "dns", "mdns", "ssdp", "dhcp", "bootp", "ntp", "icmp", "icmpv6", "arp", "llmnr",
        "nbns", "snmp", "syslog", "ftp", "telnet", "smtp", "pop", "imap", "ldap", "tcp", "udp",
        "plain",
    ];
    if tokens.iter().any(|t| blob.split(|c: char| !c.is_ascii_alphanumeric()).any(|p| p == *t)) {
        return true;
    }
    matches!(src_port, 53 | 80 | 8080 | 8000 | 5353 | 67 | 68 | 123 | 161 | 21 | 23)
        || matches!(dst_port, 53 | 80 | 8080 | 8000 | 5353 | 67 | 68 | 123 | 161 | 21 | 23)
}

fn extra_names_from_flow(flow: &Flow) -> Vec<String> {
    let mut names: Vec<String> = flow
        .crypto
        .key_exchange
        .iter()
        .chain(flow.crypto.authentication.iter())
        .chain(flow.crypto.bulk_encryption.iter())
        .map(|a| a.name.clone())
        .collect();
    for e in &flow.crypto.evidence {
        for f in &e.fields {
            names.push(f.value.clone());
        }
        if let Some(rest) = e.summary.strip_prefix("Negotiated cipher suite: ") {
            names.push(rest.to_string());
        }
        if let Some(rest) = e.summary.strip_prefix("Key share group: ") {
            names.push(rest.to_string());
        }
    }
    names
}

pub fn attach_detected_algorithms(flow: &mut Flow) {
    let drop_prose = |a: &Algorithm| {
        let n = a.name.to_ascii_lowercase();
        a.name.len() <= 64
            && !n.contains("insufficient")
            && !n.contains("packet evidence")
            && !n.contains("not parsed")
    };
    flow.crypto.key_exchange.retain(drop_prose);
    flow.crypto.authentication.retain(drop_prose);
    flow.crypto.bulk_encryption.retain(drop_prose);
    let extra = extra_names_from_flow(flow);
    let (kex, auth, bulk) = enrich_algorithm_lists(
        flow.crypto.key_exchange.clone(),
        flow.crypto.authentication.clone(),
        flow.crypto.bulk_encryption.clone(),
        &extra,
    );
    flow.crypto.key_exchange = kex;
    flow.crypto.authentication = auth;
    flow.crypto.bulk_encryption = bulk;
    let has_algs = !flow.crypto.key_exchange.is_empty()
        || !flow.crypto.authentication.is_empty()
        || !flow.crypto.bulk_encryption.is_empty();
    if has_algs {
        flow.crypto.evidence.retain(|e| {
            !e.summary
                .to_ascii_lowercase()
                .contains("insufficient packet evidence")
        });
    }
}

/// Union detected algorithms from a previous snapshot so later packets cannot wipe handshake crypto.
pub fn merge_crypto_algorithms(into: &mut Flow, from: &Flow) {
    let extra = extra_names_from_flow(from);
    let (kex, auth, bulk) = enrich_algorithm_lists(
        into.crypto.key_exchange.clone(),
        into.crypto.authentication.clone(),
        into.crypto.bulk_encryption.clone(),
        &from
            .crypto
            .key_exchange
            .iter()
            .chain(from.crypto.authentication.iter())
            .chain(from.crypto.bulk_encryption.iter())
            .map(|a| a.name.clone())
            .chain(extra)
            .collect::<Vec<_>>(),
    );
    into.crypto.key_exchange = kex;
    into.crypto.authentication = auth;
    into.crypto.bulk_encryption = bulk;
    for ev in &from.crypto.evidence {
        if !into.crypto.evidence.iter().any(|e| e.summary == ev.summary && e.kind == ev.kind) {
            into.crypto.evidence.push(ev.clone());
        }
    }
}

fn enrich_algorithm_lists(
    mut kex: Vec<Algorithm>,
    mut auth: Vec<Algorithm>,
    mut bulk: Vec<Algorithm>,
    extra_names: &[String],
) -> (Vec<Algorithm>, Vec<Algorithm>, Vec<Algorithm>) {
    for raw in extra_names {
        let Some(a) = Algorithm::from_detected(raw) else {
            continue;
        };
        let dest = match a.family {
            AlgorithmFamily::KeyExchange => &mut kex,
            AlgorithmFamily::Authentication => &mut auth,
            AlgorithmFamily::BulkEncryption => &mut bulk,
            AlgorithmFamily::Hash | AlgorithmFamily::Other => continue,
        };
        if !dest.iter().any(|x| x.id == a.id) {
            dest.push(a);
        }
    }
    (kex, auth, bulk)
}

pub fn profile_from_parts(
    key_exchange: Vec<Algorithm>,
    authentication: Vec<Algorithm>,
    bulk_encryption: Vec<Algorithm>,
    evidence: Vec<Evidence>,
    cleartext_hint: bool,
    hints: ClassifyHints,
) -> CryptoProfile {
    let class = decide_class(
        &key_exchange,
        &authentication,
        &bulk_encryption,
        &evidence,
        cleartext_hint,
        &hints,
    );
    let extra = {
        let mut n = hints.extra_names.clone();
        for e in &evidence {
            for f in &e.fields {
                n.push(f.value.clone());
            }
        }
        n
    };
    let (key_exchange, authentication, bulk_encryption) =
        enrich_algorithm_lists(key_exchange, authentication, bulk_encryption, &extra);
    let mut evidence = evidence;
    let has_algs = !key_exchange.is_empty() || !authentication.is_empty() || !bulk_encryption.is_empty();
    if has_algs {
        evidence.retain(|e| {
            !e.summary
                .to_ascii_lowercase()
                .contains("insufficient packet evidence")
        });
    }
    if class == CryptoClass::Unknown
        && !has_algs
        && !evidence
            .iter()
            .any(|e| e.summary.to_ascii_lowercase().contains("insufficient"))
    {
        evidence.push(Evidence::insufficient(
            "Insufficient packet evidence — handshake or algorithm metadata was not parsed; port numbers are not used to guess PQC or Classical",
        ));
    }
    let conf_score = if class == CryptoClass::Unknown {
        0.28
    } else if evidence.is_empty() {
        if class == CryptoClass::Unencrypted {
            0.55
        } else {
            0.4
        }
    } else {
        evidence.iter().map(|e| e.confidence.as_f32()).sum::<f32>() / evidence.len() as f32
    };
    CryptoProfile {
        class,
        confidence: Confidence::from_score(conf_score),
        key_exchange,
        authentication,
        bulk_encryption,
        evidence,
        risk_score: class.risk_weight() * (1.5 - conf_score * 0.5),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alg(id: &str) -> Algorithm {
        Algorithm::known(id).unwrap_or_else(|| panic!("unknown test id {id}"))
    }

    fn hints_tls() -> ClassifyHints {
        ClassifyHints {
            protocol: "TLS".into(),
            service: Some("https".into()),
            src_port: 53122,
            dst_port: 443,
            encrypted_hint: true,
            extra_names: vec![],
        }
    }

    #[test]
    fn x25519mlkem768_is_hybrid() {
        let p = profile_from_parts(
            vec![alg("x25519mlkem768")],
            vec![],
            vec![alg("aes256gcm")],
            vec![],
            false,
            hints_tls(),
        );
        assert_eq!(p.class, CryptoClass::Hybrid);
    }

    #[test]
    fn x25519_plus_mlkem_is_hybrid() {
        let p = profile_from_parts(
            vec![alg("x25519"), alg("mlkem768")],
            vec![],
            vec![],
            vec![],
            false,
            hints_tls(),
        );
        assert_eq!(p.class, CryptoClass::Hybrid);
    }

    #[test]
    fn mlkem768_is_pqc() {
        let p = profile_from_parts(
            vec![alg("mlkem768")],
            vec![],
            vec![],
            vec![],
            false,
            hints_tls(),
        );
        assert_eq!(p.class, CryptoClass::Pqc);
    }

    #[test]
    fn mldsa_is_pqc() {
        let p = profile_from_parts(
            vec![],
            vec![alg("mldsa65")],
            vec![],
            vec![],
            false,
            hints_tls(),
        );
        assert_eq!(p.class, CryptoClass::Pqc);
    }

    #[test]
    fn rsa2048_is_classical() {
        let p = profile_from_parts(
            vec![],
            vec![alg("rsa2048")],
            vec![],
            vec![],
            false,
            hints_tls(),
        );
        assert_eq!(p.class, CryptoClass::Classical);
    }

    #[test]
    fn ecdhe_is_classical() {
        let p = profile_from_parts(
            vec![alg("ecdhe")],
            vec![],
            vec![],
            vec![],
            false,
            hints_tls(),
        );
        assert_eq!(p.class, CryptoClass::Classical);
    }

    #[test]
    fn x25519_is_classical() {
        let p = profile_from_parts(
            vec![alg("x25519")],
            vec![],
            vec![],
            vec![],
            false,
            hints_tls(),
        );
        assert_eq!(p.class, CryptoClass::Classical);
    }

    #[test]
    fn aes256gcm_is_classical() {
        let p = profile_from_parts(
            vec![],
            vec![],
            vec![alg("aes256gcm")],
            vec![],
            false,
            hints_tls(),
        );
        assert_eq!(p.class, CryptoClass::Classical);
    }

    #[test]
    fn http_is_unencrypted() {
        let p = profile_from_parts(
            vec![],
            vec![],
            vec![],
            vec![],
            true,
            ClassifyHints {
                protocol: "HTTP".into(),
                service: Some("http".into()),
                src_port: 50331,
                dst_port: 80,
                encrypted_hint: false,
                extra_names: vec![],
            },
        );
        assert_eq!(p.class, CryptoClass::Unencrypted);
    }

    #[test]
    fn dns_and_mdns_are_unencrypted() {
        for proto in ["DNS", "MDNS"] {
            let p = profile_from_parts(
                vec![],
                vec![],
                vec![],
                vec![],
                true,
                ClassifyHints {
                    protocol: proto.into(),
                    service: Some(proto.to_lowercase()),
                    src_port: 5353,
                    dst_port: 53,
                    encrypted_hint: false,
                    extra_names: vec![],
                },
            );
            assert_eq!(p.class, CryptoClass::Unencrypted, "{proto}");
        }
    }

    #[test]
    fn https_without_algorithms_is_unknown_not_guessed() {
        let p = profile_from_parts(
            vec![],
            vec![],
            vec![],
            vec![],
            false,
            ClassifyHints {
                protocol: "TLS".into(),
                service: Some("https".into()),
                src_port: 49152,
                dst_port: 443,
                encrypted_hint: true,
                extra_names: vec![],
            },
        );
        assert_eq!(p.class, CryptoClass::Unknown);
        assert_ne!(p.class, CryptoClass::Pqc);
        assert_ne!(p.class, CryptoClass::Classical);
        assert_ne!(p.class, CryptoClass::Unencrypted);
        assert!(p.evidence.iter().any(|e| e.summary.to_lowercase().contains("insufficient")));
        assert_eq!(p.confidence, Confidence::Low);
    }

    #[test]
    fn handshake_backfill_classifies_from_peer_algorithms() {
        let now = chrono::Utc::now();
        let donor = Flow {
            id: uuid::Uuid::from_u128(1),
            session_id: uuid::Uuid::nil(),
            flow: crate::FlowId {
                src: crate::Endpoint {
                    ip: "172.16.23.156".into(),
                    port: 53122,
                    hostname: None,
                },
                dst: crate::Endpoint {
                    ip: "1.1.1.1".into(),
                    port: 443,
                    hostname: None,
                },
                protocol: "TLS".into(),
            },
            service_name: Some("https".into()),
            first_seen: now,
            last_seen: now,
            packet_count: 4,
            byte_count: 1200,
            latency_ms: None,
            crypto: profile_from_parts(
                vec![alg("x25519"), alg("secp256r1")],
                vec![],
                vec![alg("aes128gcm")],
                vec![],
                false,
                hints_tls(),
            ),
            tags: vec![],
        };
        let target = Flow {
            id: uuid::Uuid::from_u128(2),
            session_id: uuid::Uuid::nil(),
            flow: crate::FlowId {
                src: crate::Endpoint {
                    ip: "172.16.23.156".into(),
                    port: 54001,
                    hostname: None,
                },
                dst: crate::Endpoint {
                    ip: "1.1.1.1".into(),
                    port: 443,
                    hostname: None,
                },
                protocol: "TLS".into(),
            },
            service_name: Some("https".into()),
            first_seen: now,
            last_seen: now,
            packet_count: 2,
            byte_count: 400,
            latency_ms: None,
            crypto: profile_from_parts(vec![], vec![], vec![], vec![], false, hints_tls()),
            tags: vec![],
        };
        assert_eq!(target.crypto.class, CryptoClass::Unknown);
        let mut flows = vec![donor, target];
        backfill_session_algorithms(&mut flows);
        assert_eq!(flows[1].crypto.class, CryptoClass::Classical);
        assert!(flows[1]
            .crypto
            .key_exchange
            .iter()
            .any(|a| a.id == "x25519"));
        assert!(flows[1]
            .crypto
            .bulk_encryption
            .iter()
            .any(|a| a.id == "aes128gcm"));
        assert_ne!(flows[1].crypto.confidence, Confidence::Low);
    }

    #[test]
    fn handshake_backfill_does_not_copy_across_different_servers() {
        let now = chrono::Utc::now();
        let donor = Flow {
            id: uuid::Uuid::from_u128(3),
            session_id: uuid::Uuid::nil(),
            flow: crate::FlowId {
                src: crate::Endpoint {
                    ip: "10.0.0.1".into(),
                    port: 1,
                    hostname: None,
                },
                dst: crate::Endpoint {
                    ip: "10.0.0.2".into(),
                    port: 443,
                    hostname: None,
                },
                protocol: "TLS".into(),
            },
            service_name: Some("https".into()),
            first_seen: now,
            last_seen: now,
            packet_count: 3,
            byte_count: 800,
            latency_ms: None,
            crypto: profile_from_parts(
                vec![alg("x25519mlkem768")],
                vec![],
                vec![alg("aes256gcm")],
                vec![],
                false,
                hints_tls(),
            ),
            tags: vec![],
        };
        let other = Flow {
            id: uuid::Uuid::from_u128(4),
            session_id: uuid::Uuid::nil(),
            flow: crate::FlowId {
                src: crate::Endpoint {
                    ip: "10.0.0.1".into(),
                    port: 2,
                    hostname: None,
                },
                dst: crate::Endpoint {
                    ip: "10.0.0.9".into(),
                    port: 443,
                    hostname: None,
                },
                protocol: "TLS".into(),
            },
            service_name: Some("https".into()),
            first_seen: now,
            last_seen: now,
            packet_count: 1,
            byte_count: 80,
            latency_ms: None,
            crypto: profile_from_parts(vec![], vec![], vec![], vec![], false, hints_tls()),
            tags: vec![],
        };
        let mut flows = vec![donor, other];
        backfill_session_algorithms(&mut flows);
        assert_eq!(flows[1].crypto.class, CryptoClass::Unknown);
        assert!(flows[1].crypto.key_exchange.is_empty());
    }

    #[test]
    fn hybrid_alias_string_x25519_ml_kem() {
        let mut flags = AlgoFlags {
            hybrid: false,
            pqc: false,
            classical_kex_or_auth: false,
            classical_bulk_or_hash: false,
            classical: false,
        };
        apply_raw_name(&mut flags, "X25519-ML-KEM-768");
        assert!(flags.hybrid);
    }

    #[test]
    fn plaintext_http_and_dns_are_unencrypted() {
        for proto in ["HTTP", "DNS"] {
            let class = decide_class(
                &[],
                &[],
                &[],
                &[],
                true,
                &ClassifyHints {
                    protocol: proto.into(),
                    service: None,
                    src_port: 1,
                    dst_port: 80,
                    encrypted_hint: false,
                    extra_names: vec![],
                },
            );
            assert_eq!(class, CryptoClass::Unencrypted, "{proto}");
        }
    }

    #[test]
    fn tls_without_algorithms_is_unknown() {
        let class = decide_class(
            &[],
            &[],
            &[],
            &[],
            false,
            &ClassifyHints {
                protocol: "TLS".into(),
                service: None,
                src_port: 1,
                dst_port: 443,
                encrypted_hint: true,
                extra_names: vec![],
            },
        );
        assert_eq!(class, CryptoClass::Unknown);
    }

    #[test]
    fn extra_names_are_attached_as_canonical_algorithms() {
        let p = profile_from_parts(
            vec![],
            vec![],
            vec![],
            vec![],
            false,
            ClassifyHints {
                protocol: "TLS".into(),
                service: Some("https".into()),
                src_port: 1,
                dst_port: 443,
                encrypted_hint: true,
                extra_names: vec![
                    "X25519MLKEM768".into(),
                    "X25519".into(),
                    "secp256r1".into(),
                    "TLS_AES_256_GCM_SHA384".into(),
                ],
            },
        );
        assert_eq!(p.class, CryptoClass::Hybrid);
        let kex: Vec<_> = p.key_exchange.iter().map(|a| a.name.as_str()).collect();
        assert!(kex.contains(&"X25519MLKEM768"));
        assert!(kex.contains(&"X25519"));
        assert!(kex.contains(&"secp256r1"));
        assert!(p
            .bulk_encryption
            .iter()
            .any(|a| a.name == "AES-256-GCM"));
    }

    #[test]
    fn merge_does_not_drop_handshake_algorithms() {
        fn wrap(crypto: CryptoProfile) -> Flow {
            Flow {
                id: uuid::Uuid::nil(),
                session_id: uuid::Uuid::nil(),
                flow: crate::FlowId {
                    src: crate::Endpoint {
                        ip: "10.0.0.1".into(),
                        port: 1,
                        hostname: None,
                    },
                    dst: crate::Endpoint {
                        ip: "10.0.0.2".into(),
                        port: 443,
                        hostname: None,
                    },
                    protocol: "TLS".into(),
                },
                service_name: Some("https".into()),
                first_seen: chrono::Utc::now(),
                last_seen: chrono::Utc::now(),
                packet_count: 1,
                byte_count: 1,
                latency_ms: None,
                crypto,
                tags: vec![],
            }
        }
        let mut later = wrap(profile_from_parts(
            vec![],
            vec![],
            vec![],
            vec![],
            false,
            hints_tls(),
        ));
        let earlier = wrap(profile_from_parts(
            vec![alg("x25519mlkem768"), alg("x25519")],
            vec![],
            vec![alg("aes256gcm")],
            vec![],
            false,
            hints_tls(),
        ));
        merge_crypto_algorithms(&mut later, &earlier);
        assert!(later
            .crypto
            .key_exchange
            .iter()
            .any(|a| a.id == "x25519mlkem768"));
        assert!(later
            .crypto
            .bulk_encryption
            .iter()
            .any(|a| a.id == "aes256gcm"));
    }
}
