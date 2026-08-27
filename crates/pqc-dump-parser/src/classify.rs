use pqc_dump_core::{Algorithm, ClassifyHints, CryptoProfile, Evidence};

/// Direct classification helper when structured layer maps are already available.
pub fn classify_from_layers(
    groups: &[String],
    ciphers: &[String],
    cleartext: bool,
    packet: Option<u64>,
) -> CryptoProfile {
    let mut kex = Vec::new();
    let mut auth = Vec::new();
    let mut bulk = Vec::new();
    let mut evidence = Vec::new();
    let mut extra_names = Vec::new();

    for g in groups {
        extra_names.push(g.clone());
        if let Some(a) = Algorithm::from_detected(g) {
            evidence.push(Evidence::key_share(&a.name, packet));
            match a.family {
                pqc_dump_core::AlgorithmFamily::KeyExchange => kex.push(a),
                pqc_dump_core::AlgorithmFamily::Authentication => auth.push(a),
                pqc_dump_core::AlgorithmFamily::BulkEncryption => bulk.push(a),
                _ => kex.push(a),
            }
        }
    }
    for c in ciphers {
        extra_names.push(c.clone());
        evidence.push(Evidence::cipher_suite(c, packet));
        if let Some(a) = Algorithm::from_detected(c) {
            match a.family {
                pqc_dump_core::AlgorithmFamily::BulkEncryption => bulk.push(a),
                pqc_dump_core::AlgorithmFamily::Authentication => auth.push(a),
                pqc_dump_core::AlgorithmFamily::KeyExchange => kex.push(a),
                _ => auth.push(a),
            }
        }
    }
    if cleartext {
        evidence.push(Evidence::cleartext("cleartext indicators", packet));
    }

    CryptoProfile::classify_with_hints(
        kex,
        auth,
        bulk,
        evidence,
        cleartext,
        ClassifyHints {
            protocol: if cleartext { "HTTP".into() } else { "TLS".into() },
            service: None,
            src_port: 0,
            dst_port: if cleartext { 80 } else { 443 },
            encrypted_hint: !cleartext,
            extra_names,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc_dump_core::CryptoClass;

    #[test]
    fn hybrid_x25519_mlkem() {
        let p = classify_from_layers(
            &["X25519MLKEM768".into()],
            &["AES-256-GCM".into()],
            false,
            Some(1),
        );
        assert_eq!(p.class, CryptoClass::Hybrid);
        assert!(!p.evidence.is_empty());
    }

    #[test]
    fn classical_x25519() {
        let p = classify_from_layers(&["x25519".into()], &["aes-256-gcm".into()], false, None);
        assert_eq!(p.class, CryptoClass::Classical);
    }

    #[test]
    fn cleartext() {
        let p = classify_from_layers(&[], &[], true, Some(3));
        assert_eq!(p.class, CryptoClass::Unencrypted);
    }

    #[test]
    fn x25519_plus_mlkem_hybrid() {
        let p = classify_from_layers(
            &["X25519".into(), "ML-KEM-768".into()],
            &[],
            false,
            None,
        );
        assert_eq!(p.class, CryptoClass::Hybrid);
    }
}
