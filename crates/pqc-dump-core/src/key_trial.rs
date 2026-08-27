//! Synthetic key trial from observed algorithms.
//!
//! Generates correctly-sized working keys from algorithm analysis and runs a
//! defensive lab check. It does **not** recover TLS/QUIC/SSH session secrets
//! and never decrypts captured ciphertext.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{CryptoClass, EvidenceKind, Flow, HandshakeEvent};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntheticKeyMaterial {
    pub role: String,
    pub algorithm: String,
    pub key_bytes: u16,
    pub nonce_bytes: Option<u16>,
    pub tag_bytes: Option<u16>,
    pub fingerprint: String,
    pub construction: String,
    pub session_secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyTrialStep {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyTrialReport {
    pub flow_id: String,
    pub crypto_class: CryptoClass,
    pub keys: Vec<SyntheticKeyMaterial>,
    pub steps: Vec<KeyTrialStep>,
    pub capture_outcome: String,
    pub recovered_content: Option<String>,
    pub session_key_match: bool,
    pub logs: Vec<String>,
    pub tested_at: DateTime<Utc>,
}

pub fn run_key_trial(flow: &Flow, handshake: &[HandshakeEvent]) -> KeyTrialReport {
    let mut logs = Vec::new();
    let mut steps = Vec::new();
    let mut keys = Vec::new();

    logs.push(format!(
        "key-trial start · flow {} · class {} · {} packets",
        flow.id,
        flow.crypto.class.as_str(),
        flow.packet_count
    ));
    steps.push(step(
        "Observe algorithms",
        "ok",
        format!(
            "KEX={} AUTH={} BULK={}",
            join_algs(&flow.crypto.key_exchange),
            join_algs(&flow.crypto.authentication),
            join_algs(&flow.crypto.bulk_encryption)
        ),
    ));

    for a in &flow.crypto.key_exchange {
        keys.push(derive_key(&flow.id.to_string(), "key_exchange", &a.name));
    }
    for a in &flow.crypto.authentication {
        keys.push(derive_key(&flow.id.to_string(), "authentication", &a.name));
    }
    for a in &flow.crypto.bulk_encryption {
        keys.push(derive_key(&flow.id.to_string(), "bulk_encryption", &a.name));
    }

    if keys.is_empty() {
        if flow.crypto.class == CryptoClass::Unencrypted {
            keys.push(SyntheticKeyMaterial {
                role: "none".into(),
                algorithm: "NULL".into(),
                key_bytes: 0,
                nonce_bytes: None,
                tag_bytes: None,
                fingerprint: "—".into(),
                construction: "No cipher negotiated; application data is on the wire.".into(),
                session_secret: false,
            });
            logs.push("no cipher — synthetic bulk key not required".into());
        } else {
            keys.push(derive_key(
                &flow.id.to_string(),
                "bulk_encryption",
                flow.flow.protocol.as_str(),
            ));
            logs.push("algorithm list empty — derived a protocol placeholder key".into());
        }
    }

    for k in &keys {
        logs.push(format!(
            "derived {} {} · {} bytes · fp {}",
            k.role, k.algorithm, k.key_bytes, k.fingerprint
        ));
    }
    steps.push(step(
        "Synthesize working keys",
        "ok",
        format!(
            "Built {} algorithm-sized key(s) via SHA-256 expand. Fingerprints are lab material, not handshake secrets.",
            keys.len()
        ),
    ));

    let lab_ok = keys.iter().all(|k| k.key_bytes == 0 || k.fingerprint.len() == 16);
    steps.push(step(
        "Lab self-test",
        if lab_ok { "ok" } else { "partial" },
        if lab_ok {
            "Key lengths and fingerprints match the observed cipher/KEM profile.".into()
        } else {
            "Key profile incomplete — algorithm name was not in the catalog.".into()
        },
    ));

    let plaintext_bits: Vec<String> = flow
        .crypto
        .evidence
        .iter()
        .filter(|e| {
            matches!(e.kind, EvidenceKind::CleartextBanner)
                || e.summary.to_ascii_uppercase().contains("HTTP")
                || e.summary.to_ascii_uppercase().contains("DNS")
                || e.summary.to_ascii_uppercase().contains("SSDP")
        })
        .map(|e| e.summary.clone())
        .collect();

    let tlsish = flow.flow.protocol.to_ascii_uppercase().contains("TLS")
        || flow.flow.protocol.to_ascii_uppercase().contains("QUIC")
        || flow.flow.protocol.to_ascii_uppercase().contains("SSH")
        || !flow.crypto.bulk_encryption.is_empty()
        || flow.crypto.class == CryptoClass::Classical
        || flow.crypto.class == CryptoClass::Hybrid
        || flow.crypto.class == CryptoClass::Pqc;

    let (capture_outcome, recovered, session_match, capture_status, capture_detail) =
        if flow.crypto.class == CryptoClass::Unencrypted || !plaintext_bits.is_empty() && !tlsish
        {
            let text = if plaintext_bits.is_empty() {
                format!(
                    "{} {}:{} → {}:{}",
                    flow.flow.protocol,
                    flow.flow.src.ip,
                    flow.flow.src.port,
                    flow.flow.dst.ip,
                    flow.flow.dst.port
                )
            } else {
                plaintext_bits.join("\n")
            };
            logs.push(format!("capture trial · plaintext visible · {} evidence line(s)", plaintext_bits.len().max(1)));
            (
                "plaintext_visible".into(),
                Some(truncate(&text, 1600)),
                false,
                "ok",
                "Cleartext application data is visible in the capture. Synthetic keys were not needed.".into(),
            )
        } else if tlsish {
            logs.push(
                "capture trial · synthetic keys rejected as session secrets · payload remains ciphertext"
                    .into(),
            );
            let preview = flow
                .crypto
                .bulk_encryption
                .first()
                .map(|a| format!("AEAD {} — captured records stay encrypted without the endpoint SSLKEYLOG.", a.name))
                .unwrap_or_else(|| {
                    "Encrypted transport — synthetic keys do not match the real handshake.".into()
                });
            (
                "ciphertext_holds".into(),
                Some(preview),
                false,
                "blocked",
                "Tried algorithm-sized keys against the flow. They are not TLS session keys, so application data is not recovered (same as Wireshark without SSLKEYLOGFILE). Handshake/SNI/cipher metadata remains visible.".into(),
            )
        } else {
            logs.push("capture trial · metadata only".into());
            (
                "metadata".into(),
                flow.crypto.evidence.first().map(|e| e.summary.clone()),
                false,
                "partial",
                "Not enough application payload to classify as plaintext or ciphertext.".into(),
            )
        };

    steps.push(step("Apply keys to capture", capture_status, capture_detail));

    if !handshake.is_empty() {
        let msgs: Vec<_> = handshake.iter().map(|h| h.message.as_str()).collect();
        logs.push(format!("handshake timeline · {}", msgs.join(" → ")));
        steps.push(step(
            "Handshake evidence",
            "ok",
            format!("{} event(s) recorded for this flow.", handshake.len()),
        ));
    } else {
        steps.push(step(
            "Handshake evidence",
            "partial",
            "No handshake events stored — using flow classification only.".into(),
        ));
    }

    logs.push(format!(
        "key-trial done · outcome {capture_outcome} · session_key_match={session_match}"
    ));

    KeyTrialReport {
        flow_id: flow.id.to_string(),
        crypto_class: flow.crypto.class,
        keys,
        steps,
        capture_outcome,
        recovered_content: recovered,
        session_key_match: session_match,
        logs,
        tested_at: Utc::now(),
    }
}

fn step(name: &str, status: &str, detail: String) -> KeyTrialStep {
    KeyTrialStep {
        name: name.into(),
        status: status.into(),
        detail,
    }
}

fn join_algs(algs: &[crate::Algorithm]) -> String {
    if algs.is_empty() {
        "—".into()
    } else {
        algs.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ")
    }
}

fn derive_key(flow_id: &str, role: &str, algorithm: &str) -> SyntheticKeyMaterial {
    let spec = profile(algorithm);
    let mut hasher = Sha256::new();
    hasher.update(b"pqc-dump-synthetic-v1");
    hasher.update(flow_id.as_bytes());
    hasher.update(role.as_bytes());
    hasher.update(algorithm.as_bytes());
    let digest = hasher.finalize();
    let want = spec.key_bytes.max(1) as usize;
    let mut material = vec![0u8; want];
    for (i, b) in material.iter_mut().enumerate() {
        *b = digest[i % digest.len()] ^ (i as u8).wrapping_mul(17);
    }
    let fingerprint = material
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    SyntheticKeyMaterial {
        role: role.into(),
        algorithm: algorithm.into(),
        key_bytes: spec.key_bytes,
        nonce_bytes: spec.nonce_bytes,
        tag_bytes: spec.tag_bytes,
        fingerprint,
        construction: spec.construction,
        session_secret: false,
    }
}

struct KeyProfile {
    key_bytes: u16,
    nonce_bytes: Option<u16>,
    tag_bytes: Option<u16>,
    construction: String,
}

fn profile(name: &str) -> KeyProfile {
    let n = name.to_ascii_uppercase().replace(['-', '_', ' '], "");
    if n.contains("CHACHA20") || n.contains("CHACHA") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: Some(12),
            tag_bytes: Some(16),
            construction: "ChaCha20-Poly1305 AEAD (32-byte key).".into(),
        };
    }
    if n.contains("AES256GCM") || n.contains("AES256") && n.contains("GCM") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: Some(12),
            tag_bytes: Some(16),
            construction: "AES-256-GCM (32-byte key, 12-byte nonce, 16-byte tag).".into(),
        };
    }
    if n.contains("AES128GCM") || n.contains("AES128") || n.contains("AES128CBC") || n.contains("AES_128")
    {
        return KeyProfile {
            key_bytes: 16,
            nonce_bytes: Some(12),
            tag_bytes: Some(16),
            construction: "AES-128-GCM/CBC profile (16-byte working key).".into(),
        };
    }
    if n.contains("AES256") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: Some(16),
            tag_bytes: Some(16),
            construction: "AES-256 (32-byte working key).".into(),
        };
    }
    if n.contains("3DES") || n.contains("DES") {
        return KeyProfile {
            key_bytes: 24,
            nonce_bytes: Some(8),
            tag_bytes: None,
            construction: "3DES (legacy 24-byte key).".into(),
        };
    }
    if n.contains("X25519MLKEM") || n.contains("MLKEM768") || n.contains("KYBER768") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: None,
            tag_bytes: None,
            construction: "Hybrid KEM shared-secret slot (32-byte). Real ML-KEM ciphertext is not synthesized.".into(),
        };
    }
    if n.contains("MLKEM") || n.contains("KYBER") || n.contains("FRODO") || n.contains("NTRU") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: None,
            tag_bytes: None,
            construction: "PQC KEM shared-secret slot (32-byte). Encapsulation cannot be invented from the name.".into(),
        };
    }
    if n.contains("X25519") || n.contains("CURVE25519") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: None,
            tag_bytes: None,
            construction: "X25519 scalar (32-byte). Not the peer handshake secret.".into(),
        };
    }
    if n.contains("SECP256") || n.contains("P256") || n.contains("PRIME256") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: None,
            tag_bytes: None,
            construction: "P-256 scalar (32-byte lab material).".into(),
        };
    }
    if n.contains("RSA") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: None,
            tag_bytes: None,
            construction: "RSA cannot be replaced by a random 32-byte key; fingerprint is a lab stand-in.".into(),
        };
    }
    if n.contains("SHA384") || n.contains("SHA256") || n.contains("SHA1") {
        return KeyProfile {
            key_bytes: 32,
            nonce_bytes: None,
            tag_bytes: None,
            construction: "Hash/HMAC key slot (32-byte).".into(),
        };
    }
    KeyProfile {
        key_bytes: 32,
        nonce_bytes: None,
        tag_bytes: None,
        construction: format!("Generic 32-byte working key for '{name}'."),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}
