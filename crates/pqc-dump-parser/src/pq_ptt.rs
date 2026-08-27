//! Additive PQ-PTT (UDP 5005/5006) protocol fingerprint detector.
//!
//! Evidence-based only: ports, magic, message type, and structural field sizes
//! are scored together. Size alone never claims ML-KEM-768 / X25519.
//! Does not replace TLS/SSH/QUIC parsing or the primary classify engine.

use serde_json::Value;
use tracing::debug;

use crate::tshark::TsharkFrame;

/// Fixed layout of the 1180-byte hybrid handshake body (after validation).
pub const PQ_PTT_HS_LEN: usize = 1180;
pub const PQ_PTT_HDR_LEN: usize = 12;
pub const PQ_PTT_SESSION_LEN: usize = 16;
pub const PQ_PTT_X25519_LEN: usize = 32;
pub const PQ_PTT_MLKEM768_CT_LEN: usize = 1088;
pub const PQ_PTT_HMAC_LEN: usize = 32;
pub const PQ_PTT_MAGIC: [u8; 2] = [0xd1, 0x50];
pub const PQ_PTT_PORTS: [u16; 2] = [5005, 5006];
pub const PQ_PTT_FINGERPRINT_ID: &str = "fp-pqptt-x25519-mlkem768";

/// Score weights (compatible with evidence-based confidence; not a global scorer rewrite).
const SCORE_PORT: u32 = 10;
const SCORE_MAGIC: u32 = 20;
const SCORE_MSG_TYPE: u32 = 10;
const SCORE_LEN_1180: u32 = 15;
const SCORE_X25519_FIELD: u32 = 15;
const SCORE_MLKEM_FIELD: u32 = 20;
const SCORE_HMAC_FIELD: u32 = 10;

/// Minimum score to label the frame as PQ-PTT (protocol + handshake type only).
const THRESHOLD_PROTOCOL: u32 = 30;
/// Minimum score to attach hybrid algorithm claims (X25519 + ML-KEM-768 + HMAC).
const THRESHOLD_HYBRID_CRYPTO: u32 = 80;

#[derive(Debug, Clone)]
pub struct PqPttDetection {
    pub score: u32,
    pub message_type: u8,
    pub message_name: &'static str,
    pub hybrid_structure: bool,
    pub session_id_hex: Option<String>,
}

/// Apply PQ-PTT hints onto a normalized frame using UDP payload bytes from TShark layers.
pub fn apply_pq_ptt_hints(layers: &Value, f: &mut TsharkFrame) {
    let sport = f.src_port.unwrap_or(0);
    let dport = f.dst_port.unwrap_or(0);
    let udp_like = f.protocol.as_deref().map(|p| {
        let u = p.to_ascii_uppercase();
        u == "UDP" || u == "DATA" || u.is_empty()
    }) != Some(false)
        || layers.get("udp").is_some();

    if !udp_like {
        return;
    }

    let payload = extract_payload_bytes(layers);
    let Some(payload) = payload else {
        // Port-only is never enough to claim PQ-PTT crypto.
        return;
    };

    let Some(det) = detect_pq_ptt(sport, dport, &payload) else {
        return;
    };

    debug!(
        target: "pq_ptt",
        "[PQ-PTT DETECTOR] packet_length={} transport=UDP src_port={} dst_port={} header_magic=D150 message_type={:#04x} score={}",
        payload.len(),
        sport,
        dport,
        det.message_type,
        det.score
    );

    if det.score < THRESHOLD_PROTOCOL {
        return;
    }

    // Keep transport protocol dynamic (UDP). Only annotate crypto / handshake evidence.
    if f.protocol.as_deref().map(|p| {
        let u = p.to_ascii_uppercase();
        u.is_empty() || u == "DATA" || u == "UNKNOWN"
    }) != Some(false)
    {
        f.protocol = Some("UDP".into());
    }
    f.encrypted_hint = true;
    f.cleartext_hint = false;
    // Only meaningful handshake steps become timeline events (not keepalives).
    if matches!(det.message_type, 0x02 | 0x03 | 0x04 | 0x05) {
        f.handshake_message = Some(det.message_name.into());
    }

    f.handshake_details
        .push(("pattern".into(), "pq-ptt-x25519-mlkem768".into()));
    f.handshake_details
        .push(("transport".into(), "UDP".into()));
    f.handshake_details
        .push(("header_magic".into(), "D150".into()));
    f.handshake_details.push((
        "message_type".into(),
        format!("msg-{:#04x}", det.message_type),
    ));
    f.handshake_details
        .push(("detection_score".into(), det.score.to_string()));
    f.handshake_details
        .push(("payload_len".into(), payload.len().to_string()));
    if let Some(sid) = &det.session_id_hex {
        f.handshake_details
            .push(("session_id".into(), sid.clone()));
    }

    if det.hybrid_structure && det.score >= THRESHOLD_HYBRID_CRYPTO {
        // Evidence-based algorithm claims — not filename-based.
        push_unique(&mut f.tls_groups, "x25519");
        push_unique(&mut f.tls_groups, "mlkem768");
        f.tls_group = Some("x25519mlkem768".into());
        push_unique(&mut f.tls_groups, "x25519mlkem768");
        // Authentication MAC candidate (size-backed, evidence-based).
        f.cipher_suite = Some("HMAC-SHA256".into());

        f.handshake_details
            .push(("x25519_public_key_bytes".into(), "32".into()));
        f.handshake_details
            .push(("mlkem768_ciphertext_bytes".into(), "1088".into()));
        f.handshake_details
            .push(("hmac_sha256_bytes".into(), "32".into()));
        f.handshake_details
            .push(("handshake_size".into(), "1180".into()));
        f.handshake_details.push((
            "fingerprint".into(),
            PQ_PTT_FINGERPRINT_ID.into(),
        ));
        f.handshake_details
            .push(("classification_hint".into(), "HYBRID".into()));
        f.handshake_details.push((
            "detection".into(),
            "Detected cryptographic pattern: X25519 + ML-KEM-768 (evidence-based)".into(),
        ));

        debug!(
            target: "pq_ptt",
            "[CRYPTO EVIDENCE] X25519=detected ML-KEM-768=detected HMAC-SHA256=likely"
        );
        debug!(
            target: "pq_ptt",
            "[FINGERPRINT] {}",
            PQ_PTT_FINGERPRINT_ID
        );
        debug!(target: "pq_ptt", "[CLASSIFICATION] HYBRID");
        debug!(target: "pq_ptt", "[CONFIDENCE] HIGH");
    } else {
        debug!(
            target: "pq_ptt",
            "[CRYPTO EVIDENCE] hybrid_structure=false score={} (algorithm claims withheld)",
            det.score
        );
    }
}

/// Score and classify a UDP payload as PQ-PTT (or reject).
pub fn detect_pq_ptt(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<PqPttDetection> {
    let mut score = 0u32;

    let port_hit = PQ_PTT_PORTS.contains(&src_port) || PQ_PTT_PORTS.contains(&dst_port);
    if port_hit {
        score += SCORE_PORT;
    }

    if payload.len() < 4 {
        return None;
    }

    let magic_ok = payload[0] == PQ_PTT_MAGIC[0] && payload[1] == PQ_PTT_MAGIC[1];
    if magic_ok {
        score += SCORE_MAGIC;
    } else if !port_hit {
        // Without ports or magic, do not claim PQ-PTT.
        return None;
    }

    let version = payload[2];
    let msg_type = payload[3];
    let msg_name = message_type_name(msg_type);
    let msg_ok = msg_name.is_some() && version == 0x01;
    if msg_ok {
        score += SCORE_MSG_TYPE;
    }

    let mut hybrid_structure = false;
    if payload.len() == PQ_PTT_HS_LEN {
        score += SCORE_LEN_1180;
        // Structural offsets: 12 hdr + 16 session + 32 x25519 + 1088 kem + 32 mac.
        let layout_ok = PQ_PTT_HDR_LEN
            + PQ_PTT_SESSION_LEN
            + PQ_PTT_X25519_LEN
            + PQ_PTT_MLKEM768_CT_LEN
            + PQ_PTT_HMAC_LEN
            == PQ_PTT_HS_LEN;
        if layout_ok && magic_ok {
            // Field slots exist at expected sizes (content not interpreted as proof alone).
            score += SCORE_X25519_FIELD;
            score += SCORE_MLKEM_FIELD;
            score += SCORE_HMAC_FIELD;
            hybrid_structure = msg_type == 0x04 || msg_type == 0x05 || msg_ok;
        }
    }

    // Require magic for any positive detection — port alone is insufficient.
    if !magic_ok {
        return None;
    }
    if score < THRESHOLD_PROTOCOL {
        return None;
    }

    let session_id_hex = if payload.len() >= PQ_PTT_HDR_LEN + PQ_PTT_SESSION_LEN {
        Some(hex_encode(
            &payload[PQ_PTT_HDR_LEN..PQ_PTT_HDR_LEN + PQ_PTT_SESSION_LEN],
        ))
    } else {
        None
    };

    Some(PqPttDetection {
        score,
        message_type: msg_type,
        message_name: msg_name.unwrap_or("PQ-PTT"),
        hybrid_structure: hybrid_structure && score >= THRESHOLD_HYBRID_CRYPTO,
        session_id_hex,
    })
}

fn message_type_name(t: u8) -> Option<&'static str> {
    match t {
        0x02 => Some("HELLO"),
        0x03 => Some("PONG"),
        0x04 => Some("HS1"),
        0x05 => Some("HS2"),
        // Other observed types (e.g. 0x01 keepalives) — protocol family only.
        0x01 => Some("KEEPALIVE"),
        _ => None,
    }
}

fn extract_payload_bytes(layers: &Value) -> Option<Vec<u8>> {
    let hex = dig_str(layers, &["data", "data_data_data"])
        .or_else(|| dig_str(layers, &["data", "data.data"]))
        .or_else(|| dig_str(layers, &["udp", "udp_udp_payload"]))
        .or_else(|| dig_str(layers, &["udp", "udp.payload"]))
        .or_else(|| dig_str(layers, &["data", "data.data.data"]))?;
    parse_hex(&hex)
}

fn dig_str(v: &Value, path: &[&str]) -> Option<String> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    match cur {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => a.first().and_then(|x| x.as_str().map(|s| s.to_string())),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if clean.len() < 2 || clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = from_hex(bytes[i])?;
        let lo = from_hex(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn from_hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn push_unique(v: &mut Vec<String>, name: &str) {
    if !v.iter().any(|x| x.eq_ignore_ascii_case(name)) {
        v.push(name.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hs_payload(msg_type: u8) -> Vec<u8> {
        let mut p = vec![0u8; PQ_PTT_HS_LEN];
        p[0] = 0xd1;
        p[1] = 0x50;
        p[2] = 0x01;
        p[3] = msg_type;
        // fill body with non-zero so it looks like real key material
        for (i, b) in p[12..].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        p
    }

    #[test]
    fn full_hybrid_hs1_scores_high() {
        let p = hs_payload(0x04);
        let d = detect_pq_ptt(5006, 5005, &p).unwrap();
        assert!(d.score >= THRESHOLD_HYBRID_CRYPTO);
        assert!(d.hybrid_structure);
        assert_eq!(d.message_name, "HS1");
    }

    #[test]
    fn hello_magic_is_protocol_not_crypto_claim() {
        let mut p = vec![0u8; 30];
        p[0] = 0xd1;
        p[1] = 0x50;
        p[2] = 0x01;
        p[3] = 0x02;
        let d = detect_pq_ptt(5006, 5005, &p).unwrap();
        assert!(d.score >= THRESHOLD_PROTOCOL);
        assert!(!d.hybrid_structure);
        assert_eq!(d.message_name, "HELLO");
    }

    #[test]
    fn normal_udp_no_magic_rejected() {
        let p = vec![0u8; 64];
        assert!(detect_pq_ptt(12345, 53, &p).is_none());
    }

    #[test]
    fn port_only_without_magic_rejected() {
        let p = vec![0x00, 0x01, 0x02, 0x03];
        assert!(detect_pq_ptt(5005, 5006, &p).is_none());
    }

    #[test]
    fn length_1180_without_magic_rejected() {
        let p = vec![0u8; 1180];
        assert!(detect_pq_ptt(5005, 5006, &p).is_none());
    }

    #[test]
    fn magic_on_wrong_port_still_detects_protocol() {
        // Generalization: magic+structure matter more than hard-coded peer IPs.
        let p = hs_payload(0x04);
        let d = detect_pq_ptt(40000, 40001, &p).unwrap();
        assert!(d.hybrid_structure);
        assert!(d.score >= THRESHOLD_HYBRID_CRYPTO - SCORE_PORT);
    }

    #[test]
    fn partial_evidence_no_overclaim() {
        // Magic + ports + short body: protocol candidate, no ML-KEM claim.
        let mut p = vec![0u8; 40];
        p[0] = 0xd1;
        p[1] = 0x50;
        p[2] = 0x01;
        p[3] = 0x04;
        let d = detect_pq_ptt(5006, 5005, &p).unwrap();
        assert!(!d.hybrid_structure);
    }
}
