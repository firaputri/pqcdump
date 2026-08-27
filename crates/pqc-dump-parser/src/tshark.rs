use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::ParseError;

/// Normalized frame extracted from TShark JSON or Elasticsearch (EK) output.
#[derive(Debug, Clone, Default)]
pub struct TsharkFrame {
    pub number: Option<u64>,
    pub timestamp: Option<DateTime<Utc>>,
    pub length: Option<u32>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Option<String>,
    pub sni: Option<String>,
    pub cipher_suite: Option<String>,
    pub tls_group: Option<String>,
    pub tls_groups: Vec<String>,
    pub handshake_message: Option<String>,
    /// Extra handshake detail pairs (e.g. PQ-PTT structural evidence).
    pub handshake_details: Vec<(String, String)>,
    pub direction: Option<String>,
    pub cleartext_hint: bool,
    pub encrypted_hint: bool,
    pub banner: Option<String>,
}

/// Parse a TShark `-T json` document (array or single object).
pub fn parse_tshark_json(raw: &str) -> Result<Vec<TsharkFrame>, ParseError> {
    let value: Value = serde_json::from_str(raw)?;
    let packets = if value.is_array() {
        value.as_array().cloned().unwrap_or_default()
    } else {
        vec![value]
    };

    let mut frames = Vec::new();
    for p in packets {
        let layers = p
            .get("_source")
            .and_then(|s| s.get("layers"))
            .or_else(|| p.get("layers"))
            .cloned()
            .unwrap_or(Value::Null);
        frames.push(layers_to_frame(&layers));
    }
    Ok(frames)
}

/// Parse one Elasticsearch `-T ek` NDJSON line.
pub fn parse_ek_line(line: &str) -> Result<Option<TsharkFrame>, ParseError> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    let v: Value = serde_json::from_str(line)?;
    // EK lines alternate index meta / doc; skip index lines
    if v.get("index").is_some() && v.get("layers").is_none() && v.get("timestamp").is_none() {
        return Ok(None);
    }
    Ok(Some(ek_to_frame(&v)))
}

fn layers_to_frame(layers: &Value) -> TsharkFrame {
    let mut f = TsharkFrame::default();
    f.number = dig_u64(layers, &["frame", "frame.number"]);
    f.length = dig_u64(layers, &["frame", "frame.len"]).map(|v| v as u32);
    f.timestamp = dig_str(layers, &["frame", "frame.time_epoch"])
        .and_then(|s| s.parse::<f64>().ok())
        .and_then(epoch_to_dt);

    f.src_ip = dig_str(layers, &["ip", "ip.src"])
        .or_else(|| dig_str(layers, &["ipv6", "ipv6.src"]));
    f.dst_ip = dig_str(layers, &["ip", "ip.dst"])
        .or_else(|| dig_str(layers, &["ipv6", "ipv6.dst"]));
    f.src_port = dig_u64(layers, &["tcp", "tcp.srcport"])
        .or_else(|| dig_u64(layers, &["udp", "udp.srcport"]))
        .map(|v| v as u16);
    f.dst_port = dig_u64(layers, &["tcp", "tcp.dstport"])
        .or_else(|| dig_u64(layers, &["udp", "udp.dstport"]))
        .map(|v| v as u16);

    f.protocol = dig_str(layers, &["frame", "frame.protocols"])
        .as_deref()
        .and_then(primary_protocol);
    f.sni = dig_str(layers, &["tls", "tls.handshake.extensions_server_name"])
        .or_else(|| dig_str(layers, &["ssl", "ssl.handshake.extensions_server_name"]));
    f.cipher_suite = dig_str(layers, &["tls", "tls.handshake.ciphersuite"])
        .or_else(|| dig_str(layers, &["tls", "tls.cipher"]));
    f.tls_group = dig_str(layers, &["tls", "tls.handshake.extensions_supported_group"])
        .or_else(|| dig_str(layers, &["tls", "tls.handshake.key_exchange_group"]))
        .or_else(|| dig_str(layers, &["tls", "tls.handshake.extensions_key_share_group"]));

    f.handshake_message = dig_str(layers, &["tls", "tls.handshake.type"])
        .map(|t| handshake_type_name(&t));

    apply_tls_groups(layers, &mut f);
    apply_tls_ciphers(layers, &mut f);
    collect_tls_fields_from_layers(layers, &mut f);
    let proto_path = dig_str(layers, &["frame", "frame.protocols"]);
    apply_transport_hints(layers, proto_path.as_deref(), &mut f);

    if layers.get("http").is_some() && !f.encrypted_hint {
        f.cleartext_hint = true;
        f.banner = dig_str(layers, &["http", "http.request.method"]).map(|m| {
            let uri = dig_str(layers, &["http", "http.request.uri"]).unwrap_or_default();
            format!("{m} {uri}")
        });
        f.protocol = Some("HTTP".into());
    }

    apply_cleartext_hints(layers, &mut f);
    crate::pq_ptt::apply_pq_ptt_hints(layers, &mut f);

    f
}

fn ek_to_frame(v: &Value) -> TsharkFrame {
    // Modern TShark `-T ek` nests fields under layers.<proto>.<field>
    // e.g. layers.ip.ip_ip_src — older flat keys are still accepted.
    let layers = v.get("layers").cloned().unwrap_or_else(|| v.clone());
    let mut f = TsharkFrame::default();

    f.number = ek_u64(&layers, &["frame", "frame_frame_number"])
        .or_else(|| v.get("frame_number").and_then(as_u64))
        .or_else(|| v.get("no_").and_then(as_u64));

    f.length = ek_u64(&layers, &["frame", "frame_frame_len"]).map(|n| n as u32);

    f.timestamp = ek_str(&layers, &["frame", "frame_frame_time_epoch"])
        .or_else(|| ek_str(&layers, &["frame", "frame_frame_time_utc"]))
        .or_else(|| ek_str(&layers, &["frame", "frame_frame_time"]))
        .and_then(|s| parse_ek_time(&s))
        .or_else(|| {
            v.get("timestamp")
                .and_then(as_u64)
                .and_then(|ms| DateTime::from_timestamp_millis(ms as i64))
        });

    f.src_ip = ek_str(&layers, &["ip", "ip_ip_src"])
        .or_else(|| ek_str(&layers, &["ipv6", "ipv6_ipv6_src"]))
        .or_else(|| string_field(v, &["ip_ip_src", "source"]));
    f.dst_ip = ek_str(&layers, &["ip", "ip_ip_dst"])
        .or_else(|| ek_str(&layers, &["ipv6", "ipv6_ipv6_dst"]))
        .or_else(|| string_field(v, &["ip_ip_dst", "destination"]));

    f.src_port = ek_u64(&layers, &["tcp", "tcp_tcp_srcport"])
        .or_else(|| ek_u64(&layers, &["udp", "udp_udp_srcport"]))
        .map(|n| n as u16);
    f.dst_port = ek_u64(&layers, &["tcp", "tcp_tcp_dstport"])
        .or_else(|| ek_u64(&layers, &["udp", "udp_udp_dstport"]))
        .map(|n| n as u16);

    f.sni = ek_str(
        &layers,
        &["tls", "tls_tls_handshake_extensions_server_name"],
    )
    .or_else(|| ek_str(&layers, &["ssl", "ssl_ssl_handshake_extensions_server_name"]));

    f.cipher_suite = ek_str(&layers, &["tls", "tls_tls_handshake_ciphersuite"])
        .or_else(|| ek_str(&layers, &["tls", "tls_tls_cipher"]));

    f.tls_group = ek_str(
        &layers,
        &["tls", "tls_tls_handshake_extensions_supported_group"],
    )
    .or_else(|| ek_str(&layers, &["tls", "tls_tls_handshake_key_exchange_group"]))
    .or_else(|| ek_str(&layers, &["tls", "tls_tls_handshake_extensions_key_share_group"]))
    .or_else(|| ek_str(&layers, &["quic", "quic_tls_handshake_extensions_key_share_group"]));

    apply_tls_groups(&layers, &mut f);
    apply_tls_ciphers(&layers, &mut f);
    collect_tls_fields_from_layers(&layers, &mut f);

    let protocols = ek_str(&layers, &["frame", "frame_frame_protocols"]);
    f.protocol = protocols
        .as_deref()
        .and_then(primary_protocol)
        .or_else(|| string_field(v, &["protocol"]))
        .or_else(|| {
            if layers.get("http").is_some() {
                Some("HTTP".into())
            } else {
                None
            }
        });

    apply_transport_hints(&layers, protocols.as_deref(), &mut f);

    if (layers.get("http").is_some()
        || ek_str(&layers, &["http", "http_http_request_method"]).is_some())
        && !f.encrypted_hint
    {
        f.cleartext_hint = true;
        f.banner = ek_str(&layers, &["http", "http_http_request_method"]).map(|m| {
            let uri = ek_str(&layers, &["http", "http_http_request_uri"]).unwrap_or_default();
            format!("{m} {uri}")
        });
        f.protocol = Some("HTTP".into());
    }

    if let Some(ht) = ek_str(&layers, &["tls", "tls_tls_handshake_type"]) {
        f.handshake_message = Some(handshake_type_name(&ht));
    }

    apply_cleartext_hints(&layers, &mut f);
    crate::pq_ptt::apply_pq_ptt_hints(&layers, &mut f);

    f
}

fn ek_str(layers: &Value, path: &[&str]) -> Option<String> {
    dig_str(layers, path)
}

fn ek_u64(layers: &Value, path: &[&str]) -> Option<u64> {
    dig_u64(layers, path)
}

fn primary_protocol(frame_protocols: &str) -> Option<String> {
    let lower = frame_protocols.to_ascii_lowercase();
    if lower.split(':').any(|p| matches!(p, "tls" | "ssl")) {
        if lower.split(':').any(|p| p == "http2" || p == "http3") {
            return Some("TLS".into());
        }
        return Some("TLS".into());
    }
    if lower.split(':').any(|p| p == "quic") {
        return Some("QUIC".into());
    }
    if lower.split(':').any(|p| p == "ssh") {
        return Some("SSH".into());
    }
    // eth:ethertype:ip:tcp:tls → TLS
    let last = frame_protocols
        .split(':')
        .rev()
        .find(|p| !matches!(*p, "eth" | "ethertype" | "ip" | "ipv6" | "data"))?;
    Some(match last.to_ascii_lowercase().as_str() {
        "tls" | "ssl" => "TLS".into(),
        "http" => "HTTP".into(),
        "quic" => "QUIC".into(),
        "dns" => "DNS".into(),
        "mdns" => "MDNS".into(),
        "ssdp" => "SSDP".into(),
        "dhcp" | "bootp" => "DHCP".into(),
        "ntp" => "NTP".into(),
        "icmp" => "ICMP".into(),
        "icmpv6" => "ICMPv6".into(),
        "tcp" => "TCP".into(),
        "udp" => "UDP".into(),
        other => other.to_ascii_uppercase(),
    })
}

fn apply_transport_hints(layers: &Value, frame_protocols: Option<&str>, f: &mut TsharkFrame) {
    let proto_path = frame_protocols.unwrap_or("").to_ascii_lowercase();
    let layer_encrypted = layers.get("tls").is_some()
        || layers.get("ssl").is_some()
        || layers.get("quic").is_some()
        || layers.get("ssh").is_some()
        || layers.get("dtls").is_some();
    let path_encrypted = proto_path.split(':').any(|p| {
        matches!(
            p,
            "tls" | "ssl" | "quic" | "ssh" | "dtls" | "ipsec" | "wireguard"
        )
    });
    if layer_encrypted || path_encrypted {
        f.encrypted_hint = true;
        f.cleartext_hint = false;
        if f.protocol.as_deref().map(|p| {
            let u = p.to_ascii_uppercase();
            u == "TCP" || u == "UDP" || u == "HTTP" || u == "HTTP2" || u == "HTTP3"
        }) == Some(true)
        {
            f.protocol = Some(if proto_path.contains("quic") {
                "QUIC".into()
            } else if proto_path.contains("ssh") {
                "SSH".into()
            } else {
                "TLS".into()
            });
        }
    }
}

fn parse_ek_time(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(epoch) = s.parse::<f64>() {
        return epoch_to_dt(epoch);
    }
    // TShark may emit ISO-8601 with nanoseconds; chrono wants ≤9 fractional digits.
    let trimmed = if let Some((head, frac)) = s.split_once('.') {
        let (digits, rest) = frac
            .char_indices()
            .find(|(_, c)| !c.is_ascii_digit())
            .map(|(i, _)| (&frac[..i], &frac[i..]))
            .unwrap_or((frac, ""));
        let digits = &digits[..digits.len().min(9)];
        format!("{head}.{digits}{rest}")
    } else {
        s.to_string()
    };
    DateTime::parse_from_rfc3339(&trimmed)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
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

fn dig_u64(v: &Value, path: &[&str]) -> Option<u64> {
    dig_str(v, path)?.parse().ok()
}

fn as_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn string_field(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(val) = v.pointer(&format!("/{}" , k.replace('.', "/"))) {
            if let Some(s) = val.as_str() {
                return Some(s.to_string());
            }
            if let Some(a) = val.as_array() {
                if let Some(s) = a.first().and_then(|x| x.as_str()) {
                    return Some(s.to_string());
                }
            }
        }
        if let Some(val) = v.get(*k) {
            if let Some(s) = val.as_str() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn apply_tls_groups(layers: &Value, f: &mut TsharkFrame) {
    let mut raw = Vec::new();
    for path in [
        ["tls", "tls.handshake.extensions_supported_group"].as_slice(),
        ["tls", "tls.handshake.key_exchange_group"].as_slice(),
        ["tls", "tls.handshake.extensions_key_share_group"].as_slice(),
        ["tls", "tls.handshake.key_share_group"].as_slice(),
        ["ssl", "ssl.handshake.extensions_supported_group"].as_slice(),
        ["tls", "tls_tls_handshake_extensions_supported_group"].as_slice(),
        ["tls", "tls_tls_handshake_key_exchange_group"].as_slice(),
        ["tls", "tls_tls_handshake_extensions_key_share_group"].as_slice(),
        ["quic", "quic_tls_handshake_extensions_key_share_group"].as_slice(),
        ["quic", "quic_tls_handshake_extensions_supported_group"].as_slice(),
    ] {
        collect_path_strings(layers, path, &mut raw);
    }
    collect_groupish_strings(layers.get("tls"), &mut raw, 0);
    collect_groupish_strings(layers.get("quic"), &mut raw, 0);
    collect_groupish_strings(layers.get("ssl"), &mut raw, 0);
    collect_groupish_strings(layers.get("dtls"), &mut raw, 0);

    let mut seen = std::collections::HashSet::new();
    let mut groups = Vec::new();
    for r in raw {
        let id = pqc_dump_core::Algorithm::normalize_name(&r);
        if !seen.insert(id.clone()) {
            continue;
        }
        if pqc_dump_core::Algorithm::known(&id).is_some() {
            groups.push(id);
        } else if !id.is_empty() {
            groups.push(id);
        }
    }
    if groups.is_empty() {
        return;
    }
    f.tls_groups = groups.clone();
    f.tls_group = Some(pick_strongest_group(&groups));
}

fn apply_tls_ciphers(layers: &Value, f: &mut TsharkFrame) {
    let mut raw = Vec::new();
    for path in [
        ["tls", "tls.handshake.ciphersuite"].as_slice(),
        ["tls", "tls.cipher"].as_slice(),
        ["ssl", "ssl.handshake.ciphersuite"].as_slice(),
        ["tls", "tls_tls_handshake_ciphersuite"].as_slice(),
        ["tls", "tls_tls_cipher"].as_slice(),
        ["quic", "quic_tls_handshake_ciphersuite"].as_slice(),
    ] {
        collect_path_strings(layers, path, &mut raw);
    }
    if let Some(existing) = f.cipher_suite.clone() {
        raw.insert(0, existing);
    }
    collect_cipherish_strings(layers.get("tls"), &mut raw, 0);
    collect_cipherish_strings(layers.get("quic"), &mut raw, 0);
    collect_cipherish_strings(layers.get("ssl"), &mut raw, 0);
    collect_cipherish_strings(layers.get("dtls"), &mut raw, 0);
    let mut chosen: Option<String> = None;
    for r in raw {
        if pqc_dump_core::Algorithm::from_detected(&r).is_some() {
            chosen = Some(r);
            break;
        }
        if chosen.is_none() {
            chosen = Some(r);
        }
    }
    if let Some(cs) = chosen {
        f.cipher_suite = Some(cs);
    }
}

fn collect_tls_fields_from_layers(layers: &Value, f: &mut TsharkFrame) {
    let mut groups = f.tls_groups.clone();
    let mut ciphers = Vec::new();
    if let Some(cs) = f.cipher_suite.clone() {
        ciphers.push(cs);
    }
    walk_tls_named_nodes(layers, &mut groups, &mut ciphers, 0);
    if !groups.is_empty() {
        let mut seen = std::collections::HashSet::new();
        let mut uniq = Vec::new();
        for g in groups {
            if seen.insert(g.clone()) {
                uniq.push(g);
            }
        }
        f.tls_groups = uniq.clone();
        f.tls_group = Some(pick_strongest_group(&uniq));
    }
    for r in ciphers {
        if pqc_dump_core::Algorithm::from_detected(&r).is_some() {
            f.cipher_suite = Some(r);
            break;
        }
        if f.cipher_suite.is_none() {
            f.cipher_suite = Some(r);
        }
    }
}

fn walk_tls_named_nodes(
    v: &Value,
    groups: &mut Vec<String>,
    ciphers: &mut Vec<String>,
    depth: u8,
) {
    if depth > 5 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let kl = k.to_ascii_lowercase();
                if kl.contains("tls")
                    || kl.contains("ssl")
                    || kl.contains("quic")
                    || kl.contains("dtls")
                {
                    collect_groupish_strings(Some(val), groups, 0);
                    collect_cipherish_strings(Some(val), ciphers, 0);
                }
                walk_tls_named_nodes(val, groups, ciphers, depth + 1);
            }
        }
        Value::Array(a) => {
            for x in a {
                walk_tls_named_nodes(x, groups, ciphers, depth + 1);
            }
        }
        _ => {}
    }
}

fn collect_path_strings(v: &Value, path: &[&str], out: &mut Vec<String>) {
    let mut cur = v;
    for p in path {
        cur = match cur.get(*p) {
            Some(x) => x,
            None => return,
        };
    }
    push_value_strings(cur, out);
}

fn push_value_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            for part in s.split([',', ';', ' ']) {
                let t = part.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
        }
        Value::Number(n) => out.push(n.to_string()),
        Value::Array(a) => {
            for x in a {
                push_value_strings(x, out);
            }
        }
        _ => {}
    }
}

fn collect_cipherish_strings(v: Option<&Value>, out: &mut Vec<String>, depth: u8) {
    let Some(v) = v else { return };
    if depth > 6 || out.len() > 64 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let kl = k.to_ascii_lowercase();
                if kl.contains("ciphersuite")
                    || kl.contains("cipher_suite")
                    || kl.ends_with("_cipher")
                    || kl.contains("tls_cipher")
                {
                    push_value_strings(val, out);
                } else if depth < 3 {
                    collect_cipherish_strings(Some(val), out, depth + 1);
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                collect_cipherish_strings(Some(x), out, depth + 1);
            }
        }
        _ => {}
    }
}

fn collect_groupish_strings(v: Option<&Value>, out: &mut Vec<String>, depth: u8) {
    let Some(v) = v else { return };
    if depth > 6 || out.len() > 64 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let kl = k.to_ascii_lowercase();
                if kl.contains("group")
                    || kl.contains("kyber")
                    || kl.contains("mlkem")
                    || kl.contains("ml_kem")
                    || kl.contains("key_share")
                    || kl.contains("keyshare")
                {
                    push_value_strings(val, out);
                    collect_groupish_strings(Some(val), out, depth + 1);
                } else if depth < 3 {
                    collect_groupish_strings(Some(val), out, depth + 1);
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                collect_groupish_strings(Some(x), out, depth + 1);
            }
        }
        _ => {}
    }
}

fn pick_strongest_group(groups: &[String]) -> String {
    let rank = |id: &str| -> u8 {
        if let Some(a) = pqc_dump_core::Algorithm::known(id) {
            if a.is_hybrid {
                return 3;
            }
            if a.is_pqc {
                return 2;
            }
            if a.is_classical {
                return 1;
            }
        }
        0
    };
    groups
        .iter()
        .max_by_key(|g| rank(g))
        .cloned()
        .unwrap_or_else(|| groups[0].clone())
}

fn apply_cleartext_hints(layers: &Value, f: &mut TsharkFrame) {
    if f.encrypted_hint {
        return;
    }
    let proto = f.protocol.as_deref().unwrap_or("").to_ascii_lowercase();

    if let Some(q) = dig_str(layers, &["dns", "dns.qry.name"])
        .or_else(|| ek_str(layers, &["dns", "dns_dns_qry_name"]))
        .or_else(|| ek_str(layers, &["mdns", "mdns_dns_qry_name"]))
    {
        f.cleartext_hint = true;
        f.banner = Some(format!("DNS {q}"));
        if proto.is_empty() || proto == "udp" {
            f.protocol = Some(if layers.get("mdns").is_some() {
                "MDNS".into()
            } else {
                "DNS".into()
            });
        }
    }

    if layers.get("ssdp").is_some() || proto == "ssdp" {
        f.cleartext_hint = true;
        if f.banner.is_none() {
            f.banner = Some("SSDP".into());
        }
        f.protocol = Some("SSDP".into());
    }

    if proto == "mdns" || layers.get("mdns").is_some() {
        f.cleartext_hint = true;
        f.protocol = Some("MDNS".into());
        if f.banner.is_none() {
            f.banner = Some("mDNS".into());
        }
    }

    if proto == "llmnr" || layers.get("llmnr").is_some() {
        f.cleartext_hint = true;
        f.protocol = Some("LLMNR".into());
        if f.banner.is_none() {
            f.banner = Some("LLMNR".into());
        }
    }

    if proto == "nbns" || layers.get("nbns").is_some() {
        f.cleartext_hint = true;
        f.protocol = Some("NBNS".into());
        if f.banner.is_none() {
            f.banner = Some("NBNS".into());
        }
    }

    if proto == "dhcp" || proto == "bootp" || layers.get("dhcp").is_some() {
        f.cleartext_hint = true;
        f.protocol = Some("DHCP".into());
        if f.banner.is_none() {
            f.banner = Some("DHCP".into());
        }
    }

    if proto == "icmp" || proto == "icmpv6" {
        f.cleartext_hint = true;
        if f.banner.is_none() {
            f.banner = Some(f.protocol.clone().unwrap_or_else(|| "ICMP".into()));
        }
    }
}

fn handshake_type_name(code: &str) -> String {
    match code {
        "1" => "Client Hello".into(),
        "2" => "Server Hello".into(),
        "4" => "New Session Ticket".into(),
        "8" => "Encrypted Extensions".into(),
        "11" => "Certificate".into(),
        "15" => "Certificate Verify".into(),
        "20" => "Finished".into(),
        other => format!("Handshake({other})"),
    }
}

fn epoch_to_dt(epoch: f64) -> Option<DateTime<Utc>> {
    let secs = epoch.floor() as i64;
    let nsecs = ((epoch - secs as f64) * 1_000_000_000.0) as u32;
    DateTime::from_timestamp(secs, nsecs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_ek_layers() {
        let line = r#"{"timestamp":"1786074288222","layers":{"tcp":{"tcp_tcp_srcport":"64504","tcp_tcp_dstport":"443"},"ip":{"ip_ip_dst":"54.169.137.161","ip_ip_src":"172.16.50.126"},"frame":{"frame_frame_number":"1","frame_frame_len":"93","frame_frame_protocols":"eth:ethertype:ip:tcp:tls","frame_frame_time_epoch":"2026-08-07T03:44:48.222765000Z"}}}"#;
        let frame = parse_ek_line(line).unwrap().unwrap();
        assert_eq!(frame.number, Some(1));
        assert_eq!(frame.src_ip.as_deref(), Some("172.16.50.126"));
        assert_eq!(frame.dst_ip.as_deref(), Some("54.169.137.161"));
        assert_eq!(frame.src_port, Some(64504));
        assert_eq!(frame.dst_port, Some(443));
        assert_eq!(frame.protocol.as_deref(), Some("TLS"));
        assert_eq!(frame.length, Some(93));
        assert!(frame.timestamp.is_some());
    }
}
