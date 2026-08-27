use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, Mutex};
use tracing::{info, warn};
use uuid::Uuid;

use pqc_dump_core::{Flow, HandshakeEvent};
use pqc_dump_parser::{extract_handshake, frames_to_flow_with_id, parse_ek_line, TsharkFrame};

use crate::CaptureConfig;

#[derive(Debug, Clone)]
pub struct CaptureRequest {
    pub session_id: Uuid,
    pub interface: String,
    pub bpf_filter: Option<String>,
    pub pcapng_path: PathBuf,
}

pub struct CaptureHandle {
    pub session_id: Uuid,
    child: Arc<Mutex<Option<Child>>>,
    pub tx: broadcast::Sender<FlowEvent>,
}

#[derive(Debug, Clone)]
pub enum FlowEvent {
    Flow {
        flow: Flow,
        handshake: Vec<HandshakeEvent>,
    },
    PacketMeta {
        number: u64,
        summary: String,
        length: Option<u32>,
        content_kind: String,
        preview: Option<String>,
        timestamp: Option<String>,
    },
    Status(String),
    Error(String),
    CaptureStats {
        received: u64,
        dropped: u64,
        captured: u64,
    },
}

pub struct TsharkCapture {
    cfg: CaptureConfig,
}

impl TsharkCapture {
    pub fn new(cfg: CaptureConfig) -> Self {
        Self { cfg }
    }

    /// Returns the capture handle plus the primary event receiver.
    /// Caller must consume `rx` so early packets are not dropped before subscribe.
    pub async fn start(
        &self,
        req: CaptureRequest,
    ) -> Result<(CaptureHandle, broadcast::Receiver<FlowEvent>)> {
        crate::prepare_pcap_path(&req.pcapng_path)?;

        // Do NOT pass `-P`: on recent TShark it switches EK to a flat summary
        // without `layers.*`, which breaks flow extraction. `-T ek -l -w` already
        // emits full nested EK while writing pcapng.
        let mut args = vec![
            "-i".into(),
            req.interface.clone(),
            "-T".into(),
            "ek".into(),
            "-l".into(),
            "-n".into(), // no name resolution — faster, stable fields
            "-w".into(),
            req.pcapng_path.to_string_lossy().to_string(),
        ];
        if let Some(ref bpf) = req.bpf_filter {
            let bpf = bpf.trim();
            if !bpf.is_empty() {
                args.push("-f".into());
                args.push(bpf.to_string());
            }
        }

        info!(
            interface = %req.interface,
            bpf = req.bpf_filter.as_deref().unwrap_or("(none)"),
            "[CAPTURE] starting tshark"
        );

        let mut cmd = Command::new(&self.cfg.tshark_path);
        cmd.args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "spawn tshark at {:?} — is Wireshark/TShark installed?",
                self.cfg.tshark_path
            )
        })?;
        let stdout = child.stdout.take().context("tshark stdout")?;
        let stderr = child.stderr.take();
        // Larger buffer: under "All traffic", PacketMeta + Flow can flood quickly.
        let (tx, rx) = broadcast::channel(8192);
        let session_id = req.session_id;
        let tx_clone = tx.clone();
        let tx_err = tx.clone();
        let ring_limit = self.cfg.ring_buffer_packets;
        let iface_label = req.interface.clone();
        let iface_pkt = iface_label.clone();

        if let Some(stderr) = stderr {
            tokio::spawn(async move {
                let reader = BufReader::new(stderr);
                let mut lines = reader.lines();
                let mut received = 0u64;
                let mut dropped = 0u64;
                let mut captured = 0u64;
                while let Ok(Some(line)) = lines.next_line().await {
                    warn!(interface = %iface_label, "tshark: {line}");
                    if let Some(stats) = parse_capture_stats(&line) {
                        if let Some(v) = stats.received {
                            received = v;
                        }
                        if let Some(v) = stats.dropped {
                            dropped = v;
                        }
                        if let Some(v) = stats.captured {
                            captured = v;
                        }
                        let _ = tx_err.send(FlowEvent::CaptureStats {
                            received,
                            dropped,
                            captured,
                        });
                    }
                    if line.to_lowercase().contains("error")
                        || line.to_lowercase().contains("failed")
                        || line.to_lowercase().contains("permission")
                    {
                        let _ = tx_err.send(FlowEvent::Error(line));
                    }
                }
            });
        }

        tokio::spawn(async move {
            let reader = BufReader::new(stdout);
            let mut lines = reader.lines();
            let mut buckets: HashMap<String, Vec<TsharkFrame>> = HashMap::new();
            let mut handshake_donors: HashMap<String, Flow> = HashMap::new();
            let mut packet_count = 0usize;
            let mut ring_total = 0usize;
            let mut parsed_packets = 0u64;
            let mut invalid_packets = 0u64;
            let mut flows_created = 0u64;
            let mut flow_emits = 0u64;

            while let Ok(Some(line)) = lines.next_line().await {
                match parse_ek_line(&line) {
                    Ok(Some(frame)) => {
                        packet_count += 1;
                        parsed_packets += 1;
                        let src = frame.src_ip.clone().unwrap_or_default();
                        let dst = frame.dst_ip.clone().unwrap_or_default();
                        let sport = frame.src_port.unwrap_or(0);
                        let dport = frame.dst_port.unwrap_or(0);
                        let proto = frame.protocol.clone().unwrap_or_default();
                        let len = frame.length.unwrap_or(0);

                        // Temporary pipeline debug: early samples + HTTPS-ish traffic.
                        if packet_count <= 25 || dport == 443 || sport == 443 {
                            info!(
                                interface = %iface_pkt,
                                n = packet_count,
                                src = %src,
                                dst = %dst,
                                sport,
                                dport,
                                proto = %proto,
                                length = len,
                                "[PACKET] parser=success"
                            );
                        }
                        if packet_count == 1 || packet_count % 100 == 0 {
                            info!(
                                interface = %iface_pkt,
                                captured_packets = packet_count,
                                parsed_packets,
                                invalid_packets,
                                flows_created,
                                flow_emits,
                                "[CAPTURE] counters"
                            );
                            let _ = tx_clone.send(FlowEvent::CaptureStats {
                                received: 0,
                                dropped: 0,
                                captured: packet_count as u64,
                            });
                        }
                        // Under load, sample packet meta to keep WS + UI responsive.
                        let emit_meta = packet_count <= 500 || packet_count % 4 == 0;
                        if emit_meta {
                            if let Some(n) = frame.number {
                                let (content_kind, preview) = inspect_frame(&frame);
                                let _ = tx_clone.send(FlowEvent::PacketMeta {
                                    number: n,
                                    summary: format!(
                                        "{} {}:{} → {}:{}",
                                        frame.protocol.clone().unwrap_or_default(),
                                        frame.src_ip.clone().unwrap_or_default(),
                                        frame.src_port.unwrap_or(0),
                                        frame.dst_ip.clone().unwrap_or_default(),
                                        frame.dst_port.unwrap_or(0),
                                    ),
                                    length: frame.length,
                                    content_kind,
                                    preview,
                                    timestamp: frame.timestamp.map(|t| t.to_rfc3339()),
                                });
                            }
                        }

                        let key = flow_key(&frame);
                        let is_new_flow = !buckets.contains_key(&key);
                        {
                            let bucket = buckets.entry(key.clone()).or_default();
                            bucket.push(frame);
                            ring_total += 1;
                        }
                        if is_new_flow {
                            flows_created += 1;
                            info!(
                                interface = %iface_pkt,
                                flow_key = %key,
                                src = %src,
                                dst = %dst,
                                "[FLOW] status=created"
                            );
                        }

                        if ring_total > ring_limit {
                            if let Some(first_key) = buckets.keys().next().cloned() {
                                if let Some(v) = buckets.get_mut(&first_key) {
                                    if trim_oldest_non_crypto(v) {
                                        ring_total = ring_total.saturating_sub(1);
                                    }
                                }
                            }
                        }

                        // Handshake packets always emit; later updates are sampled under load.
                        if let Some(bucket) = buckets.get_mut(&key) {
                            let n = bucket.len();
                            if n <= 8 || n % 4 == 0 {
                                emit_bucket(session_id, &key, bucket, &tx_clone, &mut handshake_donors);
                                flow_emits = flow_emits.saturating_add(1);
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        invalid_packets += 1;
                        warn!(interface = %iface_pkt, "[PARSER] status=failure err={e}");
                    }
                }
            }

            for (key, mut bucket) in buckets {
                if !bucket.is_empty() {
                    emit_bucket(session_id, &key, &mut bucket, &tx_clone, &mut handshake_donors);
                }
            }
            info!(
                interface = %iface_pkt,
                captured_packets = packet_count,
                parsed_packets,
                invalid_packets,
                flows_created,
                flow_emits,
                "[CAPTURE] stream ended"
            );
            if packet_count > 0 {
                let _ = tx_clone.send(FlowEvent::CaptureStats {
                    received: 0,
                    dropped: 0,
                    captured: packet_count as u64,
                });
            }
            let _ = tx_clone.send(FlowEvent::Status("capture stream ended".into()));
        });

        Ok((
            CaptureHandle {
                session_id,
                child: Arc::new(Mutex::new(Some(child))),
                tx,
            },
            rx,
        ))
    }

    pub async fn stop(handle: &CaptureHandle) -> Result<()> {
        let mut guard = handle.child.lock().await;
        if let Some(mut child) = guard.take() {
            match child.kill().await {
                Ok(()) => {
                    let _ = handle.tx.send(FlowEvent::Status("stopped".into()));
                    Ok(())
                }
                Err(e) => bail!("failed to stop capture: {e}"),
            }
        } else {
            Ok(())
        }
    }
}

fn flow_key(frame: &TsharkFrame) -> String {
    let a = format!(
        "{}:{}",
        frame.src_ip.clone().unwrap_or_default(),
        frame.src_port.unwrap_or(0)
    );
    let b = format!(
        "{}:{}",
        frame.dst_ip.clone().unwrap_or_default(),
        frame.dst_port.unwrap_or(0)
    );
    // Use transport family only — dissected app protocols (TCP→TLS) must not split
    // the same 5-tuple into multiple live flows.
    let proto = frame.protocol.clone().unwrap_or_else(|| "IP".into());
    let pu = proto.to_uppercase();
    let transport = if pu.contains("UDP")
        || pu.contains("PQ-PTT")
        || pu.contains("PQPTT")
        || proto.eq_ignore_ascii_case("DNS")
        || proto.eq_ignore_ascii_case("QUIC")
        || proto.eq_ignore_ascii_case("MDNS")
        || matches!(frame.src_port, Some(5005) | Some(5006))
        || matches!(frame.dst_port, Some(5005) | Some(5006))
    {
        "UDP"
    } else if frame.src_port.is_some() || frame.dst_port.is_some() {
        "TCP"
    } else {
        "IP"
    };
    // Canonicalize direction so A↔B map to same bucket
    if a <= b {
        format!("{transport}|{a}|{b}")
    } else {
        format!("{transport}|{b}|{a}")
    }
}

fn stable_flow_id(session_id: Uuid, key: &str) -> Uuid {
    Uuid::new_v5(&session_id, key.as_bytes())
}

fn inspect_frame(frame: &TsharkFrame) -> (String, Option<String>) {
    let proto = frame.protocol.as_deref().unwrap_or("").to_ascii_uppercase();
    if frame.cleartext_hint {
        let preview = frame
            .banner
            .clone()
            .unwrap_or_else(|| format!("{proto} cleartext"));
        return ("plaintext".into(), Some(truncate_preview(&preview, 180)));
    }
    if proto.contains("TLS") || proto.contains("SSL") || proto.contains("QUIC") || proto.contains("SSH")
    {
        let mut bits = vec!["ciphertext (encrypted payload, not decrypted)".to_string()];
        if let Some(ref cs) = frame.cipher_suite {
            bits.push(format!("cipher {cs}"));
        }
        if let Some(ref g) = frame.tls_group {
            bits.push(format!("kex {g}"));
        }
        if let Some(ref sni) = frame.sni {
            bits.push(format!("SNI {sni}"));
        }
        return ("encrypted".into(), Some(bits.join(" · ")));
    }
    if proto.contains("DNS")
        || proto.contains("MDNS")
        || proto.contains("SSDP")
        || proto.contains("HTTP")
        || proto.contains("DHCP")
        || proto.contains("NTP")
        || proto.contains("ICMP")
    {
        let preview = frame
            .banner
            .clone()
            .unwrap_or_else(|| format!("{proto} metadata"));
        return ("plaintext".into(), Some(truncate_preview(&preview, 180)));
    }
    ("metadata".into(), frame.banner.clone())
}

fn truncate_preview(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{t}…")
    }
}

fn trim_oldest_non_crypto(frames: &mut Vec<TsharkFrame>) -> bool {
    if frames.is_empty() {
        return false;
    }
    let crypto = |f: &TsharkFrame| {
        f.handshake_message.is_some()
            || f.cipher_suite.is_some()
            || f.tls_group.is_some()
            || !f.tls_groups.is_empty()
    };
    if let Some(i) = frames.iter().position(|f| !crypto(f)) {
        frames.remove(i);
    } else {
        frames.remove(0);
    }
    true
}

fn emit_bucket(
    session_id: Uuid,
    key: &str,
    bucket: &mut [TsharkFrame],
    tx: &broadcast::Sender<FlowEvent>,
    donors: &mut HashMap<String, Flow>,
) {
    let handshake = extract_handshake(bucket);
    let id = stable_flow_id(session_id, key);
    if let Some(mut flow) = frames_to_flow_with_id(session_id, Some(id), bucket) {
        pqc_dump_core::apply_primary_class(&mut flow);
        if let Some(peer) = pqc_dump_core::handshake_peer_key(&flow) {
            if pqc_dump_core::has_crypto_algorithms(&flow) {
                donors.insert(peer, flow.clone());
            } else if let Some(donor) = donors.get(&peer) {
                pqc_dump_core::inherit_handshake_crypto(&mut flow, donor);
            }
        }
        let _ = tx.send(FlowEvent::Flow { flow, handshake });
    }
}

struct ParsedCaptureStats {
    received: Option<u64>,
    dropped: Option<u64>,
    captured: Option<u64>,
}

fn parse_capture_stats(line: &str) -> Option<ParsedCaptureStats> {
    let lower = line.to_ascii_lowercase();
    let mut out = ParsedCaptureStats {
        received: None,
        dropped: None,
        captured: None,
    };

    if let Some(pos) = lower.find("received/dropped") {
        if let Some((recv, drop)) = parse_slash_pair(&line[pos..]) {
            out.received = Some(recv);
            out.dropped = Some(drop);
        }
    }
    if out.received.is_none() {
        if let Some(n) = number_near(&lower, line, "packets received") {
            out.received = Some(n);
        }
    }
    if out.dropped.is_none() {
        if let Some(n) = number_near(&lower, line, "packets dropped")
            .or_else(|| number_near(&lower, line, "dropped packets"))
            .or_else(|| number_near(&lower, line, "dropped:"))
        {
            out.dropped = Some(n);
        }
    }
    if let Some(n) = number_near(&lower, line, "packets captured")
        .or_else(|| number_near(&lower, line, "packets: captured"))
        .or_else(|| number_before(&lower, line, " captured"))
    {
        out.captured = Some(n);
    }

    if out.received.is_none() && out.dropped.is_none() && out.captured.is_none() {
        None
    } else {
        Some(out)
    }
}

fn parse_slash_pair(s: &str) -> Option<(u64, u64)> {
    let mut nums = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else {
            if !cur.is_empty() {
                if let Ok(n) = cur.parse::<u64>() {
                    nums.push(n);
                }
                cur.clear();
                if nums.len() >= 2 && c != '/' {
                    break;
                }
            }
        }
    }
    if !cur.is_empty() {
        if let Ok(n) = cur.parse::<u64>() {
            nums.push(n);
        }
    }
    if nums.len() >= 2 {
        Some((nums[0], nums[1]))
    } else {
        None
    }
}

fn number_near(lower: &str, original: &str, key: &str) -> Option<u64> {
    let pos = lower.find(key)?;
    let window = original.get(pos.saturating_sub(16)..).unwrap_or(original);
    let mut cur = String::new();
    let mut last = None;
    for c in window.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            last = cur.parse().ok();
            cur.clear();
        }
    }
    if !cur.is_empty() {
        last = cur.parse().ok();
    }
    last
}

fn number_before(lower: &str, original: &str, key: &str) -> Option<u64> {
    let pos = lower.find(key)?;
    let before = original.get(..pos)?;
    let mut cur = String::new();
    let mut last = None;
    for c in before.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            last = cur.parse().ok();
            cur.clear();
        }
    }
    if !cur.is_empty() {
        last = cur.parse().ok();
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_interface_received_dropped() {
        let s = parse_capture_stats(
            "Packets received/dropped on interface 'Wi-Fi': 850/3",
        )
        .expect("stats");
        assert_eq!(s.received, Some(850));
        assert_eq!(s.dropped, Some(3));
    }

    #[test]
    fn parses_packets_captured() {
        let s = parse_capture_stats("Packets captured: 128").expect("stats");
        assert_eq!(s.captured, Some(128));
    }

    #[test]
    fn parses_dumpcap_progress() {
        let s = parse_capture_stats("Packets: 42 captured").expect("stats");
        assert_eq!(s.captured, Some(42));
    }
}
