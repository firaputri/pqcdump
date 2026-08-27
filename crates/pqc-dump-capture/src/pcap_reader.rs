//! Offline PCAPNG readers via `tshark -r` (does not touch live capture).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use pqc_dump_core::{Flow, HandshakeEvent};
use pqc_dump_parser::{extract_handshake, frames_to_flow_with_id, parse_ek_line, TsharkFrame};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketView {
    pub number: u64,
    pub timestamp: Option<String>,
    pub length: Option<u32>,
    pub protocol: String,
    pub src: String,
    pub dst: String,
    pub summary: String,
    pub layers: Vec<PacketLayerSummary>,
    /// plaintext | encrypted | metadata
    #[serde(default = "default_content_kind")]
    pub content_kind: String,
    /// Visible cleartext excerpt when available (HTTP/DNS/etc). Never decrypted TLS.
    #[serde(default)]
    pub content_text: Option<String>,
    /// Human note about encryption status / cipher metadata.
    #[serde(default)]
    pub encryption_note: Option<String>,
    /// Wireshark-style protocol tree (from `tshark -V`).
    #[serde(default)]
    pub tree: Vec<ProtoTreeNode>,
    /// Wireshark-style hex dump lines (from `tshark -x`).
    #[serde(default)]
    pub hex_dump: Vec<HexDumpLine>,
}

fn default_content_kind() -> String {
    "metadata".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketLayerSummary {
    pub name: String,
    pub fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoTreeNode {
    pub label: String,
    #[serde(default)]
    pub children: Vec<ProtoTreeNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HexDumpLine {
    pub offset: String,
    pub hex: String,
    pub ascii: String,
}

/// Read packets for a flow's 5-tuple from an existing PCAPNG using offline TShark.
pub fn packets_for_flow(
    tshark: &Path,
    pcap_path: &Path,
    flow: &Flow,
    limit: usize,
    snapshot: bool,
) -> Result<Vec<PacketView>> {
    let _slot = inspect_slot();
    let read = prepare_read_pcap(pcap_path, snapshot)?;
    let filter = display_filter_for_flow(flow);
    let frames = read_ek_frames(tshark, &read.path, Some(&filter), limit, Duration::from_secs(7))?;
    Ok(frames.into_iter().map(frame_to_packet_view).collect())
}

/// Read a single packet by frame number from PCAPNG, including content preview.
pub fn packet_detail(
    tshark: &Path,
    pcap_path: &Path,
    frame_number: u64,
    snapshot: bool,
    verbose: bool,
) -> Result<Option<PacketView>> {
    let _slot = inspect_slot();
    let read = prepare_read_pcap(pcap_path, snapshot)?;
    let filter = format!("frame.number == {frame_number}");
    let frames = read_ek_frames(tshark, &read.path, Some(&filter), 1, Duration::from_secs(4))?;
    let Some(mut view) = frames.into_iter().next().map(frame_to_packet_view) else {
        return Ok(None);
    };
    enrich_packet_content(tshark, &read.path, &mut view).ok();
    let large = view.length.unwrap_or(0) > 4000;
    if !large {
        if verbose {
            enrich_wireshark_views(tshark, &read.path, &mut view).ok();
        } else {
            enrich_hex_dump(tshark, &read.path, &mut view).ok();
        }
    }
    if view.tree.is_empty() {
        attach_summary_tree(&mut view);
    }
    Ok(Some(view))
}

/// Offline handshake reconstruction for a flow from PCAPNG (history / inspector).
pub fn handshake_for_flow(
    tshark: &Path,
    pcap_path: &Path,
    flow: &Flow,
    limit: usize,
    snapshot: bool,
) -> Result<Vec<HandshakeEvent>> {
    if !pcap_path.exists() {
        return Ok(vec![]);
    }
    let _slot = inspect_slot();
    let read = prepare_read_pcap(pcap_path, snapshot)?;
    let filter = display_filter_for_flow(flow);
    let frames = read_ek_frames(tshark, &read.path, Some(&filter), limit, Duration::from_secs(6))?;
    Ok(extract_handshake(&frames))
}

/// Session-wide packet list (newest-first truncated).
pub fn packets_for_session(
    tshark: &Path,
    pcap_path: &Path,
    limit: usize,
    snapshot: bool,
) -> Result<Vec<PacketView>> {
    let _slot = inspect_slot();
    let read = prepare_read_pcap(pcap_path, snapshot)?;
    let frames = read_ek_frames(tshark, &read.path, None, limit, Duration::from_secs(7))?;
    Ok(frames.into_iter().map(frame_to_packet_view).collect())
}

/// Cleartext application payloads for the Sessions page (HTTP/DNS/SSDP/…).
/// Does not decrypt TLS. Isolated from the generic session packet list.
pub fn session_plaintext(
    tshark: &Path,
    pcap_path: &Path,
    limit: usize,
    snapshot: bool,
) -> Result<Vec<PacketView>> {
    let _slot = inspect_slot();
    let read = prepare_read_pcap(pcap_path, snapshot)?;
    let filter =
        "http || dns || mdns || ssdp || dhcp || bootp || icmp || icmpv6 || llmnr || udp.port == 1900 || udp.port == 5353";
    let frames = read_ek_frames(
        tshark,
        &read.path,
        Some(filter),
        limit.max(1).min(80),
        Duration::from_secs(8),
    )?;
    let mut views: Vec<PacketView> = frames.into_iter().map(frame_to_packet_view).collect();
    enrich_plaintext_batch(tshark, &read.path, &mut views);
    views.retain(|v| {
        v.content_kind == "plaintext"
            && v.content_text
                .as_ref()
                .map(|t| !t.trim().is_empty())
                .unwrap_or(false)
    });
    Ok(views)
}

/// Serialize TShark inspect so live capture + inspector cannot stampede the CPU/file lock.
fn inspect_slot() -> std::sync::MutexGuard<'static, ()> {
    static SLOT: Mutex<()> = Mutex::new(());
    SLOT.lock().unwrap_or_else(|e| e.into_inner())
}

struct PcapReadPath {
    path: PathBuf,
    temp: Option<PathBuf>,
}

impl Drop for PcapReadPath {
    fn drop(&mut self) {
        if let Some(t) = &self.temp {
            let _ = std::fs::remove_file(t);
        }
    }
}

fn prepare_read_pcap(pcap_path: &Path, snapshot: bool) -> Result<PcapReadPath> {
    if !pcap_path.exists() {
        bail!("pcapng not found: {}", pcap_path.display());
    }
    if !snapshot {
        return Ok(PcapReadPath {
            path: pcap_path.to_path_buf(),
            temp: None,
        });
    }
    let len = std::fs::metadata(pcap_path).map(|m| m.len()).unwrap_or(0);
    if len == 0 || len > 48 * 1024 * 1024 {
        return Ok(PcapReadPath {
            path: pcap_path.to_path_buf(),
            temp: None,
        });
    }
    let dest = std::env::temp_dir().join(format!(
        "pqc-dump-r-{}-{}.pcapng",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    ));
    match copy_with_timeout(pcap_path, &dest, Duration::from_secs(3)) {
        Ok(()) => Ok(PcapReadPath {
            path: dest.clone(),
            temp: Some(dest),
        }),
        Err(_) => {
            let _ = std::fs::remove_file(&dest);
            Ok(PcapReadPath {
                path: pcap_path.to_path_buf(),
                temp: None,
            })
        }
    }
}

fn copy_with_timeout(src: &Path, dst: &Path, timeout: Duration) -> Result<()> {
    let src = src.to_path_buf();
    let dst = dst.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(std::fs::copy(&src, &dst).map(|_| ()));
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => bail!("pcap snapshot timed out"),
    }
}

fn quote_ip(ip: &str) -> String {
    if ip.contains(':') {
        format!("\"{ip}\"")
    } else {
        ip.to_string()
    }
}

fn display_filter_for_flow(flow: &Flow) -> String {
    let sip = quote_ip(&flow.flow.src.ip);
    let dip = quote_ip(&flow.flow.dst.ip);
    let sp = flow.flow.src.port;
    let dp = flow.flow.dst.port;
    let proto = flow.flow.protocol.to_ascii_uppercase();
    let ip_ver = if flow.flow.src.ip.contains(':') || flow.flow.dst.ip.contains(':') {
        "ipv6"
    } else {
        "ip"
    };
    let udp = proto.contains("UDP")
        || proto.contains("DNS")
        || proto.contains("QUIC")
        || proto.contains("MDNS")
        || proto.contains("SSDP")
        || proto.contains("DHCP")
        || proto.contains("NTP");

    if udp {
        if sp == 0 && dp == 0 {
            format!("{ip_ver}.addr == {sip} && {ip_ver}.addr == {dip}")
        } else {
            format!(
                "{ip_ver}.addr == {sip} && udp.port == {sp} && {ip_ver}.addr == {dip} && udp.port == {dp}"
            )
        }
    } else if sp == 0 && dp == 0 {
        format!("{ip_ver}.addr == {sip} && {ip_ver}.addr == {dip}")
    } else {
        format!(
            "{ip_ver}.addr == {sip} && tcp.port == {sp} && {ip_ver}.addr == {dip} && tcp.port == {dp}"
        )
    }
}

fn read_ek_frames(
    tshark: &Path,
    pcap_path: &Path,
    display_filter: Option<&str>,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<TsharkFrame>> {
    let limit = limit.max(1).min(2000);
    let mut args: Vec<String> = vec![
        "-r".into(),
        pcap_path.to_string_lossy().to_string(),
        "-T".into(),
        "ek".into(),
        "-n".into(),
    ];
    if let Some(f) = display_filter {
        args.push("-Y".into());
        args.push(f.to_string());
    } else {
        args.push("-c".into());
        args.push(limit.to_string());
    }

    let stdout = run_tshark_bounded(tshark, &args, timeout, 4 * 1024 * 1024)?;
    let mut frames = Vec::new();
    for line in stdout.lines() {
        match parse_ek_line(line) {
            Ok(Some(f)) => {
                frames.push(f);
                if frames.len() >= limit {
                    break;
                }
            }
            Ok(None) => {}
            Err(_) => {}
        }
    }
    Ok(frames)
}

fn apply_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
}

/// Run TShark and always kill it when `timeout` elapses — even if stdout never yields a line
/// (Windows file lock on a live pcapng, incomplete pcapng block, etc.).
fn run_tshark_bounded(
    tshark: &Path,
    args: &[String],
    timeout: Duration,
    max_bytes: usize,
) -> Result<String> {
    let mut cmd = Command::new(tshark);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    apply_no_window(&mut cmd);

    let mut child = cmd.spawn().with_context(|| {
        format!("spawn tshark {}", tshark.display())
    })?;
    let stdout = child.stdout.take().context("tshark stdout")?;
    let mut stderr = child.stderr.take().context("tshark stderr")?;

    let child = Arc::new(Mutex::new(child));
    let done = Arc::new(AtomicBool::new(false));

    let done_err = done.clone();
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        while !done_err.load(Ordering::Relaxed) {
            let mut tmp = [0u8; 4096];
            match stderr.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() > 32 * 1024 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        buf
    });

    let done_wd = done.clone();
    let child_wd = child.clone();
    let watchdog = std::thread::spawn(move || {
        let start = Instant::now();
        while !done_wd.load(Ordering::Relaxed) {
            if start.elapsed() > timeout {
                if let Ok(mut c) = child_wd.lock() {
                    let _ = c.kill();
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    });

    let mut text = String::new();
    let reader = BufReader::new(stdout);
    for line in reader.lines() {
        if done.load(Ordering::Relaxed) {
            break;
        }
        let Ok(line) = line else { break };
        text.push_str(&line);
        text.push('\n');
        if text.len() >= max_bytes {
            break;
        }
    }

    done.store(true, Ordering::Relaxed);
    if let Ok(mut c) = child.lock() {
        let _ = c.kill();
        let _ = c.wait();
    }
    let _ = stderr_thread.join();
    let _ = watchdog.join();
    Ok(text)
}

fn frame_to_packet_view(f: TsharkFrame) -> PacketView {
    let src = format!(
        "{}:{}",
        f.src_ip.clone().unwrap_or_else(|| "?".into()),
        f.src_port.unwrap_or(0)
    );
    let dst = format!(
        "{}:{}",
        f.dst_ip.clone().unwrap_or_else(|| "?".into()),
        f.dst_port.unwrap_or(0)
    );
    let protocol = f.protocol.clone().unwrap_or_else(|| "UNKNOWN".into());
    let mut layers = Vec::new();

    let mut ip_fields = Vec::new();
    if let Some(ref ip) = f.src_ip {
        ip_fields.push(("src".into(), ip.clone()));
    }
    if let Some(ref ip) = f.dst_ip {
        ip_fields.push(("dst".into(), ip.clone()));
    }
    if !ip_fields.is_empty() {
        layers.push(PacketLayerSummary {
            name: "IP".into(),
            fields: ip_fields,
        });
    }

    let mut transport = Vec::new();
    if let Some(p) = f.src_port {
        transport.push(("srcport".into(), p.to_string()));
    }
    if let Some(p) = f.dst_port {
        transport.push(("dstport".into(), p.to_string()));
    }
    if !transport.is_empty() {
        layers.push(PacketLayerSummary {
            name: if protocol.contains("UDP") || protocol.contains("DNS") {
                "UDP".into()
            } else {
                "TCP".into()
            },
            fields: transport,
        });
    }

    let mut app = Vec::new();
    if let Some(ref sni) = f.sni {
        app.push(("sni".into(), sni.clone()));
    }
    if let Some(ref cs) = f.cipher_suite {
        app.push(("cipher".into(), cs.clone()));
    }
    if let Some(ref g) = f.tls_group {
        app.push(("group".into(), g.clone()));
    }
    if let Some(ref hs) = f.handshake_message {
        app.push(("handshake".into(), hs.clone()));
    }
    if let Some(ref b) = f.banner {
        app.push(("info".into(), b.clone()));
    }
    if !app.is_empty() {
        layers.push(PacketLayerSummary {
            name: protocol.clone(),
            fields: app,
        });
    }

    let summary = if let Some(ref hs) = f.handshake_message {
        format!("{protocol} {hs}")
    } else if let Some(ref sni) = f.sni {
        format!("{protocol} SNI={sni}")
    } else if let Some(ref b) = f.banner {
        format!("{protocol} {b}")
    } else {
        format!("{protocol} {src} → {dst}")
    };

    let mut view = PacketView {
        number: f.number.unwrap_or(0),
        timestamp: f.timestamp.map(|t| t.to_rfc3339()),
        length: f.length,
        protocol: protocol.clone(),
        src,
        dst,
        summary,
        layers,
        content_kind: if f.cleartext_hint {
            "plaintext".into()
        } else if protocol.contains("TLS") || protocol.contains("SSL") || protocol.contains("QUIC")
        {
            "encrypted".into()
        } else {
            "metadata".into()
        },
        content_text: f.banner.clone(),
        encryption_note: if f.cleartext_hint {
            Some("Cleartext application data visible in capture.".into())
        } else if protocol.contains("TLS") || protocol.contains("SSL") {
            let mut note = "Encrypted TLS payload (not decrypted).".to_string();
            if let Some(ref cs) = f.cipher_suite {
                note.push_str(&format!(" Cipher: {cs}."));
            }
            if let Some(ref g) = f.tls_group {
                note.push_str(&format!(" Group: {g}."));
            }
            if let Some(ref sni) = f.sni {
                note.push_str(&format!(" SNI: {sni}."));
            }
            Some(note)
        } else {
            None
        },
        tree: vec![],
        hex_dump: vec![],
    };
    attach_summary_tree(&mut view);
    view
}

fn enrich_packet_content(tshark: &Path, pcap_path: &Path, view: &mut PacketView) -> Result<()> {
    let filter = format!("frame.number == {}", view.number);
    let pcap = pcap_path.to_string_lossy().into_owned();
    let args: Vec<String> = vec![
        "-r".into(),
        pcap,
        "-Y".into(),
        filter,
        "-T".into(),
        "fields".into(),
        "-E".into(),
        "separator=|".into(),
        "-E".into(),
        "quote=n".into(),
        "-e".into(),
        "http.request.method".into(),
        "-e".into(),
        "http.request.uri".into(),
        "-e".into(),
        "http.response.code".into(),
        "-e".into(),
        "http.file_data".into(),
        "-e".into(),
        "data.text".into(),
        "-e".into(),
        "dns.qry.name".into(),
        "-e".into(),
        "dns.resp.name".into(),
        "-e".into(),
        "tls.record.content_type".into(),
        "-e".into(),
        "tls.handshake.extensions_server_name".into(),
        "-e".into(),
        "tls.handshake.ciphersuite".into(),
        "-e".into(),
        "tls.app_data".into(),
        "-e".into(),
        "frame.protocols".into(),
        "-e".into(),
        "http.host".into(),
        "-e".into(),
        "http.user_agent".into(),
        "-e".into(),
        "http.server".into(),
        "-e".into(),
        "icmp.type".into(),
        "-e".into(),
        "mdns.resp.name".into(),
    ];

    let output = run_tshark_bounded(tshark, &args, Duration::from_secs(4), 64 * 1024)?;
    let line = output.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        return Ok(());
    }
    let cols: Vec<&str> = line.split('|').collect();
    let get = |i: usize| cols.get(i).map(|s| s.trim()).filter(|s| !s.is_empty());

    let method = get(0);
    let uri = get(1);
    let resp = get(2);
    let http_data = get(3);
    let data_text = get(4);
    let dns_q = get(5);
    let dns_a = get(6);
    let tls_ct = get(7);
    let sni = get(8);
    let cipher = get(9);
    let app_data = get(10);
    let protos = get(11).unwrap_or("");
    let http_host = get(12);
    let http_ua = get(13);
    let http_server = get(14);
    let icmp_type = get(15);
    let mdns_name = get(16);

    let mut plaintext_parts = Vec::new();
    if let (Some(m), Some(u)) = (method, uri) {
        plaintext_parts.push(format!("{m} {u}"));
    } else if let Some(m) = method {
        plaintext_parts.push(m.to_string());
    }
    if let Some(c) = resp {
        plaintext_parts.push(format!("HTTP {c}"));
    }
    if let Some(d) = http_data {
        plaintext_parts.push(truncate(d, 1200));
    }
    if let Some(d) = data_text {
        plaintext_parts.push(truncate(d, 1200));
    }
    if let Some(q) = dns_q {
        plaintext_parts.push(format!("DNS query {q}"));
    }
    if let Some(a) = dns_a {
        plaintext_parts.push(format!("DNS answer {a}"));
    }
    if let Some(h) = http_host {
        plaintext_parts.push(format!("Host: {h}"));
    }
    if let Some(ua) = http_ua {
        plaintext_parts.push(format!("User-Agent: {ua}"));
    }
    if let Some(sv) = http_server {
        plaintext_parts.push(format!("Server: {sv}"));
    }
    if let Some(m) = mdns_name {
        plaintext_parts.push(format!("mDNS {m}"));
    }
    if let Some(t) = icmp_type {
        plaintext_parts.push(format!("ICMP type {t}"));
    }

    let has_tls = protos.contains("tls") || protos.contains("ssl") || view.protocol.contains("TLS");
    let encrypted_app = app_data.is_some() || tls_ct == Some("23");

    if !plaintext_parts.is_empty() {
        view.content_kind = "plaintext".into();
        view.content_text = Some(plaintext_parts.join("\n"));
        view.encryption_note = Some("Cleartext payload visible in packet bytes.".into());
        view.layers.push(PacketLayerSummary {
            name: "Content".into(),
            fields: vec![("plaintext".into(), view.content_text.clone().unwrap_or_default())],
        });
    } else if has_tls || encrypted_app {
        view.content_kind = "encrypted".into();
        let mut note = "Encrypted application data — payload not decrypted.".to_string();
        if let Some(s) = sni {
            note.push_str(&format!(" SNI={s}."));
            view.layers.push(PacketLayerSummary {
                name: "TLS".into(),
                fields: {
                    let mut f = vec![("sni".into(), s.to_string())];
                    if let Some(c) = cipher {
                        f.push(("cipher".into(), c.to_string()));
                    }
                    if let Some(ct) = tls_ct {
                        f.push((
                            "record".into(),
                            match ct {
                                "20" => "ChangeCipherSpec".into(),
                                "21" => "Alert".into(),
                                "22" => "Handshake".into(),
                                "23" => "Application Data (encrypted)".into(),
                                other => format!("type {other}"),
                            },
                        ));
                    }
                    f
                },
            });
        } else if let Some(c) = cipher {
            note.push_str(&format!(" Cipher={c}."));
        }
        view.encryption_note = Some(note);
        view.content_text = None;
    } else {
        view.content_kind = "metadata".into();
        view.encryption_note = Some("No application plaintext extracted for this frame.".into());
    }
    Ok(())
}

fn attach_summary_tree(view: &mut PacketView) {
    if !view.tree.is_empty() {
        return;
    }
    view.tree = view
        .layers
        .iter()
        .map(|l| ProtoTreeNode {
            label: l.name.clone(),
            children: l
                .fields
                .iter()
                .map(|(k, v)| ProtoTreeNode {
                    label: format!("{k}: {v}"),
                    children: vec![],
                })
                .collect(),
        })
        .collect();
}

fn enrich_hex_dump(tshark: &Path, pcap_path: &Path, view: &mut PacketView) -> Result<()> {
    let filter = format!("frame.number == {}", view.number);
    let hex_args = vec![
        "-r".into(),
        pcap_path.to_string_lossy().to_string(),
        "-Y".into(),
        filter,
        "-x".into(),
        "-n".into(),
    ];
    if let Ok(out) = run_tshark_bounded(tshark, &hex_args, Duration::from_secs(3), 192 * 1024) {
        view.hex_dump = parse_hex_dump(&out);
    }
    Ok(())
}

fn enrich_wireshark_views(tshark: &Path, pcap_path: &Path, view: &mut PacketView) -> Result<()> {
    let filter = format!("frame.number == {}", view.number);
    let pcap = pcap_path.to_string_lossy().to_string();
    let tree_args = vec![
        "-r".into(),
        pcap.clone(),
        "-Y".into(),
        filter.clone(),
        "-V".into(),
        "-n".into(),
    ];
    if let Ok(out) = run_tshark_bounded(tshark, &tree_args, Duration::from_secs(3), 192 * 1024) {
        view.tree = parse_verbose_tree(&out);
    }
    let hex_args = vec![
        "-r".into(),
        pcap,
        "-Y".into(),
        filter,
        "-x".into(),
        "-n".into(),
    ];
    if let Ok(out) = run_tshark_bounded(tshark, &hex_args, Duration::from_secs(3), 192 * 1024) {
        view.hex_dump = parse_hex_dump(&out);
    }
    Ok(())
}

fn parse_verbose_tree(text: &str) -> Vec<ProtoTreeNode> {
    let mut roots: Vec<ProtoTreeNode> = Vec::new();
    let mut stack: Vec<(usize, ProtoTreeNode)> = Vec::new();

    for raw in text.lines() {
        if raw.trim().is_empty() || looks_like_hex_line(raw) {
            continue;
        }
        let indent = raw.chars().take_while(|c| *c == ' ').count();
        let level = indent / 4;
        let label = raw.trim().to_string();
        if label.is_empty() {
            continue;
        }
        let node = ProtoTreeNode {
            label,
            children: vec![],
        };
        while stack.last().map(|(l, _)| *l >= level).unwrap_or(false) {
            let (_, finished) = stack.pop().unwrap();
            if let Some((_, parent)) = stack.last_mut() {
                parent.children.push(finished);
            } else {
                roots.push(finished);
            }
        }
        stack.push((level, node));
    }
    while let Some((_, finished)) = stack.pop() {
        if let Some((_, parent)) = stack.last_mut() {
            parent.children.push(finished);
        } else {
            roots.push(finished);
        }
    }
    roots
}

fn looks_like_hex_line(line: &str) -> bool {
    let t = line.trim_start();
    if t.len() < 6 {
        return false;
    }
    let prefix: String = t.chars().take(4).collect();
    prefix.chars().all(|c| c.is_ascii_hexdigit()) && t.as_bytes().get(4) == Some(&b' ')
}

fn parse_hex_dump(text: &str) -> Vec<HexDumpLine> {
    let mut lines = Vec::new();
    for raw in text.lines() {
        let t = raw.trim_end();
        if !looks_like_hex_line(t) {
            continue;
        }
        // Formats:
        // 0000  45 00 00 3c ...  E..<...
        // or with leading spaces
        let s = t.trim_start();
        let offset: String = s.chars().take(4).collect();
        let rest = s.get(4..).unwrap_or("").trim_start();
        // Split hex and ascii: ascii often starts after two spaces following hex groups
        if let Some(idx) = rest.find("  ") {
            let hex = rest[..idx].trim().to_string();
            let ascii = rest[idx..].trim().to_string();
            lines.push(HexDumpLine { offset, hex, ascii });
        } else {
            lines.push(HexDumpLine {
                offset,
                hex: rest.to_string(),
                ascii: String::new(),
            });
        }
        if lines.len() >= 256 {
            break;
        }
    }
    lines
}

fn truncate(s: &str, max: usize) -> String {
    let t = s.replace('\0', "");
    if t.len() <= max {
        t
    } else {
        format!("{}…", &t[..max])
    }
}

fn enrich_plaintext_batch(tshark: &Path, pcap_path: &Path, views: &mut [PacketView]) {
    let nums: Vec<u64> = views
        .iter()
        .filter(|v| v.number > 0)
        .map(|v| v.number)
        .take(40)
        .collect();
    if nums.is_empty() {
        return;
    }
    let filter = nums
        .iter()
        .map(|n| format!("frame.number == {n}"))
        .collect::<Vec<_>>()
        .join(" || ");
    let pcap = pcap_path.to_string_lossy().into_owned();
    let args: Vec<String> = vec![
        "-r".into(),
        pcap,
        "-Y".into(),
        filter,
        "-T".into(),
        "fields".into(),
        "-E".into(),
        "separator=|".into(),
        "-E".into(),
        "quote=n".into(),
        "-e".into(),
        "frame.number".into(),
        "-e".into(),
        "http.request.line".into(),
        "-e".into(),
        "http.request.method".into(),
        "-e".into(),
        "http.request.uri".into(),
        "-e".into(),
        "http.host".into(),
        "-e".into(),
        "http.user_agent".into(),
        "-e".into(),
        "http.file_data".into(),
        "-e".into(),
        "http.response.code".into(),
        "-e".into(),
        "http.response.phrase".into(),
        "-e".into(),
        "data.text".into(),
        "-e".into(),
        "dns.qry.name".into(),
        "-e".into(),
        "dns.resp.name".into(),
        "-e".into(),
        "mdns.resp.name".into(),
        "-e".into(),
        "dhcp.option.hostname".into(),
        "-e".into(),
        "icmp.type".into(),
        "-e".into(),
        "http.server".into(),
        "-e".into(),
        "http.content_type".into(),
        "-e".into(),
        "text".into(),
    ];
    let Ok(output) = run_tshark_bounded(tshark, &args, Duration::from_secs(8), 256 * 1024) else {
        return;
    };
    let mut by_num: HashMap<u64, String> = HashMap::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split('|').collect();
        let Some(num) = cols.first().and_then(|s| s.trim().parse::<u64>().ok()) else {
            continue;
        };
        if let Some(text) = plaintext_from_cols(&cols) {
            by_num.insert(num, text);
        }
    }
    for view in views.iter_mut() {
        if let Some(text) = by_num.get(&view.number) {
            view.content_kind = "plaintext".into();
            view.content_text = Some(text.clone());
            view.encryption_note = Some("Cleartext application data from capture bytes.".into());
        }
    }
}

fn plaintext_from_cols(cols: &[&str]) -> Option<String> {
    let get = |i: usize| cols.get(i).map(|s| s.trim()).filter(|s| !s.is_empty());
    let mut parts = Vec::new();
    if let Some(line) = get(1) {
        parts.push(decode_payload(line));
    } else if let (Some(m), Some(u)) = (get(2), get(3)) {
        parts.push(format!("{m} {u}"));
    } else if let Some(m) = get(2) {
        parts.push(m.to_string());
    }
    if let Some(host) = get(4) {
        parts.push(format!("Host: {host}"));
    }
    if let Some(ua) = get(5) {
        parts.push(format!("User-Agent: {ua}"));
    }
    if let Some(code) = get(7) {
        let phrase = get(8).unwrap_or("");
        parts.push(format!("HTTP {code} {phrase}").trim().to_string());
    }
    if let Some(ct) = get(16) {
        parts.push(format!("Content-Type: {ct}"));
    }
    if let Some(server) = get(15) {
        parts.push(format!("Server: {server}"));
    }
    if let Some(body) = get(6) {
        parts.push(decode_payload(body));
    }
    if let Some(text) = get(9) {
        parts.push(decode_payload(text));
    }
    if let Some(q) = get(10) {
        parts.push(format!("DNS query {q}"));
    }
    if let Some(a) = get(11) {
        parts.push(format!("DNS answer {a}"));
    }
    if let Some(m) = get(12) {
        parts.push(format!("mDNS {m}"));
    }
    if let Some(h) = get(13) {
        parts.push(format!("DHCP hostname {h}"));
    }
    if let Some(t) = get(14) {
        parts.push(format!("ICMP type {t}"));
    }
    if let Some(text) = get(17) {
        parts.push(decode_payload(text));
    }
    if parts.is_empty() {
        None
    } else {
        Some(truncate(&parts.join("\n"), 4000))
    }
}

fn decode_payload(s: &str) -> String {
    let t = s.replace("\\r", "\r").replace("\\n", "\n").replace("\\t", "\t");
    let hexish = t.contains(':')
        && t.chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c.is_ascii_whitespace());
    if hexish && t.matches(':').count() >= 3 {
        let bytes: Vec<u8> = t
            .split(':')
            .filter_map(|h| u8::from_str_radix(h.trim(), 16).ok())
            .collect();
        if bytes.len() >= 4 {
            let decoded = String::from_utf8_lossy(&bytes).replace('\0', "");
            if decoded.chars().any(|c| c.is_ascii_graphic()) {
                return decoded;
            }
        }
    }
    t.replace('\0', "")
}

/// Result of offline PCAP/PCAPNG analysis (same classification path as live capture).
#[derive(Debug, Clone)]
pub struct OfflinePcapAnalysis {
    pub flows: Vec<(Flow, Vec<HandshakeEvent>)>,
    pub packet_count: u64,
    pub pqc: u64,
    pub hybrid: u64,
    pub classical: u64,
    pub unencrypted: u64,
    pub unknown: u64,
}

/// Validate filename extension and magic bytes for `.pcap` / `.pcapng`.
pub fn validate_pcap_bytes(filename: &str, head: &[u8]) -> Result<()> {
    let lower = filename.to_ascii_lowercase();
    let ok_ext = lower.ends_with(".pcapng") || lower.ends_with(".pcap");
    if !ok_ext {
        bail!("Unsupported file type. Import a .pcap or .pcapng file exported from Wireshark.");
    }
    if head.len() < 4 {
        bail!("File is empty or too small to be a valid PCAP/PCAPNG.");
    }
    let magic = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let magic_be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    // PCAPNG Section Header Block type = 0x0A0D0D0A
    let is_pcapng = magic == 0x0A0D_0D0A || magic_be == 0x0A0D_0D0A;
    // Classic pcap: a1b2c3d4 / d4c3b2a1 (and nanosecond variants a1b23c4d / 4d3cb2a1)
    let is_pcap = matches!(
        magic,
        0xA1B2_C3D4 | 0xD4C3_B2A1 | 0xA1B2_3C4D | 0x4D3C_B2A1
    ) || matches!(
        magic_be,
        0xA1B2_C3D4 | 0xD4C3_B2A1 | 0xA1B2_3C4D | 0x4D3C_B2A1
    );
    if !is_pcapng && !is_pcap {
        bail!(
            "File does not look like a valid PCAP/PCAPNG (bad magic). Export/save again from Wireshark."
        );
    }
    Ok(())
}

fn import_flow_key(frame: &TsharkFrame) -> String {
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
    if a <= b {
        format!("{transport}|{a}|{b}")
    } else {
        format!("{transport}|{b}|{a}")
    }
}

fn import_stable_flow_id(session_id: Uuid, key: &str) -> Uuid {
    Uuid::new_v5(&session_id, key.as_bytes())
}

fn import_trim_oldest_non_crypto(frames: &mut Vec<TsharkFrame>) -> bool {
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

fn import_emit_bucket(
    session_id: Uuid,
    key: &str,
    bucket: &mut [TsharkFrame],
    donors: &mut HashMap<String, Flow>,
    out: &mut Vec<(Flow, Vec<HandshakeEvent>)>,
) {
    let handshake = extract_handshake(bucket);
    let id = import_stable_flow_id(session_id, key);
    if let Some(mut flow) = frames_to_flow_with_id(session_id, Some(id), bucket) {
        pqc_dump_core::apply_primary_class(&mut flow);
        if let Some(peer) = pqc_dump_core::handshake_peer_key(&flow) {
            if pqc_dump_core::has_crypto_algorithms(&flow) {
                donors.insert(peer, flow.clone());
            } else if let Some(donor) = donors.get(&peer) {
                pqc_dump_core::inherit_handshake_crypto(&mut flow, donor);
            }
        }
        out.push((flow, handshake));
    }
}

/// Offline full-file analysis via `tshark -r` — does not start live capture.
pub fn analyze_pcap_file(
    tshark: &Path,
    pcap_path: &Path,
    session_id: Uuid,
) -> Result<OfflinePcapAnalysis> {
    if !pcap_path.exists() {
        bail!("Capture file not found: {}", pcap_path.display());
    }
    let meta = std::fs::metadata(pcap_path).with_context(|| {
        format!("read metadata for {}", pcap_path.display())
    })?;
    if meta.len() == 0 {
        bail!("Capture file is empty.");
    }
    let mut head = [0u8; 8];
    {
        let mut f = std::fs::File::open(pcap_path)
            .with_context(|| format!("open {}", pcap_path.display()))?;
        let n = f.read(&mut head).unwrap_or(0);
        validate_pcap_bytes(
            pcap_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("capture.pcapng"),
            &head[..n],
        )?;
    }

    // Scale timeout with file size (min 60s, max 15 min).
    let timeout = Duration::from_secs(
        ((60u64).saturating_add(meta.len() / (256 * 1024))).min(15 * 60),
    );
    let ring_limit: usize = 200_000;

    let mut cmd = Command::new(tshark);
    cmd.args([
        "-r",
        &pcap_path.to_string_lossy(),
        "-T",
        "ek",
        "-n",
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    apply_no_window(&mut cmd);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn tshark for offline analyze ({})", tshark.display()))?;
    let stdout = child.stdout.take().context("tshark stdout")?;
    let mut stderr = child.stderr.take().context("tshark stderr")?;

    let child = Arc::new(Mutex::new(child));
    let done = Arc::new(AtomicBool::new(false));

    let done_err = done.clone();
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        while !done_err.load(Ordering::Relaxed) {
            let mut tmp = [0u8; 4096];
            match stderr.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() > 64 * 1024 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).trim().to_string()
    });

    let done_wd = done.clone();
    let child_wd = child.clone();
    let watchdog = std::thread::spawn(move || {
        let start = Instant::now();
        while !done_wd.load(Ordering::Relaxed) {
            if start.elapsed() > timeout {
                if let Ok(mut c) = child_wd.lock() {
                    let _ = c.kill();
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });

    let mut buckets: HashMap<String, Vec<TsharkFrame>> = HashMap::new();
    let mut ring_total = 0usize;
    let mut packet_count = 0u64;
    let mut parse_errors = 0u32;
    let reader = BufReader::new(stdout);
    for line in reader.lines() {
        if done.load(Ordering::Relaxed) {
            break;
        }
        let Ok(line) = line else { break };
        match parse_ek_line(&line) {
            Ok(Some(frame)) => {
                packet_count = packet_count.saturating_add(1);
                let key = import_flow_key(&frame);
                {
                    let bucket = buckets.entry(key.clone()).or_default();
                    bucket.push(frame);
                    ring_total += 1;
                }
                if ring_total > ring_limit {
                    if let Some(first_key) = buckets.keys().next().cloned() {
                        if let Some(v) = buckets.get_mut(&first_key) {
                            if import_trim_oldest_non_crypto(v) {
                                ring_total = ring_total.saturating_sub(1);
                            }
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(_) => {
                parse_errors = parse_errors.saturating_add(1);
            }
        }
    }

    done.store(true, Ordering::Relaxed);
    let status = if let Ok(mut c) = child.lock() {
        let _ = c.kill();
        c.wait().ok()
    } else {
        None
    };
    let err_text = stderr_thread.join().unwrap_or_default();
    let _ = watchdog.join();

    if packet_count == 0 {
        let hint = if err_text.is_empty() {
            "No packets could be parsed. The file may be corrupt or incomplete.".to_string()
        } else {
            format!("No packets could be parsed. TShark: {err_text}")
        };
        if status.map(|s| !s.success()).unwrap_or(false) || !err_text.is_empty() {
            bail!("{hint}");
        }
        bail!("{hint}");
    }

    let mut donors: HashMap<String, Flow> = HashMap::new();
    let mut out = Vec::new();
    for (key, mut bucket) in buckets {
        if !bucket.is_empty() {
            import_emit_bucket(session_id, &key, &mut bucket, &mut donors, &mut out);
        }
    }
    // Second pass: inherit handshake crypto across peers (same as live path donors).
    let mut flows_only: Vec<Flow> = out.iter().map(|(f, _)| f.clone()).collect();
    pqc_dump_core::backfill_session_algorithms(&mut flows_only);
    for (i, (flow, _)) in out.iter_mut().enumerate() {
        if let Some(updated) = flows_only.get(i) {
            *flow = updated.clone();
        }
    }

    let mut pqc = 0u64;
    let mut hybrid = 0u64;
    let mut classical = 0u64;
    let mut unencrypted = 0u64;
    let mut unknown = 0u64;
    for (flow, _) in &out {
        match flow.crypto.class {
            pqc_dump_core::CryptoClass::Pqc => pqc += 1,
            pqc_dump_core::CryptoClass::Hybrid => hybrid += 1,
            pqc_dump_core::CryptoClass::Classical => classical += 1,
            pqc_dump_core::CryptoClass::Unencrypted => unencrypted += 1,
            pqc_dump_core::CryptoClass::Unknown => unknown += 1,
        }
    }

    let _ = parse_errors;
    Ok(OfflinePcapAnalysis {
        flows: out,
        packet_count,
        pqc,
        hybrid,
        classical,
        unencrypted,
        unknown,
    })
}

#[cfg(test)]
mod offline_validate_tests {
    use super::validate_pcap_bytes;

    #[test]
    fn accepts_pcapng_magic() {
        let head = [0x0Au8, 0x0D, 0x0D, 0x0A, 0, 0, 0, 0];
        assert!(validate_pcap_bytes("sample.pcapng", &head).is_ok());
    }

    #[test]
    fn accepts_pcap_magic() {
        let head = [0xD4u8, 0xC3, 0xB2, 0xA1, 0, 0, 0, 0];
        assert!(validate_pcap_bytes("sample.pcap", &head).is_ok());
    }

    #[test]
    fn rejects_bad_ext_and_magic() {
        assert!(validate_pcap_bytes("x.txt", &[1, 2, 3, 4]).is_err());
        assert!(validate_pcap_bytes("x.pcap", &[1, 2, 3, 4]).is_err());
    }
}
