//! Capture engine.
//!
//! - Windows: Npcap (via dumpcap/tshark)
//! - Linux/macOS: libpcap (via dumpcap/tshark)
//! - MVP parsing: TShark JSON / EK
//!
//! The capture process is intended to run as a least-privilege background
//! service separate from any future Tauri UI shell.

mod demo;
mod gateway;
mod interfaces;
mod pcap_reader;
mod tshark_runner;

pub use demo::seed_demo_flows;
pub use gateway::{discover_gateways, find_gateway};
pub use interfaces::{list_interfaces, CaptureInterface};
pub use pcap_reader::{
    analyze_pcap_file, handshake_for_flow, packet_detail, packets_for_flow, packets_for_session,
    session_plaintext, validate_pcap_bytes, HexDumpLine, OfflinePcapAnalysis, PacketLayerSummary,
    PacketView, ProtoTreeNode,
};
pub use tshark_runner::{CaptureHandle, CaptureRequest, FlowEvent, TsharkCapture};

use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureConfig {
    /// Max packets retained in the live ring buffer before oldest are dropped.
    pub ring_buffer_packets: usize,
    /// Max PCAPNG size hint in bytes (soft limit for MVP).
    pub max_pcap_bytes: u64,
    pub tshark_path: PathBuf,
    pub dumpcap_path: Option<PathBuf>,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        let tshark_path = default_tshark_path();
        Self {
            ring_buffer_packets: 50_000,
            max_pcap_bytes: 512 * 1024 * 1024,
            tshark_path,
            dumpcap_path: Some(default_dumpcap_path()),
        }
    }
}

fn default_tshark_path() -> PathBuf {
    for p in [
        PathBuf::from(r"C:\Program Files\Wireshark\tshark.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
    ] {
        if p.exists() {
            return p;
        }
    }
    PathBuf::from("tshark")
}

fn default_dumpcap_path() -> PathBuf {
    let candidates = [
        PathBuf::from(r"C:\Program Files\Wireshark\dumpcap.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Wireshark\dumpcap.exe"),
        PathBuf::from("dumpcap"),
    ];
    candidates
        .into_iter()
        .find(|p| p.is_absolute() && p.exists())
        .unwrap_or_else(|| PathBuf::from("dumpcap"))
}

pub fn tshark_available(cfg: &CaptureConfig) -> bool {
    std::process::Command::new(&cfg.tshark_path)
        .arg("-v")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub async fn which_capture_backend(cfg: &CaptureConfig) -> CaptureBackend {
    if tshark_available(cfg) {
        CaptureBackend::Tshark
    } else {
        CaptureBackend::Unavailable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureBackend {
    Tshark,
    /// TShark/Npcap not usable — caller must return an error (no silent demo).
    Unavailable,
}

pub fn platform_pcap_note() -> &'static str {
    "Windows: Npcap + Wireshark/TShark required; elevate the service for live capture."
}

/// Ensure parent directory exists for a PCAPNG output path.
pub fn prepare_pcap_path(path: &PathBuf) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}
