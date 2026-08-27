use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

pub(crate) fn process_output_timeout(mut cmd: Command, timeout: Duration) -> Option<Output> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                if let Some(mut s) = child.stdout.take() {
                    let _ = s.read_to_end(&mut stdout);
                }
                if let Some(mut e) = child.stderr.take() {
                    let _ = e.read_to_end(&mut stderr);
                }
                return Some(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(40));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureInterface {
    pub name: String,
    pub description: String,
    pub addresses: Vec<String>,
    pub is_loopback: bool,
    /// True when this matches the OS default-route / active uplink (Wireshark-like).
    #[serde(default)]
    pub recommended: bool,
}

/// List interfaces via `tshark -D`.
/// Note: on Windows, tshark may exit non-zero (e.g. Npcap warnings) while still
/// printing usable NPF interfaces on stdout — parse stdout regardless.
pub fn list_interfaces(tshark: &std::path::Path) -> Vec<CaptureInterface> {
    let mut cmd = Command::new(tshark);
    cmd.arg("-D");
    let text = match process_output_timeout(cmd, Duration::from_secs(12)) {
        Some(out) => {
            let mut s = String::from_utf8_lossy(&out.stdout).to_string();
            if s.trim().is_empty() {
                s = String::from_utf8_lossy(&out.stderr).to_string();
            }
            s
        }
        None => String::new(),
    };

    let active = detect_active_uplink();

    let mut list: Vec<CaptureInterface> = text
        .lines()
        .filter_map(|line| parse_tshark_iface_line(line))
        .filter(|iface| is_local_capture_iface(iface))
        .map(|mut iface| {
            if let Some(ref active) = active {
                iface.recommended = matches_active_uplink(&iface, active);
                if iface.addresses.is_empty() && iface.recommended {
                    iface.addresses = active.addresses.clone();
                }
            }
            iface
        })
        .collect();

    // Active uplink first (Wireshark-style), then Wi-Fi/Ethernet, loopback last.
    list.sort_by_key(|i| {
        (
            !i.recommended,
            i.is_loopback,
            !i.description.to_lowercase().contains("wi-fi")
                && !i.description.to_lowercase().contains("wifi"),
            !i.description.to_lowercase().contains("ethernet"),
            is_virtual_desc(&i.description),
            i.description.clone(),
        )
    });

    list
}

#[derive(Debug, Clone, Default)]
struct ActiveUplink {
    alias: String,
    guid: String,
    addresses: Vec<String>,
}

fn matches_active_uplink(iface: &CaptureInterface, active: &ActiveUplink) -> bool {
    let name = iface.name.to_lowercase();
    let desc = iface.description.to_lowercase();
    let alias = active.alias.to_lowercase();
    let guid = active.guid.trim_matches(|c| c == '{' || c == '}').to_lowercase();

    if !guid.is_empty() && name.contains(&guid) {
        return true;
    }
    if !alias.is_empty() && (desc == alias || desc.contains(&alias) || alias.contains(&desc)) {
        return true;
    }
    false
}

fn is_virtual_desc(desc: &str) -> bool {
    let d = desc.to_lowercase();
    d.contains("local area connection*")
        || d.contains("openvpn")
        || d.contains("tap-windows")
        || d.contains("virtual")
        || d.contains("hyper-v")
        || d.contains("vmware")
        || d.contains("virtualbox")
}

/// Detect the interface used for the default IPv4 route (like Wireshark's busy uplink).
fn detect_active_uplink() -> Option<ActiveUplink> {
    #[cfg(windows)]
    {
        return detect_active_uplink_windows();
    }
    #[cfg(not(windows))]
    {
        detect_active_uplink_unix()
    }
}

#[cfg(windows)]
fn detect_active_uplink_windows() -> Option<ActiveUplink> {
    // Prefer the lowest-metric default route, then map to adapter GUID + IPv4.
    let script = r#"
$ErrorActionPreference = 'Stop'
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 |
  Sort-Object RouteMetric, InterfaceMetric |
  Select-Object -First 1
if (-not $r) { exit 0 }
$a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction Stop
$ips = @(Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.IPAddress -notlike '169.254.*' } |
  Select-Object -ExpandProperty IPAddress)
$guid = ($a.InterfaceGuid -replace '[{}]','').ToUpperInvariant()
Write-Output ($a.Name + '|' + $guid + '|' + ($ips -join ','))
"#;

    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    let output = process_output_timeout(cmd, Duration::from_secs(6))?;

    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    let mut parts = line.splitn(3, '|');
    let alias = parts.next()?.trim().to_string();
    let guid = parts.next().unwrap_or("").trim().to_string();
    let addresses = parts
        .next()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();

    if alias.is_empty() && guid.is_empty() {
        return None;
    }
    Some(ActiveUplink {
        alias,
        guid,
        addresses,
    })
}

#[cfg(not(windows))]
fn detect_active_uplink_unix() -> Option<ActiveUplink> {
    // `ip route get 1.1.1.1` → "... dev eth0 src 10.0.0.2 ..."
    let output = std::process::Command::new("ip")
        .args(["route", "get", "1.1.1.1"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut alias = String::new();
    let mut addresses = Vec::new();
    let words: Vec<&str> = text.split_whitespace().collect();
    for i in 0..words.len() {
        if words[i] == "dev" {
            if let Some(d) = words.get(i + 1) {
                alias = (*d).to_string();
            }
        }
        if words[i] == "src" {
            if let Some(s) = words.get(i + 1) {
                addresses.push((*s).to_string());
            }
        }
    }
    if alias.is_empty() {
        return None;
    }
    Some(ActiveUplink {
        alias,
        guid: String::new(),
        addresses,
    })
}

fn parse_tshark_iface_line(line: &str) -> Option<CaptureInterface> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    // "1. \Device\NPF_{...} (Ethernet)" or "1. eth0"
    let rest = line.split_once(". ").map(|(_, r)| r).unwrap_or(line);
    let (name, desc) = if let Some((n, d)) = rest.split_once(" (") {
        (n.to_string(), d.trim_end_matches(')').to_string())
    } else {
        (rest.to_string(), String::new())
    };
    if name.is_empty() {
        return None;
    }
    let is_loopback = name.to_lowercase().contains("loopback")
        || desc.to_lowercase().contains("loopback");
    Some(CaptureInterface {
        name,
        description: desc,
        addresses: vec![],
        is_loopback,
        recommended: false,
    })
}

fn is_local_capture_iface(iface: &CaptureInterface) -> bool {
    let n = iface.name.to_lowercase();
    let d = iface.description.to_lowercase();
    // Keep Npcap / libpcap style devices; drop remote helper extcaps
    if n.contains("ciscodump")
        || n.contains("sshdump")
        || n.contains("udpdump")
        || n.contains("wifidump")
        || n.contains("randpkt")
        || d.contains("remote capture")
    {
        return false;
    }
    n.contains(r"\device\npf")
        || n.starts_with("npf_")
        || n.contains("loopback")
        || n.starts_with("eth")
        || n.starts_with("en")
        || n.starts_with("wlan")
        || n.starts_with("\\device\\")
        || n.contains("npf_{")
}
