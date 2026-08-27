//! Discover local default gateways and map them to TShark/Npcap capture sources.
//!
//! This is Local Gateway Monitoring: capture runs on the host NIC that owns the
//! route to that gateway. It does not mirror all traffic through an external router.

use std::process::Command;

use pqc_dump_core::{
    parse_ipv4, subnet_from_host, Gateway, LOCAL_GATEWAY_MODE, VISIBILITY_LIMITATION,
};

use crate::interfaces::{list_interfaces, process_output_timeout, CaptureInterface};
use crate::{CaptureBackend, CaptureConfig};

#[derive(Debug, Clone)]
struct OsGatewayRow {
    alias: String,
    guid: String,
    host_ip: String,
    prefix: u8,
    gateway_ip: String,
    reachable: bool,
}

pub fn discover_gateways(cfg: &CaptureConfig) -> Vec<Gateway> {
    let ifaces = list_interfaces(&cfg.tshark_path);
    let backend = if ifaces.is_empty() {
        CaptureBackend::Unavailable
    } else {
        CaptureBackend::Tshark
    };
    let rows = os_gateway_rows();
    let mut out = Vec::new();
    for row in rows {
        if parse_ipv4(&row.gateway_ip).is_none() {
            continue;
        }
        let subnet = subnet_from_host(&row.host_ip, row.prefix)
            .unwrap_or_else(|| format!("{}/{}", row.gateway_ip, row.prefix));
        let matches: Vec<&CaptureInterface> = ifaces
            .iter()
            .filter(|iface| iface_matches_os(&row, iface))
            .collect();
        let chosen = matches
            .iter()
            .copied()
            .find(|i| !i.is_loopback)
            .or_else(|| matches.first().copied());

        let mut status = "ready".to_string();
        let mut reason = None;
        if matches!(backend, CaptureBackend::Unavailable) {
            status = "capture_unavailable".into();
            reason = Some("TShark/Npcap is not available on this host.".into());
        } else if chosen.is_none() {
            status = "no_capture_interface".into();
            reason = Some(
                "No TShark/Npcap interface matches this adapter. Install Npcap and retry."
                    .into(),
            );
        } else if !row.reachable {
            status = "not_reachable".into();
            reason = Some("No valid route/reply to gateway (ICMP probe failed).".into());
        }

        let cap = chosen;
        let id = gateway_id(&row.gateway_ip, &row.guid, &row.alias);
        let label = cap
            .map(|c| {
                if c.description.is_empty() {
                    row.alias.clone()
                } else {
                    c.description.clone()
                }
            })
            .unwrap_or_else(|| row.alias.clone());
        out.push(Gateway {
            id,
            name: format!("Gateway {}", label),
            gateway_ip: row.gateway_ip,
            subnet,
            capture_interface_id: cap.map(|c| c.name.clone()).unwrap_or_default(),
            capture_interface_label: label,
            host_ip: Some(row.host_ip),
            description: Some(format!(
                "OS adapter {} — Local Gateway Monitoring",
                row.alias
            )),
            enabled: status == "ready" || status == "not_reachable",
            mode: LOCAL_GATEWAY_MODE.into(),
            reachable: row.reachable,
            status,
            reason,
            visibility_note: VISIBILITY_LIMITATION.into(),
        });
    }
    out.sort_by(|a, b| {
        (a.status != "ready")
            .cmp(&(b.status != "ready"))
            .then(a.gateway_ip.cmp(&b.gateway_ip))
    });
    out
}

pub fn find_gateway(cfg: &CaptureConfig, id: &str) -> Option<Gateway> {
    discover_gateways(cfg)
        .into_iter()
        .find(|g| g.id == id)
}

fn gateway_id(gateway_ip: &str, guid: &str, alias: &str) -> String {
    let mut raw = if guid.is_empty() {
        format!("{gateway_ip}-{alias}")
    } else {
        format!("{gateway_ip}-{guid}")
    };
    raw.make_ascii_lowercase();
    let slug: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("gw-{slug}")
}

fn iface_matches_os(row: &OsGatewayRow, iface: &CaptureInterface) -> bool {
    let name = iface.name.to_lowercase();
    let desc = iface.description.to_lowercase();
    let alias = row.alias.to_lowercase();
    let guid = row.guid.trim_matches(|c| c == '{' || c == '}').to_lowercase();
    if !guid.is_empty() && name.contains(&guid) {
        return true;
    }
    if !alias.is_empty() && (desc == alias || desc.contains(&alias) || alias.contains(&desc)) {
        return true;
    }
    if !row.host_ip.is_empty() && iface.addresses.iter().any(|a| a == &row.host_ip) {
        return true;
    }
    false
}

fn os_gateway_rows() -> Vec<OsGatewayRow> {
    #[cfg(windows)]
    {
        return os_gateway_rows_windows();
    }
    #[cfg(not(windows))]
    {
        os_gateway_rows_unix()
    }
}

#[cfg(windows)]
fn os_gateway_rows_windows() -> Vec<OsGatewayRow> {
    let script = r#"
$ErrorActionPreference = 'Continue'
$cfgs = Get-NetIPConfiguration -ErrorAction SilentlyContinue
foreach ($c in $cfgs) {
  if (-not $c) { continue }
  $gw = $c.IPv4DefaultGateway
  if (-not $gw -or -not $gw.NextHop) { continue }
  $hop = [string]$gw.NextHop
  $idx = $c.InterfaceIndex
  $addr = Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '169.254.*' } |
    Select-Object -First 1
  if (-not $addr) { continue }
  $ad = Get-NetAdapter -InterfaceIndex $c.InterfaceIndex -ErrorAction SilentlyContinue
  $guid = ''
  $alias = [string]$c.InterfaceAlias
  if ($ad) {
    $guid = ([string]$ad.InterfaceGuid -replace '[{}]','').ToUpperInvariant()
    if ($ad.Name) { $alias = [string]$ad.Name }
  }
  $reach = '0'
  try {
    $rt = Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue
    if ($rt) { $reach = '1' }
  } catch {}
  if ($reach -eq '0') {
    try {
      if (Test-Connection -ComputerName $hop -Count 1 -Quiet -ErrorAction SilentlyContinue) {
        $reach = '1'
      }
    } catch {}
  }
  Write-Output ($alias + '|' + $guid + '|' + $addr.IPAddress + '|' + $addr.PrefixLength + '|' + $hop + '|' + $reach)
}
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
    let Some(out) = process_output_timeout(cmd, std::time::Duration::from_secs(6)) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(parse_os_line)
        .collect()
}

#[cfg(not(windows))]
fn os_gateway_rows_unix() -> Vec<OsGatewayRow> {
    let output = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output();
    let Ok(out) = output else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let mut gw = String::new();
        let mut dev = String::new();
        for i in 0..words.len() {
            if words[i] == "via" {
                if let Some(v) = words.get(i + 1) {
                    gw = (*v).to_string();
                }
            }
            if words[i] == "dev" {
                if let Some(v) = words.get(i + 1) {
                    dev = (*v).to_string();
                }
            }
        }
        if gw.is_empty() || dev.is_empty() {
            continue;
        }
        let (host_ip, prefix) = unix_addr_for_dev(&dev);
        let reachable = Command::new("ping")
            .args(["-c", "1", "-W", "1", &gw])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            || !host_ip.is_empty();
        rows.push(OsGatewayRow {
            alias: dev,
            guid: String::new(),
            host_ip,
            prefix,
            gateway_ip: gw,
            reachable,
        });
    }
    rows
}

#[cfg(not(windows))]
fn unix_addr_for_dev(dev: &str) -> (String, u8) {
    let output = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", dev])
        .output();
    let Ok(out) = output else {
        return (String::new(), 24);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for w in text.split_whitespace() {
        if let Some((ip, plen)) = w.split_once('/') {
            if parse_ipv4(ip).is_some() {
                let prefix = plen.parse().unwrap_or(24);
                return (ip.to_string(), prefix);
            }
        }
    }
    (String::new(), 24)
}

fn parse_os_line(line: &str) -> Option<OsGatewayRow> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let mut parts = line.splitn(6, '|');
    let alias = parts.next()?.trim().to_string();
    let guid = parts.next().unwrap_or("").trim().to_string();
    let host_ip = parts.next()?.trim().to_string();
    let prefix: u8 = parts.next()?.trim().parse().ok()?;
    let gateway_ip = parts.next()?.trim().to_string();
    let reach = parts.next().unwrap_or("0").trim();
    if alias.is_empty() || host_ip.is_empty() || gateway_ip.is_empty() {
        return None;
    }
    Some(OsGatewayRow {
        alias,
        guid,
        host_ip,
        prefix,
        gateway_ip,
        reachable: reach == "1" || reach.eq_ignore_ascii_case("true"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_os_line_windows_shape() {
        let row = parse_os_line("Wi-Fi|ABC-GUID|192.168.23.156|24|192.168.23.1|1").unwrap();
        assert_eq!(row.gateway_ip, "192.168.23.1");
        assert_eq!(row.host_ip, "192.168.23.156");
        assert!(row.reachable);
    }
}
