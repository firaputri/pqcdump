//! Gateway-centric analysis: subnet membership, client grouping, local monitoring mode.
//!
//! A gateway IP is a logical router, not a NIC. Packet capture still happens on a
//! local capture interface / sensor. External routers are not fully visible unless
//! SPAN/TAP/mirror or on-box capture is available.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::{Confidence, CryptoClass, Flow};

pub const LOCAL_GATEWAY_MODE: &str = "local_gateway_monitoring";

pub const VISIBILITY_LIMITATION: &str =
    "Local Gateway Monitoring captures packets on this host's NIC that is associated with the selected default gateway. If the gateway is a separate router, this laptop does not see all traffic that transits that device unless SPAN/mirror, TAP, or an on-gateway sensor is used.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gateway {
    pub id: String,
    pub name: String,
    pub gateway_ip: String,
    pub subnet: String,
    pub capture_interface_id: String,
    pub capture_interface_label: String,
    pub host_ip: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub mode: String,
    pub reachable: bool,
    pub status: String,
    pub reason: Option<String>,
    pub visibility_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayClientSummary {
    pub client_ip: String,
    pub flow_count: u64,
    pub pqc: u64,
    pub hybrid: u64,
    pub classical: u64,
    pub unencrypted: u64,
    pub unknown: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayClientDestination {
    pub destination_ip: String,
    pub destination_port: u16,
    pub protocol: String,
    pub service: Option<String>,
    pub pqc_status: String,
    pub algorithm: Option<String>,
    pub confidence: Confidence,
    pub flow_id: String,
}

pub fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    s.trim().parse().ok()
}

pub fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let cidr = cidr.trim();
    let (net, plen) = cidr.split_once('/')?;
    let prefix: u8 = plen.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let net = parse_ipv4(net)?;
    Some((network_addr(net, prefix), prefix))
}

pub fn network_addr(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = prefix_mask(prefix);
    Ipv4Addr::from(u32::from(ip) & mask)
}

pub fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

pub fn subnet_from_host(host: &str, prefix: u8) -> Option<String> {
    let ip = parse_ipv4(host)?;
    if prefix > 32 {
        return None;
    }
    let net = network_addr(ip, prefix);
    Some(format!("{net}/{prefix}"))
}

pub fn ip_in_subnet(ip: &str, cidr: &str) -> bool {
    let Some(addr) = parse_ipv4(ip) else {
        return false;
    };
    let Some((net, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    let mask = prefix_mask(prefix);
    (u32::from(addr) & mask) == (u32::from(net) & mask)
}

pub fn is_gateway_or_network_ip(ip: &str, gateway_ip: &str, cidr: &str) -> bool {
    if ip == gateway_ip {
        return true;
    }
    let Some((net, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    if ip == net.to_string() {
        return true;
    }
    if prefix >= 32 {
        return false;
    }
    let broadcast = Ipv4Addr::from(u32::from(net) | !prefix_mask(prefix));
    ip == broadcast.to_string()
}

/// Map a flow to the LAN client IP behind the selected gateway, if any.
pub fn client_ip_for_flow(flow: &Flow, gateway_ip: &str, subnet: &str) -> Option<String> {
    let src = flow.flow.src.ip.as_str();
    let dst = flow.flow.dst.ip.as_str();
    let src_lan = ip_in_subnet(src, subnet) && !is_gateway_or_network_ip(src, gateway_ip, subnet);
    let dst_lan = ip_in_subnet(dst, subnet) && !is_gateway_or_network_ip(dst, gateway_ip, subnet);
    if src_lan {
        Some(src.to_string())
    } else if dst_lan {
        Some(dst.to_string())
    } else {
        None
    }
}

pub fn summarize_clients(flows: &[Flow], gateway_ip: &str, subnet: &str) -> Vec<GatewayClientSummary> {
    let mut map: BTreeMap<String, GatewayClientSummary> = BTreeMap::new();
    for flow in flows {
        let Some(ip) = client_ip_for_flow(flow, gateway_ip, subnet) else {
            continue;
        };
        let row = map.entry(ip.clone()).or_insert_with(|| GatewayClientSummary {
            client_ip: ip,
            flow_count: 0,
            pqc: 0,
            hybrid: 0,
            classical: 0,
            unencrypted: 0,
            unknown: 0,
        });
        row.flow_count += 1;
        match flow.crypto.class {
            CryptoClass::Pqc => row.pqc += 1,
            CryptoClass::Hybrid => row.hybrid += 1,
            CryptoClass::Classical => row.classical += 1,
            CryptoClass::Unencrypted => row.unencrypted += 1,
            CryptoClass::Unknown => row.unknown += 1,
        }
    }
    map.into_values().collect()
}

pub fn primary_algorithm(flow: &Flow) -> Option<String> {
    flow.crypto
        .key_exchange
        .iter()
        .chain(flow.crypto.authentication.iter())
        .chain(flow.crypto.bulk_encryption.iter())
        .map(|a| a.name.clone())
        .next()
}

pub fn destinations_for_client(
    flows: &[Flow],
    gateway_ip: &str,
    subnet: &str,
    client_ip: &str,
) -> Vec<GatewayClientDestination> {
    let mut out = Vec::new();
    for flow in flows {
        if client_ip_for_flow(flow, gateway_ip, subnet).as_deref() != Some(client_ip) {
            continue;
        }
        let (dest_ip, dest_port) = if flow.flow.src.ip == client_ip {
            (flow.flow.dst.ip.clone(), flow.flow.dst.port)
        } else {
            (flow.flow.src.ip.clone(), flow.flow.src.port)
        };
        out.push(GatewayClientDestination {
            destination_ip: dest_ip,
            destination_port: dest_port,
            protocol: flow.flow.protocol.clone(),
            service: flow.service_name.clone(),
            pqc_status: flow.crypto.class.as_str().to_string(),
            algorithm: primary_algorithm(flow),
            confidence: flow.crypto.confidence,
            flow_id: flow.id.to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_contains_clients_not_gateway() {
        assert!(ip_in_subnet("192.168.23.10", "192.168.23.0/24"));
        assert!(ip_in_subnet("192.168.23.1", "192.168.23.0/24"));
        assert!(!ip_in_subnet("10.0.0.5", "192.168.23.0/24"));
        assert!(is_gateway_or_network_ip("192.168.23.1", "192.168.23.1", "192.168.23.0/24"));
        assert_eq!(
            subnet_from_host("192.168.23.156", 24).as_deref(),
            Some("192.168.23.0/24")
        );
    }
}
