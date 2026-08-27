use serde::{Deserialize, Serialize};

use crate::CryptoClass;

/// Baseline crypto policy for downgrade / migration alerts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselinePolicy {
    pub name: String,
    pub min_tls_version: String,
    pub allow_unencrypted: bool,
    pub require_hybrid_or_pqc_for: Vec<String>,
    pub banned_algorithms: Vec<String>,
    pub min_readiness_score: f32,
}

impl Default for BaselinePolicy {
    fn default() -> Self {
        Self {
            name: "default-pqc-baseline".into(),
            min_tls_version: "1.2".into(),
            allow_unencrypted: false,
            require_hybrid_or_pqc_for: vec!["https".into(), "tls".into(), "quic".into()],
            banned_algorithms: vec!["rsa1024".into(), "3des".into(), "rc4".into()],
            min_readiness_score: 55.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub severity: AlertSeverity,
    pub kind: AlertKind,
    pub title: String,
    pub detail: String,
    pub flow_id: Option<String>,
    pub evidence_summary: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Downgrade,
    PolicyViolation,
    Unencrypted,
    UnknownCrypto,
    ReadinessBelowBaseline,
}

pub fn evaluate_flow_policy(
    policy: &BaselinePolicy,
    service: &str,
    class: CryptoClass,
    algorithms: &[String],
    flow_id: &str,
) -> Vec<Alert> {
    let mut alerts = Vec::new();
    let svc = service.to_lowercase();

    if !policy.allow_unencrypted && class == CryptoClass::Unencrypted {
        alerts.push(Alert {
            id: format!("unenc-{flow_id}"),
            severity: AlertSeverity::Critical,
            kind: AlertKind::Unencrypted,
            title: "Unencrypted service traffic".into(),
            detail: format!("Service '{service}' observed without encryption"),
            flow_id: Some(flow_id.into()),
            evidence_summary: Some("Cleartext protocol indicators".into()),
        });
    }

    let needs_pqc = policy
        .require_hybrid_or_pqc_for
        .iter()
        .any(|s| svc.contains(&s.to_lowercase()));
    if needs_pqc && matches!(class, CryptoClass::Classical | CryptoClass::Unknown) {
        alerts.push(Alert {
            id: format!("mig-{flow_id}"),
            severity: AlertSeverity::Warning,
            kind: AlertKind::Downgrade,
            title: "Classical-only crypto on PQC-required service".into(),
            detail: format!(
                "Expected HYBRID/PQC for '{service}', observed {}",
                class.as_str()
            ),
            flow_id: Some(flow_id.into()),
            evidence_summary: Some(algorithms.join(", ")),
        });
    }

    for banned in &policy.banned_algorithms {
        if algorithms
            .iter()
            .any(|a| a.to_lowercase().contains(&banned.to_lowercase()))
        {
            alerts.push(Alert {
                id: format!("ban-{flow_id}-{banned}"),
                severity: AlertSeverity::Critical,
                kind: AlertKind::PolicyViolation,
                title: format!("Banned algorithm: {banned}"),
                detail: format!("Algorithm '{banned}' violates baseline '{}'", policy.name),
                flow_id: Some(flow_id.into()),
                evidence_summary: Some(banned.clone()),
            });
        }
    }

    alerts
}
