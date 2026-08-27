//! Custom protocol plugin interface.
//!
//! Plugins classify traffic without decrypting payloads. They may inspect
//! cleartext banners, well-known ports, and handshake metadata already
//! exposed by TShark dissectors.

use serde::{Deserialize, Serialize};

use crate::{Algorithm, Confidence, CryptoClass, Evidence, EvidenceField, EvidenceKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginMatch {
    pub plugin_id: String,
    pub service_name: String,
    pub class: CryptoClass,
    pub confidence: Confidence,
    pub algorithms: Vec<Algorithm>,
    pub evidence: Vec<Evidence>,
}

pub trait ProtocolPlugin: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str;
    fn matches_port(&self, port: u16) -> bool;
    fn classify_banner(&self, banner: &str) -> Option<PluginMatch>;
}

/// Example plugin: plain HTTP on 80 / 8080.
pub struct HttpCleartextPlugin;

impl ProtocolPlugin for HttpCleartextPlugin {
    fn id(&self) -> &str {
        "http-cleartext"
    }
    fn name(&self) -> &str {
        "HTTP Cleartext"
    }
    fn matches_port(&self, port: u16) -> bool {
        matches!(port, 80 | 8080 | 8000)
    }
    fn classify_banner(&self, banner: &str) -> Option<PluginMatch> {
        let upper = banner.to_uppercase();
        if upper.starts_with("GET ")
            || upper.starts_with("POST ")
            || upper.starts_with("HTTP/")
        {
            Some(PluginMatch {
                plugin_id: self.id().into(),
                service_name: "http".into(),
                class: CryptoClass::Unencrypted,
                confidence: Confidence::High,
                algorithms: vec![],
                evidence: vec![Evidence {
                    id: format!("plugin-{}", self.id()),
                    kind: EvidenceKind::Plugin,
                    summary: "HTTP cleartext request/response banner".into(),
                    packet_number: None,
                    frame_time: None,
                    fields: vec![EvidenceField {
                        name: "banner".into(),
                        value: banner.chars().take(80).collect(),
                    }],
                    confidence: Confidence::High,
                }],
            })
        } else {
            None
        }
    }
}

/// Registry of built-in plugins (extensible at runtime later).
pub fn builtin_plugins() -> Vec<Box<dyn ProtocolPlugin>> {
    vec![Box::new(HttpCleartextPlugin)]
}
