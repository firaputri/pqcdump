//! Additive Crypto Intelligence Layer for PQC Dump.
//!
//! Does **not** replace `classify_engine`. Annotates flows with structured
//! knowledge/fingerprint/handshake intelligence. Failures must never break
//! the existing capture → classify → UI pipeline.

pub mod analyzer;
pub mod confidence;
pub mod enrichment;
pub mod fingerprint;
pub mod handshake_intel;
pub mod knowledge;
pub mod models;

pub use analyzer::{analyze_flow, analyze_flow_full, knowledge_versions, KnowledgeBaseVersion};
pub use models::*;

/// Knowledge base semantic version shipped with this crate.
pub const KB_VERSION: &str = "1.0.0";
pub const ENGINE_VERSION: &str = "1.0.0";
