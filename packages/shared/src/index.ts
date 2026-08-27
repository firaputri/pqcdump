export type CryptoClass =
  | "UNENCRYPTED"
  | "CLASSICAL"
  | "HYBRID"
  | "PQC"
  | "UNKNOWN";

export type Confidence = "low" | "medium" | "high";

export interface Endpoint {
  ip: string;
  port: number;
  hostname?: string | null;
}

export interface Algorithm {
  id: string;
  name: string;
  family: string;
  is_pqc: boolean;
  is_classical: boolean;
  is_hybrid: boolean;
}

export interface EvidenceField {
  name: string;
  value: string;
}

export interface Evidence {
  id: string;
  kind: string;
  summary: string;
  packet_number?: number | null;
  frame_time?: string | null;
  fields: EvidenceField[];
  confidence: Confidence;
}

export interface CryptoProfile {
  class: CryptoClass;
  confidence: Confidence;
  key_exchange: Algorithm[];
  authentication: Algorithm[];
  bulk_encryption: Algorithm[];
  evidence: Evidence[];
  risk_score: number;
}

export interface Flow {
  id: string;
  session_id: string;
  flow: {
    src: Endpoint;
    dst: Endpoint;
    protocol: string;
  };
  service_name?: string | null;
  first_seen: string;
  last_seen: string;
  packet_count: number;
  byte_count: number;
  latency_ms?: number | null;
  crypto: CryptoProfile;
  tags: string[];
}

export interface Session {
  id: string;
  name: string;
  interface?: string | null;
  bpf_filter?: string | null;
  started_at: string;
  ended_at?: string | null;
  status: string;
  pcapng_path?: string | null;
  flow_count: number;
  packet_count: number;
  quantum_readiness?: number | null;
  gateway_id?: string | null;
  gateway_ip?: string | null;
  subnet?: string | null;
  host_ip?: string | null;
  capture_source?: string | null;
}

export interface Gateway {
  id: string;
  name: string;
  gateway_ip: string;
  subnet: string;
  capture_interface_id: string;
  capture_interface_label: string;
  host_ip?: string | null;
  description?: string | null;
  enabled: boolean;
  mode: string;
  reachable: boolean;
  status: string;
  reason?: string | null;
  visibility_note: string;
}

export interface GatewayClientSummary {
  client_ip: string;
  flow_count: number;
  pqc: number;
  hybrid: number;
  classical: number;
  unencrypted: number;
  unknown: number;
}

export interface ServiceSummary {
  name: string;
  protocol: string;
  port?: number | null;
  endpoints: number;
  flow_count: number;
  dominant_class: CryptoClass;
  avg_risk: number;
  algorithms: string[];
}

export interface QuantumReadiness {
  score: number;
  grade: string;
  classical_pct: number;
  hybrid_pct: number;
  pqc_pct: number;
  unencrypted_pct: number;
  unknown_pct: number;
  recommendations: string[];
}

export interface CbomEntry {
  component: string;
  algorithm: string;
  family: string;
  quantum_safe: boolean;
  hybrid: boolean;
  occurrences: number;
  risk: number;
}

export type QuantumRiskClass = "vulnerable" | "at_risk" | "safe" | "quantum_ready";

export interface EncryptAnalyzerItem {
  component: string;
  algorithm: string;
  family: string;
  occurrences: number;
  risk: number;
  quantum_safe: boolean;
  hybrid: boolean;
  quantum_class: QuantumRiskClass;
  quantum_class_label: string;
  rationale: string;
}

export interface EncryptAnalyzerReport {
  score: number;
  grade: string;
  total_occurrences: number;
  unique_algorithms: number;
  counts: {
    vulnerable: number;
    at_risk: number;
    safe: number;
    quantum_ready: number;
  };
  percents: {
    vulnerable: number;
    at_risk: number;
    safe: number;
    quantum_ready: number;
  };
  items: EncryptAnalyzerItem[];
  recommendations: string[];
  source: string;
}

export const QUANTUM_RISK_COLORS: Record<QuantumRiskClass, string> = {
  vulnerable: "#ef4444",
  at_risk: "#f59e0b",
  safe: "#38bdf8",
  quantum_ready: "#34d399",
};

export interface Alert {
  id: string;
  severity: "info" | "warning" | "critical";
  kind: string;
  title: string;
  detail: string;
  flow_id?: string | null;
  evidence_summary?: string | null;
}

export interface HandshakeEvent {
  seq: number;
  timestamp: string;
  direction: string;
  message: string;
  details: [string, string][];
  packet_number?: number | null;
}

export interface PacketLayerSummary {
  name: string;
  fields: [string, string][];
}

export interface PacketView {
  number: number;
  timestamp?: string | null;
  length?: number | null;
  protocol: string;
  src: string;
  dst: string;
  summary: string;
  layers: PacketLayerSummary[];
  content_kind?: "plaintext" | "encrypted" | "metadata" | string;
  content_text?: string | null;
  encryption_note?: string | null;
  tree?: ProtoTreeNode[];
  hex_dump?: HexDumpLine[];
}

export interface ProtoTreeNode {
  label: string;
  children: ProtoTreeNode[];
}

export interface HexDumpLine {
  offset: string;
  hex: string;
  ascii: string;
}

export interface BaselinePolicy {
  name: string;
  min_tls_version: string;
  allow_unencrypted: boolean;
  require_hybrid_or_pqc_for: string[];
  banned_algorithms: string[];
  min_readiness_score: number;
}

export const CRYPTO_COLORS: Record<CryptoClass, string> = {
  UNENCRYPTED: "#ef4444",
  CLASSICAL: "#f59e0b",
  HYBRID: "#38bdf8",
  PQC: "#34d399",
  UNKNOWN: "#94a3b8",
};

export type StrengthTier = "critical" | "weak" | "moderate" | "strong" | "quantum_safe";

export interface AlgorithmStrengthFinding {
  algorithm: string;
  role: string;
  tier: StrengthTier;
  score: number;
  quantum_vulnerable: boolean;
  effective_bits?: number | null;
  notes: string[];
}

export interface StrengthContext {
  packet_count: number;
  evidence_count: number;
  handshake_events: number;
  confidence: Confidence;
  crypto_class: CryptoClass;
  service?: string | null;
  protocol: string;
}

export interface EncryptionStrengthReport {
  engine_version: string;
  engine_mode: string;
  flow_id: string;
  overall_score: number;
  overall_grade: string;
  weakest_link?: string | null;
  findings: AlgorithmStrengthFinding[];
  context: StrengthContext;
  recommendations: string[];
  stages: InspectionStage[];
  factors?: ScoreFactor[];
  content_outcome: "plaintext" | "ciphertext" | "unavailable" | string;
  content_preview?: string | null;
  ai_ready: boolean;
  tested_at: string;
}

export interface InspectionStage {
  step: number;
  name: string;
  status: "ok" | "blocked" | "partial" | string;
  detail: string;
}

export interface ScoreFactor {
  name: string;
  weight: number;
  score: number;
  note: string;
}

export interface SessionStrengthSummary {
  engine_version: string;
  engine_mode: string;
  session_id?: string | null;
  flow_count: number;
  overall_score: number;
  overall_grade: string;
  weakest_flow_id?: string | null;
  weakest_flow_score: number;
  tier_counts: {
    critical: number;
    weak: number;
    moderate: number;
    strong: number;
    quantum_safe: number;
  };
  top_findings: AlgorithmStrengthFinding[];
  recommendations: string[];
  ai_ready: boolean;
  tested_at: string;
}

export interface SyntheticKeyMaterial {
  role: string;
  algorithm: string;
  key_bytes: number;
  nonce_bytes?: number | null;
  tag_bytes?: number | null;
  fingerprint: string;
  construction: string;
  session_secret: boolean;
}

export interface KeyTrialStep {
  name: string;
  status: string;
  detail: string;
}

export interface KeyTrialReport {
  flow_id: string;
  crypto_class: CryptoClass;
  keys: SyntheticKeyMaterial[];
  steps: KeyTrialStep[];
  capture_outcome: string;
  recovered_content?: string | null;
  session_key_match: boolean;
  logs: string[];
  tested_at: string;
}

export interface ActivityLog {
  ts: string;
  level: string;
  source: string;
  message: string;
}

/** Additive Crypto Intelligence (annotate-only; never overwrites Flow.crypto.class). */
export type IntelConfidence = "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
export type EncryptionState = "PLAINTEXT" | "HANDSHAKE" | "ENCRYPTED" | "UNKNOWN";
export type HandshakeStatus = "COMPLETE" | "PARTIAL" | "NONE";
export type KnowledgeStatus = "VERIFIED" | "VALIDATED" | "CANDIDATE" | "UNVERIFIED";

export interface IntelEvidenceItem {
  id: string;
  summary: string;
  packet_number?: number | null;
  field?: string | null;
  length?: number | null;
  protocol?: string | null;
  algorithm?: string | null;
  category?: string | null;
  confidence: IntelConfidence;
  provenance: string;
}

export interface HandshakeTimelineItem {
  seq: number;
  message: string;
  packet_number?: number | null;
  timestamp?: string | null;
  state: string;
}

export interface FingerprintHit {
  id: string;
  name: string;
  status: KnowledgeStatus;
  confidence: IntelConfidence;
  notes?: string | null;
}

export interface IntelAlgorithmRef {
  id: string;
  name: string;
  category: string;
  family: string;
  role: string;
}

export interface CryptoIntelligenceResult {
  flow_id: string;
  session_id: string;
  engine_version: string;
  knowledge_base_version: string;
  enabled: boolean;
  primary_class: string;
  encryption_state: EncryptionState;
  confidence: IntelConfidence;
  confidence_reasons: string[];
  protocol?: string | null;
  handshake_status: HandshakeStatus;
  handshake_timeline: HandshakeTimelineItem[];
  key_exchange: IntelAlgorithmRef[];
  pqc_algorithms: IntelAlgorithmRef[];
  classical_algorithms: IntelAlgorithmRef[];
  bulk_encryption: IntelAlgorithmRef[];
  authentication: IntelAlgorithmRef[];
  fingerprints: FingerprintHit[];
  evidence: IntelEvidenceItem[];
  decryption_status: string;
  decryption_reason: string;
  candidate_fingerprint_id?: string | null;
  analyzed_at: string;
}

export const STRENGTH_TIER_COLORS: Record<StrengthTier, string> = {
  critical: "#ef4444",
  weak: "#f97316",
  moderate: "#f59e0b",
  strong: "#38bdf8",
  quantum_safe: "#34d399",
};
