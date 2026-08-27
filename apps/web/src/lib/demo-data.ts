import type {
  Alert,
  Flow,
  HandshakeEvent,
  QuantumReadiness,
  ServiceSummary,
  Session,
} from "@pqc-dump/shared";

const sessionId = "11111111-1111-1111-1111-111111111111";

export const demoSessions: Session[] = [
  {
    id: sessionId,
    name: "Demo Session",
    interface: "demo",
    bpf_filter: null,
    started_at: new Date(Date.now() - 3600_000).toISOString(),
    ended_at: new Date().toISOString(),
    status: "ready",
    pcapng_path: null,
    flow_count: 5,
    packet_count: 318,
    quantum_readiness: 52.4,
  },
];

function alg(id: string, name: string, opts: { pqc?: boolean; classical?: boolean; hybrid?: boolean; family?: string }) {
  return {
    id,
    name,
    family: opts.family ?? "KeyExchange",
    is_pqc: !!opts.pqc,
    is_classical: !!opts.classical,
    is_hybrid: !!opts.hybrid,
  };
}

export const demoFlows: Flow[] = [
  {
    id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    session_id: sessionId,
    flow: {
      src: { ip: "10.0.0.12", port: 53122, hostname: null },
      dst: { ip: "203.0.113.10", port: 443, hostname: "api.example.com" },
      protocol: "TLS",
    },
    service_name: "https",
    first_seen: new Date(Date.now() - 120_000).toISOString(),
    last_seen: new Date(Date.now() - 10_000).toISOString(),
    packet_count: 86,
    byte_count: 52400,
    latency_ms: 18.4,
    crypto: {
      class: "HYBRID",
      confidence: "high",
      key_exchange: [alg("x25519mlkem768", "X25519MLKEM768", { pqc: true, classical: true, hybrid: true })],
      authentication: [],
      bulk_encryption: [alg("aes256gcm", "AES-256-GCM", { classical: true, family: "BulkEncryption" })],
      evidence: [
        {
          id: "e1",
          kind: "key_share",
          summary: "Key share group: X25519MLKEM768",
          packet_number: 4,
          fields: [{ name: "named_group", value: "X25519MLKEM768" }],
          confidence: "high",
        },
      ],
      risk_score: 0.18,
    },
    tags: ["demo", "hybrid"],
  },
  {
    id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    session_id: sessionId,
    flow: {
      src: { ip: "10.0.0.44", port: 49821, hostname: null },
      dst: { ip: "198.51.100.8", port: 443, hostname: null },
      protocol: "TLS",
    },
    service_name: "https",
    first_seen: new Date(Date.now() - 90_000).toISOString(),
    last_seen: new Date(Date.now() - 5_000).toISOString(),
    packet_count: 64,
    byte_count: 41200,
    latency_ms: 22.1,
    crypto: {
      class: "CLASSICAL",
      confidence: "high",
      key_exchange: [alg("x25519", "X25519", { classical: true })],
      authentication: [],
      bulk_encryption: [alg("aes256gcm", "AES-256-GCM", { classical: true, family: "BulkEncryption" })],
      evidence: [
        {
          id: "e2",
          kind: "key_share",
          summary: "Key share group: X25519",
          packet_number: 12,
          fields: [{ name: "named_group", value: "X25519" }],
          confidence: "high",
        },
      ],
      risk_score: 0.55,
    },
    tags: ["demo", "classical"],
  },
  {
    id: "cccccccc-cccc-cccc-cccc-cccccccccccc",
    session_id: sessionId,
    flow: {
      src: { ip: "10.0.0.7", port: 40112, hostname: null },
      dst: { ip: "203.0.113.55", port: 443, hostname: null },
      protocol: "TLS",
    },
    service_name: "https",
    first_seen: new Date(Date.now() - 60_000).toISOString(),
    last_seen: new Date(Date.now() - 2_000).toISOString(),
    packet_count: 40,
    byte_count: 28800,
    latency_ms: 31,
    crypto: {
      class: "PQC",
      confidence: "high",
      key_exchange: [alg("mlkem768", "ML-KEM-768", { pqc: true })],
      authentication: [alg("mldsa65", "ML-DSA-65", { pqc: true, family: "Authentication" })],
      bulk_encryption: [alg("aes256gcm", "AES-256-GCM", { classical: true, family: "BulkEncryption" })],
      evidence: [
        {
          id: "e3",
          kind: "key_share",
          summary: "Key share group: ML-KEM-768",
          packet_number: 20,
          fields: [{ name: "named_group", value: "ML-KEM-768" }],
          confidence: "high",
        },
      ],
      risk_score: 0.05,
    },
    tags: ["demo", "pqc"],
  },
  {
    id: "dddddddd-dddd-dddd-dddd-dddddddddddd",
    session_id: sessionId,
    flow: {
      src: { ip: "10.0.0.99", port: 50331, hostname: null },
      dst: { ip: "10.0.0.5", port: 80, hostname: null },
      protocol: "HTTP",
    },
    service_name: "http",
    first_seen: new Date(Date.now() - 40_000).toISOString(),
    last_seen: new Date(Date.now() - 39_000).toISOString(),
    packet_count: 8,
    byte_count: 1240,
    latency_ms: 2.2,
    crypto: {
      class: "UNENCRYPTED",
      confidence: "high",
      key_exchange: [],
      authentication: [],
      bulk_encryption: [],
      evidence: [
        {
          id: "e4",
          kind: "cleartext_banner",
          summary: "GET /health HTTP/1.1",
          packet_number: 2,
          fields: [],
          confidence: "high",
        },
      ],
      risk_score: 1,
    },
    tags: ["demo", "unencrypted"],
  },
  {
    id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
    session_id: sessionId,
    flow: {
      src: { ip: "10.0.0.12", port: 52201, hostname: null },
      dst: { ip: "10.0.0.2", port: 22, hostname: null },
      protocol: "SSH",
    },
    service_name: "ssh",
    first_seen: new Date(Date.now() - 200_000).toISOString(),
    last_seen: new Date(Date.now() - 1_000).toISOString(),
    packet_count: 120,
    byte_count: 90000,
    latency_ms: 8,
    crypto: {
      class: "UNKNOWN",
      confidence: "low",
      key_exchange: [],
      authentication: [],
      bulk_encryption: [],
      evidence: [],
      risk_score: 0.5,
    },
    tags: ["demo", "unknown"],
  },
];

export const demoServices: ServiceSummary[] = [
  {
    name: "http",
    protocol: "HTTP",
    port: 80,
    endpoints: 1,
    flow_count: 1,
    dominant_class: "UNENCRYPTED",
    avg_risk: 1,
    algorithms: [],
  },
  {
    name: "https",
    protocol: "TLS",
    port: 443,
    endpoints: 3,
    flow_count: 3,
    dominant_class: "HYBRID",
    avg_risk: 0.26,
    algorithms: ["X25519MLKEM768", "X25519", "ML-KEM-768", "AES-256-GCM"],
  },
  {
    name: "ssh",
    protocol: "SSH",
    port: 22,
    endpoints: 1,
    flow_count: 1,
    dominant_class: "UNKNOWN",
    avg_risk: 0.5,
    algorithms: [],
  },
];

export const demoReadiness: QuantumReadiness = {
  score: 52.4,
  grade: "D",
  classical_pct: 20,
  hybrid_pct: 20,
  pqc_pct: 20,
  unencrypted_pct: 20,
  unknown_pct: 20,
  recommendations: [
    "Encrypt remaining cleartext services (TLS 1.3+)",
    "Plan hybrid KEM migration (e.g. X25519MLKEM768) for classical key exchanges",
    "Increase share of hybrid/PQC handshakes toward policy baseline",
  ],
};

export const demoAlerts: Alert[] = [
  {
    id: "unenc-dddd",
    severity: "critical",
    kind: "unencrypted",
    title: "Unencrypted service traffic",
    detail: "Service 'http' observed without encryption",
    flow_id: "dddddddd-dddd-dddd-dddd-dddddddddddd",
    evidence_summary: "Cleartext protocol indicators",
  },
  {
    id: "mig-bbbb",
    severity: "warning",
    kind: "downgrade",
    title: "Classical-only crypto on PQC-required service",
    detail: "Expected HYBRID/PQC for 'https', observed CLASSICAL",
    flow_id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    evidence_summary: "X25519, AES-256-GCM",
  },
];

export const demoHandshakes: Record<string, HandshakeEvent[]> = {
  "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa": [
    {
      seq: 1,
      timestamp: new Date(Date.now() - 1200).toISOString(),
      direction: "client_to_server",
      message: "Client Hello",
      details: [
        ["supported_groups", "x25519, X25519MLKEM768"],
        ["sni", "api.example.com"],
      ],
      packet_number: 3,
    },
    {
      seq: 2,
      timestamp: new Date(Date.now() - 1182).toISOString(),
      direction: "server_to_client",
      message: "Server Hello",
      details: [
        ["group", "X25519MLKEM768"],
        ["cipher", "TLS_AES_256_GCM_SHA384"],
      ],
      packet_number: 4,
    },
    {
      seq: 3,
      timestamp: new Date(Date.now() - 1175).toISOString(),
      direction: "server_to_client",
      message: "Encrypted Extensions",
      details: [],
      packet_number: 5,
    },
    {
      seq: 4,
      timestamp: new Date(Date.now() - 1170).toISOString(),
      direction: "server_to_client",
      message: "Certificate",
      details: [["note", "leaf cert metadata only; no private key"]],
      packet_number: 6,
    },
    {
      seq: 5,
      timestamp: new Date(Date.now() - 1160).toISOString(),
      direction: "client_to_server",
      message: "Finished",
      details: [],
      packet_number: 8,
    },
  ],
};
