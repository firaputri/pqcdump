//! Synthetic flows for UI development when TShark/Npcap is unavailable.

use chrono::{Duration, Utc};
use pqc_dump_core::{
    Algorithm, CryptoProfile, Endpoint, Evidence, Flow, FlowId, HandshakeEvent, Direction,
};
use uuid::Uuid;

pub fn seed_demo_flows(session_id: Uuid) -> (Vec<Flow>, Vec<(Uuid, Vec<HandshakeEvent>)>) {
    let now = Utc::now();

    let mk_endpoints = |sip: &str, sp: u16, dip: &str, dp: u16| {
        (
            Endpoint {
                ip: sip.into(),
                port: sp,
                hostname: None,
            },
            Endpoint {
                ip: dip.into(),
                port: dp,
                hostname: None,
            },
        )
    };

    let hybrid = {
        let (src, mut dst) = mk_endpoints("10.0.0.12", 53122, "203.0.113.10", 443);
        dst.hostname = Some("api.example.com".into());
        let kex = vec![Algorithm::known("x25519mlkem768").unwrap()];
        let bulk = vec![Algorithm::known("aes256gcm").unwrap()];
        let evidence = vec![
            Evidence::key_share("X25519MLKEM768", Some(4)),
            Evidence::cipher_suite("TLS_AES_256_GCM_SHA384", Some(5)),
        ];
        Flow {
            id: Uuid::new_v4(),
            session_id,
            flow: FlowId {
                src,
                dst,
                protocol: "TLS".into(),
            },
            service_name: Some("https".into()),
            first_seen: now - Duration::seconds(120),
            last_seen: now - Duration::seconds(10),
            packet_count: 86,
            byte_count: 52_400,
            latency_ms: Some(18.4),
            crypto: CryptoProfile::classify(kex, vec![], bulk, evidence, false),
            tags: vec!["demo".into(), "hybrid".into()],
        }
    };

    let classical = {
        let (src, dst) = mk_endpoints("10.0.0.44", 49821, "198.51.100.8", 443);
        let kex = vec![Algorithm::known("x25519").unwrap()];
        let bulk = vec![Algorithm::known("aes256gcm").unwrap()];
        let evidence = vec![
            Evidence::key_share("X25519", Some(12)),
            Evidence::cipher_suite("TLS_AES_256_GCM_SHA384", Some(13)),
        ];
        Flow {
            id: Uuid::new_v4(),
            session_id,
            flow: FlowId {
                src,
                dst,
                protocol: "TLS".into(),
            },
            service_name: Some("https".into()),
            first_seen: now - Duration::seconds(90),
            last_seen: now - Duration::seconds(5),
            packet_count: 64,
            byte_count: 41_200,
            latency_ms: Some(22.1),
            crypto: CryptoProfile::classify(kex, vec![], bulk, evidence, false),
            tags: vec!["demo".into(), "classical".into()],
        }
    };

    let pqc = {
        let (src, dst) = mk_endpoints("10.0.0.7", 40112, "203.0.113.55", 443);
        let kex = vec![Algorithm::known("mlkem768").unwrap()];
        let auth = vec![Algorithm::known("mldsa65").unwrap()];
        let bulk = vec![Algorithm::known("aes256gcm").unwrap()];
        let evidence = vec![
            Evidence::key_share("ML-KEM-768", Some(20)),
            Evidence::cipher_suite("TLS_AES_256_GCM_SHA384", Some(21)),
        ];
        Flow {
            id: Uuid::new_v4(),
            session_id,
            flow: FlowId {
                src,
                dst,
                protocol: "TLS".into(),
            },
            service_name: Some("https".into()),
            first_seen: now - Duration::seconds(60),
            last_seen: now - Duration::seconds(2),
            packet_count: 40,
            byte_count: 28_800,
            latency_ms: Some(31.0),
            crypto: CryptoProfile::classify(kex, auth, bulk, evidence, false),
            tags: vec!["demo".into(), "pqc".into()],
        }
    };

    let clear = {
        let (src, dst) = mk_endpoints("10.0.0.99", 50331, "10.0.0.5", 80);
        let evidence = vec![Evidence::cleartext("GET /health HTTP/1.1", Some(2))];
        Flow {
            id: Uuid::new_v4(),
            session_id,
            flow: FlowId {
                src,
                dst,
                protocol: "HTTP".into(),
            },
            service_name: Some("http".into()),
            first_seen: now - Duration::seconds(40),
            last_seen: now - Duration::seconds(39),
            packet_count: 8,
            byte_count: 1_240,
            latency_ms: Some(2.2),
            crypto: CryptoProfile::classify(vec![], vec![], vec![], evidence, true),
            tags: vec!["demo".into(), "unencrypted".into()],
        }
    };

    let ssh = {
        let (src, dst) = mk_endpoints("10.0.0.12", 52201, "10.0.0.2", 22);
        Flow {
            id: Uuid::new_v4(),
            session_id,
            flow: FlowId {
                src,
                dst,
                protocol: "SSH".into(),
            },
            service_name: Some("ssh".into()),
            first_seen: now - Duration::seconds(200),
            last_seen: now - Duration::seconds(1),
            packet_count: 120,
            byte_count: 90_000,
            latency_ms: Some(8.0),
            crypto: CryptoProfile::classify_with_hints(
                vec![],
                vec![],
                vec![],
                vec![],
                false,
                pqc_dump_core::ClassifyHints {
                    protocol: "SSH".into(),
                    service: Some("ssh".into()),
                    src_port: 52201,
                    dst_port: 22,
                    encrypted_hint: true,
                    extra_names: vec![],
                },
            ),
            tags: vec!["demo".into(), "ssh".into()],
        }
    };

    let handshakes = vec![
        (
            hybrid.id,
            vec![
                HandshakeEvent {
                    seq: 1,
                    timestamp: now - Duration::milliseconds(1200),
                    direction: Direction::ClientToServer,
                    message: "Client Hello".into(),
                    details: vec![
                        ("supported_groups".into(), "x25519, X25519MLKEM768".into()),
                        ("sni".into(), "api.example.com".into()),
                    ],
                    packet_number: Some(3),
                },
                HandshakeEvent {
                    seq: 2,
                    timestamp: now - Duration::milliseconds(1182),
                    direction: Direction::ServerToClient,
                    message: "Server Hello".into(),
                    details: vec![
                        ("group".into(), "X25519MLKEM768".into()),
                        ("cipher".into(), "TLS_AES_256_GCM_SHA384".into()),
                    ],
                    packet_number: Some(4),
                },
                HandshakeEvent {
                    seq: 3,
                    timestamp: now - Duration::milliseconds(1175),
                    direction: Direction::ServerToClient,
                    message: "Encrypted Extensions".into(),
                    details: vec![],
                    packet_number: Some(5),
                },
                HandshakeEvent {
                    seq: 4,
                    timestamp: now - Duration::milliseconds(1170),
                    direction: Direction::ServerToClient,
                    message: "Certificate".into(),
                    details: vec![("note".into(), "leaf cert metadata only; no private key".into())],
                    packet_number: Some(6),
                },
                HandshakeEvent {
                    seq: 5,
                    timestamp: now - Duration::milliseconds(1160),
                    direction: Direction::ClientToServer,
                    message: "Finished".into(),
                    details: vec![],
                    packet_number: Some(8),
                },
            ],
        ),
        (
            classical.id,
            vec![
                HandshakeEvent {
                    seq: 1,
                    timestamp: now - Duration::milliseconds(900),
                    direction: Direction::ClientToServer,
                    message: "Client Hello".into(),
                    details: vec![("supported_groups".into(), "x25519, secp256r1".into())],
                    packet_number: Some(11),
                },
                HandshakeEvent {
                    seq: 2,
                    timestamp: now - Duration::milliseconds(878),
                    direction: Direction::ServerToClient,
                    message: "Server Hello".into(),
                    details: vec![
                        ("group".into(), "X25519".into()),
                        ("cipher".into(), "TLS_AES_256_GCM_SHA384".into()),
                    ],
                    packet_number: Some(12),
                },
            ],
        ),
    ];

    (
        vec![hybrid, classical, pqc, clear, ssh],
        handshakes,
    )
}
