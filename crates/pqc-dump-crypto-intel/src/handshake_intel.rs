use pqc_dump_core::HandshakeEvent;

use crate::models::{HandshakeStatus, HandshakeTimelineItem};

/// Map handshake events into a timeline + completion status.
pub fn analyze_handshake(events: &[HandshakeEvent]) -> (HandshakeStatus, Vec<HandshakeTimelineItem>) {
    if events.is_empty() {
        return (HandshakeStatus::None, Vec::new());
    }

    let mut timeline = Vec::new();
    let mut saw_hello = false;
    let mut saw_finished = false;
    let mut saw_hs1 = false;
    let mut saw_hs2 = false;
    let mut saw_server_hello = false;

    for ev in events {
        let msg = ev.message.clone();
        let upper = msg.to_ascii_uppercase();
        let state = classify_message(&upper);
        if upper.contains("CLIENTHELLO") || upper.contains("HELLO") && !upper.contains("SERVER") {
            saw_hello = true;
        }
        if upper.contains("SERVERHELLO") {
            saw_server_hello = true;
            saw_hello = true;
        }
        if upper.contains("FINISHED") || upper.contains("NEWKEYS") {
            saw_finished = true;
        }
        if upper == "HS1" || upper.contains("HS1") {
            saw_hs1 = true;
        }
        if upper == "HS2" || upper.contains("HS2") {
            saw_hs2 = true;
        }
        timeline.push(HandshakeTimelineItem {
            seq: ev.seq,
            message: msg,
            packet_number: ev.packet_number,
            timestamp: Some(ev.timestamp),
            state,
        });
    }

    let status = if (saw_hello && saw_server_hello && saw_finished)
        || (saw_hs1 && saw_hs2)
        || (saw_hello && saw_finished)
    {
        HandshakeStatus::Complete
    } else {
        HandshakeStatus::Partial
    };

    (status, timeline)
}

fn classify_message(upper: &str) -> String {
    if upper.contains("CLIENTHELLO") || upper == "HELLO" {
        "HELLO".into()
    } else if upper.contains("SERVERHELLO") || upper == "PONG" {
        "PONG".into()
    } else if upper.contains("HS1") {
        "HS1".into()
    } else if upper.contains("HS2") {
        "HS2".into()
    } else if upper.contains("FINISHED") || upper.contains("NEWKEYS") {
        "ESTABLISHED".into()
    } else if upper.contains("APPLICATION") || upper.contains("DATA") {
        "ENCRYPTED_DATA".into()
    } else {
        "HANDSHAKE".into()
    }
}

pub fn messages_for_fingerprint(events: &[HandshakeEvent]) -> Vec<String> {
    events.iter().map(|e| e.message.clone()).collect()
}
