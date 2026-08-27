use pqc_dump_core::{Flow, HandshakeEvent};

use crate::knowledge::{normalize, parse_status, KnowledgeBase};
use crate::models::{FingerprintHit, IntelConfidence, KnowledgeStatus};

pub struct FingerprintContext<'a> {
    pub aliases: Vec<String>,
    pub handshake_messages: Vec<String>,
    pub protocol_id: Option<&'a str>,
    pub sizes: Vec<u32>,
}

pub fn collect_aliases(flow: &Flow) -> Vec<String> {
    let mut out = Vec::new();
    for a in flow
        .crypto
        .key_exchange
        .iter()
        .chain(flow.crypto.authentication.iter())
        .chain(flow.crypto.bulk_encryption.iter())
    {
        out.push(a.name.clone());
        out.push(a.id.clone());
    }
    for e in &flow.crypto.evidence {
        out.push(e.summary.clone());
        for f in &e.fields {
            out.push(f.value.clone());
        }
    }
    out
}

pub fn collect_sizes_from_handshake(events: &[HandshakeEvent]) -> Vec<u32> {
    let mut sizes = Vec::new();
    for ev in events {
        for (k, v) in &ev.details {
            let key = k.to_ascii_lowercase();
            if key.contains("len") || key.contains("size") || key.contains("bytes") {
                if let Ok(n) = v.parse::<u32>() {
                    sizes.push(n);
                }
            }
            // bare numbers in details
            if let Ok(n) = v.parse::<u32>() {
                if matches!(n, 32 | 64 | 768 | 1088 | 1568 | 16 | 12) {
                    sizes.push(n);
                }
            }
        }
    }
    sizes.sort_unstable();
    sizes.dedup();
    sizes
}

pub fn match_fingerprints(
    kb: &KnowledgeBase,
    ctx: &FingerprintContext<'_>,
) -> Vec<FingerprintHit> {
    let alias_norm: Vec<String> = ctx.aliases.iter().map(|a| normalize(a)).collect();
    let hs_norm: Vec<String> = ctx
        .handshake_messages
        .iter()
        .map(|m| normalize(m))
        .collect();

    let mut hits = Vec::new();
    for fp in &kb.fingerprints {
        if let Some(proto) = ctx.protocol_id {
            if !fp.protocol_ids.is_empty() && !fp.protocol_ids.iter().any(|p| p == proto) {
                // Allow match without protocol lock if aliases strongly match.
                let strong_alias = !fp.required_aliases.is_empty()
                    && fp
                        .required_aliases
                        .iter()
                        .all(|req| alias_norm.iter().any(|a| a.contains(&normalize(req))));
                if !strong_alias {
                    continue;
                }
            }
        }

        if !fp.exclude_aliases_any.is_empty()
            && fp.exclude_aliases_any.iter().any(|ex| {
                let n = normalize(ex);
                alias_norm.iter().any(|a| a.contains(&n))
            })
        {
            continue;
        }

        let req_ok = fp.required_aliases.is_empty()
            || fp
                .required_aliases
                .iter()
                .all(|req| alias_norm.iter().any(|a| a.contains(&normalize(req))));

        let any_ok = fp.required_aliases_any.is_empty()
            || fp
                .required_aliases_any
                .iter()
                .any(|req| alias_norm.iter().any(|a| a.contains(&normalize(req))));

        let seq_ok = fp.handshake_sequence.is_empty()
            || sequence_contains(&hs_norm, &fp.handshake_sequence);

        let size_ok = fp.supporting_sizes.is_empty()
            || fp
                .supporting_sizes
                .iter()
                .all(|s| ctx.sizes.contains(s));

        // Size-only fingerprints must also have handshake sequence.
        let size_gate = if !fp.supporting_sizes.is_empty() && fp.required_aliases.is_empty()
            && fp.required_aliases_any.is_empty()
        {
            seq_ok && size_ok
        } else {
            size_ok
        };

        if req_ok && any_ok && seq_ok && size_gate {
            hits.push(FingerprintHit {
                id: fp.id.clone(),
                name: fp.name.clone(),
                status: parse_status(fp.status.as_deref()),
                confidence: parse_conf(fp.confidence.as_deref()),
                notes: fp.notes.clone(),
            });
        }
    }

    // Prefer verified high-confidence first.
    hits.sort_by(|a, b| {
        rank_status(a.status)
            .cmp(&rank_status(b.status))
            .then(rank_conf(b.confidence).cmp(&rank_conf(a.confidence)))
    });
    hits
}

fn sequence_contains(observed: &[String], required: &[String]) -> bool {
    let req: Vec<String> = required.iter().map(|s| normalize(s)).collect();
    let mut idx = 0;
    for msg in observed {
        if idx < req.len() && msg.contains(&req[idx]) {
            idx += 1;
        }
    }
    idx == req.len()
}

fn parse_conf(s: Option<&str>) -> IntelConfidence {
    match s.map(|x| x.to_ascii_lowercase()).as_deref() {
        Some("high") => IntelConfidence::High,
        Some("medium") => IntelConfidence::Medium,
        Some("low") => IntelConfidence::Low,
        _ => IntelConfidence::Unknown,
    }
}

fn rank_status(s: KnowledgeStatus) -> u8 {
    match s {
        KnowledgeStatus::Verified => 0,
        KnowledgeStatus::Validated => 1,
        KnowledgeStatus::Candidate => 2,
        KnowledgeStatus::Unverified => 3,
    }
}

fn rank_conf(c: IntelConfidence) -> u8 {
    match c {
        IntelConfidence::High => 3,
        IntelConfidence::Medium => 2,
        IntelConfidence::Low => 1,
        IntelConfidence::Unknown => 0,
    }
}
