use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;

use crate::state::AppState;

pub struct AuthUser;

/// Loopback, Tauri, and RFC1918 LAN origins (so the dashboard works off localhost).
pub fn origin_allowed(origin: &str) -> bool {
    if origin.is_empty() {
        return true;
    }
    if origin.starts_with("tauri://") || origin.starts_with("https://tauri.localhost") {
        return true;
    }
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or(origin);
    let host = rest
        .split('/')
        .next()
        .unwrap_or(rest)
        .split(':')
        .next()
        .unwrap_or(rest);
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]" || host == "::1" {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback() || ip.is_private() || ip.is_link_local();
    }
    false
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(origin) = parts.headers.get(axum::http::header::ORIGIN) {
            let o = origin.to_str().unwrap_or("");
            if !origin_allowed(o) {
                return Err((StatusCode::FORBIDDEN, "origin not allowed"));
            }
        }

        let auth = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let bearer = auth.strip_prefix("Bearer ").unwrap_or(auth);

        let query_token = parts.uri.query().and_then(|q| {
            q.split('&').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                (k == "token").then_some(v)
            })
        });

        let presented = if bearer.is_empty() {
            query_token.unwrap_or("")
        } else {
            bearer
        };

        if !state.verify_token(presented) {
            return Err((StatusCode::UNAUTHORIZED, "invalid token"));
        }

        Ok(AuthUser)
    }
}
