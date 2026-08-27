# PQC Dump

Defensive network analyzer focused on service identification and Post-Quantum Cryptography (PQC) readiness. Browser dashboard only — packet capture runs in a local Rust service bound to `127.0.0.1`.

## Architecture

```
apps/web                 React + Vite + TypeScript dashboard (Tauri-ready)
packages/shared          Shared TypeScript types / API contracts
crates/pqc-dump-core     Domain types, crypto classification, scoring
crates/pqc-dump-parser   TShark JSON/EK parsers (MVP)
crates/pqc-dump-db       SQLite session metadata
crates/pqc-dump-capture  Capture engine (Npcap / libpcap / TShark)
crates/pqc-dump-server   Axum REST + WebSocket API (localhost only)
```

Capture core stays a separate background service so the same frontend can later be wrapped with Tauri without embedding privileged capture inside the UI process.

## Security model

- Bind address: **127.0.0.1 only**
- Bearer token auth on all API / WebSocket routes
- Origin validation for browser clients
- Least-privilege capture (drop privileges where OS allows)
- Ring-buffer limits for live capture
- Audit log for capture start/stop, export, and policy changes
- Encrypted payloads are **never** decrypted or displayed without a user-supplied session key from an endpoint they own
- Every classification includes **evidence** + **confidence**

## Crypto classification

| Class        | Meaning                                      |
|--------------|----------------------------------------------|
| UNENCRYPTED  | Cleartext protocols / no crypto              |
| CLASSICAL    | Classical KEMs/signatures only (e.g. X25519) |
| HYBRID       | Classical + PQC (e.g. X25519MLKEM768)        |
| PQC          | Pure post-quantum                            |
| UNKNOWN      | Insufficient evidence                        |

Detected algorithms (MVP): X25519, ML-KEM, ML-DSA, SLH-DSA, AES-256-GCM, hybrid suites such as X25519MLKEM768.

## Pages

- **Live Capture** — interfaces, BPF filter, live flows
- **Services** — discovered services & protocols
- **Crypto Map** — topology colored by crypto class
- **Sessions** — flow list with risk / readiness
- **Session Inspector** — evidence, algorithms, packets
- **Handshake Timeline** — TLS/QUIC handshake steps
- **Migration** — Quantum Readiness Score, CBOM, baseline policy
- **Alerts** — downgrade / policy violations
- **Reports** — PDF / CSV / JSON / HTML export

## Prerequisites (Windows-first web MVP)

- Node.js ≥ 20
- Rust toolchain (stable) + Cargo
- Visual Studio Build Tools with C++ (`link.exe`)
- [Wireshark](https://www.wireshark.org/) / TShark
- [Npcap](https://npcap.com/) for live capture (also pulled in via Nmap)

macOS/Linux packaging is deferred; the same web UI will later wrap with Tauri on Windows.

## Quick start

### 1. Install dependencies

```bash
npm install
cargo build -p pqc-dump-server
```

### 2. Start local capture API (terminal 1)

```bash
# Token is required; never commit a production token
set PQC_DUMP_TOKEN=dev-token-change-me
cargo run -p pqc-dump-server
```

Default listen: `http://127.0.0.1:8787`

### 3. Start dashboard (terminal 2)

```bash
set VITE_API_BASE=http://127.0.0.1:8787
set VITE_API_TOKEN=dev-token-change-me
npm run dev
```

Open `http://127.0.0.1:5173`.

### Demo mode

If capture privileges / TShark are unavailable, the server seeds synthetic flows so the UI remains usable for demos and UI development (`PQC_DUMP_DEMO=1`, default on when no capture backend is ready).

## Data layout

```
~/.pqc-dump/
  config.toml
  audit.log
  sessions.db          # SQLite metadata
  captures/<id>.pcapng # Raw packets
  reports/
```

## Plugin protocol (custom dissectors)

See `crates/pqc-dump-core/src/plugin.rs`. Plugins register name, port/heuristic matchers, and a classifier that returns crypto evidence without needing payload decryption.

## License

MIT
