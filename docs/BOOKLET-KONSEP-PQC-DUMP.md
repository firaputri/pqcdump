# PQC Dump — Konsep Booklet Resmi (Berbasis Source Code)

**Versi aplikasi:** 0.1.0  
**Sumber kebenaran:** inspeksi source code repositori PQC Dump (bukan asumsi teori)  
**Tanggal penyusunan konsep:** 2026-08-26  
**Lingkup:** INSPECT → ANALYZE → DOCUMENT (tanpa mengubah kode)

> **Peringatan metodologis.** Setiap algoritma, library, endpoint, dan perilaku yang disebutkan di dokumen ini diverifikasi dari file sumber. Jika tidak dapat dipastikan, digunakan kalimat: *Belum dapat dikonfirmasi dari source code.*

---

# BAGIAN A — Technical Analysis of PQC Dump

## A.1 Struktur project

| Path | Peran |
|------|--------|
| `crates/pqc-dump-core` | Domain: klasifikasi kripto, algoritma, evidence, scoring, CBOM, encrypt analyzer, report, key-trial |
| `crates/pqc-dump-parser` | Parsing keluaran TShark (JSON/EK) → `TsharkFrame` → pembentukan Flow |
| `crates/pqc-dump-capture` | Live capture (TShark), gateway/interface discovery, offline PCAP/PCAPNG reader |
| `crates/pqc-dump-db` | Persistensi SQLite |
| `crates/pqc-dump-server` | API Axum + WebSocket |
| `apps/web` | Dashboard React + Vite + TypeScript |
| `packages/shared` | Tipe bersama TypeScript (`@pqc-dump/shared`) |
| `apps/desktop` | Placeholder README saja (Tauri belum diimplementasikan) |
| `docs/` | Dokumentasi modul & booklet |

## A.2 Bagaimana packet ditangkap? (jawaban dari source code)

| Pertanyaan | Temuan source code |
|------------|-------------------|
| Library apa? | **Tidak** memakai crate Rust `pcap`/`npcap`/`scapy`. Capture dilakukan dengan **menjalankan proses eksternal TShark**. Npcap (Windows) / libpcap (Unix) digunakan **oleh Wireshark/TShark**, bukan langsung oleh aplikasi. |
| Interface? | Mode utama: **Local Gateway Monitoring** → interface diambil dari `gateway.capture_interface_id`. Mode Advanced: user memilih interface dari `tshark -D`. |
| Packet diterima? | TShark stdout: format **`-T ek`** (NDJSON Elasticsearch) line-buffered (`-l`). |
| BPF/filter? | Opsional `-f <bpf>`. Jika mode gateway dan BPF kosong → auto `net <subnet>` (`state.rs`). |
| Promiscuous mode? | Aplikasi **tidak** mengirim flag `-p` (no-promiscuous) maupun flag promiscuous eksplisit. Perilaku = default TShark/Npcap. **Belum dapat dikonfirmasi dari source code** apakah host tertentu membuka NIC dalam promiscuous. |
| Packet disimpan? | `-w {data_dir}/captures/{session_id}.pcapng` bersamaan dengan streaming EK. |
| Error? | Gagal spawn TShark → session `Error`. Baris stderr mengandung `error`/`failed`/`permission` → `FlowEvent::Error`. Backend Unavailable → bail (tidak ada dummy capture di jalur live). |

**Argumen TShark live** (`tshark_runner.rs`):

```
tshark -i <iface> -T ek -l -n -w <pcapng> [-f <bpf>]
```

Catatan kode: **jangan** menambah `-P` (meratakan EK dan merusak parser).

## A.3 Pipeline aktual (dari implementasi)

```
Network Interface (Npcap/libpcap via TShark)
        ↓
TShark live (-i / -w)  ATAU  TShark offline (-r file)
        ↓
EK JSON lines (stdout)
        ↓
parse_ek_line → TsharkFrame  (pqc-dump-parser)
        ↓
flow_key / import_flow_key  (bucket bidirectional)
        ↓
frames_to_flow_with_id → Flow
        ↓
Evidence + Algorithm mapping (TLS group, cipher suite, cleartext, …)
        ↓
apply_primary_class / decide_class  (pqc-dump-core)
        ↓
Handshake peer inheritance (opsional)
        ↓
SQLite (sessions, flows JSON, handshakes) + file PCAPNG
        ↓
REST / WebSocket → React dashboard
```

## A.4 Live Capture vs PCAP Import

| Aspek | Live Capture | PCAP Analyzer (import) |
|-------|--------------|------------------------|
| Entry | `POST /api/capture/start` | `POST /api/pcap/import` |
| TShark | `-i` + `-w` + stream EK | `-r <file> -T ek -n` |
| Gateway / BPF | Ya | Tidak |
| Status session | Capturing → Ready | Analyzing → Ready |
| Menghentikan live? | — | **Tidak** menghentikan live capture |
| Validasi file | — | Extensi + magic bytes (`validate_pcap_bytes`) |

## A.5 Plaintext recovered — apa yang benar-benar terjadi

PQC Dump **tidak mendekripsi TLS/QUIC/SSH**.

| Mekanisme | Arti | Lokasi |
|-----------|------|--------|
| Encryption **Detection** | Mengenali cipher/KEX/grup dari metadata handshake | `classify_engine.rs`, `algorithm.rs`, parser |
| Protocol **Parsing** | Membaca field TShark (HTTP method, DNS query, …) | `pcap_reader.rs` |
| Plaintext **Recovery** (fitur UI) | Filter cleartext + ekstraksi field protokol tak terenkripsi | `session_plaintext` |
| Encryption **Decryption** | **Tidak diimplementasikan** | Kode eksplisit: *“not decrypted”*, *“Raw payloads are never decrypted”* |

`session_plaintext` memakai display filter TShark:

`http || dns || mdns || ssdp || dhcp || bootp || icmp || icmpv6 || llmnr || …`

## A.6 Session

- Dibuat saat **Start Capture** atau **PCAP Import** (UUID baru).
- Metadata di SQLite `sessions`; paket mentah di file PCAPNG.
- Flow disimpan sebagai JSON di tabel `flows`.
- Handshake events di tabel `handshakes`.
- Default data dir: `%USERPROFILE%\.pqc-dump` atau `$HOME/.pqc-dump` (`dirs_fallback`), override `PQC_DUMP_DATA`.

## A.7 Frontend yang ter-route vs yang ada file-nya saja

**Navigasi aktif** (`App.tsx` / `AppShell.tsx`): Live Capture, Services, Sessions, PCAP Analyzer, Encrypt Analyzer.

**Ada halaman/komponen tetapi tidak di-route saat ini:** Reports, CryptoMap, Migration, Alerts. Backend endpoint untuk Reports/Migration/Alerts **ada**.

---

# BAGIAN B — Architecture Overview

## B.1 Diagram komponen

```
Pengguna
   ↓
Frontend React (Vite :5173)
   ↓  Bearer token + /api proxy
API Axum (pqc-dump-server :8787)
   ↓
AppState
   ├── Capture engine (TsharkCapture / analyze_pcap_file)
   ├── Parser (TsharkFrame → Flow)
   ├── Classifier (decide_class)
   ├── Database SQLite (rusqlite)
   └── WebSocket /api/ws/live
```

## B.2 Peran tiap komponen

| Komponen | Fungsi | Input | Proses | Output |
|----------|--------|-------|--------|--------|
| Frontend | UI, filter, visualisasi | Event WS / JSON API | Render React | Interaksi pengguna |
| API Server | Orkestrasi | HTTP/WS | Auth, start/stop, query | JSON / stream event |
| Capture | Ambil trafik | Interface/BPF atau file | Spawn TShark | EK lines + PCAPNG |
| Parser | Strukturkan paket | EK JSON | Frame → flow key → Flow | Flow + evidence dasar |
| Classifier | Kelas kripto | Algorithm + evidence + hints | `decide_class` | PQC/Hybrid/Classical/Unencrypted/Unknown |
| Database | Persistensi | Session/Flow structs | Upsert SQL | sessions.db |
| Shared types | Kontrak FE↔BE | — | TypeScript mirrors | `@pqc-dump/shared` |

## B.3 Autentikasi & konfigurasi

- `PQC_DUMP_TOKEN` **wajib** (server).
- `VITE_API_TOKEN` dari `apps/web/.env` (frontend).
- CORS origin allowlist + Bearer (`auth.rs`).
- Bind: `PQC_DUMP_BIND` / `PQC_DUMP_PORT` (default port 8787).

---

# BAGIAN C — Algorithm & Classification Analysis

## C.1 Flow key generation (agregasi flow)

1. **Nama:** Bidirectional transport flow key  
2. **Tujuan:** Mengelompokkan paket A↔B menjadi satu Flow  
3. **Lokasi:** `tshark_runner.rs::flow_key`, `pcap_reader.rs::import_flow_key`  
4. **Input:** `TsharkFrame` (IP, port, protocol)  
5. **Proses:**
   - Bentuk endpoint `ip:port` untuk src dan dst  
   - Tentukan transport: UDP (UDP/DNS/QUIC/MDNS) / TCP (ada port) / IP  
   - Canonicalize: urutkan endpoint secara leksikografis agar arah tidak memecah bucket  
   - Key: `{transport}|{lo}|{hi}`  
   - ID stabil: `Uuid::new_v5(session_id, key)`  
6. **Output:** Satu bucket Flow per key  
7. **Mengapa:** Mencegah TCP→TLS memecah flow yang sama  
8. **Penggunaan:** Live emit & PCAP import  
9. **Contoh:** `172.16.1.10:52341 ↔ 1.2.3.4:443` TCP → satu flow  
10. **Keterbatasan:** `src/dst` tersimpan mengikuti **frame pertama** di bucket (bukan dinormalisasi ulang)  
11. **Hubungan PQC:** Flow adalah unit klasifikasi kripto

## C.2 Algorithm catalog & name matching

1. **Nama:** Known-algorithm lookup + heuristic name scan  
2. **Lokasi:** `pqc-dump-core/src/algorithm.rs`  
3. **Input:** Nama grup/cipher dari TShark / evidence  
4. **Proses:** `lookup` / `from_detected` / substring PQC-classical-hybrid  
5. **Output:** Struct `Algorithm` (`is_pqc`, `is_hybrid`, family KEX/AUTH/BULK/HASH)  
6. **Katalog terkonfirmasi (ringkas):**
   - Classical KEX: x25519, x448, secp256r1, …, ecdhe, dhe, rsakex  
   - PQC KEX: mlkem512/768/1024, ntru, bike, hqc, frodo, sntrup761  
   - Hybrid KEX: x25519mlkem768/1024, secp256r1mlkem768, …  
   - PQC auth: mldsa44/65/87, slhdsa, falcon512  
   - Bulk: AES-GCM/CBC/CCM, ChaCha20-Poly1305, 3DES, RC4, null  
   - Hash: sha256/384/512, sha1, md5  

## C.3 Classification engine (`decide_class`)

**Prioritas resmi kode:** HYBRID → PQC → CLASSICAL → (encrypted tanpa alg →) UNKNOWN → UNENCRYPTED → UNKNOWN

```
Input: algorithms + evidence + protocol/port hints
   ↓
scan_algorithms → flags {hybrid, pqc, classical_kex_or_auth, classical_bulk_or_hash}
   ↓
Jika hybrid ATAU (pqc AND classical_kex_or_auth) → HYBRID
   ↓
Else jika pqc → PQC
   ↓
Else jika classical → CLASSICAL
   ↓
Else jika looks_encrypted → UNKNOWN  (port 443 saja TIDAK cukup untuk Classical/PQC)
   ↓
Else jika cleartext / looks_plaintext / CleartextBanner → UNENCRYPTED
   ↓
Else → UNKNOWN
```

**Confidence (`apply_primary_class`):**

| Kondisi | Skor (approx) | Band |
|---------|---------------|------|
| Unknown | 0.28 | Low |
| Ada algoritma terparse | 0.86 | High |
| Unencrypted | 0.7 | Medium/High |
| Lainnya | 0.55 | Medium |

`risk_score = class.risk_weight() * (1.5 - conf * 0.5)`  
Bobot kelas: Unencrypted 1.0, Classical 0.65, Unknown 0.5, Hybrid 0.2, PQC 0.05.

## C.4 Handshake inheritance

- `handshake_peer_key` + `inherit_handshake_crypto` / `backfill_session_algorithms`  
- Menyalin algoritma hasil parse ke flow peer yang masih kosong (server port sama)  
- **Tidak** mengarang kelas dari port saja

## C.5 Key trial & strength (bukan dekripsi)

- `key_trial.rs`: menghasilkan material kunci **sintetik** (SHA-256 expand) untuk uji lab; TLS → `session_key_match: false`, ciphertext tetap ciphertext  
- `strength.rs`: menilai kekuatan algoritma / outcome plaintext vs ciphertext tanpa dekripsi sesi

## C.6 Encrypt Analyzer

- Menginventarisasi algoritma (CBOM) lalu memetakan ke Quantum Risk: Vulnerable / At Risk / Safe / Quantum-Ready (`encrypt_analyzer.rs`)  
- Export CycloneDX tersedia di API

---

# BAGIAN D — Booklet Concept (Per Halaman)

---

## HALAMAN 1 — Cover

**Judul:** PQC Dump  
**Subtitle:** Post-Quantum Cryptography Network Traffic Analysis  
**Isi:** Logo/nama produk, versi 0.1.0, “Defensive network analyzer”, instansi/tim (isi placeholder), tahun  
**Visual:** Cover gelap brand PQC Dump + mark shield  
**Screenshot:** Tidak perlu  

---

## HALAMAN 2 — Tentang PQC Dump

**Tujuan halaman:** Definisi dan misi produk  

**Isi utama:**  
PQC Dump adalah aplikasi analisis lalu lintas jaringan defensif yang membantu organisasi melihat apakah komunikasi memakai kriptografi klasik, hybrid, atau pasca-quantum (PQC), serta menandai trafik tak terenkripsi.

**Tiga level:**  
1. Sederhana: “Kamera CCTV untuk jenis enkripsi di jaringan.”  
2. Teknis: Capture/import → parse handshake → klasifikasi → session.  
3. Implementasi: Rust workspace + React; capture via TShark; klasifikasi di `classify_engine.rs`.

**Poin penting:** Detection & classification, **bukan** pemecah enkripsi.  
**Visual:** Screenshot sidebar + Live Capture.  

---

## HALAMAN 3 — Latar Belakang

**Isi:** Classical crypto (RSA/ECC/DH), ancaman komputer kuantum (Shor), migrasi NIST PQC, kebutuhan inventaris jaringan.  
**Visual:** Timeline classical → quantum threat → PQC/hybrid.  
**Catatan:** Halaman kontekstual; tidak mengklaim algoritma di luar katalog aplikasi.

---

## HALAMAN 4 — Tujuan dan Manfaat

**Tujuan:** Visibilitas kesiapan kuantum pada trafik nyata.  
**Manfaat:** Monitoring gateway lokal, analisis PCAP offline, audit algoritma, laporan inventaris, inspeksi flow.  
**Poin:** Cocok untuk engineer, analyst, dan pimpinan teknis.

---

## HALAMAN 5 — Gambaran Umum Sistem

**Isi:** Dua jalur utama — Live Capture (gateway) dan PCAP Analyzer (offline). Hasil disimpan sebagai Session berisi Flows, Packets, Plaintext recovered (cleartext), dan ringkasan klasifikasi.  
**Diagram:** User → Web → API → Capture/Parser/Classifier → SQLite/PCAPNG → UI.  
**Screenshot:** Sessions list.

---

## HALAMAN 6 — Arsitektur PQC Dump

**Isi:** Tabel komponen (Bagian B). Tekankan pemisahan: UI tidak menangkap paket; server orkestrasi; TShark capture; core classify.  
**Diagram arsitektur bertingkat.**  
**Istilah:** crate, API, WebSocket, SQLite.

---

## HALAMAN 7 — Network Traffic & Packet Capture

**Penjelasan sederhana:** Aplikasi meminta TShark merekam NIC.  
**Teknis:** Npcap/libpcap di bawah TShark.  
**Implementasi:** `TsharkCapture::start`, `list_interfaces`, `discover_gateways`.  
**Gateway Monitoring:** Pilih gateway → interface terpetakan → BPF `net <subnet>` bila kosong.  
**Visual:** Panel Select gateway / Capture source / Host IP / Status.  
**Poin:** Promiscuous eksplisit belum dikonfirmasi di kode aplikasi.

---

## HALAMAN 8 — Packet Processing Pipeline

**Diagram pipeline aktual (Bagian A.3).**  
Jelaskan tiap panah dengan file terkait.  
**Visual:** Flowchart vertikal full-page.

---

## HALAMAN 9 — PCAP dan PCAPNG

**PCAP / PCAPNG:** Format rekaman paket (Wireshark).  
**Mengapa:** Standar industri; memungkinkan analisis offline.  
**Implementasi:** Upload multipart → validasi magic → `analyze_pcap_file` → session baru.  
**Bedakan:** Import ≠ live capture; tidak menghentikan live.  
**Screenshot:** PCAP Analyzer upload + summary counts.

---

## HALAMAN 10 — Flow Analysis

**Apa itu Flow (sederhana):** Percakapan antara dua ujung.  
**Teknis:** Bidirectional key transport|endpoint_lo|endpoint_hi.  
**Implementasi PQC Dump:** `flow_key` + `Uuid::new_v5`.  
**Field flow:** src/dst IP:port, protocol, service, packet_count, byte_count, crypto.class, confidence, evidence, algorithms.  
**Contoh tiga paket → satu flow.**  
**Arah:** Agregasi arah-agnostik; arah handshake `c2s`/`s2c` dari metadata frame.  
**Screenshot:** Tabel Flows di Live Capture / Session Detail.

---

## HALAMAN 11 — Protocol Analysis

**Isi:** TShark mendiseksi protokol (TLS, QUIC, DNS, HTTP, …). Parser membaca field EK: SNI, cipher suite, key share group, banner cleartext.  
**Lokasi:** `pqc-dump-parser`, `inspect_frame`.  
**Poin:** Label `encrypted` menyertakan teks *not decrypted*.

---

## HALAMAN 12 — Cryptographic Detection

**Bedakan empat konsep:** Detection / Decryption / Plaintext recovery / Protocol parsing.  
**Implementasi:** Mapping field handshake → `Algorithm` + `Evidence`.  
**Visual:** Kotak “PQC Dump melakukan Detection, bukan Decryption”.

---

## HALAMAN 13 — Classical Cryptography

**Isi booklet:** Definisi classical + daftar yang dikenali katalog (`algorithm.rs`): X25519, ECDHE, RSA, AES-GCM, ChaCha20-Poly1305, dll.  
**Kelas CLASSICAL** hanya jika algoritma classical teridentifikasi — bukan karena port 443.

---

## HALAMAN 14 — Post-Quantum Cryptography

**Isi:** ML-KEM, ML-DSA, SLH-DSA, Falcon, dll. sesuai katalog aplikasi.  
**Kelas PQC:** flag `pqc` tanpa campuran classical KEX/auth.

---

## HALAMAN 15 — Hybrid Cryptography

**Isi:** Hybrid = grup hybrid (mis. x25519mlkem768) **atau** PQC + classical KEX/auth dalam flow yang sama.  
**Prioritas tertinggi** dalam `decide_class`.  
**Contoh:** X25519 + ML-KEM → HYBRID.

---

## HALAMAN 16 — Classification Engine

**Diagram step-by-step decide_class.**  
**Lokasi:** `crates/pqc-dump-core/src/classify_engine.rs`.  
**Poin kebijakan:** Port tidak mengarang PQC/Classical; encrypted tanpa evidence → UNKNOWN.

---

## HALAMAN 17 — PQC / Hybrid / Classical / Unencrypted / Unknown

| Kelas | Kapan (implementasi) |
|-------|----------------------|
| HYBRID | Hybrid group ATAU (PQC + classical KEX/auth) |
| PQC | PQC tanpa classical KEX/auth |
| CLASSICAL | Algoritma classical teridentifikasi |
| UNKNOWN | Terlihat terenkripsi tanpa algoritma terparse |
| UNENCRYPTED | Protokol cleartext / CleartextBanner |

**Visual:** Decision tree berwarna (ikuti warna badge UI).  
**Screenshot:** View Filter toggles + badge di tabel Flows.

---

## HALAMAN 18 — Evidence dan Confidence

**Evidence:** KeyShare, CipherSuite, CleartextBanner, dll. (`evidence.rs`).  
**Confidence:** High/Medium/Low dari skor.  
**Risk score:** bobot kelas × faktor confidence.  
**Screenshot:** Flow Inspector — evidence list + confidence.

---

## HALAMAN 19 — Plaintext Recovered

**Sederhana:** Menampilkan isi protokol yang memang tidak dienkripsi.  
**Teknis:** Filter TShark cleartext + ekstraksi kolom HTTP/DNS/…  
**Implementasi:** `session_plaintext` di `pcap_reader.rs`; UI Session Detail.  
**Batas:** Bukan hasil dekripsi TLS.  
**Screenshot:** Tab/panel Plaintext recovered.

---

## HALAMAN 20 — Live Capture

**Isi praktis:** Select gateway → Start/Stop → Packets/Flows counters → Clients → Flows → Packets → Collecting log → Advanced (interface/BPF).  
**View Filter** di halaman yang sama.  
**Gateway & Client Monitoring** tertanam di sini.  
**Screenshot:** Full Live Capture first viewport + clients/flows.

---

## HALAMAN 21 — Sessions

**Isi:** Daftar session (nama WIB), rename, klik → Session Detail: Flows clickable, Session packets (PCAPNG), Plaintext recovered.  
**Route:** `/sessions`, `/sessions/detail/:sessionId`.  
**Screenshot:** Sessions + Session Detail.

---

## HALAMAN 22 — PCAP Analyzer

**Isi praktis:** Pilih .pcap/.pcapng → import → ringkasan kelas → buka flow.  
**Screenshot:** Upload + summary PQC/Hybrid/Classical/….

---

## HALAMAN 23 — Encrypt Analyzer

**Isi:** Inventaris kripto session → skor quantum readiness / risk classes → chart → CycloneDX export.  
**Bukan** capture engine.  
**Screenshot:** Encrypt Analyzer charts + risk badges.

---

## HALAMAN 24 — Flow Inspector

**Route:** `/sessions/:flowId`.  
**Isi:** Detail flow, handshake timeline, strength panel, key trial panel (sintetik), packet pane, export laporan.  
**Screenshot:** Flow Inspector lengkap.

---

## HALAMAN 25 — View Filter

**Lokasi UI:** Live Capture.  
**Isi:** Filter kelas kripto, filter client, Dest filter, dll. sesuai `LiveCapture.tsx`.  
**Screenshot:** View filter aktif/nonaktif hover states.

---

## HALAMAN 26 — Reports

**Status produk:** Backend `POST /api/reports` + halaman `Reports.tsx` **ada**, tetapi **belum terpasang di router/nav** `App.tsx`.  
**Booklet harus jujur:** fitur laporan tersedia di API/kode; akses UI nav belum aktif pada build navigasi saat ini.  
**Visual:** Diagram API report formats JSON/CSV/HTML/PDF.

---

## HALAMAN 27 — Database dan Data Flow

**Engine:** SQLite (`sessions.db`), WAL, FK ON.  
**Tabel:** sessions, flows (JSON), handshakes, alerts, audit_log, policy.  
**Relasi:** flows.session_id → sessions.id CASCADE.  
**Packet mentah:** file PCAPNG, bukan BLOB di DB.  
**Diagram ER sederhana.**

---

## HALAMAN 28 — Security Considerations

- Bearer token wajib; jangan hardcode di source (token dari env).  
- Capture membutuhkan Wireshark/TShark + privilege Npcap.  
- Aplikasi defensif: tidak membongkar sesi TLS.  
- Key trial = material sintetik, bukan recovery session key.  
- Batasan visibilitas Wi-Fi/switch (tanpa SPAN/mirror, host sering hanya melihat trafik sendiri) — sejalan dengan catatan visibility gateway.

---

## HALAMAN 29 — Workflow Penggunaan

1. Set `PQC_DUMP_TOKEN` & `VITE_API_TOKEN`  
2. Jalankan API + dashboard  
3. Live Capture: pilih gateway → Start  
4. Amati klasifikasi & clients  
5. Stop → buka Sessions / Flow Inspector  
6. Atau: PCAP Analyzer untuk file offline  
7. Encrypt Analyzer untuk inventaris risiko  

**Visual:** Numbered workflow infographic.

---

## HALAMAN 30 — Kesimpulan

PQC Dump menghubungkan capture jaringan berbasis TShark dengan mesin klasifikasi kriptografi yang berbasis **evidence algoritma**, menyimpan hasil sebagai Session, dan menyajikan visibilitas PQC readiness — tanpa melakukan dekripsi trafik terenkripsi.

**Glosarium singkat** di footer halaman atau halaman tambahan bila perlu.

---

# BAGIAN E — Algorithm Reference

| Algoritma/Metode | Fungsi | Input | Output | Lokasi Source Code | Digunakan Untuk |
|---|---|---|---|---|---|
| TShark process capture | Ambil & tulis paket | Interface, BPF, path PCAPNG | EK lines + PCAPNG | `capture/tshark_runner.rs` | Live Capture |
| TShark offline read | Baca file rekaman | Path PCAP/PCAPNG | EK frames | `capture/pcap_reader.rs` | PCAP Analyzer, packet views |
| EK parse | Strukturkan frame | Baris JSON EK | `TsharkFrame` | `parser/tshark.rs`, `parser/lib.rs` | Pipeline umum |
| Bidirectional flow_key | Agregasi flow | Frame IP/port/proto | Flow bucket key | `tshark_runner.rs`, `pcap_reader.rs` | Flow analysis |
| UUID v5 flow id | ID stabil per session+key | session_id + key | Flow UUID | `stable_flow_id` | Persistensi flow |
| Algorithm lookup | Kenali nama kripto | String group/cipher | `Algorithm` flags | `core/algorithm.rs` | Detection |
| decide_class | Kelas utama | Algs + evidence + hints | CryptoClass | `core/classify_engine.rs` | Classification |
| apply_primary_class | Terapkan kelas + conf + risk | `&mut Flow` | Flow terklasifikasi | `classify_engine.rs` | Live & offline |
| looks_encrypted / looks_plaintext | Hint protokol/port | Proto, ports, evidence | bool | `classify_engine.rs` | Fallback kelas |
| handshake inheritance | Salin alg antar peer | Flows session | Flow ter-backfill | `classify_engine.rs`, db | Melengkapi evidence |
| session_plaintext | Ekstrak cleartext | PCAPNG + TShark | `PacketView` plaintext | `pcap_reader.rs` | Plaintext recovered |
| inspect_frame | Label live packet | Frame | plaintext/encrypted/metadata | `tshark_runner.rs` | Live packet UI |
| validate_pcap_bytes | Validasi upload | Filename + magic | Ok/Err | `pcap_reader.rs` | Import safety |
| Gateway discovery | Petakan NIC gateway | OS route + tshark -D | `Gateway` | `capture/gateway.rs`, `interfaces.rs` | Live gateway mode |
| Encrypt analyzer | Quantum risk CBOM | Flows/algorithms | Risk report | `core/encrypt_analyzer.rs` | Encrypt Analyzer |
| Key trial (SHA-256 expand) | Lab synthetic keys | Algo names | KeyTrialReport | `core/key_trial.rs` | Flow Inspector |
| Strength scoring | Nilai kekuatan enkripsi | Flow crypto | Strength report | `core/strength.rs` | Flow Inspector |
| Report generator | Buat laporan | Session + format | JSON/CSV/HTML/PDF | `core/report.rs` + API | Reports API |
| SQLite persistence | Simpan session/flow | Structs | sessions.db | `db/lib.rs` | Sessions |
| Bearer auth | Lindungi API | Header Authorization | Allow/401 | `server/auth.rs` | Security |

---

# BAGIAN F — Feature Reference

| Fitur | Fungsi | Input | Proses | Output | Source Code |
|---|---|---|---|---|---|
| Live Capture | Capture & monitor live | Gateway / Advanced iface | Start TShark + WS events | Packets, Flows, stats | `LiveCapture.tsx`, `state.rs`, `tshark_runner.rs` |
| Gateway Monitoring | Pilih gateway lokal | OS routes | Map ke capture NIC | Gateway IP/subnet/status | `gateway.rs`, Live Capture UI |
| Client Monitoring | Ringkas client LAN | Flows + subnet | Group by client IP | Clients list | Live Capture + `core/gateway.rs` |
| View Filter | Filter tampilan live | Class/client/dest | Client-side filter | Visible flows | `LiveCapture.tsx` |
| Sessions | Kelola sesi | Session CRUD | List/rename/open | Session list/detail | `Sessions.tsx`, `SessionCaptureDetail.tsx` |
| Session Detail | Detail satu sesi | sessionId | Load flows/packets/plaintext | Tabs flows/packets/plaintext | `SessionCaptureDetail.tsx` |
| Flows | Unit analisis | Aggregated frames | Classify + store | Flow rows | parser + core + UI |
| Packets | Lihat paket | Session/flow PCAPNG | TShark read | Packet list/detail | `pcap_reader.rs`, UI panes |
| Plaintext Recovered | Tampilkan cleartext | PCAPNG | Filter + field extract | Teks protokol terbuka | `session_plaintext` |
| Classification | Label kripto | Evidence/algorithms | decide_class | 5 kelas | `classify_engine.rs` |
| PCAP Analyzer | Analisis offline | File upload | Import pipeline | Session + summary | `PcapAnalyzer.tsx`, `pcap_reader.rs` |
| Encrypt Analyzer | Risiko kuantum inventaris | Session flows | CBOM + risk map | Charts + grades | `EncryptAnalyzer.tsx`, `encrypt_analyzer.rs` |
| Flow Inspector | Deep dive satu flow | flowId | Handshake/strength/key-trial/packets | Detail + export | `SessionInspector.tsx` |
| Services | Agregasi per layanan | Flows | Dominant class | Service cards | `Services.tsx`, `service.rs` |
| Reports | Generate laporan | format + session | `POST /api/reports` | File unduhan | `Reports.tsx` (belum di nav), `report.rs` |
| Collecting / Activity log | Jejak proses | Events | Buffer log | Panel log | `CollectingLogPanel`, server logs |
| CryptoMap / Migration / Alerts | Analisis lanjutan | Session | API graph/readiness/alerts | Halaman (belum di nav) | File pages + routes API |

---

# BAGIAN G — End-to-End Workflow (aktual)

```
Network traffic
   ↓
Capture source (Gateway NIC via TShark  |  PCAP/PCAPNG file)
   ↓
Packet bytes (+ optional BPF `net <subnet>` / preset)
   ↓
TShark dissection → EK JSON
   ↓
Parser → TsharkFrame
   ↓
Flow key (bidirectional) → Flow aggregation
   ↓
Crypto evidence extraction (groups, ciphers, cleartext banners)
   ↓
Algorithm catalog match
   ↓
Classification (HYBRID → PQC → CLASSICAL → UNKNOWN/UNENCRYPTED)
   ↓
Confidence + risk score (+ optional handshake backfill)
   ↓
Session storage (SQLite metadata + PCAPNG file + flow JSON)
   ↓
Visualization (Live Capture / Sessions / PCAP / Encrypt Analyzer / Flow Inspector)
   ↓
Optional: Reports API / CycloneDX / Flow Inspector export
```

---

## Lampiran — Endpoint API penting (terverifikasi)

| Method | Endpoint | Fungsi |
|--------|----------|--------|
| GET | `/api/health` | Kesehatan API |
| GET | `/api/interfaces` | Daftar interface TShark |
| GET | `/api/gateways` | Gateway lokal |
| POST | `/api/capture/start` | Mulai live capture |
| POST | `/api/capture/stop` | Stop capture |
| POST | `/api/pcap/import` | Import PCAP/PCAPNG |
| GET | `/api/sessions` | Daftar session |
| PUT | `/api/sessions/{id}` | Rename session |
| GET | `/api/flows` | Daftar flow |
| GET | `/api/flows/{id}` | Detail flow |
| GET | `/api/flows/{id}/handshake` | Handshake events |
| GET | `/api/flows/{id}/packets` | Paket per flow |
| GET | `/api/sessions/{id}/packets` | Paket session |
| GET | `/api/sessions/{id}/plaintext` | Plaintext recovered |
| GET | `/api/services` | Services |
| GET | `/api/encrypt-analyzer` | Encrypt analyzer |
| GET | `/api/encrypt-analyzer/cyclonedx` | CycloneDX |
| POST | `/api/reports` | Generate report |
| GET | `/api/ws/live` | WebSocket live events |

---

## Lampiran — Item belum dapat dikonfirmasi dari source code

1. Kontrol promiscuous mode eksplisit oleh aplikasi.  
2. Apakah binary `dumpcap` pernah di-spawn (path ada; jalur live memakai `tshark`).  
3. Perilaku Npcap spesifik per mesin pengguna.  
4. Desktop Tauri penuh (baru scaffold).  
5. Kapan/apakah Reports/CryptoMap/Migration/Alerts akan diaktifkan di navigasi — kode halaman ada, router saat ini tidak memasangnya.

---

*Dokumen ini siap dijadikan bahan dasar booklet resmi. Rekomendasi produksi: layout InDesign/Figma mengikuti struktur HALAMAN 1–30; setiap screenshot diambil dari build aplikasi yang sedang berjalan.*
