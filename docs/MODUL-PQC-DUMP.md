# MODUL PEMBELAJARAN DAN PANDUAN PENGGUNAAN

# PQC DUMP

## Network Analyzer untuk Identifikasi Algoritma Kriptografi dan Post-Quantum Cryptography

**Nama penyusun:** [ISI NAMA]  
**Instansi:** [ISI INSTANSI]  
**Tahun:** 2026

---

## Kata Pengantar

Puji syukur ke hadirat Tuhan Yang Maha Esa, modul ini disusun sebagai dokumen pembelajaran, panduan penggunaan, bahan presentasi, dan dokumentasi teknis untuk aplikasi **PQC Dump**. Aplikasi ini dikembangkan untuk membantu pengguna memahami tidak hanya apakah suatu lalu lintas jaringan menggunakan enkripsi, tetapi juga **algoritma apa yang digunakan**, **bagaimana klasifikasinya**, dan **sejauh mana kesiapan lingkungan tersebut menuju era Post-Quantum Cryptography (PQC)**.

Modul ini ditulis dengan pendekatan yang formal, sistematis, dan tetap mudah dipahami. Pembaca pemula diharapkan dapat memperoleh fondasi konseptual yang memadai, sedangkan pembaca dengan latar belakang jaringan komputer, keamanan siber, dan kriptografi tetap memperoleh kedalaman teknis yang relevan.

Dokumen ini juga menekankan bahwa PQC Dump adalah aplikasi **defensif** dan **observasional**. Aplikasi ini dirancang untuk membantu audit, inventarisasi, monitoring, analisis postur kriptografi, dan persiapan migrasi PQC, bukan untuk menyerang atau membongkar lalu lintas terenkripsi tanpa kewenangan.

---

## Daftar Isi

1. [BAB 1 — Pendahuluan](#bab-1--pendahuluan)
2. [BAB 2 — Landasan Teori](#bab-2--landasan-teori)
3. [BAB 3 — Pengertian PQC Dump](#bab-3--pengertian-pqc-dump)
4. [BAB 4 — Tujuan dan Kegunaan](#bab-4--tujuan-dan-kegunaan)
5. [BAB 5 — Fitur Aplikasi](#bab-5--fitur-aplikasi)
6. [BAB 6 — Klasifikasi Kriptografi](#bab-6--klasifikasi-kriptografi)
7. [BAB 7 — Cara Kerja Sistem](#bab-7--cara-kerja-sistem)
8. [BAB 8 — Arsitektur Aplikasi](#bab-8--arsitektur-aplikasi)
9. [BAB 9 — Alur Data](#bab-9--alur-data)
10. [BAB 10 — Instalasi dan Konfigurasi](#bab-10--instalasi-dan-konfigurasi)
11. [BAB 11 — Menjalankan Aplikasi](#bab-11--menjalankan-aplikasi)
12. [BAB 12 — Panduan Penggunaan](#bab-12--panduan-penggunaan)
13. [BAB 13 — Contoh Analisis](#bab-13--contoh-analisis)
14. [BAB 14 — Memahami Evidence](#bab-14--memahami-evidence)
15. [BAB 15 — Quantum Readiness](#bab-15--quantum-readiness)
16. [BAB 16 — CBOM](#bab-16--cbom)
17. [BAB 17 — Alert dan Policy](#bab-17--alert-dan-policy)
18. [BAB 18 — Keamanan dan Etika](#bab-18--keamanan-dan-etika)
19. [BAB 19 — Perbandingan PQC Dump dan Wireshark](#bab-19--perbandingan-pqc-dump-dan-wireshark)
20. [BAB 20 — Keunggulan Aplikasi](#bab-20--keunggulan-aplikasi)
21. [BAB 21 — Batasan](#bab-21--batasan)
22. [BAB 22 — Troubleshooting](#bab-22--troubleshooting)
23. [BAB 23 — Skenario Demo](#bab-23--skenario-demo)
24. [BAB 24 — Struktur Folder](#bab-24--struktur-folder)
25. [BAB 25 — Istilah Penting](#bab-25--istilah-penting)
26. [BAB 26 — Kesimpulan](#bab-26--kesimpulan)
27. [BAB 27 — Saran Pengembangan](#bab-27--saran-pengembangan)

---

# BAB 1 — PENDAHULUAN

## 1.1 Latar Belakang

Perkembangan teknologi informasi telah mendorong pertumbuhan lalu lintas data yang sangat besar di jaringan komputer. Saat ini, hampir seluruh aplikasi modern bergantung pada komunikasi antarsistem yang aman, cepat, dan dapat dipercaya. Dalam konteks ini, **enkripsi** menjadi komponen penting untuk melindungi kerahasiaan data, menjaga integritas, dan memastikan autentikasi antar pihak yang berkomunikasi.

Salah satu protokol pengamanan yang paling dominan digunakan di Internet modern adalah **Transport Layer Security (TLS)**. TLS banyak ditemui dalam lalu lintas **HTTPS**, API, layanan cloud, VPN, email modern, serta berbagai aplikasi internal perusahaan. Namun, mengetahui bahwa suatu koneksi menggunakan “HTTPS” saja **belum cukup** untuk menilai postur keamanannya.

Sebagai contoh:

```text
HTTPS
↓
Algoritma klasik
↓
CLASSICAL
```

dibedakan dari:

```text
HTTPS
↓
Classical + PQC
↓
HYBRID
```

Kedua koneksi sama-sama “HTTPS”, tetapi kualitas dan kesiapan kriptografinya dapat berbeda secara signifikan. Lingkungan yang hanya menggunakan algoritma klasik seperti `X25519`, `RSA`, atau `ECDSA` masih berpotensi terpapar risiko di masa depan ketika komputer kuantum praktis menjadi kenyataan.

Perkembangan **komputer kuantum** menimbulkan kekhawatiran serius terhadap sejumlah skema kriptografi klasik, terutama yang bergantung pada kesulitan faktorisasi bilangan besar dan logaritma diskret. Karena itu, muncul kebutuhan terhadap **Post-Quantum Cryptography (PQC)**, yaitu kumpulan algoritma kriptografi yang dirancang agar tetap aman terhadap serangan kuantum.

Dalam praktik organisasi, migrasi menuju PQC tidak dapat dilakukan hanya berdasarkan asumsi atau daftar aset statis. Diperlukan **inventarisasi algoritma kriptografi yang benar-benar digunakan dalam lalu lintas jaringan**. Tanpa observasi yang baik, organisasi sulit menjawab pertanyaan seperti:

- Layanan mana yang masih sepenuhnya klasik?
- Layanan mana yang sudah mulai memakai skema hybrid?
- Di mana masih ada lalu lintas tidak terenkripsi?
- Seberapa siap lingkungan saat ini menuju PQC?

Atas kebutuhan inilah **PQC Dump** dikembangkan. Aplikasi ini mengambil konsep dasar *network analyzer* seperti Wireshark, lalu menambahkan fokus khusus pada:

- identifikasi service,
- identifikasi algoritma kriptografi,
- klasifikasi **UNENCRYPTED / CLASSICAL / HYBRID / PQC / UNKNOWN**,
- evidence dan confidence,
- penilaian **Quantum Readiness**,
- penyusunan **CBOM**,
- policy, alert, dan laporan.

Dengan demikian, PQC Dump tidak hanya menjawab pertanyaan:

> “Apakah traffic ini terenkripsi?”

tetapi juga berusaha menjawab:

> “Algoritma apa yang dipakai?”  
> “Apakah algoritma tersebut Classical, Hybrid, atau PQC?”  
> “Apakah lingkungan ini sudah siap menuju Post-Quantum Cryptography?”

## 1.2 Rumusan Masalah

Rumusan masalah yang menjadi dasar pengembangan aplikasi ini adalah sebagai berikut:

1. Bagaimana mengetahui algoritma kriptografi yang digunakan pada traffic jaringan?
2. Bagaimana membedakan **Classical**, **Hybrid**, **PQC**, **Unencrypted**, dan **Unknown**?
3. Bagaimana menyediakan **evidence** yang dapat menjelaskan alasan sistem memberikan klasifikasi?
4. Bagaimana memvisualisasikan postur kriptografi jaringan secara mudah dipahami?
5. Bagaimana mengukur kesiapan migrasi menuju Post-Quantum Cryptography?

## 1.3 Tujuan

### Tujuan Umum

Mengembangkan aplikasi analisis jaringan defensif yang mampu mengamati lalu lintas jaringan dan menyajikan **postur kriptografi** serta **kesiapan migrasi PQC** secara visual, terstruktur, dan berbasis evidence.

### Tujuan Khusus

1. Menangkap paket jaringan secara lokal.
2. Menyimpan data *raw* dalam format **PCAPNG** dan metadata di **SQLite**.
3. Melakukan parsing metadata protokol dan *handshake*.
4. Mengidentifikasi algoritma kriptografi dari metadata yang tersedia.
5. Mengelompokkan hasil ke dalam kategori **UNENCRYPTED**, **CLASSICAL**, **HYBRID**, **PQC**, atau **UNKNOWN**.
6. Menyajikan *evidence* dan *confidence* atas hasil klasifikasi.
7. Menampilkan relasi host-to-host dalam bentuk peta kriptografi.
8. Menghitung *Quantum Readiness Score* berbasis heuristik proyek.
9. Menyusun **Cryptographic Bill of Materials (CBOM)**.
10. Memberikan alert terhadap penyimpangan dari baseline policy.
11. Menyediakan ekspor laporan dalam berbagai format.

## 1.4 Ruang Lingkup

PQC Dump dirancang untuk:

- observasi traffic jaringan,
- packet capture,
- analisis metadata protokol,
- analisis flow,
- analisis handshake,
- identifikasi algoritma,
- klasifikasi kriptografi,
- evaluasi Quantum Readiness.

### Batasan Ruang Lingkup

1. Aplikasi bersifat **defensif dan observasional**.
2. Aplikasi **tidak otomatis mendekripsi payload TLS** tanpa kunci yang sesuai.
3. Hasil klasifikasi **bergantung pada evidence dan metadata** yang berhasil diperoleh.
4. Sebagian flow dapat berakhir pada status **UNKNOWN** bila bukti tidak cukup.
5. *Quantum Readiness Score* dalam aplikasi ini adalah **heuristik proyek**, bukan standar resmi industri.

---

# BAB 2 — LANDASAN TEORI

## 2.1 Jaringan Komputer

**Jaringan komputer** adalah sekumpulan perangkat yang saling terhubung untuk bertukar data.

Istilah dasar yang penting:

- **Client**: perangkat atau aplikasi yang meminta layanan.
- **Server**: perangkat atau aplikasi yang menyediakan layanan.
- **IP (Internet Protocol Address)**: alamat logis suatu host di jaringan.
- **Port**: nomor logis untuk membedakan layanan/proses pada host yang sama.
- **Protocol**: aturan komunikasi, misalnya TCP, UDP, HTTP, TLS, DNS.
- **Packet**: unit data yang dikirim dalam jaringan.
- **Flow**: kumpulan paket yang mewakili satu hubungan komunikasi logis.
- **Session**: konteks pengamatan/capture yang mengelompokkan sekumpulan flow.

Dalam PQC Dump, konsep **flow** sangat penting karena analisis kriptografi dilakukan terhadap hubungan komunikasi, bukan hanya paket tunggal.

## 2.2 Packet Capture

**Packet capture** adalah proses menangkap paket jaringan dari sebuah interface agar dapat dianalisis. Tanpa capture, tidak ada data yang bisa diperiksa untuk mengetahui protokol, perilaku komunikasi, maupun petunjuk algoritma kriptografi yang digunakan.

Konsep penting:

- **PCAP / PCAPNG**: format penyimpanan paket hasil capture.  
  PQC Dump menggunakan **PCAPNG** untuk penyimpanan paket mentah.
- **Live capture**: penangkapan paket secara langsung saat traffic sedang berlangsung.
- **Network interface**: antarmuka jaringan tempat paket diamati, misalnya Ethernet, Wi-Fi, atau interface virtual.
- **TShark**: versi command-line dari Wireshark yang dipakai untuk capture dan parsing.
- **Npcap / libpcap**: library/driver untuk akses capture pada Windows dan Unix-like system.

Packet capture dibutuhkan karena analisis kriptografi yang dilakukan PQC Dump bergantung pada paket nyata yang melintas di jaringan.

## 2.3 Wireshark

**Wireshark** adalah aplikasi *network protocol analyzer* yang sangat populer. Wireshark memungkinkan pengguna untuk:

- menangkap paket,
- memeriksa header protokol,
- menelusuri detail field,
- melihat *packet bytes*,
- menelusuri aliran komunikasi.

Kelebihan Wireshark:

1. sangat kaya protokol,
2. sangat baik untuk analisis detail paket,
3. mampu menampilkan struktur paket berlapis,
4. kuat untuk investigasi jaringan dan troubleshooting.

PQC Dump mengambil konsep dasar tersebut, tetapi menambahkan fokus khusus pada:

**Cryptography + PQC Readiness**

Artinya, PQC Dump bukan sekadar melihat paket, tetapi mencoba memetakan **postur kriptografi** sebuah lingkungan.

## 2.4 Kriptografi

**Kriptografi** adalah ilmu dan teknik untuk melindungi informasi.

Tujuan utama:

- **Confidentiality**: menjaga kerahasiaan.
- **Integrity**: memastikan data tidak berubah tanpa izin.
- **Authentication**: memastikan identitas pihak yang berkomunikasi.
- **Key Exchange**: mekanisme menyepakati kunci yang aman.

Dalam konteks jaringan, algoritma kriptografi dapat muncul sebagai:

- algoritma pertukaran kunci,
- algoritma autentikasi,
- algoritma enkripsi data.

## 2.5 Kriptografi Klasik

Dalam konteks PQC Dump, **CLASSICAL** berarti algoritma kriptografi yang teridentifikasi masih berada pada kelompok kriptografi konvensional/non-PQC.

Contoh:

- `RSA`
- `X25519`
- `AES-GCM`
- `ECDSA`

Kategori **CLASSICAL** tidak otomatis berarti “buruk”, tetapi menunjukkan bahwa perlindungan tersebut **belum termasuk** skema PQC atau hybrid.

## 2.6 Post-Quantum Cryptography

**Post-Quantum Cryptography (PQC)** adalah algoritma kriptografi yang dirancang agar tetap aman terhadap ancaman komputer kuantum.

Alasan PQC diperlukan:

1. komputer kuantum berpotensi melemahkan beberapa skema klasik,
2. organisasi perlu melakukan migrasi sebelum ancaman menjadi praktis,
3. inventaris kriptografi diperlukan agar migrasi dapat direncanakan.

Contoh algoritma PQC:

- `ML-KEM`
- `ML-DSA`

## 2.7 Hybrid Cryptography

**Hybrid cryptography** menggabungkan kriptografi klasik dan PQC dalam satu mekanisme.

Contoh:

```text
X25519 + ML-KEM-768
```

Secara konsep:

```text
Classical
+
PQC
=
Hybrid
```

Hybrid penting karena:

1. memberi jalur migrasi bertahap,
2. memungkinkan kompatibilitas transisional,
3. memberi perlindungan tambahan bila salah satu keluarga algoritma belum matang sepenuhnya.

Dalam PQC Dump, kategori **HYBRID** merupakan sinyal penting bahwa suatu layanan sudah bergerak menuju kesiapan PQC.

## 2.8 TLS dan Handshake

**Transport Layer Security (TLS)** adalah protokol keamanan yang umum digunakan untuk melindungi komunikasi jaringan.

Bagian penting:

- **ClientHello**
- **ServerHello**
- **key exchange**
- **authentication**
- **cipher / cipher suite**
- **handshake metadata**

PQC Dump memanfaatkan metadata handshake untuk mengidentifikasi petunjuk algoritma. Namun, payload setelah handshake umumnya tetap terenkripsi.

## 2.9 Plaintext dan Encrypted Traffic

### Plaintext

**Plaintext** adalah data yang dapat diamati langsung tanpa dekripsi tambahan.

Contoh:

- HTTP plaintext
- mDNS
- DNS tertentu
- protokol cleartext lainnya

### Encrypted

**Encrypted traffic** adalah traffic yang payload-nya tidak dapat dibaca langsung tanpa kunci yang sesuai.

Penting ditegaskan:

PQC Dump **tidak boleh dianggap** sebagai alat untuk membongkar TLS tanpa kunci. Jika aplikasi menampilkan plaintext, hal tersebut umumnya berasal dari:

- protokol yang memang cleartext,
- metadata,
- representasi konten yang memang tidak terenkripsi.

---

# BAB 3 — PENGERTIAN PQC DUMP

**PQC Dump** adalah *network analyzer* defensif berbasis web yang bekerja dengan konsep seperti Wireshark, tetapi berfokus pada identifikasi service, algoritma kriptografi, klasifikasi Classical/Hybrid/PQC, evidence, dan kesiapan migrasi Post-Quantum Cryptography.

Karakter utama aplikasi:

1. **Defensif**: ditujukan untuk audit, observasi, monitoring, dan analisis.
2. **Observasional**: membaca traffic yang ditangkap, bukan memodifikasi komunikasi.
3. **Berbasis web**: antarmuka analisis berada pada dashboard browser.
4. **Local capture**: proses capture dilakukan lokal melalui service terpisah.
5. **Evidence-based**: hasil klasifikasi disertai alasan dan bukti.
6. **Crypto-focused**: penekanan pada algoritma, kelas kriptografi, dan kesiapan PQC.

PQC Dump bukan sekadar bertanya:

> “Apakah koneksi ini memakai HTTPS?”

tetapi lebih jauh:

> “Apakah koneksi ini masih klasik?”  
> “Apakah sudah hybrid?”  
> “Apakah ada evidence yang kuat?”  
> “Bagaimana skor readiness lingkungan ini?”

---

# BAB 4 — TUJUAN DAN KEGUNAAN

## 4.1 Tujuan Umum

Menyediakan sarana analisis jaringan yang dapat memetakan postur kriptografi dan membantu organisasi memahami kesiapan migrasi menuju Post-Quantum Cryptography.

## 4.2 Tujuan Khusus

- mengidentifikasi service dan flow,
- menganalisis metadata kriptografi,
- mengklasifikasikan traffic,
- menampilkan evidence,
- menyusun CBOM,
- mengukur readiness,
- menghasilkan alert dan laporan.

## 4.3 Kegunaan untuk Mahasiswa

- memahami packet capture,
- mempelajari flow dan handshake,
- mengenal perbedaan classical, hybrid, dan PQC,
- belajar analisis evidence secara praktis.

## 4.4 Kegunaan untuk Peneliti

- mengamati transisi protokol dan algoritma,
- menguji hipotesis tentang adopsi PQC,
- menyusun studi kasus berbasis traffic nyata atau lab.

## 4.5 Kegunaan untuk SOC / Security Team

- melihat koneksi tidak terenkripsi,
- memetakan layanan yang masih klasik,
- melakukan investigasi cepat berbasis evidence.

## 4.6 Kegunaan untuk Security Architect

- inventarisasi algoritma,
- penentuan prioritas migrasi,
- pengukuran postur awal sebelum roadmap PQC.

## 4.7 Kegunaan untuk Dosen / Trainer

- demonstrasi konsep capture,
- demonstrasi TLS/cleartext,
- pengajaran visual tentang migrasi PQC.

---

# BAB 5 — FITUR APLIKASI

## 5.1 Live Capture

Halaman **Live Capture** memungkinkan pengguna:

- memilih interface,
- menentukan filter BPF,
- memulai capture,
- menghentikan capture,
- melihat flow secara langsung,
- melihat daftar packet,
- melihat statistik receive dan packet loss.

Paket mentah disimpan sebagai **PCAPNG**, sedangkan metadata session dan flow dikelola di backend.

## 5.2 Services

Halaman **Services** menampilkan traffic yang dikelompokkan berdasarkan service.

Informasi yang ditampilkan:

- nama service,
- protokol,
- port,
- jumlah flow,
- jumlah endpoint,
- risiko rata-rata,
- algoritma yang terdeteksi,
- kelas kriptografi dominan.

## 5.3 Crypto Map

**Crypto Map** memvisualisasikan hubungan host-to-host.

Elemen utama:

- **node**: host,
- **edge**: hubungan komunikasi,
- **warna**: kelas kriptografi dominan,
- **detail**: protokol, algoritma, jumlah flow, jumlah packet.

Contoh:

```text
Client
↓
Server A
HYBRID

Client
↓
Server B
CLASSICAL
```

## 5.4 Sessions

Halaman **Sessions** menampilkan daftar session capture, lalu detail flow dan packet yang terkait dengan session tersebut.

Session membantu pengguna memisahkan hasil capture berdasarkan aktivitas atau waktu pengamatan.

## 5.5 Flow Inspector

**Flow Inspector** adalah halaman investigasi mendalam untuk satu flow.

Isi utamanya:

- evidence,
- confidence,
- handshake timeline,
- packet list,
- packet details,
- packet bytes,
- stream/content,
- encryption strength,
- key trial log.

## 5.6 Plaintext Detection

Fitur ini penting karena membantu mendeteksi traffic yang **tidak terenkripsi**.

Contoh:

```text
Protocol: mDNS
Status: PLAIN
Evidence: cleartext
Packet: #17
```

Dalam packet bytes, dapat terlihat representasi ASCII seperti:

```text
_p-proxy._udp.local
```

Contoh ini menunjukkan data mDNS yang terlihat dalam cleartext. Ini **bukan berarti** sistem membongkar password atau isi pesan pengguna. Yang terlihat adalah data protokol yang memang tidak terenkripsi.

## 5.7 Migration

Halaman **Migration** berisi:

- **Quantum Readiness Score**
- **grade**
- **komposisi kelas kriptografi**
- **CBOM**
- **baseline policy**
- **rekomendasi migrasi**

## 5.8 Alerts

Fitur **Alerts** menampilkan peringatan berbasis policy, misalnya:

- layanan yang seharusnya HYBRID/PQC tetapi masih CLASSICAL,
- pelanggaran baseline tertentu,
- temuan yang perlu investigasi lebih lanjut.

## 5.9 Reports

PQC Dump mendukung pembuatan laporan dan ekspor dalam format:

- **JSON**
- **CSV**
- **HTML**
- **PDF**

HTML dapat dipratinjau di antarmuka, sedangkan PDF diunduh sebagai berkas.

---

# BAB 6 — KLASIFIKASI KRIPTOGRAFI

| Kategori | Pengertian | Contoh |
| --- | --- | --- |
| UNENCRYPTED | Tidak terenkripsi | HTTP/mDNS cleartext |
| CLASSICAL | Kriptografi klasik | X25519, AES-GCM |
| HYBRID | Classical + PQC | X25519 + ML-KEM-768 |
| PQC | Kriptografi post-quantum | ML-KEM, ML-DSA |
| UNKNOWN | Evidence tidak cukup | Handshake tidak lengkap |

### UNENCRYPTED

Traffic tidak memperlihatkan proteksi kriptografi bermakna. Data tertentu dapat terlihat dalam cleartext.

### CLASSICAL

Traffic menggunakan algoritma klasik tanpa petunjuk PQC. Ini umum pada banyak koneksi TLS saat ini.

### HYBRID

Traffic menunjukkan kombinasi algoritma klasik dan PQC. Ini menandakan pendekatan migrasi transisional.

### PQC

Traffic menunjukkan penggunaan algoritma PQC sebagai komponen dominan atau utama.

### UNKNOWN

Sistem tidak boleh memaksakan klasifikasi ketika evidence tidak cukup. Kategori ini penting untuk menjaga integritas analisis.

---

# BAB 7 — CARA KERJA SISTEM

Diagram alur utama:

```text
Network Interface
↓
TShark / Npcap
↓
Packet Capture
↓
Parser
↓
Flow
↓
Handshake Metadata
↓
Crypto Evidence
↓
Algorithm Detection
↓
Crypto Classification
↓
Dashboard
↓
Migration / Alert / Report
```

Penjelasan tiap tahap:

1. **Network Interface**: sumber traffic yang diamati.
2. **TShark / Npcap**: melakukan capture dan menghasilkan metadata EK/JSON.
3. **Packet Capture**: paket mentah disimpan ke PCAPNG.
4. **Parser**: metadata diparsing menjadi struktur paket dan flow.
5. **Flow**: paket dikelompokkan ke hubungan komunikasi logis.
6. **Handshake Metadata**: field handshake diambil bila tersedia.
7. **Crypto Evidence**: sistem mengumpulkan bukti klasifikasi.
8. **Algorithm Detection**: sistem mengenali nama/family algoritma.
9. **Crypto Classification**: flow diberi kelas.
10. **Dashboard**: hasil ditampilkan ke UI.
11. **Migration / Alert / Report**: hasil dipakai untuk penilaian lanjutan.

---

# BAB 8 — ARSITEKTUR APLIKASI

## Frontend

Menggunakan:

- **React**
- **Vite**
- **TypeScript**
- **Tailwind CSS**

Fungsinya adalah menampilkan dashboard interaktif, tabel, panel analisis, dan halaman investigasi.

## Visualization

Visualisasi relasi host menggunakan **Cytoscape** pada halaman Crypto Map.

## Backend

Backend menggunakan:

- **Rust**
- **Axum**
- **Tokio**

Backend bertanggung jawab pada API, WebSocket, orchestration capture, penyimpanan metadata, dan analisis.

## Capture

Capture menggunakan:

- **TShark**
- **Npcap** (Windows)
- **libpcap** (Linux/macOS, sesuai target pengembangan)

## Storage

Data disimpan dalam:

- **SQLite** untuk metadata,
- **PCAPNG** untuk paket mentah.

---

# BAB 9 — ALUR DATA

```text
Network Interface
→ Capture
→ Parser
→ Database
→ API
→ WebSocket
→ Dashboard
```

### Penjelasan

- **Network Interface**: sumber lalu lintas.
- **Capture**: TShark menangkap dan menulis PCAPNG.
- **Parser**: metadata diubah menjadi struktur yang lebih mudah dianalisis.
- **Database**: session, flow, alert, dan metadata lain disimpan.
- **API (REST)**: dashboard meminta data historis, ringkasan, dan hasil analisis.
- **WebSocket**: dashboard menerima update live secara real-time.
- **Dashboard**: menampilkan hasil dalam bentuk tabel, panel, peta, dan laporan.

REST API dipakai untuk permintaan data berdasarkan kebutuhan halaman, sedangkan WebSocket dipakai untuk update live selama capture berjalan.

---

# BAB 10 — INSTALASI DAN KONFIGURASI

Kebutuhan minimum:

- Node.js >= 20
- Rust + Cargo
- Visual Studio Build Tools
- Wireshark / TShark
- Npcap

## Instalasi dependency

```bash
npm install
cargo build -p pqc-dump-server
```

### Catatan Windows

Pada lingkungan Windows, **Npcap** penting agar interface capture dapat muncul. Visual Studio Build Tools diperlukan untuk proses build Rust tertentu yang membutuhkan toolchain MSVC.

---

# BAB 11 — MENJALANKAN APLIKASI

## Server

Perintah:

```bat
scripts\run-server.bat
```

Alamat API:

```text
http://127.0.0.1:8787
```

Fungsi server:

- menjalankan capture backend,
- menyediakan REST API,
- menyediakan WebSocket live,
- mengelola metadata session/flow,
- memproses laporan dan analisis.

## Web

Perintah:

```bat
scripts\run-web.bat
```

Alamat UI:

```text
http://127.0.0.1:5173
```

Fungsi web:

- menampilkan dashboard,
- menampilkan hasil live capture,
- menyediakan halaman analisis dan pelaporan.

---

# BAB 12 — PANDUAN PENGGUNAAN

## 12.1 Membuat Session

Session dibuat saat pengguna memulai capture. Session menjadi wadah flow, packet, dan metadata hasil observasi.

## 12.2 Memilih Interface

Pilih interface aktif, misalnya Wi-Fi atau Ethernet.

## 12.3 Menentukan Filter

Masukkan BPF bila ingin membatasi traffic. Contoh:

```text
tcp port 443
```

## 12.4 Start Capture

Tekan tombol **Start** untuk memulai observasi live.

## 12.5 Menghasilkan Traffic

Lakukan aktivitas jaringan, misalnya membuka situs, mengakses API, atau traffic lab.

## 12.6 Melihat Flow

Flow akan muncul di halaman Live Capture. Periksa waktu, service, class, algoritma, jumlah packet, dan latency.

## 12.7 Membuka Services

Buka halaman Services untuk melihat pengelompokan service.

## 12.8 Membuka Crypto Map

Buka halaman Crypto Map untuk melihat hubungan host-to-host dan kelas kriptografi.

## 12.9 Membuka Sessions

Buka Sessions untuk melihat daftar hasil capture yang tersimpan.

## 12.10 Membuka Flow Inspector

Klik flow dari Live Capture, Sessions, atau Alerts untuk membuka Inspector.

## 12.11 Melihat Evidence

Periksa bagian Evidence untuk memahami alasan klasifikasi.

## 12.12 Melihat Packet Bytes

Pada packet detail/bytes, pengguna dapat melihat representasi byte dan ASCII jika tersedia.

## 12.13 Melihat Stream / Content

Pada flow tertentu, pengguna dapat melihat isi stream/content yang dapat diamati. Untuk protokol terenkripsi, yang terlihat bisa tetap berupa metadata atau ciphertext.

## 12.14 Membuka Migration

Buka halaman Migration untuk melihat score, grade, CBOM, dan rekomendasi.

## 12.15 Membuka Alerts

Buka halaman Alerts untuk melihat pelanggaran policy atau traffic yang perlu diperiksa.

## 12.16 Membuat Reports

Pilih format, lalu generate dan unduh laporan.

---

# BAB 13 — CONTOH ANALISIS

## Kasus 1 — Plaintext

Traffic:

```text
mDNS
```

Classification:

```text
UNENCRYPTED
```

Penjelasan:

- evidence menunjukkan cleartext,
- packet bytes dapat menampilkan representasi seperti `_p-proxy._udp.local`,
- ini adalah data protokol yang memang terlihat langsung.

## Kasus 2 — Classical

Traffic:

```text
HTTPS/TLS
```

Algorithm:

```text
X25519 + AES-GCM
```

Classification:

```text
CLASSICAL
```

Penjelasan:

TLS dipakai, tetapi belum menunjukkan komponen PQC.

## Kasus 3 — Hybrid

Traffic:

```text
TLS
```

Algorithm:

```text
X25519 + ML-KEM-768
```

Classification:

```text
HYBRID
```

Penjelasan:

Flow memadukan elemen classical dan PQC, sehingga dinilai sebagai pendekatan migrasi bertahap.

## Kasus 4 — PQC

Traffic:

```text
TLS
```

Algorithm:

```text
ML-KEM / ML-DSA
```

Classification:

```text
PQC
```

Penjelasan:

Flow menunjukkan indikator algoritma PQC secara dominan.

## Kasus 5 — Unknown

Handshake:

```text
tidak lengkap
```

Classification:

```text
UNKNOWN
```

Penjelasan:

Jika metadata dan evidence belum cukup, sistem harus menahan diri untuk tidak membuat kesimpulan yang terlalu agresif.

---

# BAB 14 — MEMAHAMI EVIDENCE

Konsep dasar:

```text
Evidence
↓
Alasan sistem memberikan klasifikasi
```

Contoh:

```text
cleartext_banner
pkt #17
High confidence
```

### Penjelasan

- **Evidence** adalah bukti observasional yang mendukung keputusan sistem.
- **Confidence** menunjukkan tingkat keyakinan atas bukti tersebut.
- Evidence penting untuk audit karena memungkinkan pengguna menelusuri alasan hasil klasifikasi.
- Tanpa evidence, klasifikasi akan sulit dipercaya dan sulit diverifikasi.

---

# BAB 15 — QUANTUM READINESS

**Quantum Readiness** adalah gambaran tingkat kesiapan lingkungan menuju adopsi kriptografi tahan-kuantum.

Contoh sederhana:

```text
Banyak Classical
↓
Readiness rendah
```

```text
Classical + Hybrid
↓
Readiness sedang
```

```text
Dominan PQC
↓
Readiness tinggi
```

Penting:

**Quantum Readiness Score pada aplikasi adalah heuristik proyek, bukan standar resmi.**

Skor ini berguna sebagai alat bantu penilaian dan prioritas migrasi.

---

# BAB 16 — CBOM

**Cryptographic Bill of Materials (CBOM)** adalah inventaris komponen kriptografi yang teramati.

Tujuan CBOM:

- mengetahui algoritma yang dipakai,
- melihat status quantum-safe atau tidak,
- membantu audit dan migrasi,
- mendukung dokumentasi teknis.

Contoh tabel CBOM:

| Service | Algorithm | Category | Risk | Recommendation |
| --- | --- | --- | --- | --- |
| HTTPS A | X25519 | Classical | Medium | Migrasi |
| HTTPS B | X25519 + ML-KEM | Hybrid | Low | Maintain/Monitor |
| HTTPS C | ML-KEM | PQC | Low | Maintain |

Dalam implementasi aplikasi, CBOM disajikan per komponen/algorithm observasional sesuai hasil capture.

---

# BAB 17 — ALERT DAN POLICY

Konsep:

```text
Policy:
Service penting harus menggunakan HYBRID atau PQC

Actual:
CLASSICAL

↓
Policy Violation
↓
ALERT
↓
Flow Inspector
↓
Investigation
```

Baseline policy dipakai untuk menyatakan ekspektasi keamanan minimum, seperti:

- minimal versi TLS,
- daftar algoritma terlarang,
- service yang wajib HYBRID/PQC,
- toleransi terhadap traffic unencrypted,
- minimal readiness score.

---

# BAB 18 — KEAMANAN DAN ETIKA

PQC Dump adalah alat **defensif**.

Penggunaan yang dianjurkan:

- pada jaringan sendiri,
- pada lab,
- pada lingkungan yang mendapat izin,
- untuk audit, pembelajaran, monitoring, dan investigasi defensif.

PQC Dump:

- tidak membongkar password,
- tidak otomatis mendekripsi TLS tanpa kunci,
- tidak ditujukan untuk menyerang sistem pihak lain,
- tidak boleh dipakai tanpa otorisasi.

---

# BAB 19 — PERBANDINGAN PQC DUMP DAN WIRESHARK

| Aspek | Wireshark | PQC Dump |
| --- | --- | --- |
| Packet capture | Ya | Ya |
| Protocol analysis | Ya | Ya |
| Packet inspection | Ya | Ya |
| Algorithm detection | Terbatas/bergantung dissector | Fokus khusus |
| Crypto classification | Tidak fokus | Ya |
| Hybrid detection | Tidak fokus | Ya |
| PQC detection | Tidak fokus | Ya |
| Crypto Map | Tidak bawaan fokus | Ya |
| Quantum Readiness | Tidak | Ya |
| CBOM | Tidak | Ya |
| Migration assessment | Tidak | Ya |
| Alerts | Tidak fokus | Ya |
| Reports | Berbeda fokus | Ya |

PQC Dump bukan pengganti Wireshark untuk seluruh kebutuhan forensik atau inspeksi protokol yang sangat mendalam.

PQC Dump lebih tepat disebut:

**specialized crypto posture and PQC readiness network analyzer**

---

# BAB 20 — KEUNGGULAN APLIKASI

1. Fokus pada PQC.
2. Visual dan mudah dipresentasikan.
3. Evidence-based.
4. Mendukung live capture.
5. Mendukung historical analysis berbasis session.
6. Memiliki Crypto Map.
7. Mendukung migration assessment.
8. Menyediakan CBOM.
9. Memiliki alerts.
10. Mendukung multi-format reports.
11. Berjalan lokal.
12. Bersifat defensif.

---

# BAB 21 — BATASAN

1. Quantum Readiness bersifat heuristik.
2. Live capture pada Windows membutuhkan Npcap.
3. Diperlukan privilege tertentu untuk capture.
4. Tidak semua handshake lengkap.
5. Sebagian flow dapat berstatus UNKNOWN.
6. Tidak melakukan full DPI seluruh protokol.
7. Traffic terenkripsi tidak otomatis dapat dibaca plaintext.
8. Identifikasi algoritma bergantung pada evidence/metadata yang tersedia.

---

# BAB 22 — TROUBLESHOOTING

| Masalah | Kemungkinan Penyebab | Solusi |
| --- | --- | --- |
| Tidak ada interface | Npcap belum terpasang/bermasalah | Install atau cek Npcap |
| Tidak ada flow | Filter terlalu ketat | Periksa BPF |
| UNKNOWN | Handshake tidak lengkap | Capture lebih lama / hasilkan traffic ulang |
| API offline | Server belum berjalan | Jalankan `scripts\run-server.bat` |
| UI tidak terbuka | Web belum berjalan | Jalankan `scripts\run-web.bat` |
| Tidak ada packet | Interface salah | Pilih interface aktif |

Tambahan:

- Bila tidak ada traffic, hasil analisis juga tidak akan muncul.
- Bila layanan terenkripsi tetapi evidence lemah, hasil bisa tetap UNKNOWN.

---

# BAB 23 — SKENARIO DEMO

## Script Demo 10–15 Menit

1. **Buka dashboard**  
   Yang dilakukan: buka UI.  
   Yang terlihat: halaman utama, menu, session scope.  
   Yang dijelaskan: PQC Dump adalah analyzer defensif fokus kriptografi dan PQC readiness.

2. **Jelaskan konsep PQC Dump**  
   Yang dilakukan: paparkan tujuan aplikasi.  
   Yang terlihat: navigasi aplikasi.  
   Yang dijelaskan: beda PQC Dump dengan sekadar “cek HTTPS”.

3. **Start Live Capture**  
   Yang dilakukan: pilih interface dan start.  
   Yang terlihat: flow mulai muncul.  
   Yang dijelaskan: packet mentah disimpan, metadata dianalisis.

4. **Generate traffic**  
   Yang dilakukan: buka situs / buat traffic lab.  
   Yang terlihat: packet dan flow bertambah.  
   Yang dijelaskan: capture terjadi secara live.

5. **Buka Services**  
   Yang dilakukan: pindah ke halaman Services.  
   Yang terlihat: kartu service, flow count, risiko.  
   Yang dijelaskan: grouping traffic per service.

6. **Tunjukkan Classical**  
   Yang dilakukan: pilih flow/service klasik.  
   Yang terlihat: badge CLASSICAL.  
   Yang dijelaskan: HTTPS belum tentu PQC-ready.

7. **Tunjukkan Hybrid**  
   Yang dilakukan: pilih flow hybrid bila ada pada lab/demo.  
   Yang terlihat: badge HYBRID.  
   Yang dijelaskan: classical + PQC.

8. **Tunjukkan PQC**  
   Yang dilakukan: pilih flow dengan evidence PQC.  
   Yang terlihat: badge PQC.  
   Yang dijelaskan: target masa depan.

9. **Tunjukkan Unencrypted**  
   Yang dilakukan: pilih mDNS/HTTP cleartext bila ada.  
   Yang terlihat: UNENCRYPTED / plaintext.  
   Yang dijelaskan: contoh cleartext yang dapat diamati.

10. **Buka Crypto Map**  
    Yang dilakukan: pindah ke Crypto Map.  
    Yang terlihat: node dan edge berwarna.  
    Yang dijelaskan: hubungan host dan kelas kriptografi.

11. **Buka Sessions**  
    Yang dilakukan: tampilkan daftar session.  
    Yang terlihat: session, flow, packet terkait.  
    Yang dijelaskan: histori observasi.

12. **Buka Flow Inspector**  
    Yang dilakukan: klik satu flow.  
    Yang terlihat: panel inspector.  
    Yang dijelaskan: analisis flow terperinci.

13. **Tunjukkan Evidence**  
    Yang dilakukan: buka bagian evidence.  
    Yang terlihat: reason, packet, confidence.  
    Yang dijelaskan: dasar klasifikasi.

14. **Tunjukkan Packet Bytes**  
    Yang dilakukan: buka detail packet.  
    Yang terlihat: bytes / ASCII jika tersedia.  
    Yang dijelaskan: bagaimana cleartext dikenali.

15. **Tunjukkan Stream / Content**  
    Yang dilakukan: buka content/stream yang tersedia.  
    Yang terlihat: plaintext terbatas atau metadata.  
    Yang dijelaskan: bukan dekripsi TLS tanpa kunci.

16. **Buka Migration**  
    Yang dilakukan: ke halaman Migration.  
    Yang terlihat: score, chart, rekomendasi.  
    Yang dijelaskan: readiness bersifat heuristik.

17. **Tunjukkan Quantum Readiness**  
    Yang dilakukan: fokus pada score/grade.  
    Yang terlihat: angka dan grade.  
    Yang dijelaskan: makna readiness.

18. **Tunjukkan CBOM**  
    Yang dilakukan: tampilkan tabel CBOM.  
    Yang terlihat: algoritma dan karakteristiknya.  
    Yang dijelaskan: inventaris kriptografi.

19. **Tunjukkan Alerts**  
    Yang dilakukan: buka halaman Alerts.  
    Yang terlihat: pelanggaran policy / prioritas investigasi.  
    Yang dijelaskan: hubungan policy dan observasi nyata.

20. **Generate PDF report**  
    Yang dilakukan: buka Reports dan generate PDF.  
    Yang terlihat: file terunduh.  
    Yang dijelaskan: dokumentasi hasil analisis untuk atasan/lampiran.

---

# BAB 24 — STRUKTUR FOLDER

| Folder / file | Fungsi |
| --- | --- |
| `apps/web` | Dashboard React + Vite + TypeScript |
| `packages/shared` | Shared types / kontrak data |
| `crates/pqc-dump-core` | Domain model, klasifikasi, scoring |
| `crates/pqc-dump-parser` | Parser TShark JSON/EK |
| `crates/pqc-dump-capture` | Capture engine dan pembacaan packet |
| `crates/pqc-dump-db` | Penyimpanan SQLite |
| `crates/pqc-dump-server` | REST API + WebSocket + orchestration |
| `scripts/run-server.bat` | Menjalankan backend lokal |
| `scripts/run-web.bat` | Menjalankan UI lokal |

Ringkasnya:

- `apps/web` = antarmuka pengguna
- `crates/*` = mesin analisis dan backend
- `packages/shared` = tipe data bersama frontend-backend
- `scripts/*` = kemudahan eksekusi

---

# BAB 25 — ISTILAH PENTING

| Istilah | Arti singkat |
| --- | --- |
| Packet | Unit data jaringan |
| Flow | Sekumpulan packet pada satu komunikasi logis |
| Session | Wadah hasil capture |
| Protocol | Aturan komunikasi |
| TLS | Protokol keamanan transport |
| Handshake | Tahap negosiasi awal koneksi aman |
| KEX | Key exchange / pertukaran kunci |
| Authentication | Pembuktian identitas |
| Cipher | Mekanisme enkripsi |
| Plaintext | Data yang dapat dibaca langsung |
| Encryption | Proses penyandian data |
| Classical | Kriptografi klasik |
| Hybrid | Kombinasi classical + PQC |
| PQC | Post-Quantum Cryptography |
| ML-KEM | Algoritma KEM pasca-kuantum |
| ML-DSA | Algoritma tanda tangan pasca-kuantum |
| X25519 | Algoritma pertukaran kunci klasik modern |
| AES-GCM | Mode enkripsi simetris modern |
| Evidence | Bukti yang mendukung klasifikasi |
| Confidence | Tingkat keyakinan terhadap bukti |
| CBOM | Cryptographic Bill of Materials |
| Quantum Readiness | Gambaran kesiapan menuju PQC |
| PCAPNG | Format penyimpanan packet capture |
| BPF | Filter packet capture |
| TShark | Wireshark versi command-line |
| Npcap | Driver capture jaringan di Windows |
| REST API | Antarmuka request-response berbasis HTTP |
| WebSocket | Saluran komunikasi real-time dua arah |

---

# BAB 26 — KESIMPULAN

PQC Dump bukan hanya *packet analyzer*. Aplikasi ini menghubungkan:

```text
NETWORK
+
CRYPTOGRAPHY
+
POST-QUANTUM SECURITY
+
MIGRATION READINESS
```

Melalui capture, parsing metadata, analisis flow, evidence, klasifikasi, visualisasi, CBOM, policy, alert, dan report, PQC Dump memberi nilai nyata untuk:

- pembelajaran,
- penelitian,
- audit,
- monitoring,
- security assessment,
- migrasi PQC.

Kekuatan utamanya terletak pada kemampuannya menjembatani dunia analisis jaringan dengan kebutuhan inventarisasi dan evaluasi postur kriptografi modern.

---

# BAB 27 — SARAN PENGEMBANGAN

1. Deteksi algoritma yang lebih luas.
2. Dukungan protokol tambahan.
3. Integrasi database inventaris kriptografi.
4. Dashboard histori jangka panjang.
5. Perbandingan readiness antar session.
6. Integrasi SIEM.
7. Notifikasi real-time yang lebih kaya.
8. Policy engine yang lebih fleksibel.
9. Dukungan Linux/macOS yang lebih matang.
10. Analisis PCAP offline yang lebih lengkap.
11. Peningkatan confidence scoring.
12. Integrasi standar keamanan PQC yang lebih formal.  
    `[Perlu disesuaikan dengan implementasi aplikasi]`
13. Dukungan CBOM yang lebih detail.
14. Export laporan yang lebih lengkap.

---

## Penutup

Modul ini dapat digunakan sebagai:

- bahan pembelajaran,
- dokumentasi aplikasi,
- bahan presentasi,
- panduan penggunaan,
- materi demonstrasi kepada atasan atau tim teknis.

Apabila implementasi aplikasi berkembang, beberapa bagian modul ini dapat diperbarui agar tetap konsisten dengan versi terbaru sistem.
