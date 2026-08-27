use serde::{Deserialize, Serialize};

/// Known cryptographic algorithms relevant to PQC readiness.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlgorithmFamily {
    KeyExchange,
    Authentication,
    BulkEncryption,
    Hash,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Algorithm {
    pub id: String,
    pub name: String,
    pub family: AlgorithmFamily,
    pub is_pqc: bool,
    pub is_classical: bool,
    pub is_hybrid: bool,
}

impl Algorithm {
    pub fn known(id: &str) -> Option<Self> {
        lookup(id)
    }

    /// Normalize TShark / IETF name fragments into a known algorithm id.
    pub fn normalize_name(raw: &str) -> String {
        let cleaned = clean_raw(raw);
        if let Some(id) = exact_alias(&cleaned) {
            return id;
        }
        infer_id(&cleaned)
    }

    /// Canonical display name for a detected token (never invents an id).
    pub fn canonical_name(raw: &str) -> Option<String> {
        Self::from_detected(raw).map(|a| a.name)
    }

    /// Map a wire/dissector string to a structured algorithm when it is recognizable crypto.
    pub fn from_detected(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Prose / evidence sentences are not algorithm tokens.
        let spaces = trimmed.chars().filter(|c| c.is_whitespace()).count();
        if spaces > 2 && !trimmed.to_ascii_uppercase().contains("TLS_") {
            return None;
        }
        if trimmed.to_ascii_lowercase().contains("insufficient") {
            return None;
        }
        let id = Self::normalize_name(trimmed);
        if let Some(a) = lookup(&id) {
            return Some(a);
        }
        if !looks_like_crypto_token(&id, trimmed) {
            return None;
        }
        Some(inferred_algorithm(&id, trimmed))
    }

    fn classical_kex(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::KeyExchange,
            is_pqc: false,
            is_classical: true,
            is_hybrid: false,
        }
    }

    fn classical_bulk(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::BulkEncryption,
            is_pqc: false,
            is_classical: true,
            is_hybrid: false,
        }
    }

    fn classical_auth(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::Authentication,
            is_pqc: false,
            is_classical: true,
            is_hybrid: false,
        }
    }

    fn hash(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::Hash,
            is_pqc: false,
            is_classical: true,
            is_hybrid: false,
        }
    }

    fn mlkem(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::KeyExchange,
            is_pqc: true,
            is_classical: false,
            is_hybrid: false,
        }
    }

    fn mldsa(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::Authentication,
            is_pqc: true,
            is_classical: false,
            is_hybrid: false,
        }
    }

    fn pqc_kex(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::KeyExchange,
            is_pqc: true,
            is_classical: false,
            is_hybrid: false,
        }
    }

    fn pqc_auth(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::Authentication,
            is_pqc: true,
            is_classical: false,
            is_hybrid: false,
        }
    }

    fn hybrid_kex(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            family: AlgorithmFamily::KeyExchange,
            is_pqc: true,
            is_classical: true,
            is_hybrid: true,
        }
    }
}

fn clean_raw(raw: &str) -> String {
    let mut s = raw.trim().to_lowercase();
    if let Some(idx) = s.find('(') {
        s.truncate(idx);
    }
    s.trim()
        .replace([' ', '-', '_', '.', ':', ',', ';', '/'], "")
}

fn exact_alias(s: &str) -> Option<String> {
    Some(match s {
        // ── Key exchange / groups ──
        "x25519" | "curve25519" | "29" => "x25519".into(),
        "x448" | "30" => "x448".into(),
        "secp256r1" | "prime256v1" | "p256" | "nistp256" | "19" | "23" | "24" => "secp256r1".into(),
        "secp384r1" | "p384" | "nistp384" | "20" | "25" => "secp384r1".into(),
        "secp521r1" | "p521" | "nistp521" | "21" | "26" => "secp521r1".into(),
        "sect163k1" | "1" => "sect163k1".into(),
        "sect163r1" | "2" => "sect163r1".into(),
        "sect163r2" | "3" => "sect163r2".into(),
        "sect193r1" | "4" => "sect193r1".into(),
        "sect193r2" | "5" => "sect193r2".into(),
        "sect233k1" | "6" => "sect233k1".into(),
        "sect233r1" | "7" => "sect233r1".into(),
        "sect239k1" | "8" => "sect239k1".into(),
        "sect283k1" | "9" => "sect283k1".into(),
        "sect283r1" | "10" => "sect283r1".into(),
        "sect409k1" | "11" => "sect409k1".into(),
        "sect409r1" | "12" => "sect409r1".into(),
        "sect571k1" | "13" => "sect571k1".into(),
        "sect571r1" | "14" => "sect571r1".into(),
        "brainpoolp256r1" | "27" => "brainpoolp256r1".into(),
        "brainpoolp384r1" | "28" => "brainpoolp384r1".into(),
        "brainpoolp512r1" | "31" => "brainpoolp512r1".into(),
        "ffdhe2048" | "256" => "ffdhe2048".into(),
        "ffdhe3072" | "257" => "ffdhe3072".into(),
        "ffdhe4096" | "258" => "ffdhe4096".into(),
        "ffdhe6144" | "259" => "ffdhe6144".into(),
        "ffdhe8192" | "260" => "ffdhe8192".into(),
        "ecdhe" | "ecdh" | "ecdhersa" | "ecdheecdsa" | "ecdhepsk" => "ecdhe".into(),
        "dhe" | "dhera" | "dhepsk" | "dh" => "dhe".into(),
        "rsakex" | "rsaencryption" | "rsaexport" => "rsakex".into(),
        // ── PQC KEX ──
        "mlkem512" | "kyber512" | "kyber51290s" => "mlkem512".into(),
        "mlkem768" | "kyber768" | "kyber76890s" => "mlkem768".into(),
        "mlkem1024" | "kyber1024" | "kyber102490s" => "mlkem1024".into(),
        "ntruhps2048509" | "ntruhps2048677" | "ntruhps4096821" | "ntruhrss701" | "ntruhrss1373"
        | "ntru" => "ntru".into(),
        "bikel1" | "bikel3" | "bikel5" | "bike" => "bike".into(),
        "hqc128" | "hqc192" | "hqc256" | "hqc" => "hqc".into(),
        "frodo640aes" | "frodo640shake" | "frodo976aes" | "frodo976shake" | "frodo1344aes"
        | "frodo1344shake" | "frodo" => "frodo".into(),
        "sntrup761" | "sntrup857" | "sntrup1277" => "sntrup761".into(),
        // ── Hybrid KEX (IANA TLS Supported Groups) ──
        "x25519mlkem768" | "x25519kyber768" | "x25519kyber768draft00" | "4588" | "0x11ec"
        | "25497" | "0x6399" => "x25519mlkem768".into(),
        "x25519mlkem1024" | "x25519kyber1024" => "x25519mlkem1024".into(),
        "secp256r1mlkem768" | "p256mlkem768" | "secp256r1kyber768" | "4587" | "0x11eb" => {
            "secp256r1mlkem768".into()
        }
        "secp384r1mlkem1024" | "p384mlkem1024" | "4589" | "0x11ed" => "secp384r1mlkem1024".into(),
        "x448mlkem1024" | "x448kyber1024" | "4590" | "0x11ee" => "x448mlkem1024".into(),
        // ── PQC auth ──
        "mldsa44" | "dilithium2" | "dilithium2aes" => "mldsa44".into(),
        "mldsa65" | "dilithium3" | "dilithium3aes" => "mldsa65".into(),
        "mldsa87" | "dilithium5" | "dilithium5aes" => "mldsa87".into(),
        "slhdsa" | "slhdsa128f" | "slhdsa128s" | "slhdsa256f" | "slhdsa256s" | "sphincs"
        | "sphincs+" | "sphincs128f" | "sphincs128s" | "sphincs192f" | "sphincs192s"
        | "sphincs256f" | "sphincs256s" => "slhdsa".into(),
        "falcon512" | "falcon1024" | "falcon" => "falcon512".into(),
        // ── Bulk encryption ──
        "aes256gcm" | "tlsaes256gcmsha384" | "aes256gcmsha384" => "aes256gcm".into(),
        "aes128gcm" | "tlsaes128gcmsha256" | "aes128gcmsha256" => "aes128gcm".into(),
        "aes128ccm" | "tlsaes128ccmsha256" | "aes128ccmsha256" => "aes128ccm".into(),
        "aes128ccm8" | "tlsaes128ccm8sha256" => "aes128ccm8".into(),
        "aes256cbc" | "aes256cbcsha" | "aes256cbcsha256" | "aes256cbcsha384" => "aes256cbc".into(),
        "aes128cbc" | "aes128cbcsha" | "aes128cbcsha256" => "aes128cbc".into(),
        "chacha20poly1305" | "tlschacha20poly1305sha256" | "chacha20" | "chacha" => {
            "chacha20poly1305".into()
        }
        "3des" | "desede" | "desede3" | "3desede" => "3des".into(),
        "rc4" | "arcfour" | "rc4128" => "rc4".into(),
        "null" | "nullcipher" | "tlsnullwithnullnull" => "null".into(),
        "aes128ctr" | "aes256ctr" => {
            if s.contains("256") {
                "aes256ctr".into()
            } else {
                "aes128ctr".into()
            }
        }
        // ── Authentication / signatures ──
        "rsa" | "rsapss" | "rsassa" | "rsapkcs1" => "rsa".into(),
        "rsa1024" => "rsa1024".into(),
        "rsa2048" => "rsa2048".into(),
        "rsa3072" => "rsa3072".into(),
        "rsa4096" => "rsa4096".into(),
        "rsa8192" => "rsa8192".into(),
        "ecdsa" | "ecdsasecp256r1" | "ecdsasecp384r1" | "ecdsasecp521r1" => "ecdsa".into(),
        "ed25519" => "ed25519".into(),
        "ed448" => "ed448".into(),
        "dsa" | "dsasha1" | "dsasha256" => "dsa".into(),
        "hmacsha256" | "hmac-sha256" => "hmacsha256".into(),
        // ── Hashes (from cipher suite suffixes) ──
        "sha256" | "sha384" | "sha512" | "sha1" | "md5" => s.to_string(),
        _ => return map_cipher_code(s),
    })
}

fn map_cipher_code(s: &str) -> Option<String> {
    if let Some(hex) = s.strip_prefix("0x") {
        let code = u16::from_str_radix(hex, 16).ok()?;
        return cipher_code_to_id(code).map(String::from);
    }
    if s.chars().all(|c| c.is_ascii_digit()) && !s.is_empty() && s.len() <= 5 {
        let decimal = s.parse::<u16>().ok()?;
        if let Some(id) = cipher_code_to_id(decimal) {
            return Some(id.into());
        }
    }
    if s.chars().all(|c| c.is_ascii_hexdigit()) && (s.len() == 4 || s.len() == 5) {
        let code = u16::from_str_radix(s, 16).ok()?;
        return cipher_code_to_id(code).map(String::from);
    }
    None
}

fn cipher_code_to_id(code: u16) -> Option<&'static str> {
    Some(match code {
        // TLS 1.3 (IANA decimal equivalents: 4865–4869)
        0x1301 => "aes128gcm",
        0x1302 => "aes256gcm",
        0x1303 => "chacha20poly1305",
        0x1304 => "aes128ccm",
        0x1305 => "aes128ccm8",
        // TLS 1.2 — RSA key transport
        0x002f => "rc4",
        0x0035 => "aes256cbc",
        0x003c => "rc4",
        0x009c => "aes128gcm",
        0x009d => "aes256gcm",
        0x000a => "3des",
        // TLS 1.2 — ECDHE
        0xc013 => "aes128cbc",
        0xc014 => "aes256cbc",
        0xc027 => "aes128cbc",
        0xc028 => "aes256cbc",
        0xc02f => "aes128gcm",
        0xc030 => "aes256gcm",
        0xc02b => "aes128gcm",
        0xc02c => "aes256gcm",
        0xcca8 => "chacha20poly1305",
        0xcca9 => "chacha20poly1305",
        0xc009 => "aes128cbc",
        0xc00a => "aes256cbc",
        0xc023 => "aes128cbc",
        0xc024 => "aes256cbc",
        // TLS 1.2 — DHE
        0x0033 => "3des",
        0x0039 => "aes256cbc",
        0x009e => "aes128gcm",
        0x009f => "aes256gcm",
        0x0067 => "aes128cbc",
        0x006b => "aes256cbc",
        // TLS 1.2 — PSK / other
        0x008c => "rc4",
        0x008b => "rc4",
        _ => return None,
    })
}

fn infer_id(s: &str) -> String {
    // Hybrid combinations first (longest match wins).
    for (needle, id) in [
        ("x25519mlkem768", "x25519mlkem768"),
        ("x25519kyber768draft00", "x25519mlkem768"),
        ("x25519kyber768", "x25519mlkem768"),
        ("x25519mlkem1024", "x25519mlkem1024"),
        ("secp256r1mlkem768", "secp256r1mlkem768"),
        ("p256mlkem768", "secp256r1mlkem768"),
        ("secp256r1kyber768", "secp256r1mlkem768"),
        ("secp384r1mlkem1024", "secp384r1mlkem1024"),
        ("x448mlkem1024", "x448mlkem1024"),
    ] {
        if s.contains(needle) {
            return id.into();
        }
    }

    // PQC tokens.
    for (needle, id) in [
        ("mlkem1024", "mlkem1024"),
        ("kyber1024", "mlkem1024"),
        ("mlkem768", "mlkem768"),
        ("kyber768", "mlkem768"),
        ("mlkem512", "mlkem512"),
        ("kyber512", "mlkem512"),
        ("mldsa87", "mldsa87"),
        ("dilithium5", "mldsa87"),
        ("mldsa65", "mldsa65"),
        ("dilithium3", "mldsa65"),
        ("mldsa44", "mldsa44"),
        ("dilithium2", "mldsa44"),
        ("sphincs", "slhdsa"),
        ("slhdsa", "slhdsa"),
        ("falcon1024", "falcon512"),
        ("falcon512", "falcon512"),
        ("falcon", "falcon512"),
        ("frodo1344", "frodo"),
        ("frodo976", "frodo"),
        ("frodo640", "frodo"),
        ("frodo", "frodo"),
        ("ntruhrss", "ntru"),
        ("ntruhps", "ntru"),
        ("ntru", "ntru"),
        ("bikel5", "bike"),
        ("bikel3", "bike"),
        ("bikel1", "bike"),
        ("bike", "bike"),
        ("hqc256", "hqc"),
        ("hqc192", "hqc"),
        ("hqc128", "hqc"),
        ("sntrup", "sntrup761"),
    ] {
        if s.contains(needle) {
            return id.into();
        }
    }

    // Named groups / curves.
    for (needle, id) in [
        ("brainpoolp512r1", "brainpoolp512r1"),
        ("brainpoolp384r1", "brainpoolp384r1"),
        ("brainpoolp256r1", "brainpoolp256r1"),
        ("secp521r1", "secp521r1"),
        ("secp384r1", "secp384r1"),
        ("secp256r1", "secp256r1"),
        ("prime256v1", "secp256r1"),
        ("nistp521", "secp521r1"),
        ("nistp384", "secp384r1"),
        ("nistp256", "secp256r1"),
        ("curve25519", "x25519"),
        ("x448", "x448"),
        ("x25519", "x25519"),
        ("ffdhe8192", "ffdhe8192"),
        ("ffdhe6144", "ffdhe6144"),
        ("ffdhe4096", "ffdhe4096"),
        ("ffdhe3072", "ffdhe3072"),
        ("ffdhe2048", "ffdhe2048"),
    ] {
        if s.contains(needle) {
            return id.into();
        }
    }

    // Bulk ciphers inside TLS/SSH cipher suite strings.
    if s.contains("chacha20poly1305") || s.contains("chacha") {
        return "chacha20poly1305".into();
    }
    if s.contains("aes256gcm") {
        return "aes256gcm".into();
    }
    if s.contains("aes128gcm") {
        return "aes128gcm".into();
    }
    if s.contains("aes256cbc") {
        return "aes256cbc".into();
    }
    if s.contains("aes128cbc") {
        return "aes128cbc".into();
    }
    if s.contains("aes128ccm8") {
        return "aes128ccm8".into();
    }
    if s.contains("aes128ccm") {
        return "aes128ccm".into();
    }
    if s.contains("aes256ctr") {
        return "aes256ctr".into();
    }
    if s.contains("aes128ctr") {
        return "aes128ctr".into();
    }
    if s.contains("3des") || s.contains("desede") {
        return "3des".into();
    }
    if s.contains("rc4") || s.contains("arcfour") {
        return "rc4".into();
    }

    // KEX hints inside cipher suite names.
    if s.contains("ecdhe") || s.contains("ecdh") {
        return "ecdhe".into();
    }
    if s.contains("dhe") || s.contains("ffdhe") {
        return "dhe".into();
    }
    if s.contains("ed448") {
        return "ed448".into();
    }
    if s.contains("ed25519") {
        return "ed25519".into();
    }
    if s.contains("ecdsa") {
        return "ecdsa".into();
    }
    if s.contains("rsapss") || s.contains("rsassa") || (s.contains("rsa") && s.contains("with")) {
        return "rsa".into();
    }
    if s.contains("sha384") {
        return "sha384".into();
    }
    if s.contains("sha256") {
        return "sha256".into();
    }
    if s.contains("sha512") {
        return "sha512".into();
    }
    if s.contains("sha1") {
        return "sha1".into();
    }
    if s.contains("md5") {
        return "md5".into();
    }

    s.to_string()
}

fn lookup(id: &str) -> Option<Algorithm> {
    Some(match id {
        // ── Classical key exchange ──
        "x25519" => Algorithm::classical_kex("x25519", "X25519"),
        "x448" => Algorithm::classical_kex("x448", "X448"),
        "secp256r1" => Algorithm::classical_kex("secp256r1", "secp256r1"),
        "secp384r1" => Algorithm::classical_kex("secp384r1", "secp384r1"),
        "secp521r1" => Algorithm::classical_kex("secp521r1", "secp521r1"),
        "sect163k1" => Algorithm::classical_kex("sect163k1", "sect163k1"),
        "sect163r1" => Algorithm::classical_kex("sect163r1", "sect163r1"),
        "sect163r2" => Algorithm::classical_kex("sect163r2", "sect163r2"),
        "sect193r1" => Algorithm::classical_kex("sect193r1", "sect193r1"),
        "sect193r2" => Algorithm::classical_kex("sect193r2", "sect193r2"),
        "sect233k1" => Algorithm::classical_kex("sect233k1", "sect233k1"),
        "sect233r1" => Algorithm::classical_kex("sect233r1", "sect233r1"),
        "sect239k1" => Algorithm::classical_kex("sect239k1", "sect239k1"),
        "sect283k1" => Algorithm::classical_kex("sect283k1", "sect283k1"),
        "sect283r1" => Algorithm::classical_kex("sect283r1", "sect283r1"),
        "sect409k1" => Algorithm::classical_kex("sect409k1", "sect409k1"),
        "sect409r1" => Algorithm::classical_kex("sect409r1", "sect409r1"),
        "sect571k1" => Algorithm::classical_kex("sect571k1", "sect571k1"),
        "sect571r1" => Algorithm::classical_kex("sect571r1", "sect571r1"),
        "brainpoolp256r1" => Algorithm::classical_kex("brainpoolp256r1", "brainpoolP256r1"),
        "brainpoolp384r1" => Algorithm::classical_kex("brainpoolp384r1", "brainpoolP384r1"),
        "brainpoolp512r1" => Algorithm::classical_kex("brainpoolp512r1", "brainpoolP512r1"),
        "ffdhe2048" => Algorithm::classical_kex("ffdhe2048", "ffdhe2048"),
        "ffdhe3072" => Algorithm::classical_kex("ffdhe3072", "ffdhe3072"),
        "ffdhe4096" => Algorithm::classical_kex("ffdhe4096", "ffdhe4096"),
        "ffdhe6144" => Algorithm::classical_kex("ffdhe6144", "ffdhe6144"),
        "ffdhe8192" => Algorithm::classical_kex("ffdhe8192", "ffdhe8192"),
        "ecdhe" => Algorithm::classical_kex("ecdhe", "ECDHE"),
        "dhe" => Algorithm::classical_kex("dhe", "DHE"),
        "rsakex" => Algorithm::classical_kex("rsakex", "RSA-KEX"),
        // ── PQC key exchange ──
        "mlkem512" => Algorithm::mlkem("mlkem512", "ML-KEM-512"),
        "mlkem768" => Algorithm::mlkem("mlkem768", "ML-KEM-768"),
        "mlkem1024" => Algorithm::mlkem("mlkem1024", "ML-KEM-1024"),
        "ntru" => Algorithm::pqc_kex("ntru", "NTRU"),
        "bike" => Algorithm::pqc_kex("bike", "BIKE"),
        "hqc" => Algorithm::pqc_kex("hqc", "HQC"),
        "frodo" => Algorithm::pqc_kex("frodo", "FrodoKEM"),
        "sntrup761" => Algorithm::pqc_kex("sntrup761", "sntrup761"),
        // ── Hybrid key exchange ──
        "x25519mlkem768" => Algorithm::hybrid_kex("x25519mlkem768", "X25519MLKEM768"),
        "x25519mlkem1024" => Algorithm::hybrid_kex("x25519mlkem1024", "X25519MLKEM1024"),
        "secp256r1mlkem768" => Algorithm::hybrid_kex("secp256r1mlkem768", "SecP256r1MLKEM768"),
        "secp384r1mlkem1024" => {
            Algorithm::hybrid_kex("secp384r1mlkem1024", "SecP384r1MLKEM1024")
        }
        "x448mlkem1024" => Algorithm::hybrid_kex("x448mlkem1024", "X448MLKEM1024"),
        // ── PQC authentication ──
        "mldsa44" => Algorithm::mldsa("mldsa44", "ML-DSA-44"),
        "mldsa65" => Algorithm::mldsa("mldsa65", "ML-DSA-65"),
        "mldsa87" => Algorithm::mldsa("mldsa87", "ML-DSA-87"),
        "slhdsa" => Algorithm::pqc_auth("slhdsa", "SLH-DSA"),
        "falcon512" => Algorithm::pqc_auth("falcon512", "Falcon-512"),
        // ── Bulk encryption ──
        "aes256gcm" => Algorithm::classical_bulk("aes256gcm", "AES-256-GCM"),
        "aes128gcm" => Algorithm::classical_bulk("aes128gcm", "AES-128-GCM"),
        "aes128ccm" => Algorithm::classical_bulk("aes128ccm", "AES-128-CCM"),
        "aes128ccm8" => Algorithm::classical_bulk("aes128ccm8", "AES-128-CCM-8"),
        "aes256cbc" => Algorithm::classical_bulk("aes256cbc", "AES-256-CBC"),
        "aes128cbc" => Algorithm::classical_bulk("aes128cbc", "AES-128-CBC"),
        "chacha20poly1305" => Algorithm::classical_bulk("chacha20poly1305", "ChaCha20-Poly1305"),
        "aes128ctr" => Algorithm::classical_bulk("aes128ctr", "AES-128-CTR"),
        "aes256ctr" => Algorithm::classical_bulk("aes256ctr", "AES-256-CTR"),
        "3des" => Algorithm::classical_bulk("3des", "3DES"),
        "rc4" => Algorithm::classical_bulk("rc4", "RC4"),
        "null" => Algorithm::classical_bulk("null", "NULL"),
        // ── Authentication ──
        "rsa" => Algorithm::classical_auth("rsa", "RSA"),
        "rsa1024" => Algorithm::classical_auth("rsa1024", "RSA-1024"),
        "rsa2048" => Algorithm::classical_auth("rsa2048", "RSA-2048"),
        "rsa3072" => Algorithm::classical_auth("rsa3072", "RSA-3072"),
        "rsa4096" => Algorithm::classical_auth("rsa4096", "RSA-4096"),
        "rsa8192" => Algorithm::classical_auth("rsa8192", "RSA-8192"),
        "ecdsa" => Algorithm::classical_auth("ecdsa", "ECDSA"),
        "ed25519" => Algorithm::classical_auth("ed25519", "Ed25519"),
        "ed448" => Algorithm::classical_auth("ed448", "Ed448"),
        "dsa" => Algorithm::classical_auth("dsa", "DSA"),
        "hmacsha256" => Algorithm::classical_auth("hmacsha256", "HMAC-SHA256"),
        // ── Hashes ──
        "sha256" => Algorithm::hash("sha256", "SHA-256"),
        "sha384" => Algorithm::hash("sha384", "SHA-384"),
        "sha512" => Algorithm::hash("sha512", "SHA-512"),
        "sha1" => Algorithm::hash("sha1", "SHA-1"),
        "md5" => Algorithm::hash("md5", "MD5"),
        _ => return None,
    })
}

fn looks_like_crypto_token(id: &str, raw: &str) -> bool {
    let s = id;
    let u = raw.to_ascii_uppercase();
    u.contains("TLS_")
        || u.contains("AES")
        || u.contains("CHACHA")
        || u.contains("POLY1305")
        || s.contains("x25519")
        || s.contains("x448")
        || s.contains("mlkem")
        || s.contains("kyber")
        || s.contains("mldsa")
        || s.contains("dilithium")
        || s.contains("slhdsa")
        || s.contains("sphincs")
        || s.contains("ecdhe")
        || s.contains("ecdh")
        || s.contains("ecdsa")
        || s.contains("rsa")
        || s.contains("secp")
        || s.contains("ffdhe")
        || s.contains("ed25519")
        || s.contains("ed448")
        || s.contains("ntru")
        || s.contains("falcon")
}

fn inferred_algorithm(id: &str, raw: &str) -> Algorithm {
    let hybrid = (id.contains("mlkem") || id.contains("kyber"))
        && (id.contains("x25519") || id.contains("x448") || id.contains("secp") || id.contains("p256"));
    let pqc = id.contains("mlkem")
        || id.contains("kyber")
        || id.contains("mldsa")
        || id.contains("dilithium")
        || id.contains("slhdsa")
        || id.contains("sphincs")
        || id.contains("falcon")
        || id.contains("ntru");
    let family = if id.contains("aes")
        || id.contains("chacha")
        || id.contains("gcm")
        || id.contains("poly1305")
    {
        AlgorithmFamily::BulkEncryption
    } else if id.contains("rsa")
        || id.contains("ecdsa")
        || id.contains("mldsa")
        || id.contains("dilithium")
        || id.contains("ed25519")
        || id.contains("ed448")
        || id.contains("slhdsa")
    {
        AlgorithmFamily::Authentication
    } else if id.contains("sha") || id.contains("md5") {
        AlgorithmFamily::Hash
    } else {
        AlgorithmFamily::KeyExchange
    };
    Algorithm {
        id: id.into(),
        name: raw.trim().to_string(),
        family,
        is_pqc: pqc,
        is_classical: !pqc || hybrid,
        is_hybrid: hybrid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalize_name(raw: &str) -> String {
        Algorithm::normalize_name(raw)
    }

    fn known(id: &str) -> Option<Algorithm> {
        Algorithm::known(id)
    }

    #[test]
    fn normalizes_tls13_cipher_names() {
        assert_eq!(
            normalize_name("TLS_AES_256_GCM_SHA384"),
            "aes256gcm"
        );
        assert_eq!(
            normalize_name("TLS_AES_128_GCM_SHA256"),
            "aes128gcm"
        );
        assert!(known(&normalize_name("TLS_CHACHA20_POLY1305_SHA256")).is_some());
    }

    #[test]
    fn normalizes_tls13_cipher_hex() {
        assert_eq!(normalize_name("0x1301"), "aes128gcm");
        assert_eq!(normalize_name("0x1302"), "aes256gcm");
        assert_eq!(normalize_name("4865"), "aes128gcm");
    }

    #[test]
    fn normalizes_group_numeric_and_hybrid() {
        assert_eq!(normalize_name("29"), "x25519");
        assert_eq!(normalize_name("4588"), "x25519mlkem768");
        assert_eq!(normalize_name("4587"), "secp256r1mlkem768");
        assert_eq!(normalize_name("x25519kyber768draft00"), "x25519mlkem768");
        assert_eq!(normalize_name("x25519 (29)"), "x25519");
    }

    #[test]
    fn normalizes_tls12_ecdhe_suite() {
        let id = normalize_name("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        assert!(known(&id).is_some());
    }

    #[test]
    fn hybrid_still_classifies() {
        let id = normalize_name("X25519MLKEM768");
        let alg = known(&id).unwrap();
        assert!(alg.is_hybrid);
    }

    #[test]
    fn from_detected_canonicalizes_aliases() {
        assert_eq!(
            Algorithm::from_detected("X25519-ML-KEM-768").unwrap().name,
            "X25519MLKEM768"
        );
        assert_eq!(
            Algorithm::from_detected("Kyber768").unwrap().name,
            "ML-KEM-768"
        );
        assert_eq!(
            Algorithm::from_detected("ML-KEM-768").unwrap().name,
            "ML-KEM-768"
        );
        assert_eq!(
            Algorithm::from_detected("TLS_AES_256_GCM_SHA384").unwrap().name,
            "AES-256-GCM"
        );
        assert!(Algorithm::from_detected("tcp").is_none());
        assert!(Algorithm::from_detected("").is_none());
        assert!(Algorithm::from_detected(
            "Insufficient packet evidence — handshake or algorithm metadata was not parsed; port numbers are not used to guess PQC or Classical"
        )
        .is_none());
    }
}
