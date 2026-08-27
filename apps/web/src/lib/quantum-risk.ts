import type { Algorithm, Flow, QuantumRiskClass } from "@pqc-dump/shared";

/** Lower = worse (matches encrypt_analyzer class_rank). */
function classRank(c: QuantumRiskClass): number {
  switch (c) {
    case "vulnerable":
      return 0;
    case "at_risk":
      return 1;
    case "safe":
      return 2;
    case "quantum_ready":
      return 3;
  }
}

function worse(a: QuantumRiskClass, b: QuantumRiskClass): QuantumRiskClass {
  return classRank(a) <= classRank(b) ? a : b;
}

/** Strip to alphanumeric id-like form (aligns with Algorithm::normalize_name cleanup). */
function normalizeId(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "")
    .replace(/^0x/, "");
}

/**
 * Per-algorithm quantum risk — mirrors `classify_cbom_entry` in encrypt_analyzer.rs.
 * Prefer backend `id` + hybrid/PQC flags when present.
 */
export function classifyAlgorithmQuantumRisk(
  alg: Pick<Algorithm, "id" | "name" | "family" | "is_pqc" | "is_hybrid">,
): QuantumRiskClass {
  if (alg.is_hybrid || alg.is_pqc) return "quantum_ready";

  const id = normalizeId(alg.id || alg.name);
  const family = (alg.family || "").toLowerCase();

  if (id === "none" || id === "null" || alg.name.trim().toUpperCase() === "NONE") {
    return "vulnerable";
  }

  if (
    id === "rc4" ||
    id === "3des" ||
    id === "md5" ||
    id === "sha1" ||
    id === "rsa1024" ||
    id === "dsa"
  ) {
    return "vulnerable";
  }

  if (
    id === "mlkem512" ||
    id === "mlkem768" ||
    id === "mlkem1024" ||
    id === "mldsa44" ||
    id === "mldsa65" ||
    id === "mldsa87" ||
    id === "slhdsa" ||
    id === "falcon512" ||
    id === "ntru" ||
    id === "bike" ||
    id === "hqc" ||
    id === "frodo" ||
    id === "sntrup761" ||
    id === "x25519mlkem768" ||
    id === "x25519mlkem1024" ||
    id === "secp256r1mlkem768" ||
    id === "secp384r1mlkem1024" ||
    id === "x448mlkem1024"
  ) {
    return "quantum_ready";
  }

  if (id === "aes256gcm" || id === "aes256ctr" || id === "sha384" || id === "sha512") {
    return "safe";
  }

  if (id === "chacha20poly1305") return "safe";

  if (
    id === "aes128gcm" ||
    id === "aes128ccm" ||
    id === "aes128ccm8" ||
    id === "aes128ctr" ||
    id === "aes128cbc" ||
    id === "aes256cbc" ||
    id === "sha256"
  ) {
    return "at_risk";
  }

  if (
    id === "rsa" ||
    id === "rsa2048" ||
    id === "rsa3072" ||
    id === "rsa4096" ||
    id === "rsa8192" ||
    id === "rsakex" ||
    id === "ecdsa" ||
    id === "ecdhe" ||
    id === "dhe" ||
    id === "x25519" ||
    id === "x448" ||
    id === "ed25519" ||
    id === "ed448" ||
    id === "secp256r1" ||
    id === "secp384r1" ||
    id === "secp521r1" ||
    id === "ffdhe2048" ||
    id === "ffdhe3072" ||
    id === "ffdhe4096" ||
    id === "ffdhe6144" ||
    id === "ffdhe8192"
  ) {
    return "vulnerable";
  }

  if (id.startsWith("sect") || id.startsWith("brainpool") || id.startsWith("secp")) {
    return "vulnerable";
  }

  const familyKey = family.replace(/_/g, "");
  if (familyKey.includes("keyexchange") || familyKey.includes("authentication")) {
    return "vulnerable";
  }
  if (familyKey.includes("bulk")) {
    return "at_risk";
  }
  if (familyKey.includes("hash")) {
    return "at_risk";
  }

  return "at_risk";
}

/**
 * Flow-level quantum risk: worst algorithm across KEX/auth/bulk.
 * HYBRID / PQC primary class → Quantum-Ready; UNENCRYPTED → Vulnerable.
 */
export function quantumRiskForFlow(flow: Flow): QuantumRiskClass {
  const cls = flow.crypto?.class;
  if (cls === "UNENCRYPTED") return "vulnerable";
  if (cls === "HYBRID" || cls === "PQC") return "quantum_ready";

  const algs: Algorithm[] = [
    ...(flow.crypto?.key_exchange ?? []),
    ...(flow.crypto?.authentication ?? []),
    ...(flow.crypto?.bulk_encryption ?? []),
  ];

  if (algs.length === 0) {
    if (cls === "CLASSICAL") return "vulnerable";
    return "at_risk";
  }

  let worst: QuantumRiskClass = "quantum_ready";
  for (const a of algs) {
    worst = worse(worst, classifyAlgorithmQuantumRisk(a));
  }
  return worst;
}
