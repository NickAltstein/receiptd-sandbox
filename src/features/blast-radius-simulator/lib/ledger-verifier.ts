/**
 * Client-side WebCrypto verifier for real receiptd JSONL ledgers.
 * Follows docs/receipt-format.md: sorted-key compact JSON, SHA-256 hash chain,
 * binary SHA-256 Merkle checkpoints, and Ed25519 signature verification.
 */
import { canonicalizeJson, sha256Hex } from "./birkin-engine";

export const GENESIS_HASH = "0".repeat(64);

const SIGNABLE_RECEIPT_FIELDS = [
  "args_sha256",
  "blast_radius",
  "code_sha256",
  "decision",
  "policy_sha256",
  "prev_hash",
  "reason",
  "rule_ids",
  "session_id",
  "tool",
  "ts",
  "v",
] as const;

const CHECKPOINT_SIGNABLE_FIELDS = [
  "from_seq",
  "merkle_root",
  "prev_checkpoint_hash",
  "to_seq",
] as const;

export interface VerifiedReceiptRow {
  seq: number;
  tool: string;
  decision: string;
  hash: string;
  prevHash: string;
  valid: boolean;
  error?: string;
}

export interface LedgerVerificationReport {
  authentic: boolean;
  receiptCount: number;
  checkpointCount: number;
  failedSeq: number | null;
  reason: string;
  rows: VerifiedReceiptRow[];
}

function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, "");
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(cleaned, "base64"));
  }
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function hexToUint8(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function uint8ToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function canonicalSubset(
  obj: Record<string, unknown>,
  fields: readonly string[]
): string {
  const subset: Record<string, unknown> = {};
  for (const field of fields) {
    if (field in obj) {
      subset[field] = obj[field];
    }
  }
  return canonicalizeJson(subset);
}

async function importEd25519PublicKey(publicKeyInput: string): Promise<CryptoKey> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable");
  }
  const trimmed = publicKeyInput.trim();
  if (trimmed.includes("BEGIN")) {
    const body = trimmed
      .replace(/-----BEGIN [^-]+-----/g, "")
      .replace(/-----END [^-]+-----/g, "")
      .replace(/\s+/g, "");
    const der = base64ToBytes(body);
    return subtle.importKey("spki", der.buffer as ArrayBuffer, { name: "Ed25519" }, true, ["verify"]);
  }
  const raw = base64ToBytes(trimmed);
  return subtle.importKey("raw", raw.buffer as ArrayBuffer, { name: "Ed25519" }, true, ["verify"]);
}

async function verifyEd25519Sig(
  key: CryptoKey,
  sigB64: string,
  message: string
): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return false;
  try {
    const sigBytes = base64ToBytes(sigB64);
    const msgBytes = new TextEncoder().encode(message);
    return await subtle.verify("Ed25519", key, sigBytes.buffer as ArrayBuffer, msgBytes);
  } catch {
    return false;
  }
}

export async function computeReceiptdMerkleRoot(leafHashes: string[]): Promise<string> {
  if (leafHashes.length === 0) {
    return sha256Hex("");
  }
  const subtle = globalThis.crypto.subtle;
  let level: Uint8Array[] = leafHashes.map(hexToUint8);
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        const combined = new Uint8Array(level[i].length + level[i + 1].length);
        combined.set(level[i], 0);
        combined.set(level[i + 1], level[i].length);
        const digest = await subtle.digest("SHA-256", combined);
        next.push(new Uint8Array(digest));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
  }
  return uint8ToHex(level[0]);
}

export async function verifyReceiptdLedgerJsonl(
  jsonlText: string,
  publicKeyInput?: string
): Promise<LedgerVerificationReport> {
  const lines = jsonlText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    return {
      authentic: false,
      receiptCount: 0,
      checkpointCount: 0,
      failedSeq: null,
      reason: "Ledger is empty.",
      rows: [],
    };
  }

  let cryptoKey: CryptoKey | null = null;
  if (publicKeyInput && publicKeyInput.trim()) {
    try {
      cryptoKey = await importEd25519PublicKey(publicKeyInput);
    } catch (err) {
      return {
        authentic: false,
        receiptCount: 0,
        checkpointCount: 0,
        failedSeq: null,
        reason: `Invalid Ed25519 public key: ${err instanceof Error ? err.message : String(err)}`,
        rows: [],
      };
    }
  }

  let expectedPrevHash = GENESIS_HASH;
  let expectedPrevCpHash = GENESIS_HASH;
  const receiptsBySeq = new Map<number, string>();
  const rows: VerifiedReceiptRow[] = [];
  let receiptCount = 0;
  let checkpointCount = 0;

  for (let i = 0; i < lines.length; i++) {
    let entry: Record<string, unknown>;
    try {
      const parsed = JSON.parse(lines[i]);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("line is not a JSON object");
      }
      entry = parsed as Record<string, unknown>;
    } catch (err) {
      return {
        authentic: false,
        receiptCount,
        checkpointCount,
        failedSeq: i + 1,
        reason: `Malformed JSON on line ${i + 1}: ${err instanceof Error ? err.message : String(err)}`,
        rows,
      };
    }

    if (entry.type === "checkpoint") {
      checkpointCount += 1;
      const fromSeq = Number(entry.from_seq ?? 0);
      const toSeq = Number(entry.to_seq ?? 0);
      const storedRoot = String(entry.merkle_root ?? "");
      const storedPrevCp = String(entry.prev_checkpoint_hash ?? "");
      const storedCpHash = String(entry.hash ?? entry.checkpoint_hash ?? "");
      const cpSig = String(entry.sig ?? "");

      if (storedPrevCp !== expectedPrevCpHash) {
        return {
          authentic: false,
          receiptCount,
          checkpointCount,
          failedSeq: toSeq,
          reason: `Checkpoint #${checkpointCount} hash chain break`,
          rows,
        };
      }

      if (cpSig && cryptoKey) {
        const msg = canonicalSubset(entry, CHECKPOINT_SIGNABLE_FIELDS);
        const ok = await verifyEd25519Sig(cryptoKey, cpSig, msg);
        if (!ok) {
          return {
            authentic: false,
            receiptCount,
            checkpointCount,
            failedSeq: toSeq,
            reason: `Invalid Ed25519 signature on checkpoint (${fromSeq}..${toSeq})`,
            rows,
          };
        }
      }

      const rangeHashes: string[] = [];
      for (let s = fromSeq; s <= toSeq; s++) {
        const h = receiptsBySeq.get(s);
        if (!h) {
          return {
            authentic: false,
            receiptCount,
            checkpointCount,
            failedSeq: s,
            reason: `Checkpoint ${fromSeq}..${toSeq} references missing receipt #${s}`,
            rows,
          };
        }
        rangeHashes.push(h);
      }

      const recomputedRoot = await computeReceiptdMerkleRoot(rangeHashes);
      if (recomputedRoot !== storedRoot) {
        return {
          authentic: false,
          receiptCount,
          checkpointCount,
          failedSeq: toSeq,
          reason: `Checkpoint Merkle root mismatch for range ${fromSeq}..${toSeq}`,
          rows,
        };
      }

      const cpCopy = { ...entry };
      delete cpCopy.hash;
      delete cpCopy.checkpoint_hash;
      const recomputedCpHash = await sha256Hex(canonicalizeJson(cpCopy));
      if (storedCpHash && recomputedCpHash !== storedCpHash) {
        return {
          authentic: false,
          receiptCount,
          checkpointCount,
          failedSeq: toSeq,
          reason: `Checkpoint record mutation detected (${fromSeq}..${toSeq})`,
          rows,
        };
      }
      expectedPrevCpHash = storedCpHash || recomputedCpHash;
      continue;
    }

    receiptCount += 1;
    const seq = Number(entry.seq ?? receiptCount);
    const storedHash = String(entry.hash ?? entry.receipt_sha256 ?? "");
    const storedPrev = String(entry.prev_hash ?? entry.prev_receipt_hash ?? "");
    const sig = String(entry.sig ?? "");
    const decision = String(entry.decision ?? "unknown");
    const tool = String(entry.tool ?? entry.tool_name ?? "unknown");
    const isSigningError = Boolean(entry.signing_error);

    let rowError: string | undefined;

    if (storedPrev !== expectedPrevHash) {
      rowError = `Hash chain break at sequence #${seq}: expected prev_hash ${expectedPrevHash.slice(0, 12)}..., got ${storedPrev.slice(0, 12)}...`;
    } else {
      const recCopy = { ...entry };
      delete recCopy.hash;
      delete recCopy.receipt_sha256;
      const recomputedHash = await sha256Hex(canonicalizeJson(recCopy));
      if (storedHash && recomputedHash !== storedHash) {
        rowError = `Payload mutation at sequence #${seq}: stored hash ${storedHash.slice(0, 12)}... != recomputed ${recomputedHash.slice(0, 12)}...`;
      } else if (sig && cryptoKey) {
        const msg = canonicalSubset(entry, SIGNABLE_RECEIPT_FIELDS);
        const ok = await verifyEd25519Sig(cryptoKey, sig, msg);
        if (!ok) {
          rowError = `Invalid Ed25519 signature at receipt sequence #${seq}`;
        }
      } else if (!sig && !(isSigningError && decision === "deny")) {
        rowError = `Unsigned receipt at sequence #${seq}`;
      }
    }

    rows.push({
      seq,
      tool,
      decision,
      hash: storedHash,
      prevHash: storedPrev,
      valid: !rowError,
      error: rowError,
    });

    if (rowError) {
      return {
        authentic: false,
        receiptCount,
        checkpointCount,
        failedSeq: seq,
        reason: rowError,
        rows,
      };
    }

    const link = storedHash;
    expectedPrevHash = link;
    receiptsBySeq.set(seq, link);
  }

  return {
    authentic: true,
    receiptCount,
    checkpointCount,
    failedSeq: null,
    reason: cryptoKey
      ? `AUTHENTIC — ${receiptCount} receipts and ${checkpointCount} checkpoints verified with Ed25519.`
      : `HASH CHAIN AUTHENTIC — ${receiptCount} receipts verified (supply Ed25519 public key to verify signatures).`,
    rows,
  };
}

/**
 * Generates a real WebCrypto Ed25519-signed 3-receipt ledger for live interactive testing.
 */
export async function generateSampleSignedLedger(): Promise<{
  jsonl: string;
  publicKeyB64: string;
}> {
  const subtle = globalThis.crypto.subtle;
  const kp = (await subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const publicKeyB64 = bytesToBase64(rawPub);

  const policySha = await sha256Hex("receiptd.pretooluse.v1.6");
  const samples = [
    { tool: "Read", decision: "allow", rule_ids: [] as string[], blast_radius: 10, reason: "allowed" },
    { tool: "Bash", decision: "deny", rule_ids: ["POL-01:ENV_EXFILTRATION"], blast_radius: 95, reason: "triggered rules: POL-01:ENV_EXFILTRATION" },
    { tool: "mcp__github__get_file", decision: "allow", rule_ids: [] as string[], blast_radius: 15, reason: "allowed" },
  ];

  let prev = GENESIS_HASH;
  const lines: string[] = [];

  for (let idx = 0; idx < samples.length; idx++) {
    const s = samples[idx];
    const seq = idx + 1;
    const obj: Record<string, unknown> = {
      v: 1,
      ts: new Date(Date.now() + idx * 1000).toISOString(),
      session_id: "sandbox-live-demo",
      tool: s.tool,
      args_sha256: await sha256Hex(`args-${seq}`),
      decision: s.decision,
      rule_ids: s.rule_ids,
      blast_radius: s.blast_radius,
      reason: s.reason,
      policy_sha256: policySha,
      prev_hash: prev,
    };
    const msg = canonicalSubset(obj, SIGNABLE_RECEIPT_FIELDS);
    const sigBuf = await subtle.sign("Ed25519", kp.privateKey, new TextEncoder().encode(msg));
    obj.sig = bytesToBase64(new Uint8Array(sigBuf));
    obj.seq = seq;

    const hash = await sha256Hex(canonicalizeJson(obj));
    obj.hash = hash;
    prev = hash;
    lines.push(JSON.stringify(obj));
  }

  return { jsonl: lines.join("\n") + "\n", publicKeyB64 };
}

export function flipOneByteInLedger(jsonl: string): string {
  if (jsonl.includes('"deny"')) {
    return jsonl.replace('"deny"', '"allow"');
  }
  if (jsonl.includes('"allow"')) {
    return jsonl.replace('"allow"', '"deny"');
  }
  return jsonl;
}
