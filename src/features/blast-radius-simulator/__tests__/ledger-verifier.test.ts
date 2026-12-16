import { describe, expect, test } from "bun:test";
import {
  flipOneByteInLedger,
  generateSampleSignedLedger,
  verifyReceiptdLedgerJsonl,
} from "../lib/ledger-verifier";

describe("client-side receiptd WebCrypto ledger verifier", () => {
  test("verifies a generated Ed25519-signed ledger and catches 1-byte tamper", async () => {
    const { jsonl, publicKeyB64 } = await generateSampleSignedLedger();

    const ok = await verifyReceiptdLedgerJsonl(jsonl, publicKeyB64);
    expect(ok.authentic).toBe(true);
    expect(ok.receiptCount).toBe(3);
    expect(ok.failedSeq).toBeNull();

    const tampered = flipOneByteInLedger(jsonl);
    const bad = await verifyReceiptdLedgerJsonl(tampered, publicKeyB64);
    expect(bad.authentic).toBe(false);
    expect(bad.failedSeq).toBe(2);
    expect(bad.reason).toContain("#2");
  });
});
