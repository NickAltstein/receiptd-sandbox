"use client";

import React, { useState, useCallback } from "react";
import {
  verifyReceiptdLedgerJsonl,
  generateSampleSignedLedger,
  flipOneByteInLedger,
  type LedgerVerificationReport,
} from "../lib/ledger-verifier";

export function LedgerDropVerifier() {
  const [ledgerText, setLedgerText] = useState<string>("");
  const [pubkeyText, setPubkeyText] = useState<string>("");
  const [originalLedger, setOriginalLedger] = useState<string>("");
  const [report, setReport] = useState<LedgerVerificationReport | null>(null);
  const [loading, setLoading] = useState<boolean>(false);

  const runVerify = useCallback(async (jsonl: string, pubkey: string) => {
    if (!jsonl.trim()) {
      setReport(null);
      return;
    }
    setLoading(true);
    try {
      const res = await verifyReceiptdLedgerJsonl(jsonl, pubkey);
      setReport(res);
    } finally {
      setLoading(false);
    }
  }, []);

  const handleLoadSample = useCallback(async () => {
    setLoading(true);
    try {
      const { jsonl, publicKeyB64 } = await generateSampleSignedLedger();
      setLedgerText(jsonl);
      setOriginalLedger(jsonl);
      setPubkeyText(publicKeyB64);
      const res = await verifyReceiptdLedgerJsonl(jsonl, publicKeyB64);
      setReport(res);
    } finally {
      setLoading(false);
    }
  }, []);

  const handleFlipByte = useCallback(async () => {
    if (!ledgerText.trim()) return;
    const tampered = flipOneByteInLedger(ledgerText);
    setLedgerText(tampered);
    await runVerify(tampered, pubkeyText);
  }, [ledgerText, pubkeyText, runVerify]);

  const handleReset = useCallback(async () => {
    if (!originalLedger) return;
    setLedgerText(originalLedger);
    await runVerify(originalLedger, pubkeyText);
  }, [originalLedger, pubkeyText, runVerify]);

  const handleFileUpload = useCallback(
    async (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const text = await file.text();
      setLedgerText(text);
      setOriginalLedger(text);
      await runVerify(text, pubkeyText);
    },
    [pubkeyText, runVerify]
  );

  return (
    <section className="mx-auto max-w-6xl px-4 pb-16 pt-6">
      <div className="rounded-2xl border border-slate-300 bg-white p-6 shadow-sm">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              End-to-End Stack: auditgpt CI Gate → receiptd Runtime Gate → Client-Side Verifier
            </p>
            <h2 className="mt-1 text-xl font-bold text-slate-900">
              Bring-Your-Own Ledger Verifier (100% Client-Side WebCrypto)
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Drop any <code className="rounded bg-slate-100 px-1 py-0.5">.receiptd/receipts.jsonl</code> file or generate a live Ed25519-signed ledger in your browser to verify the SHA-256 hash chain and signatures offline.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleLoadSample}
              className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-700"
            >
              Generate Signed Ledger
            </button>
            <button
              type="button"
              onClick={handleFlipByte}
              disabled={!ledgerText.trim()}
              className="rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-xs font-semibold text-red-700 hover:bg-red-100 disabled:opacity-40"
            >
              Flip 1 Byte (Tamper)
            </button>
            {originalLedger && ledgerText !== originalLedger && (
              <button
                type="button"
                onClick={handleReset}
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                Restore Original
              </button>
            )}
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-semibold text-slate-700">
              Ledger JSONL (paste or upload .jsonl)
            </label>
            <input
              type="file"
              accept=".jsonl,.json,.txt"
              onChange={handleFileUpload}
              className="mb-2 block w-full text-xs text-slate-600 file:mr-3 file:rounded-md file:border-0 file:bg-slate-100 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-700 hover:file:bg-slate-200"
            />
            <textarea
              value={ledgerText}
              onChange={(e) => setLedgerText(e.target.value)}
              rows={6}
              placeholder='{"v":1,"seq":1,"tool":"Bash","decision":"deny",...}'
              className="w-full rounded-lg border border-slate-300 bg-slate-50 p-2.5 font-mono text-xs text-slate-800 focus:border-slate-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-col justify-between">
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-700">
                Ed25519 Public Key (PEM or raw 32-byte Base64, optional)
              </label>
              <textarea
                value={pubkeyText}
                onChange={(e) => setPubkeyText(e.target.value)}
                rows={4}
                placeholder="-----BEGIN PUBLIC KEY----- or 44-char Base64"
                className="w-full rounded-lg border border-slate-300 bg-slate-50 p-2.5 font-mono text-xs text-slate-800 focus:border-slate-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => runVerify(ledgerText, pubkeyText)}
                disabled={!ledgerText.trim() || loading}
                className="mt-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-40"
              >
                {loading ? "Verifying..." : "Verify Ledger"}
              </button>
            </div>

            {report && (
              <div
                className={`mt-4 rounded-xl border p-3 text-xs ${
                  report.authentic
                    ? "border-emerald-300 bg-emerald-50 text-emerald-900"
                    : "border-red-300 bg-red-50 text-red-900"
                }`}
              >
                <div className="font-bold">
                  {report.authentic ? "✓ AUTHENTIC" : `✗ TAMPER DETECTED (seq #${report.failedSeq ?? "?"})`}
                </div>
                <p className="mt-1 font-mono">{report.reason}</p>
              </div>
            )}
          </div>
        </div>

        {report && report.rows.length > 0 && (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-1.5 pr-3">Seq</th>
                  <th className="py-1.5 pr-3">Tool</th>
                  <th className="py-1.5 pr-3">Decision</th>
                  <th className="py-1.5 pr-3">Hash</th>
                  <th className="py-1.5">Status</th>
                </tr>
              </thead>
              <tbody>
                {report.rows.map((row) => (
                  <tr key={row.seq} className="border-b border-slate-100">
                    <td className="py-1.5 pr-3 font-semibold">#{row.seq}</td>
                    <td className="py-1.5 pr-3">{row.tool}</td>
                    <td className="py-1.5 pr-3">{row.decision}</td>
                    <td className="py-1.5 pr-3 text-slate-500">{row.hash.slice(0, 16)}…</td>
                    <td className="py-1.5">
                      {row.valid ? (
                        <span className="font-semibold text-emerald-700">VALID</span>
                      ) : (
                        <span className="font-semibold text-red-700">{row.error}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
