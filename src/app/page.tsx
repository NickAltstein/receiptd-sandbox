import type { Metadata } from "next";
import { BlastRadiusSimulator } from "@/features/blast-radius-simulator";
import { LedgerDropVerifier } from "@/features/blast-radius-simulator/components/LedgerDropVerifier";

export const metadata: Metadata = {
  title: "Receiptd Policy Simulation — Browser Sandbox",
  description:
    "Interactive browser simulation of Receiptd's PreToolUse policy gate, sorted-key JSON receipts, and one-byte tamper detection.",
};

export default function RootPage() {
  return (
    <main className="min-h-screen bg-[#ebeff5] text-[#242426] selection:bg-[#9EFFA9] selection:text-[#111827]">
      <BlastRadiusSimulator />
      <LedgerDropVerifier />
    </main>
  );
}

