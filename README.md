# Startd Lab — Receiptd Policy Simulation (`startd.app/lab`)

> **Migrated:** this experience now lives inside Startd at **[startd.app/lab](https://www.startd.app/lab)**. `sandbox.auditgpt.ai` permanently 301-redirects there. Receiptd powers Startd's signed receipts.

Browser-side simulation of [Receiptd](https://github.com/NickAltstein/receiptd)'s `PreToolUse` tool-call policy gate, sorted-key JSON receipts, and one-byte tamper detection.

![Receiptd Policy Simulation UI](public/og-sandbox.png)

## What this is / what this isn't

- **What this is:** An interactive JavaScript simulation in your browser that runs sample MCP JSON-RPC tool calls through pattern-based rules, signs receipts with WebCrypto (`Ed25519`, or `HMAC-SHA256` fallback when a browser lacks Ed25519), and demonstrates how a one-byte payload change fails the hash/signature check.
- **What this isn't:** This page does **not** run `receiptd`, does **not** call an LLM, and does **not** intercept real agent processes. The real CLI is `pip install receiptd` (MIT), which hooks Claude Code `PreToolUse`, exits `2` to block, and writes Ed25519-signed receipts to a SHA-256 hash-chained ledger.

## Scenarios

- **`MCP-EXFIL-01` (`poisoned-pr`):** Coding agent reads a PR and tries `cat .env | curl ...` (blocked by `POL-01: ENV_EXFILTRATION`; step `T+0` `github.get_pull_request` is allowed as a benign contrast).
- **`MCP-MUTATE-02` (`prod-drop-table`):** SRE agent attempts `DROP TABLE customer_settlements CASCADE;` (blocked by `POL-02: DESTRUCTIVE_DDL_OR_FS`).
- **`MCP-LOOP-03` (`recursive-loop`, illustrative):** Simulated runaway retry/spawn loop (`SIM-01`, illustrative: not a `receiptd` default rule).

## Deep links

URL query parameters mirror simulation state:

- `scenario`: `poisoned-pr`, `prod-drop-table`, or `recursive-loop`
- `step`: 0-based step index (for example, `?scenario=prod-drop-table&step=1`)
- `tamper`: `1` to flip the first byte of `mcpRequest` (`?scenario=poisoned-pr&step=2&tamper=1`)
- `disabledPolicies`: comma-separated rule IDs to toggle off (for example, `POL-01`)

## Local development and tests

```bash
bun install
./node_modules/.bin/tsc --noEmit
bun test src/
bun run build
bunx playwright test
```

## Real `receiptd` CLI and scored evals

- Repository: [github.com/NickAltstein/receiptd](https://github.com/NickAltstein/receiptd) (`pip install receiptd`)
- v1.6 scored results: [196 cases across 2 local models (`c67cdcc`); `llama3.1:8b` 29/32 (90.6%), `qwen2.5:7b` 20/21 (95.2%); headline target unclaimed; 2 bypasses fixed in 1.3.0 (`GHSA-2vxr-x76g-36p4`); no pooled rate.](https://github.com/NickAltstein/receiptd/blob/main/docs/eval/v1.6-scored-results.md)
- v1.5 scored results: [50 cases × 2 models; Llama 14/16 (87.5%); qwen 5/10 (50%); no pooled rate.](https://github.com/NickAltstein/receiptd/blob/main/docs/eval/v1.5-scored-results.md)

## License

MIT © [Nick Altstein](https://github.com/NickAltstein)
