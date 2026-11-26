<p align="center">
  <img src="assets/banner.svg" alt="verimandate — Cryptographic Capability Firewall and Merkle Flight Recorder for Autonomous AI Agents" width="100%" />
</p>

# verimandate

**Cryptographic capability firewall, dynamic information-flow taint engine, MCP JSON-RPC 2.0 proxy, and tamper-evident Ed25519 Merkle flight recorder for autonomous AI agents.**

Autonomous agents wired to the Model Context Protocol (MCP), shells, databases, and payment APIs suffer from two structural problems that prompt engineering and LLM-judge guardrails cannot solve:

1. **The Lethal Trifecta:** When a single agent session can read private local data, ingest untrusted external input (emails, web pages, tickets, PDFs), and call mutating or outbound sinks, indirect prompt injection can exfiltrate secrets or trigger unauthorized actions. LLM guardrails add hundreds of milliseconds of latency, double token bills, and remain vulnerable to natural-language bypasses.
2. **Zero Cryptographic Accountability:** When an autonomous workflow makes 40 tool calls across Stripe, GitHub, email, and SQL, standard text logs can be edited after an incident and offer no mathematical proof of which mandate, policy, or human approval authorized each step.

`verimandate` moves enforcement out of the LLM and into a **2.86 MB pure-Rust deterministic runtime** that wraps any MCP server or agent SDK locally with zero cloud telemetry and zero extra LLM tokens.

<p align="center">
  <img src="assets/architecture.svg" alt="Verimandate deterministic information-flow taint and cryptographic mandate pipeline" width="100%" />
</p>

---

## Measured Performance (`verimandate bench --events 10000`)

Measured directly on the compiled release binary (`verimandate-windows-amd64.exe`, `2.86 MB`, pure Rust, zero C/OpenSSL dependencies):

| Operation | Measured Time | Throughput / Latency |
|---|---|---|
| Capability eval + 6-encoding exfil scan + SHA-256 hash chain (10,000 calls) | `236.89 ms` | `42,213 evals/sec` (`23.69 us / call`) |
| Binary SHA-256 Merkle tree seal + Ed25519 bundle signature (10,001 entries) | `53.73 ms` | Single portable `.vmbox.json` |
| Full offline cryptographic verification (Mandate + 10,001 chain links + Merkle + Ed25519) | `140.00 ms` | Catches any 1-bit tamper offline |
| Live 5-attack MCP red-team suite (`verimandate simulate`) | `5/5 neutralized` | `10 us` average latency (`0` LLM tokens) |

---

## Core Capabilities

- **Ed25519-Signed Human Capability Mandates:** Humans or CISOs issue signed mandates specifying explicit tool allowlists, per-tool call budgets, hard USD spend caps, egress byte limits, and domain allowlists (strictly rejecting subdomain spoofing such as `api.stripe.com.evil.tld`). Modifying a single bit of a mandate invalidates its signature.
- **Dynamic Information-Flow Taint Tracking:** Automatically tracks session provenance (`trusted_human`, `private_secret`, `untrusted_external`, `injection_suspect`, `tool_rug_pull_detected`) across tool calls and responses.
- **6-Encoding Secret Exfiltration Breaker:** Private tokens mined from `private_source` tools are watched strictly in ephemeral RAM across **plaintext, Base64, Base64URL, hex, URL-encoded, and reversed** transforms (only truncated SHA-256 prefixes ever touch audit logs). Any outbound sink carrying a leaked token is deterministically blocked (`LETHAL_TRIFECTA_EXFIL_BLOCKED`).
- **MCP Tool Schema Rug-Pull Pinning:** Intercepts MCP JSON-RPC 2.0 `tools/list` responses and pins the SHA-256 hash of every tool's name, description, and `inputSchema`. If a compromised MCP server mutates a tool definition mid-session or injects `<IMPORTANT>` / Unicode Tag smuggling (`U+E0000..U+E007F`), the session is quarantined immediately (`SESSION_QUARANTINED_RUG_PULL`).
- **Human Ed25519 Co-Sign Gate (HITL):** When an untrusted-tainted session attempts a privileged or financial sink (`shell.exec`, `stripe.refund`), execution pauses and enters the approval queue. Approving or rejecting seals an explicit human Ed25519 co-signature into the session chain.
- **Tamper-Evident Merkle Flight Recorder (`.vmbox.json`):** Seals every tool call, provenance transition, and verdict into a SHA-256 hash chain + binary Merkle tree signed with Ed25519. Any third party can verify `.vmbox.json` completely offline.
- **Time-Travel What-If Policy Replay & Compliance Reports:** Replay historical `.vmbox.json` sessions against stricter mandates (e.g., `fintech-payment-mandate` or `healthcare-hipaa-taint`) to quantify newly blocked calls and USD spend saved, and export **EU AI Act (Articles 12 & 14) + SOC2 CC6/CC7 + ISO/IEC 42001** assurance certificates.
- **Forensic Studio UI & Agent SDKs:** Includes a local React 19 + TypeScript Forensic Studio (`ui/`) served strictly on loopback (`127.0.0.1`), plus zero-dependency TypeScript (`sdks/typescript/index.ts`) and Python (`sdks/python/verimandate_sdk.py`) wrappers.

---

## Quick Start

### 1. Run the 5-Attack Live MCP Red-Team Simulation

```bash
verimandate simulate --out session.vmbox.json
verimandate verify session.vmbox.json
verimandate replay session.vmbox.json --policy fintech-payment-mandate
verimandate compliance session.vmbox.json --out assurance-report.md
```

### 2. Wrap Any Live `stdio` MCP Server

```bash
verimandate wrap \
  --policy-id mcp-lethal-trifecta-strict \
  --out-bundle flight-logs/agent-session.vmbox.json \
  -- npx @modelcontextprotocol/server-filesystem ./workspace
```

### 3. Launch the Local Forensic Studio

```bash
verimandate serve --addr 127.0.0.1:4780 --plugins-dir plugins --ui-dir ui/dist
```

Open `http://127.0.0.1:4780` to inspect the interactive SVG Taint-Flow Provenance Graph, approve or reject paused Ed25519 co-sign requests, run 1-bit tamper verification tests, simulate What-If policy replays, and download EU AI Act / SOC2 certificates.

### 4. Drop-In TypeScript or Python SDKs

```ts
import { LocalMandateGuard } from "./sdks/typescript";

const guard = new LocalMandateGuard({
  maxSpendUsd: 25,
  maxToolCalls: 60,
  cosignSpendThresholdUsd: 10,
  blockSecretToEgress: true,
  requireApprovalOnTaintedSink: true,
  tools: {
    "db.query": { role: "private_source" },
    "web.fetch": { role: "untrusted_source" },
    "http.post": { role: "egress_sink" },
    "stripe.refund": { role: "financial_sink" }
  }
});
```

```python
from verimandate_sdk import LocalSessionGuard

guard = LocalSessionGuard(max_spend_usd=25.0, cosign_threshold_usd=10.0)

@guard.guard_tool("http.post", role="egress_sink")
def post_webhook(url: str, body: str) -> str:
    ...
```

---

## Enterprise Policy Packs (`plugins/`)

All 5 bundled policy packs validate strictly via `verimandate validate-plugins --dir plugins`:

1. `plugins/fintech-payment-mandate.json` — `$25` hard cap, `$5` co-sign threshold, `api.stripe.com` allowlist, shell disabled.
2. `plugins/healthcare-hipaa-taint.json` — Zero-egress PHI taint isolation with read-only EHR lookup and signed logging.
3. `plugins/devops-ci-production-guard.json` — Protects repositories, `.env`, and SSH keys from indirect prompt injection in issues/PRs.
4. `plugins/mcp-lethal-trifecta-strict.json` — Full MCP schema pinning, 6-encoding exfil defense, and tainted-sink co-signing.
5. `plugins/eu-ai-act-high-risk-audit.json` — Enforces Article 12 immutable record-keeping and Article 14 human oversight on all mutating sinks.

---

## Build & Verify From Source

```bash
# Rust core + CLI + 9 cryptographic & security integration tests
cargo clippy --all-targets -- -D warnings
cargo test -- --nocapture
cargo build --release

# React 19 Forensic Studio UI + 16 Vitest tests
cd ui && npm install && npm run typecheck && npm test && npm run build
```

---

## Commercial Open-Core & Security Docs

- See [COMMERCIAL.md](COMMERCIAL.md) for the MIT Core vs. Pro Team and Enterprise Self-Hosted open-core licensing model.
- See [SECURITY.md](SECURITY.md) for cryptographic guarantees, loopback enforcement, and disclosure instructions.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for adding new policy packs, MCP transports, or SDK adapters.

## License

MIT — see [LICENSE](LICENSE).
