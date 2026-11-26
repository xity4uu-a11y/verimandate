# Commercial & Open-Core Model (`verimandate`)

`verimandate` is architected as a **dual-value infrastructure product**:

1. **Humanity-First Mission:** Autonomous AI agents are rapidly gaining access to bank accounts, medical records, email inboxes, code repositories, and cloud infrastructure. Without deterministic, mathematically verifiable capability limits and tamper-proof audit trails, a single indirect prompt injection can cause irreversible financial or privacy harm. The core runtime firewall, MCP interceptor, and offline Ed25519 Merkle verifier remain **100% open-source (MIT)** so every developer, researcher, hospital, and citizen can verify AI behavior locally with zero cloud lock-in.
2. **Commercial Open-Core Path (Target: $30k–$150k+ Initial ARR):**

| Tier | Target Buyer | Pricing Model | Included Capabilities |
|---|---|---|---|
| **Core (MIT Open Source)** | Individual engineers, OSS builders, researchers | Free forever | Single-binary Rust MCP `stdio` proxy, 6-encoding exfiltration detector, MCP schema rug-pull pinning, Ed25519 mandates, `.vmbox.json` Merkle Flight Recorder, local Forensic Studio UI, TS & Python SDKs |
| **Pro Team** | Startups, AI dev agencies, SaaS teams deploying agents | `$299 / team / month` (or `$2,990 / yr`) | Centralized signed mandate registry, Slack/Telegram/PagerDuty real-time Ed25519 co-sign approval workflows, team policy replay CI gate, multi-session Forensic Studio |
| **Enterprise Self-Hosted** | FinTechs, Healthcare/HIPAA orgs, Law Firms, Regulated AI Vendors | `$10,000 – $25,000 / year` | Hardware KMS/HSM Ed25519 mandate signing, immutable S3/SIEM `.vmbox` archive streaming, custom EU AI Act / SOC2 / ISO 42001 compliance packs, SLA & security advisory support |

### Revenue Milestone Math
- **10 Pro Teams** = `$35,880 / year ARR`
- **3 Enterprise Self-Hosted Licenses** = `$36,000 – $60,000 / year ARR`
- **Why Enterprises Pay Immediately:** Unlike cloud observability dashboards (which only log incidents *after* data leaks and require shipping confidential prompts to third-party SaaS), `verimandate` prevents data exfiltration deterministically in `< 0.3 ms` locally and generates offline-verifiable cryptographic compliance evidence required by **EU AI Act Articles 12 & 14** and **SOC2 CC6/CC7**.
