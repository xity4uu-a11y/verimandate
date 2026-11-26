# Contributing to Verimandate

Thank you for helping strengthen deterministic security and human sovereignty over autonomous AI agents.

## Areas for Contribution

- **Enterprise & Domain Policy Packs (`plugins/`):** Add new JSON mandate templates for legal, cloud IAM, browser automation, or multi-agent pipelines, and verify with `verimandate validate-plugins --dir plugins`.
- **Exfiltration & Smuggling Detectors (`crates/verimandate-core/src/taint.rs`):** Expand multi-encoding and structured-output canary detectors without adding external runtime dependencies or storing raw secrets in audit bundles.
- **MCP Transport Adapters (`crates/verimandate-core/src/mcp_proxy.rs`):** Add Streamable HTTP / SSE MCP interception alongside the `stdio` wrapper.
- **SDK Integrations (`sdks/`):** Keep SDK wrappers lightweight and dependency-free for Vercel AI SDK, LangGraph, CrewAI, and OpenAI/Anthropic tool loops.

## Local Verification Checklist

Before opening a pull request, confirm every check passes cleanly:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run -- validate-plugins --dir plugins
cd ui && npm run typecheck && npm test && npm run build
```

All PRs must avoid `innerHTML` / `dangerouslySetInnerHTML` / `eval`, preserve loopback-only bind defaults, and pass secret scanning with zero findings.
