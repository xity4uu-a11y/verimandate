# Security Policy

## Architectural Security Guarantees

`verimandate` is designed as a defensive security boundary for autonomous AI agents:

- **Zero Cloud Telemetry:** All mandate verification, taint tracking, secret canary watching, and Ed25519/SHA-256 sealing occur strictly in local memory and disk.
- **No Raw Secret Logging:** Private tokens detected from `PrivateSource` tools are tracked in RAM across 6 encodings for exfiltration detection, while only truncated SHA-256 prefixes are recorded inside `.vmbox.json` audit bundles.
- **Loopback-Only Control Plane:** The Forensic Studio HTTP server refuses non-loopback bind addresses (`127.0.0.1` / `::1` only), enforces exact local origin CORS matching (rejecting subdomain spoofing such as `http://localhost.attacker.com`), caps request payloads at `4 MB`, and attaches strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` headers.
- **Zero Unsafe DOM Sinks:** Both the React 19 Forensic Studio UI and the embedded fallback HTML interface construct DOM nodes without `innerHTML`, `dangerouslySetInnerHTML`, or `eval`.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on this repository once public, or open a private report directly with the maintainer. Include reproduction steps, the relevant `.vmbox.json` or MCP frame payload, and expected vs. observed firewall verdicts.
