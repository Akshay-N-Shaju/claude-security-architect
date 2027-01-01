# security-architect

[![CI](https://github.com/Akshay-N-Shaju/claude-security-architect/actions/workflows/ci.yml/badge.svg)](https://github.com/Akshay-N-Shaju/claude-security-architect/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An agent skill that runs a full application security audit the way a senior pentester works, on **backend, frontend, API, and mobile** code.

It combines threat modeling, SAST (source-to-sink review), dependency scanning, secret detection, IaC/container/CI review, and **authorized** DAST. The result is a verified report: every finding has a proof of concept, a CVSS 4.0 score, CWE/OWASP mapping, and a fix written as a code diff. It also exports SARIF for GitHub code scanning.

## What it covers

| Area | Highlights |
|---|---|
| **Backend / API** | OWASP Top 10 2025, API Top 10 2023: BOLA/IDOR, mass assignment, injection (SQL/NoSQL/cmd/SSTI/XXE), SSRF, deserialization, JWT/OAuth, race conditions, business logic |
| **Stacks** | Node/Express/NestJS, Next.js/Nuxt/Remix, Django/Flask/FastAPI, Spring, Go, Laravel/PHP, Rails, ASP.NET Core, Rust |
| **Frontend** | DOM/stored XSS per framework, client-side secrets, token storage, CSP, CORS, postMessage, supply chain, Electron |
| **Mobile** | OWASP MASVS v2 / MASTG: Android manifest and exported components, WebViews, deep links, iOS ATS/Keychain/entitlements, React Native, Flutter, Capacitor; APK/IPA review |
| **Cloud / IaC / CI** | Terraform, Kubernetes, Docker, GitHub Actions (`pull_request_target`, script injection, unpinned actions), Firebase/Supabase rules, IAM |
| **Specialized** | GraphQL, WebSockets, gRPC/tRPC, file processing pipelines, LLM/agent apps (prompt injection, excessive agency, MCP) |

## Modes

- **quick**: secrets, vulnerable dependencies, and high-signal sinks
- **full**: every phase (the default for "audit" or "pentest")
- **diff**: security review of a branch or PR
- **focus:\<area\>**: a deep dive, e.g. `focus:auth` or `focus:mobile-storage`

It works with **no tools installed**: the agent reads and reasons about the code itself. If Semgrep, CodeQL, gitleaks, trufflehog, osv-scanner, Trivy, Checkov, Bandit, gosec, Brakeman, zizmor, ZAP, or nuclei are present, it runs them and treats their output as leads to verify.

## Safety

Live testing (DAST) only runs once you have confirmed that the target is yours or that you are authorized to test it. Local and staging targets are preferred. The skill never sends destructive payloads, runs DoS or large brute-force attacks, or touches third-party services. Without confirmation it stays static and lists the dynamic tests it would run.

## Install

**As a Claude Code plugin**
```
/plugin marketplace add Akshay-N-Shaju/claude-security-architect
/plugin install security-architect@security-architect
```

**As a personal skill**
```bash
git clone https://github.com/Akshay-N-Shaju/claude-security-architect.git
ln -s "$PWD/claude-security-architect/skills/security-architect" ~/.claude/skills/security-architect
```

**Claude.ai / desktop**: zip `skills/security-architect/` and upload it under Settings → Capabilities → Skills.

## Usage

Just ask:

```
Run a full security audit of this repo
Pentest my API at http://localhost:8080. It's my local dev instance; here are two test accounts.
Security review the diff on this branch against main
Audit this APK for storage and WebView issues: ./app-release.apk
Is our Next.js app leaking secrets to the client?
```

Output goes to `security-audit/`:
- `REPORT.md`: executive summary, attack surface, findings with PoCs and fixes, roadmap, coverage
- `findings.json`: machine-readable findings
- `findings.sarif`: upload it to GitHub code scanning (`github/codeql-action/upload-sarif`)

## Layout

```
skills/security-architect/
├── SKILL.md                  # workflow: scope → recon → threat model → SAST → SCA/secrets/config → DAST → verify/report
├── references/               # playbooks, loaded only when the stack needs them
│   ├── backend-api.md
│   ├── stacks.md
│   ├── frontend.md
│   ├── mobile.md
│   ├── cloud-iac-cicd.md
│   ├── specialized.md
│   ├── dast.md
│   ├── tools.md
│   └── scoring-reporting.md
├── scripts/
│   ├── detect_stack.py       # fingerprints the repo and picks the playbooks
│   ├── run_scanners.sh       # runs whichever scanners are installed
│   └── findings_to_report.py # validates findings.json → SARIF / Markdown
└── templates/
    ├── REPORT.md
    └── threat-model.md
```

## Contributing

Contributions are welcome, especially new stack sections, detection gaps, false-positive traps, and eval cases. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the branching strategy and PR workflow, and look for [`good first issue`](https://github.com/Akshay-N-Shaju/claude-security-architect/labels/good%20first%20issue) to get started.

- Bugs and ideas: [open an issue](https://github.com/Akshay-N-Shaju/claude-security-architect/issues/new/choose)
- Questions: [Discussions](https://github.com/Akshay-N-Shaju/claude-security-architect/discussions)
- Vulnerabilities in this project: [SECURITY.md](SECURITY.md)
- Community standards: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## License

MIT
