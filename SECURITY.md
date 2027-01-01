# Security Policy

## Supported versions

Only the latest release on `main` receives security fixes.

## Reporting a vulnerability in this project

If you find a vulnerability in this repository's **own code**, please report it privately through [GitHub private vulnerability reporting](https://github.com/Akshay-N-Shaju/claude-security-architect/security/advisories/new) rather than opening a public issue. Examples are command injection in `scripts/` or guidance that leads the agent to take unsafe actions (e.g. a bypass of the authorization gate).

Please include:
- a description and the impact
- steps or a minimal proof of concept
- affected files and version/commit

You can expect an acknowledgement within 7 days and a fix or mitigation plan within 30 days for confirmed issues. With your permission, you'll be credited in the release notes.

## Out of scope

- Vulnerabilities in third-party scanners the skill calls (report those upstream).
- Findings the skill reports about *your* application. Those belong to your project, not this one.
- Missed detections or false positives. Please open a "Detection gap / false positive" issue for those.

## Responsible use

This skill is for auditing systems you own or are explicitly authorized to test. Dynamic testing is gated behind an authorization check by design; contributions that weaken that gate will not be accepted.
