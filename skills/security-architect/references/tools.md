# Tooling: What to Run, How, and How to Read It

The skill works with **zero tools installed**: in that case you do the analysis by reading code. Tools add breadth. Run `scripts/run_scanners.sh <target> <outdir>`, which detects which tools exist and runs each one with sane flags, writing JSON into `<outdir>/raw/`. Don't install tools without asking the user. Instead, list the missing ones with their install commands in the report's coverage section.

## SAST
| Tool | Command | Notes |
|---|---|---|
| Semgrep | `semgrep scan --config p/security-audit --config p/owasp-top-ten --config p/secrets --json -o semgrep.json <dir>` | Best general-purpose option; many taint rules. `--config auto` sends metrics, so avoid it unless the user agrees. |
| CodeQL | `codeql database create db --language=<lang> --source-root <dir> && codeql database analyze db codeql/<lang>-queries:codeql-suites/<lang>-security-extended.qls --format=sarifv2.1.0 --output=codeql.sarif` | Deep interprocedural analysis; slow; compiled languages need a build. |
| Bandit (Python) | `bandit -r <dir> -f json -o bandit.json -ll` | Noisy on `assert`/`subprocess`; verify. |
| gosec (Go) | `gosec -fmt=json -out=gosec.json ./...` | |
| Brakeman (Rails) | `brakeman -q -f json -o brakeman.json <dir>` | High signal for Rails. |
| eslint-plugin-security / njsscan | `njsscan --json -o njsscan.json <dir>` | |
| SpotBugs + FindSecBugs (Java) | via Maven/Gradle plugin | needs a build |
| Psalm/PHPStan taint (PHP) | `psalm --taint-analysis` | |

## SCA (dependencies)
| Tool | Command |
|---|---|
| osv-scanner | `osv-scanner scan source -r <dir> --format json > osv.json` (v2), or `osv-scanner -r <dir> --json` (v1) |
| Trivy | `trivy fs --scanners vuln,secret,misconfig --format json -o trivy.json <dir>` (also `trivy image <img>`) |
| npm / pnpm / yarn | `npm audit --json --omit=dev` |
| pip-audit | `pip-audit -r requirements.txt -f json` |
| bundler-audit / cargo audit / govulncheck | `bundle audit check --update`, `cargo audit --json`, `govulncheck -json ./...` (govulncheck reports *reachable* vulns, which is very useful) |

## Secrets
| Tool | Command |
|---|---|
| gitleaks | `gitleaks detect --source <dir> --report-format json --report-path gitleaks.json` (scans git history; in v8.19+ `gitleaks git` / `gitleaks dir`) |
| trufflehog | `trufflehog filesystem <dir> --json --only-verified` / `trufflehog git file://<dir> --json --only-verified` |

Never paste full secret values into the report or chat. Redact to a prefix.

## IaC / containers / CI
`checkov -d <dir> -o json`, `trivy config <dir>`, `tfsec <dir> --format json`, `kube-linter lint <dir> --format json`, `hadolint Dockerfile -f json`, `zizmor .github/workflows --format json`, `actionlint`.

## DAST
ZAP (`zap-baseline.py`, `zap-api-scan.py -f openapi`), nuclei, ffuf, sqlmap (safe flags only), testssl.sh, jwt_tool, interactsh-client (OAST callbacks), Burp Suite (if the user has it). See `dast.md`.

## Mobile
MobSF (static + dynamic), jadx, apktool, objection, Frida, drozer, `apkleaks` (secrets/endpoints in an APK).

## Install hints (for the report's coverage section; macOS/Linux)
```bash
brew install semgrep gitleaks trufflehog osv-scanner trivy checkov hadolint nuclei ffuf sqlmap jadx apktool
pipx install bandit pip-audit njsscan zizmor
go install github.com/securego/gosec/v2/cmd/gosec@latest
```

## Reading scanner output
- Deduplicate across tools (same file:line + same CWE = one finding).
- For each result, open the code and apply the Phase 6 verification questions. Typical false positives: test fixtures, example configs, sanitized inputs the tool can't see, dead code, dev-only dependencies, "secrets" that are public keys or placeholders.
- Record the tool that found it in `sources` for each finding.
