# Security Assessment Report: {{PROJECT}}

| | |
|---|---|
| **Date** | {{DATE}} |
| **Commit / version** | {{COMMIT}} |
| **Assessment type** | {{MODE}} (static / static + authorized dynamic) |
| **Scope** | {{SCOPE}} |
| **Out of scope** | {{OUT_OF_SCOPE}} |

## 1. Executive summary

{{2–5 sentences for a non-security reader: overall risk posture, the single most important issue, and what to do first.}}

| Critical | High | Medium | Low | Info |
|:-:|:-:|:-:|:-:|:-:|
| {{n}} | {{n}} | {{n}} | {{n}} | {{n}} |

**Top risks**
1. {{SA-00X: one line}}
2. {{...}}
3. {{...}}

## 2. System overview & attack surface

- **Stack**: {{languages, frameworks, datastores, hosting}}
- **Entry points**: {{n HTTP routes, GraphQL, workers, mobile deep links, ...}}
- **Auth model**: {{session/JWT/OAuth; where authorization is enforced}}
- **Trust boundaries & sensitive assets**: {{...}}

## 3. Threat model highlights

{{Short summary of the key abuse cases from templates/threat-model.md and whether each one held up.}}

## 4. Findings

Findings are ordered by severity. Each one has been verified against the code{{ and the running application where marked *confirmed*}}.

### SA-001: {{Title}}

| Severity | CVSS 4.0 | Confidence | CWE | OWASP |
|---|---|---|---|---|
| {{High}} | {{7.1}} `{{vector}}` | {{confirmed}} | {{CWE-639}} | {{A01:2025, API1:2023}} |

**Location**: `{{file}}:{{line}}`

**Description**: {{what is wrong and why}}

**Evidence**
```{{lang}}
{{vulnerable code snippet, ≤15 lines}}
```

**Proof of concept**
```
{{request / steps / payload}}
```

**Impact**: {{concrete business impact}}

**Remediation**
```diff
{{fix as a diff in the project's own language/framework}}
```
{{Additional guidance: tests to add, related places to check.}}

---

{{repeat per finding}}

## 5. Needs verification

{{`possible` findings: pattern found, reachability unclear. Say what would confirm or dismiss each one.}}

## 6. Hardening recommendations (informational)

- {{...}}

## 7. Remediation roadmap

- **Fix now (before next deploy)**: {{Critical/High IDs}}
- **This sprint**: {{Medium IDs}}
- **Backlog / hardening**: {{Low/Info IDs}}
- **Systemic improvements**: {{e.g. centralize authorization, add Semgrep + gitleaks to CI, enable Dependabot}}

## 8. Coverage & limitations

- **Reviewed**: {{directories/modules, % of routes}}
- **Not reviewed / sampled**: {{...}}
- **Tools used**: {{tools with versions, or "manual review only"}}
- **Tools that would add coverage**: {{missing tools + install commands}}
- **Dynamic testing**: {{performed against X / not performed, with the reason}}

## Appendix

- A. Tool output summary (counts, false-positive rate)
- B. DAST request log (if any)
- C. Methodology: OWASP WSTG, ASVS 5.0, API Security Top 10 2023, MASVS v2, CVSS 4.0
