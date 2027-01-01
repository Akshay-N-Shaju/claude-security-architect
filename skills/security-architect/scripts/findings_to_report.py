#!/usr/bin/env python3
"""Validate findings.json and convert it to SARIF 2.1.0 and/or a Markdown findings section.

Usage:
  findings_to_report.py findings.json --sarif out.sarif
  findings_to_report.py findings.json --markdown findings.md
  findings_to_report.py findings.json --check          # validate only
Standard library only.
"""
import argparse
import json
import re
import sys

SEVERITIES = ["critical", "high", "medium", "low", "info"]
REQUIRED = ["id", "title", "severity", "confidence", "cwe", "locations", "description", "impact", "remediation"]
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SEC_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0", "info": "0.0"}


def load(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        data = {"meta": {}, "findings": data}
    return data


def validate(data):
    errors = []
    ids = set()
    for i, f in enumerate(data.get("findings", [])):
        where = f.get("id", f"#{i}")
        for k in REQUIRED:
            if k not in f or f[k] in (None, "", []):
                errors.append(f"{where}: missing '{k}'")
        sev = str(f.get("severity", "")).lower()
        if sev not in SEVERITIES:
            errors.append(f"{where}: severity '{f.get('severity')}' not in {SEVERITIES}")
        if f.get("confidence") not in ("confirmed", "likely", "possible"):
            errors.append(f"{where}: confidence must be confirmed|likely|possible")
        if f.get("id") in ids:
            errors.append(f"{where}: duplicate id")
        ids.add(f.get("id"))
        cwe = str(f.get("cwe", ""))
        if cwe and not re.match(r"^CWE-\d+$", cwe):
            errors.append(f"{where}: cwe should look like CWE-79")
        for loc in f.get("locations", []) or []:
            if "file" not in loc:
                errors.append(f"{where}: location without 'file'")
        vec = f.get("cvss_vector")
        if vec and not str(vec).startswith("CVSS:4.0/") and not str(vec).startswith("CVSS:3."):
            errors.append(f"{where}: cvss_vector should start with CVSS:4.0/")
    return errors


def sort_key(f):
    sev = str(f.get("severity", "info")).lower()
    conf = {"confirmed": 0, "likely": 1, "possible": 2}.get(f.get("confidence"), 3)
    return (SEVERITIES.index(sev) if sev in SEVERITIES else 9, conf, f.get("id", ""))


def to_sarif(data):
    rules, results, rule_index = [], [], {}
    for f in sorted(data.get("findings", []), key=sort_key):
        sev = str(f.get("severity", "info")).lower()
        rule_id = f.get("id")
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            tags = ["security", f.get("cwe", "")] + list(f.get("owasp", []) or [])
            rules.append({
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]+", "", f.get("title", rule_id).title())[:64] or rule_id,
                "shortDescription": {"text": f.get("title", "")},
                "fullDescription": {"text": f.get("description", "")},
                "help": {
                    "text": f"Impact: {f.get('impact','')}\n\nRemediation: {f.get('remediation','')}",
                    "markdown": f"**Impact:** {f.get('impact','')}\n\n**Remediation:** {f.get('remediation','')}",
                },
                "helpUri": (f.get("references") or [None])[0] or
                           (f"https://cwe.mitre.org/data/definitions/{f['cwe'].split('-')[1]}.html"
                            if re.match(r"^CWE-\d+$", str(f.get("cwe", ""))) else None),
                "properties": {
                    "tags": [t for t in tags if t],
                    "security-severity": str(f.get("cvss_score", SEC_SEVERITY.get(sev, "0.0"))),
                    "precision": {"confirmed": "very-high", "likely": "high", "possible": "medium"}.get(f.get("confidence"), "medium"),
                },
            })
            if rules[-1]["helpUri"] is None:
                del rules[-1]["helpUri"]
        locs = []
        for loc in f.get("locations", []) or [{"file": "unknown"}]:
            region = {}
            if loc.get("line"):
                region["startLine"] = int(loc["line"])
                if loc.get("end_line"):
                    region["endLine"] = int(loc["end_line"])
            uri = str(loc.get("file", "unknown"))
            while uri.startswith("./"):
                uri = uri[2:]
            pl = {"artifactLocation": {"uri": uri.lstrip("/") or "unknown"}}
            if region:
                pl["region"] = region
            locs.append({"physicalLocation": pl})
        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": SARIF_LEVEL.get(sev, "warning"),
            "message": {"text": f"[{sev.upper()}] {f.get('title','')}: {f.get('impact','')}"},
            "locations": locs,
            "properties": {"confidence": f.get("confidence"), "cvss_vector": f.get("cvss_vector")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "security-architect",
                "informationUri": "https://github.com/Akshay-N-Shaju/claude-security-architect",
                "rules": rules,
            }},
            "results": results,
        }],
    }


def to_markdown(data):
    fs = sorted(data.get("findings", []), key=sort_key)
    counts = {s: sum(1 for f in fs if str(f.get("severity")).lower() == s) for s in SEVERITIES}
    out = ["| Critical | High | Medium | Low | Info |", "|:-:|:-:|:-:|:-:|:-:|",
           "| " + " | ".join(str(counts[s]) for s in SEVERITIES) + " |", ""]
    out += ["| ID | Severity | Confidence | Title | Location |", "|---|---|---|---|---|"]
    for f in fs:
        loc = (f.get("locations") or [{}])[0]
        where = f"`{loc.get('file','?')}:{loc.get('line','')}`".replace(":`", "`")
        out.append(f"| {f['id']} | {str(f['severity']).title()} | {f.get('confidence','')} | {f['title']} | {where} |")
    out.append("")
    for f in fs:
        if f.get("confidence") == "possible":
            continue
        loc = (f.get("locations") or [{}])[0]
        out += [f"### {f['id']}: {f['title']}", "",
                "| Severity | CVSS 4.0 | Confidence | CWE | OWASP |", "|---|---|---|---|---|",
                f"| {str(f['severity']).title()} | {f.get('cvss_score','')} `{f.get('cvss_vector','')}` | {f.get('confidence','')} | {f.get('cwe','')} | {', '.join(f.get('owasp', []) or [])} |",
                "", f"**Location**: `{loc.get('file','?')}{':' + str(loc['line']) if loc.get('line') else ''}`", "",
                f"**Description**: {f.get('description','')}", ""]
        if f.get("evidence"):
            out += ["**Evidence**", "```", f["evidence"], "```", ""]
        if f.get("poc"):
            out += ["**Proof of concept**", "```", f["poc"], "```", ""]
        out += [f"**Impact**: {f.get('impact','')}", "", f"**Remediation**: {f.get('remediation','')}", ""]
        if f.get("fix_diff"):
            out += ["```diff", f["fix_diff"], "```", ""]
        out += ["---", ""]
    possible = [f for f in fs if f.get("confidence") == "possible"]
    if possible:
        out += ["## Needs verification", ""]
        for f in possible:
            loc = (f.get("locations") or [{}])[0]
            out.append(f"- **{f['id']}** {f['title']} (`{loc.get('file','?')}`): {f.get('description','')}")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings")
    ap.add_argument("--sarif")
    ap.add_argument("--markdown")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    data = load(a.findings)
    errors = validate(data)
    if errors:
        print("Validation issues:", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
    if a.sarif:
        with open(a.sarif, "w", encoding="utf-8") as f:
            json.dump(to_sarif(data), f, indent=2)
        print(f"wrote {a.sarif}")
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write(to_markdown(data))
        print(f"wrote {a.markdown}")
    n = len(data.get("findings", []))
    print(f"{n} findings, {len(errors)} validation issues")
    sys.exit(1 if (a.check and errors) else 0)


if __name__ == "__main__":
    main()
