#!/usr/bin/env bash
# Run whichever static security scanners are installed against a target dir.
# Never installs anything, never sends traffic to the target app (static only).
#
# Usage: run_scanners.sh <target_dir> [out_dir] [--quick]
#   --quick : secrets + dependencies + semgrep only
#
# Output: <out_dir>/raw/<tool>.json (or .sarif) and <out_dir>/raw/summary.txt
set -uo pipefail

TARGET="${1:-.}"
OUT="${2:-$TARGET/security-audit}"
QUICK=0
for a in "$@"; do [ "$a" = "--quick" ] && QUICK=1; done

TARGET="$(cd "$TARGET" && pwd)"
mkdir -p "$OUT/raw"
OUT="$(cd "$OUT" && pwd)"
RAW="$OUT/raw"
SUMMARY="$RAW/summary.txt"
: > "$SUMMARY"

have() { command -v "$1" >/dev/null 2>&1; }
log() { echo "$*" | tee -a "$SUMMARY"; }
run() { # name, then command...
  local name="$1"; shift
  log "[run] $name"
  if "$@" >>"$RAW/$name.log" 2>&1; then log "  ok"; else log "  exited non-zero (often just means findings) - see raw/$name.log"; fi
}

MISSING=()

# --- Secrets ---------------------------------------------------------------
if have gitleaks; then
  if [ -d "$TARGET/.git" ]; then
    run gitleaks gitleaks detect --source "$TARGET" --report-format json --report-path "$RAW/gitleaks.json" --redact
  else
    run gitleaks gitleaks detect --no-git --source "$TARGET" --report-format json --report-path "$RAW/gitleaks.json" --redact
  fi
else MISSING+=("gitleaks"); fi

if have trufflehog; then
  log "[run] trufflehog"
  trufflehog filesystem "$TARGET" --json --only-verified --no-update >"$RAW/trufflehog.json" 2>>"$RAW/trufflehog.log" && log "  ok"
else MISSING+=("trufflehog"); fi

# --- Dependencies ------------------------------------------------------------
if have osv-scanner; then
  log "[run] osv-scanner"
  if osv-scanner scan source -r "$TARGET" --format json >"$RAW/osv.json" 2>>"$RAW/osv.log"; then :; \
  elif [ ! -s "$RAW/osv.json" ]; then osv-scanner -r "$TARGET" --json >"$RAW/osv.json" 2>>"$RAW/osv.log"; fi
  log "  done"
else MISSING+=("osv-scanner"); fi

if [ -f "$TARGET/package-lock.json" ] && have npm; then
  log "[run] npm audit"
  (cd "$TARGET" && npm audit --json --omit=dev >"$RAW/npm-audit.json" 2>>"$RAW/npm-audit.log"); log "  done"
fi
if have pip-audit; then
  for req in "$TARGET"/requirements*.txt; do
    [ -f "$req" ] || continue
    log "[run] pip-audit $(basename "$req")"
    pip-audit -r "$req" -f json >"$RAW/pip-audit-$(basename "$req" .txt).json" 2>>"$RAW/pip-audit.log"; log "  done"
  done
fi
if [ -f "$TARGET/go.mod" ] && have govulncheck; then
  log "[run] govulncheck"; (cd "$TARGET" && govulncheck -json ./... >"$RAW/govulncheck.json" 2>>"$RAW/govulncheck.log"); log "  done"
fi

# --- SAST ----------------------------------------------------------------------
if have semgrep; then
  run semgrep semgrep scan --metrics=off --config p/security-audit --config p/owasp-top-ten --config p/secrets \
      --json -o "$RAW/semgrep.json" "$TARGET"
else MISSING+=("semgrep"); fi

if [ "$QUICK" -eq 0 ]; then
  if [ -n "$(find "$TARGET" -name '*.py' -not -path '*/node_modules/*' -not -path '*/.venv/*' -print -quit 2>/dev/null)" ]; then
    if have bandit; then run bandit bandit -r "$TARGET" -f json -o "$RAW/bandit.json" -ll -x "*/tests/*,*/test/*,*/.venv/*,*/venv/*,*/node_modules/*"
    else MISSING+=("bandit"); fi
  fi
  if [ -f "$TARGET/go.mod" ]; then
    if have gosec; then log "[run] gosec"; (cd "$TARGET" && gosec -quiet -fmt=json -out="$RAW/gosec.json" ./... >>"$RAW/gosec.log" 2>&1); log "  done"
    else MISSING+=("gosec"); fi
  fi
  if [ -f "$TARGET/Gemfile" ] && grep -q rails "$TARGET/Gemfile" 2>/dev/null; then
    if have brakeman; then run brakeman brakeman -q -f json -o "$RAW/brakeman.json" "$TARGET"
    else MISSING+=("brakeman"); fi
  fi

  # --- IaC / containers / CI -------------------------------------------------
  if have trivy; then
    run trivy trivy fs --scanners vuln,secret,misconfig --format json -o "$RAW/trivy.json" "$TARGET"
  else MISSING+=("trivy"); fi
  if have checkov; then
    log "[run] checkov"; checkov -d "$TARGET" -o json --quiet >"$RAW/checkov.json" 2>>"$RAW/checkov.log"; log "  done"
  fi
  if have hadolint; then
    find "$TARGET" -name 'Dockerfile*' -not -path '*/node_modules/*' | while read -r df; do
      hadolint -f json "$df" >>"$RAW/hadolint.json" 2>>"$RAW/hadolint.log"
    done
  fi
  if [ -d "$TARGET/.github/workflows" ]; then
    if have zizmor; then log "[run] zizmor"; zizmor --format json "$TARGET/.github/workflows" >"$RAW/zizmor.json" 2>>"$RAW/zizmor.log"; log "  done"
    else MISSING+=("zizmor"); fi
  fi
fi

log ""
log "Results in: $RAW"
if [ ${#MISSING[@]} -gt 0 ]; then
  log "Not installed (manual review covers these areas; install for more coverage): ${MISSING[*]}"
fi
log "Reminder: scanner output = leads. Verify each against the code before reporting."
