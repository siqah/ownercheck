#!/usr/bin/env bash
set -euo pipefail

report="${REPORT:-target/ownercheck/ownercheck-report.json}"
if [[ ! -f "$report" ]]; then
  echo "ownercheck report not found: $report" >&2
  exit 1
fi

python3 - "$report" "${FAIL_ON_VULNERABLE:-true}" <<'PY'
import json, os, sys

path, fail = sys.argv[1], sys.argv[2].lower() == "true"
with open(path, encoding="utf-8") as handle:
    report = json.load(handle)

summary = report.get("summary", {})
findings = report.get("findings", [])
vulnerable = [f for f in findings if f.get("status") == "VULNERABLE"]
unverified = [f for f in findings if f.get("status") == "UNVERIFIED"]

def esc(value):
    return (str(value)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;"))

lines = [
    "## ownercheck",
    "",
    f"- App: `{esc(report.get('appName', 'ownercheck'))}`",
    f"- Verified: {summary.get('verifiedEndpoints', 0)}",
    f"- Vulnerable: {summary.get('vulnerable', 0)}",
    f"- Safe: {summary.get('safe', 0)}",
    f"- Public allowed: {summary.get('publicAllowed', 0)}",
    f"- Unverified: {summary.get('unverified', 0)}",
    "",
]
top = vulnerable[:5] or unverified[:5]
if top:
    lines.append("### Top findings")
    lines.append("")
    for finding in top:
        lines.append(
            f"- **{esc(finding.get('status'))}** `{esc(finding.get('httpMethod'))} "
            f"{esc(finding.get('pathTemplate'))}` — {esc(finding.get('evidence'))}"
        )

text = "\n".join(lines) + "\n"
print(text)
summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
if summary_path:
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write(text)

comment_path = os.environ.get("OWNERCHECK_COMMENT_FILE")
if comment_path:
    with open(comment_path, "w", encoding="utf-8") as handle:
        handle.write(text)

if fail and vulnerable:
    sys.exit(1)
PY
