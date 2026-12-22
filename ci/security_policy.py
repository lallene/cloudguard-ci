"""CloudGuard security policy over scanner reports (see security/POLITIQUE-SECURITE.md).

Exit codes keep a scanner failure apart from a finding:
  0  policy passed
  10 policy violated (confirmed secret, unapproved vulnerability)
  20 report missing, malformed or unmasked: the scan itself is not trusted
Secret values are never printed: only rule, file, line and a fingerprint hash.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date, datetime, timezone

PASS, VIOLATION, SCANNER_ERROR = 0, 10, 20
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


class ReportError(Exception):
    pass


def _load(path: str):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise ReportError(f"cannot read {path}: {exc.__class__.__name__}") from None


def _short(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def exceptions(path: str, keys: tuple[str, ...], today: date) -> list[dict]:
    """Approved exceptions: complete, justified, reviewed, and not expired."""
    data = _load(path)
    if not isinstance(data, list):
        raise ReportError("exception file must be a JSON list")
    valid = []
    for item in data:
        if not isinstance(item, dict) or any(not isinstance(item.get(k), str) or not item[k].strip() for k in (*keys, "justification", "approved_by", "expires")):
            raise ReportError(f"incomplete exception entry: {sorted(item) if isinstance(item, dict) else item!r}")
        if len(item["justification"].strip()) < 20:
            raise ReportError("exception justification too short")
        if date.fromisoformat(item["expires"]) < today:
            print(f"EXCEPTION_EXPIRED {' '.join(item[k] for k in keys)}", file=sys.stderr)
            continue
        valid.append(item)
    return valid


def secrets(report: str, allowed: str, today: date) -> int:
    findings = _load(report)
    if not isinstance(findings, list):
        raise ReportError("gitleaks report must be a JSON list")
    approved = {e["fingerprint"] for e in exceptions(allowed, ("fingerprint",), today)}
    confirmed = 0
    for f in findings:
        if not isinstance(f, dict) or not isinstance(f.get("Fingerprint"), str):
            raise ReportError("gitleaks finding without fingerprint")
        # Masking must be complete before anything is printed or uploaded.
        for field in ("Secret", "Match"):
            value = f.get(field, "")
            if value and "REDACTED" not in value:
                raise ReportError("gitleaks report is not redacted")
        state = "APPROVED_FALSE_POSITIVE" if f["Fingerprint"] in approved else "CONFIRMED"
        confirmed += state == "CONFIRMED"
        print(f"SECRET {state} rule={f.get('RuleID')} file={f.get('File')} line={f.get('StartLine')} id={_short(f['Fingerprint'])}")
    print(f"SECRETS findings={len(findings)} confirmed={confirmed}")
    return VIOLATION if confirmed else PASS


def vulnerabilities(report: str, allowed: str, today: date, summary: str | None) -> int:
    data = _load(report)
    if not isinstance(data, dict) or data.get("SchemaVersion") != 2 or not data.get("ArtifactName") or not isinstance(data.get("Results"), list):
        raise ReportError("not a Trivy JSON report (schema 2)")
    approved = {(e["id"], e["package"]) for e in exceptions(allowed, ("id", "package"), today)}
    counts = {s: 0 for s in SEVERITIES}
    blocking, review = [], []
    for result in data["Results"]:
        for v in result.get("Vulnerabilities") or []:
            severity = v.get("Severity", "UNKNOWN")
            if severity not in counts or not v.get("VulnerabilityID") or not v.get("PkgName"):
                raise ReportError("malformed vulnerability entry")
            counts[severity] += 1
            key = (v["VulnerabilityID"], v["PkgName"])
            fixed = bool(v.get("FixedVersion"))
            line = f"{severity} {key[0]} {key[1]} {v.get('InstalledVersion')} -> {v.get('FixedVersion') or 'no fix'} ({result.get('Target')})"
            if key in approved:
                print("APPROVED " + line)
            elif severity == "CRITICAL" or (severity == "HIGH" and fixed):
                blocking.append(line)
            elif severity == "HIGH":
                review.append(line)
    for line in blocking:
        print("BLOCKING " + line)
    for line in review:
        print("REVIEW_WITHIN_30_DAYS " + line)
    print(f"VULNERABILITIES {counts} blocking={len(blocking)} review={len(review)}")
    if summary:
        with open(summary, "w", encoding="utf-8") as handle:
            json.dump({"artifact": data["ArtifactName"], "counts": counts, "blocking": blocking, "review": review,
                       "policy": "FAIL" if blocking else "PASS"}, handle, indent=2)
    return VIOLATION if blocking else PASS


GRAVE = ("ERROR", "CRITICAL", "HIGH")
KEPT_METADATA = ("cwe", "owasp", "confidence", "impact", "likelihood", "category", "references")


def _error_type(error: dict) -> str:
    kind = error.get("type")
    while isinstance(kind, list) and kind:
        kind = kind[0]
    return kind if isinstance(kind, str) else ""


def sast(report: str, sanitized: str | None = None, summary: str | None = None) -> int:
    """Semgrep: execution errors fail; findings are reported; grave findings need a human review before publication.

    The raw report can echo source lines (and so any secret they hold): only a sanitized copy,
    without code lines, metavariable values or fixes, is ever written for upload.
    """
    data = _load(report)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list) or not isinstance(data.get("errors"), list):
        raise ReportError("not a Semgrep JSON report")
    fatal = [e for e in data["errors"] if isinstance(e, dict) and e.get("level") == "error"
             and _error_type(e) not in ("Syntax error", "Lexical error", "PartialParsing")]
    if fatal:
        raise ReportError(f"{len(fatal)} Semgrep execution error(s)")
    counts: dict[str, int] = {}
    kept, grave = [], []
    for r in data["results"]:
        if not isinstance(r, dict) or not r.get("check_id") or not r.get("path"):
            raise ReportError("malformed Semgrep result")
        extra = r.get("extra") or {}
        sev = str(extra.get("severity", "INFO")).upper()
        counts[sev] = counts.get(sev, 0) + 1
        line = (r.get("start") or {}).get("line")
        metadata = {k: v for k, v in (extra.get("metadata") or {}).items() if k in KEPT_METADATA}
        kept.append({"check_id": r["check_id"], "path": r["path"], "line": line,
                     "end_line": (r.get("end") or {}).get("line"), "severity": sev,
                     "message": str(extra.get("message", ""))[:500], "metadata": metadata})
        if sev in GRAVE:
            grave.append(f"{r['check_id']}|{r['path']}|{line}")
    grave.sort()
    digest = hashlib.sha256("\n".join(grave).encode()).hexdigest() if grave else ""
    for key in grave:
        print("SAST_REVIEW_REQUIRED " + key)
    print(f"SAST findings={len(data['results'])} {counts} grave={len(grave)}" + (f" review_digest={digest[:16]}" if grave else ""))
    if sanitized:
        with open(sanitized, "w", encoding="utf-8") as handle:
            json.dump({"version": data.get("version"), "results": kept,
                       "errors": [{"type": _error_type(e), "level": e.get("level"), "path": e.get("path")}
                                  for e in data["errors"] if isinstance(e, dict)]}, handle, indent=2)
    if summary:
        with open(summary, "w", encoding="utf-8") as handle:
            json.dump({"counts": counts, "grave": grave, "grave_count": len(grave),
                       "review_digest": digest[:16] if grave else "AUCUN"}, handle, indent=2)
    return PASS


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="kind", required=True)
    s = sub.add_parser("secrets"); s.add_argument("--report", required=True); s.add_argument("--exceptions", required=True)
    v = sub.add_parser("vulnerabilities"); v.add_argument("--report", required=True); v.add_argument("--exceptions", required=True); v.add_argument("--summary")
    a = sub.add_parser("sast"); a.add_argument("--report", required=True); a.add_argument("--sanitized-output"); a.add_argument("--summary")
    parser.add_argument("--today", default=None)
    args = parser.parse_args(argv)
    today = date.fromisoformat(args.today) if args.today else datetime.now(timezone.utc).date()
    try:
        if args.kind == "secrets":
            code = secrets(args.report, args.exceptions, today)
        elif args.kind == "vulnerabilities":
            code = vulnerabilities(args.report, args.exceptions, today, args.summary)
        else:
            code = sast(args.report, args.sanitized_output, args.summary)
    except (ReportError, ValueError, KeyError, TypeError) as exc:
        print(f"SCANNER_ERROR {args.kind}: {exc}", file=sys.stderr)
        return SCANNER_ERROR
    print(f"POLICY_{args.kind.upper()}={'PASS' if code == PASS else 'VIOLATION'}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
