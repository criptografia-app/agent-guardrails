#!/usr/bin/env python3
"""agent-guardrails: scan AI-agent / MCP configs for risky permissions.

Stdlib only. Heuristic, line-based scanning of JSON/YAML-ish config text.
Beta software — findings are leads for human review, not proof of safety.
Secret values are never printed in full; evidence is redacted.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

VERSION = "0.1.0"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv"}
TEXT_EXTS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
             ".txt", ".md", ".py", ".js", ".ts", ""}

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# (rule_id, severity, regex, recommendation)
RULES = [
    ("wildcard-permission", "critical",
     re.compile(r"""(?:permissions?|scopes?|allow(?:ed)?[_-]?tools?|tools?)\s*[:=]\s*[\["\x27]?\s*\*|["\x27]\*["\x27]\s*(?:,|\])|write-all|admin(?:istrator)?[_-]?access|full[_-]?access""", re.I),
     "Replace wildcard/admin access with an explicit least-privilege allowlist."),
    ("broad-write-permission", "high",
     re.compile(r"\b(?:contents|actions|packages|id-token)\s*:\s*write\b|permissions?\s*[:=].*\bwrite\b.*\ball\b", re.I),
     "Scope write permissions to the specific resource that needs them; default to read."),
    ("dangerous-tool-shell", "critical",
     re.compile(r"""["\x27](?:shell|bash|exec|execute_command|run_command|terminal|subprocess|os\.system)["\x27]|^\s*-\s*(?:shell|bash|exec)\s*$|\b(?:shell|bash|exec)["\x27]?\s*[:=]\s*true\b|command\s*[:=]\s*["\x27](?:bash|sh|powershell|cmd)""", re.I),
     "Shell/exec tools give the agent arbitrary code execution. Sandbox, allowlist commands, require approval."),
    ("dangerous-tool-file-write", "high",
     re.compile(r"""["\x27](?:file[_-]?write|write_file|delete_file|file[_-]?delete|fs[_-]?write|edit_file)["\x27]|^\s*-\s*(?:file[_-]?write|write_file|delete_file)\s*$|\bfile[_-]?write["\x27]?\s*[:=]\s*true\b""", re.I),
     "Restrict file writes to a workspace directory; deny deletes or require human approval."),
    ("approval-bypass", "critical",
     re.compile(r"""(?:auto[_-]?approve|skip[_-]?approval|bypass[_-]?(?:approval|confirmation|sandbox)|disable[_-]?sandbox|no[_-]?sandbox|yolo[_-]?mode)["\x27]?\s*[:=]\s*true\b|dangerously[_-]?skip|--dangerously""", re.I),
     "Never auto-approve agent actions in production; keep a human approval gate for side effects."),
    ("unrestricted-network", "high",
     re.compile(r"""allow[_-]?all[_-]?(?:network|egress|hosts?)|network\s*[:=]\s*["\x27]?(?:all|unrestricted|\*)|egress\s*[:=]\s*["\x27]?(?:all|\*)""", re.I),
     "Egress-allowlist the exact hosts the agent needs; block metadata endpoints and internal ranges."),
    ("privilege-escalation", "high",
     re.compile(r"""\bsudo\b|run[_-]?as[_-]?root|user\s*[:=]\s*["\x27]?root\b|privileged\s*[:=]\s*true""", re.I),
     "Run agents unprivileged; never as root / with sudo."),
    ("secret-in-config", "critical",
     re.compile(r"""(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)["\x27]?\s*[:=]\s*["\x27](?!\$\{|<|your[-_]|example|placeholder|xxx|changeme)([^"'\s]{8,})["\x27]""", re.I),
     "Move secrets to a secret manager / env injection; rotate anything that was committed."),
    ("known-secret-pattern", "critical",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9_-]{20,}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
     "This looks like a live credential pattern. Revoke/rotate it and purge it from history."),
    ("plaintext-http-egress", "medium",
     re.compile(r"http://(?!localhost|127\.0\.0\.1)[^\s\"'\)\]]+", re.I),
     "Use HTTPS for agent egress; plaintext HTTP leaks prompts, tool args and tokens."),
]

URL_RE = re.compile(r"https?://[^\s\"'\)\],]+", re.I)
PLACEHOLDER_RE = re.compile(r"example|placeholder|your[-_]|changeme|fake|dummy|test[-_]?key", re.I)


def redact_url(url: str) -> str:
    """Drop userinfo, query and fragment: they routinely carry tokens."""
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        if p.port:
            host += f":{p.port}"
    except ValueError:
        return "<unparseable-url>"
    return urlunsplit((p.scheme, host, p.path, "", ""))


def redact(line: str) -> str:
    line = URL_RE.sub(lambda m: redact_url(m.group(0)), line)
    line = re.sub(r"""((?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)["\x27]?\s*[:=]\s*["\x27])[^"']+(["\x27])""",
                  r"\1<redacted>\2", line, flags=re.I)
    line = re.sub(r"\b(AKIA[0-9A-Z]{4})[0-9A-Z]{12}\b", r"\1<redacted>", line)
    line = re.sub(r"\b(ghp_|sk-|xox[baprs]-)[A-Za-z0-9_-]{4,}", r"\1<redacted>", line)
    return line.strip()[:160]


def scan_file(path: Path, root: Path) -> list[dict]:
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    findings: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule_id, severity, regex, rec in RULES:
            m = regex.search(line)
            if not m:
                continue
            if rule_id == "secret-in-config" and PLACEHOLDER_RE.search(m.group(1)):
                severity = "low"  # clearly-fake fixture/example value: still flag, low
            findings.append({
                "rule": rule_id, "severity": severity, "file": rel, "line": lineno,
                "evidence": redact(line), "recommendation": rec,
            })
        for url in URL_RE.findall(line):
            if "example.com" in url or "example.org" in url or "localhost" in url:
                continue
            findings.append({
                "rule": "egress-url", "severity": "low", "file": rel, "line": lineno,
                "evidence": redact_url(url.rstrip(".,"))[:160],
                "recommendation": "Confirm this egress destination is intended and allowlisted.",
            })
    return findings


def scan(root: Path) -> dict:
    root = root.resolve()
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*")
        if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS))
    findings: list[dict] = []
    scanned = 0
    for path in files:
        if path.suffix.lower() in TEXT_EXTS:
            try:
                if b"\x00" in path.read_bytes()[:4096]:
                    continue
            except OSError:
                continue
            scanned += 1
            findings.extend(scan_file(path, root if root.is_dir() else root.parent))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))
    return {
        "tool": {"name": "agent-guardrails", "version": VERSION,
                 "vendor": "CRIPTOGRAFIA", "status": "beta"},
        "target": str(root),
        "files_scanned": scanned,
        "summary": {"total_findings": len(findings),
                    "by_severity": dict(sorted(Counter(f["severity"] for f in findings).items())),
                    "by_rule": dict(sorted(Counter(f["rule"] for f in findings).items()))},
        "findings": findings,
    }


def to_markdown(report: dict) -> str:
    s = report["summary"]
    lines = ["# agent-guardrails report (beta)", "",
             f"Target: `{report['target']}`  ",
             f"Files scanned: {report['files_scanned']}  ",
             f"Findings: **{s['total_findings']}** "
             f"({', '.join(f'{k}: {v}' for k, v in s['by_severity'].items()) or 'none'})",
             "", "| Severity | Rule | Location | Evidence | Recommendation |",
             "|---|---|---|---|---|"]
    for f in report["findings"]:
        ev = f["evidence"].replace("|", "\\|")
        lines.append(f"| {f['severity']} | {f['rule']} | `{f['file']}:{f['line']}` | `{ev}` | {f['recommendation']} |")
    if not report["findings"]:
        lines.append("| - | - | - | No heuristic matches. This is not proof the config is safe. | - |")
    lines += ["", "---",
              "Heuristic scan by agent-guardrails (beta) from CRIPTOGRAFIA. "
              "Team tier / reviewed agent-security assessment: https://criptografia.app — marco@criptografia.app"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Scan agent/MCP configs for excess permissions, secrets and dangerous tools.")
    ap.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    ap.add_argument("--json", dest="json_out", help="write JSON findings to this path")
    ap.add_argument("--md", dest="md_out", help="write markdown findings to this path")
    ap.add_argument("--fail-on", choices=["never", "low", "medium", "high", "critical"],
                    default="never", help="exit 1 if any finding is at/above this severity")
    args = ap.parse_args(argv)
    target = Path(args.path)
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2
    report = scan(target)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(to_markdown(report), encoding="utf-8")
    if not args.json_out and not args.md_out:
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(f"agent-guardrails: {report['files_scanned']} files, {s['total_findings']} findings "
              f"{s['by_severity']} by_rule={s['by_rule']}")
    if args.fail_on != "never":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in report["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
