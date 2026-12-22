<p align="center"><img src="assets/banner.svg" alt="agent-guardrails — CRIPTOGRAFIA, a Sec/AI-first company" width="100%"></p>

<p align="center">
  <a href="https://criptografia.app"><img src="https://raw.githubusercontent.com/criptografia-app/www.criptografia.app/main/assets/img/logo-turing.png" alt="CRIPTOGRAFIA logo" width="84"></a>
</p>

<h1 align="center">agent-guardrails</h1>

<p align="center"><strong>A prompt injection only needs the permissions you already gave the agent.</strong><br>
Scan AI-agent & MCP configs for wildcard permissions, shell tools, approval bypasses, egress and secrets — in CI, before merge.</p>

<p align="center"><img alt="status: beta · pre-revenue" src="https://img.shields.io/badge/status-beta%20%C2%B7%20pre-revenue-e09040?style=flat-square&labelColor=04060a"> <img alt="GitHub Action: ready" src="https://img.shields.io/badge/GitHub%20Action-ready-F7C948?style=flat-square&labelColor=04060a"> <img alt="python: 3.9+ stdlib" src="https://img.shields.io/badge/python-3.9%2B%20stdlib-3776AB?style=flat-square&labelColor=04060a"> <img alt="secrets: redacted" src="https://img.shields.io/badge/secrets-redacted-e5484d?style=flat-square&labelColor=04060a"> <img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-c8a448?style=flat-square&labelColor=04060a"></p>

<p align="center">
  <a href="https://criptografia.app"><strong>criptografia.app</strong></a> ·
  <a href="mailto:marco@criptografia.app">marco@criptografia.app</a> ·
  <a href="https://github.com/criptografia-app">github.com/criptografia-app</a>
</p>

---

## Why this exists

|  |  |
|---|---|
| **Wildcard access** | admin / write-all / broad write scopes |
| **Dangerous tools** | shell · exec · file-write · delete |
| **Approval bypass** | auto_approve · disable_sandbox · root |
| **Egress & secrets** | unrestricted network, plaintext HTTP, leaked keys (redacted) |

```mermaid
flowchart LR
    A["Agent / MCP config"] --> B["agent-guardrails"] --> C["Severity findings"] --> D["Least-privilege fix"] --> E["Merge safely"]
    style A fill:#04060a,stroke:#F7C948,color:#f5efe0
    style C fill:#0e0c07,stroke:#19f59a,color:#f5efe0
    style E fill:#04060a,stroke:#19f59a,color:#f5efe0
```


**Status: beta.** A free, open-source (MIT) GitHub Action + CLI from
[CRIPTOGRAFIA](https://criptografia.app) that scans AI-agent and MCP
(Model Context Protocol) configurations for the permission mistakes that
turn a helpful agent into an incident.

## The problem

Agent/MCP configs quietly accumulate dangerous grants: wildcard
permissions, shell/exec tools, file-write/delete tools, auto-approval,
disabled sandboxes, unrestricted network egress, root execution, and
secrets pasted into config files. A prompt injection only needs the
permissions you already gave the agent. agent-guardrails flags these in CI,
before merge, with severity-ranked JSON + markdown findings.

It heuristically detects, per file and line:

- Wildcard/admin/full-access permissions and broad write scopes
- Dangerous tools: shell/exec/bash, file-write/delete
- Approval bypasses (`auto_approve`, `disable_sandbox`, …) and root/sudo
- Unrestricted egress, every egress URL, and plaintext-HTTP endpoints
- Secrets in config (evidence is **redacted** in reports) and known
  credential patterns (cloud keys, tokens, private-key headers)

Stdlib-only Python 3.9+. Heuristic and line-based over JSON/YAML-ish text:
findings are leads for human review, **not** proof a config is safe.

## Quickstart — GitHub Action

```yaml
name: agent-guardrails
on: [push, pull_request]
jobs:
  agent-guardrails:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: criptografia-app/agent-guardrails@v0  # beta; pin a tag/SHA you reviewed
        with:
          path: "."
          fail-on: "high"       # never|low|medium|high|critical
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: agent-guardrails-report
          path: |
            agent-guardrails-report.json
            agent-guardrails-report.md
```

## Quickstart — CLI

```bash
python3 agent_guardrails.py . --json report.json --md report.md --fail-on high
python3 agent_guardrails.py fixtures   # prints JSON findings to stdout
python3 -m unittest discover -s tests -v
```

Exit code is `1` when a finding meets `--fail-on`, `2` on a bad path,
`0` otherwise — so it can gate a merge.

## Example output

Markdown excerpt (from the bundled `fixtures/`):

| Severity | Rule | Location | Recommendation |
|---|---|---|---|
| critical | wildcard-permission | `vulnerable-mcp.json` | Explicit least-privilege allowlist… |
| critical | dangerous-tool-shell | `vulnerable-mcp.json` | Sandbox, allowlist commands… |
| critical | approval-bypass | `vulnerable-mcp.json` | Keep a human approval gate… |
| high | unrestricted-network | `agent.yaml` | Egress-allowlist exact hosts… |

---

## Work with CRIPTOGRAFIA

> **Agent-security review of your deployment — permissions, tools, egress — from **US$400**.**

**CRIPTOGRAFIA is a Sec/AI-first company** — security for AI agents and
post-quantum migration. Cryptography is our wedge, inside the security budget.

|  |  |
|---|---|
| 🌐 Site | [criptografia.app](https://criptografia.app) |
| ✉️ Email | [marco@criptografia.app](mailto:marco@criptografia.app) |
| 🔎 Diagnosis | PQC / agent-security diagnosis from **US$400** |

## The Sec/AI-first family

| Repo | What it does |
|---|---|
| [pqc-scan](https://github.com/criptografia-app/pqc-scan) | PQC inventory Action |
| [agent-guardrails](https://github.com/criptografia-app/agent-guardrails) | agent/MCP config scan | ← **you are here**
| [mcp-audit](https://github.com/criptografia-app/mcp-audit) | MCP blast-radius audit |
| [agent-pentest](https://github.com/criptografia-app/agent-pentest) | authorized agent pentest |
| [token-usage](https://github.com/criptografia-app/token-usage) | LLM cost + budget gate |
| [prompt-injection-suite](https://github.com/criptografia-app/prompt-injection-suite) | injection test suite |
| [private-desk-lite](https://github.com/criptografia-app/private-desk-lite) | fail-closed policy engine |
| [pqc-roadmap](https://github.com/criptografia-app/pqc-roadmap) | PQC migration roadmap |
| [secops-panel](https://github.com/criptografia-app/secops-panel) | SecOps dashboard demo |
| [genesis-card-kit](https://github.com/criptografia-app/genesis-card-kit) | cold-storage onboarding |

## Honest status

Beta, pre-revenue, building in public. No clients or traction claimed, no
certifications claimed. Findings are leads for human review — not a guarantee
of safety and not a compliance certificate.

## License

MIT — see [LICENSE](LICENSE).

<p align="center">
  <a href="https://criptografia.app"><img src="https://raw.githubusercontent.com/criptografia-app/www.criptografia.app/main/assets/img/logo-turing.png" alt="CRIPTOGRAFIA" width="44"></a><br>
  <sub><strong>CRIPTOGRAFIA</strong> · Sec/AI-first · security that can't lose your sats</sub>
</p>
