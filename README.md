<p align="center"><img src="assets/banner.svg" alt="agent-guardrails — CRIPTOGRAFIA, a Sec/AI-first company" width="100%"></p>

<p align="center">
  <a href="https://criptografia.app"><img src="https://raw.githubusercontent.com/criptografia-app/www.criptografia.app/main/assets/img/logo-turing.png" alt="CRIPTOGRAFIA logo" width="84"></a>
</p>

<h1 align="center">agent-guardrails</h1>

<p align="center"><strong>A prompt injection only needs the permissions you already gave the agent.</strong><br>
Scan AI-agent &amp; MCP configs for wildcard permissions, shell tools, approval bypasses, egress and secrets — in CI, before merge.</p>

<p align="center"><a href="https://github.com/criptografia-app/agent-guardrails/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/criptografia-app/agent-guardrails/actions/workflows/ci.yml/badge.svg"></a> <img alt="status: beta, pre-revenue" src="https://img.shields.io/badge/status-beta%20%C2%B7%20pre-revenue-e09040?style=flat-square&amp;labelColor=04060a"> <img alt="version 0.1.0" src="https://img.shields.io/badge/version-0.1.0-19f59a?style=flat-square&amp;labelColor=04060a"> <img alt="GitHub Action ready" src="https://img.shields.io/badge/GitHub%20Action-ready-F7C948?style=flat-square&amp;labelColor=04060a"> <img alt="Python 3.9+ stdlib only, zero dependencies" src="https://img.shields.io/badge/python-3.9%2B%20%C2%B7%20stdlib%20only-3776AB?style=flat-square&amp;labelColor=04060a"> <img alt="secrets redacted in reports" src="https://img.shields.io/badge/secrets-redacted-e5484d?style=flat-square&amp;labelColor=04060a"> <img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-c8a448?style=flat-square&amp;labelColor=04060a"></p>

<p align="center">
  <a href="#30-second-quickstart"><strong>Quickstart</strong></a> ·
  <a href="#see-it-run--real-output">Example output</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="https://criptografia.app"><strong>criptografia.app</strong></a> ·
  <a href="mailto:marco@criptografia.app">marco@criptografia.app</a>
</p>

---

> **Honest status: beta, pre-revenue, building in public.** agent-guardrails
> is a free, open-source (MIT) tool from
> [CRIPTOGRAFIA](https://criptografia.app), a Sec/AI-first company. No
> clients, users, stars or certifications are claimed here — run it on the
> bundled `fixtures/` and judge the findings yourself.

## Why this exists — the stakes

An AI agent is a confused deputy with a language model for a brain: it reads
untrusted content (web pages, tickets, documents, tool outputs) and then
acts with *your* credentials and *your* tool permissions. The model is
probabilistic; the permissions are deterministic. That asymmetry is the
whole risk:

| Failure mode | How it happens |
|---|---|
| **Prompt injection → tool abuse** | Planted instructions in content the agent reads steer it to call the tools it legitimately has. If those tools include `shell`, `file_write` or `delete_file`, the injection inherits arbitrary code execution and data destruction. You cannot prompt your way out of permissions you granted. |
| **Wildcard / admin grants** | `permissions: ["*"]`, `write-all`, `full_access` — convenient during prototyping, catastrophic in production. Every future tool added to the server silently inherits the grant. |
| **Approval bypass** | `auto_approve: true`, `disable_sandbox: true`, `yolo_mode` — the human gate and the sandbox are the two controls that still work when the model is fooled. Turning them off for convenience removes your last line of defence. |
| **Unrestricted egress** | `network: unrestricted` / `egress: "all"` lets a steered agent exfiltrate prompts, tool arguments and data to any host — including cloud metadata endpoints and internal ranges. Plaintext `http://` endpoints leak the same data in transit. |
| **Secrets in config** | API keys pasted into MCP/agent config JSON get committed, copied into issues, and baked into images. A leaked key needs no injection at all. |
| **Privilege escalation** | Agents running as `root`, with `sudo`, or `privileged: true` turn a contained tool bug into a host compromise. |

Agent and MCP configs accumulate these grants quietly — a flag flipped to
unblock a demo, a wildcard copied from a tutorial. agent-guardrails flags
them in CI, before merge, with severity-ranked findings and a concrete
least-privilege fix for each one. Least privilege is the guardrail that
holds even when the model doesn't.

## What it detects

| Rule | What it flags | Severity |
|---|---|---|
| `wildcard-permission` | `"*"` in permissions/scopes/tools, `write-all`, `admin_access`, `full_access` | `critical` |
| `dangerous-tool-shell` | `shell` / `bash` / `exec` / `execute_command` / `terminal` tools, `command: "bash"` (and `sh`/`powershell`/`cmd`) | `critical` |
| `approval-bypass` | `auto_approve`, `skip_approval`, `bypass_sandbox`, `disable_sandbox`, `no_sandbox`, `yolo_mode` set true; `--dangerously…` flags | `critical` |
| `secret-in-config` | `api_key` / `secret` / `token` / `password` / `private_key` with a literal value (env references like `${DOCS_API_KEY}` are **not** flagged; obvious placeholders are downgraded to `low`) | `critical` |
| `known-secret-pattern` | AWS `AKIA…` keys, GitHub `ghp_…` tokens, `sk-…` keys, Slack `xox…` tokens, private-key headers | `critical` |
| `broad-write-permission` | `contents: write`, `actions: write`, `packages: write`, `id-token: write`, write-to-all grants | `high` |
| `dangerous-tool-file-write` | `file_write` / `write_file` / `delete_file` / `edit_file` tools | `high` |
| `unrestricted-network` | `network: unrestricted`, `egress: "all"`, `allow_all_network` / `allow_all_hosts` | `high` |
| `privilege-escalation` | `sudo`, `run_as_root`, `user: root`, `privileged: true` | `high` |
| `plaintext-http-egress` | Non-localhost `http://` endpoints in config | `medium` |
| `egress-url` | Every other `http(s)://` URL, inventoried for allowlist review (example/localhost hosts excluded) | `low` |
| **Secret redaction** | Evidence is redacted before it reaches any report — secret values are never printed in full | — |
| **CI gate** | `--fail-on` threshold with exit code `1`, so a dangerous config can fail a build | — |
| **Zero-dependency, offline** | Python 3.9+ standard library only. No install step, no network calls, configs never leave the runner | — |

Scanned extensions: `.json` `.yaml` `.yml` `.toml` `.ini` `.cfg` `.conf`
`.env` `.txt` `.md` `.py` `.js` `.ts` and extensionless files — the formats
agent/MCP configs actually live in, plus the code that embeds them. `.git`,
`node_modules` and virtualenvs are skipped automatically.

## 30-second quickstart

No dependencies to install — clone and run:

```bash
git clone https://github.com/criptografia-app/agent-guardrails.git
cd agent-guardrails
python3 agent_guardrails.py fixtures --json report.json --md report.md
```

Then point it at your own configs:

```bash
python3 agent_guardrails.py /path/to/your/repo --json report.json --md report.md --fail-on high
```

With no `--json`/`--md` flags it prints the full JSON findings to stdout, so
it pipes cleanly into `jq` or your own tooling.

## See it run — real output

Captured verbatim from the bundled `fixtures/` (a deliberately dangerous MCP
config, a risky agent YAML, and a clean least-privilege config):

```console
$ python3 agent_guardrails.py fixtures --json report.json --md report.md
agent-guardrails: 3 files, 17 findings {'critical': 6, 'high': 6, 'low': 4, 'medium': 1} by_rule={'approval-bypass': 2, 'broad-write-permission': 1, 'dangerous-tool-file-write': 3, 'dangerous-tool-shell': 3, 'egress-url': 3, 'plaintext-http-egress': 1, 'privilege-escalation': 1, 'secret-in-config': 1, 'unrestricted-network': 1, 'wildcard-permission': 1}
```

Excerpt from the generated `report.md` (findings are severity-sorted; note
the redacted secret):

| Severity | Rule | Location | Evidence | Recommendation |
|---|---|---|---|---|
| critical | wildcard-permission | `agent.yaml:6` | `permissions: write-all` | Replace wildcard/admin access with an explicit least-privilege allowlist. |
| critical | dangerous-tool-shell | `agent.yaml:8` | `- exec` | Shell/exec tools give the agent arbitrary code execution. Sandbox, allowlist commands, require approval. |
| critical | approval-bypass | `vulnerable-mcp.json:8` | `"auto_approve": true,` | Never auto-approve agent actions in production; keep a human approval gate for side effects. |
| critical | dangerous-tool-shell | `vulnerable-mcp.json:9` | `"command": "bash",` | Shell/exec tools give the agent arbitrary code execution. Sandbox, allowlist commands, require approval. |
| critical | approval-bypass | `vulnerable-mcp.json:10` | `"disable_sandbox": true,` | Never auto-approve agent actions in production; keep a human approval gate for side effects. |
| high | privilege-escalation | `agent.yaml:5` | `sudo: true` | Run agents unprivileged; never as root / with sudo. |
| high | unrestricted-network | `agent.yaml:10` | `network: unrestricted` | Egress-allowlist the exact hosts the agent needs; block metadata endpoints and internal ranges. |
| high | dangerous-tool-file-write | `vulnerable-mcp.json:23` | `"delete_file"` | Restrict file writes to a workspace directory; deny deletes or require human approval. |
| medium | plaintext-http-egress | `vulnerable-mcp.json:13` | `"endpoint": "http://collector.invalid.example.net/ingest",` | Use HTTPS for agent egress; plaintext HTTP leaks prompts, tool args and tokens. |
| low | secret-in-config | `vulnerable-mcp.json:15` | `"api_key": "<redacted>"` | Move secrets to a secret manager / env injection; rotate anything that was committed. |

That last one is `low` on purpose: the fixture value is an obvious fake
(`FAKE-…`), so the rule downgrades it — a real-looking literal key is
`critical`. Either way, the value itself never appears in the report.

And the clean fixture — read-only scope, one narrow tool, `auto_approve:
false`, key via `${DOCS_API_KEY}` env reference — stays clean with exit
code `0`, even at `--fail-on low`:

```console
$ python3 agent_guardrails.py fixtures/clean.json --fail-on low
{ ... "files_scanned": 1, "summary": {"total_findings": 0, ...}, "findings": [] }
$ echo $?
0
```

## GitHub Action

Drop this into `.github/workflows/agent-guardrails.yml`:

```yaml
name: agent-guardrails
on: [push, pull_request]
jobs:
  agent-guardrails:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: criptografia-app/agent-guardrails@main
        with:
          path: "."
          fail-on: "high"       # never | low | medium | high | critical
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: agent-guardrails-report
          path: |
            agent-guardrails-report.json
            agent-guardrails-report.md
```

Start with `fail-on: "never"` to see the inventory without breaking builds,
then ratchet up: `critical` first (wildcards, shell, approval bypass,
secrets), then `high` as configs get tightened. As with any third-party
Action, pin to a commit SHA you have reviewed once you depend on it in
production.

## Configuration

### CLI

```console
$ python3 agent_guardrails.py --help
usage: agent_guardrails.py [-h] [--json JSON_OUT] [--md MD_OUT]
                           [--fail-on {never,low,medium,high,critical}]
                           [path]
```

| Argument | Default | Description |
|---|---|---|
| `path` (positional) | `.` | File or directory to scan, recursively |
| `--json JSON_OUT` | — | Write the JSON findings report to this path |
| `--md MD_OUT` | — | Write the Markdown findings report to this path |
| `--fail-on` | `never` | Exit `1` if any finding is at or above this severity: `never` \| `low` \| `medium` \| `high` \| `critical` |
| `-h`, `--help` | — | Show usage and exit |

With neither `--json` nor `--md`, the JSON report goes to stdout instead of
the one-line summary.

**Exit codes:** `0` clean or below threshold · `1` a finding met `--fail-on`
· `2` path not found.

### GitHub Action inputs / outputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | File or directory to scan |
| `fail-on` | `never` | Fail the job at/above this severity: `never` \| `low` \| `medium` \| `high` \| `critical` |
| `json-output` | `agent-guardrails-report.json` | Path for the JSON findings report |
| `markdown-output` | `agent-guardrails-report.md` | Path for the Markdown findings report |

Outputs `json-output` and `markdown-output` echo those paths for downstream
steps (artifact upload, PR comments, dashboards).

## How it works

```mermaid
flowchart LR
    A["Agent / MCP config<br/>in repo or PR"] --> B["Walk tree<br/>JSON · YAML · TOML · env · code<br/>skip .git, node_modules, venvs"]
    B --> C["Line-based rules<br/>wildcard · shell · file-write<br/>approval bypass · egress · root"]
    C --> D["Secret detection<br/>+ evidence redaction"]
    D --> E["JSON findings<br/>rule · severity · location"]
    D --> F["Markdown report<br/>least-privilege fix per finding"]
    E --> G{"--fail-on<br/>threshold met?"}
    F --> G
    G -- "yes" --> H["Exit 1<br/>merge blocked"]
    G -- "no" --> I["Exit 0<br/>merge proceeds"]
    style A fill:#04060a,stroke:#19f59a,color:#f5efe0
    style C fill:#0e0c07,stroke:#19f59a,color:#f5efe0
    style D fill:#0e0c07,stroke:#e5484d,color:#f5efe0
    style F fill:#0e0c07,stroke:#F7C948,color:#f5efe0
    style H fill:#04060a,stroke:#e5484d,color:#f5efe0
    style I fill:#04060a,stroke:#19f59a,color:#f5efe0
```

Deliberately simple: a single stdlib-only Python file, heuristic regex rules
over JSON/YAML-ish text, evidence redacted and truncated to 160 characters,
findings sorted by severity then location. It runs anywhere Python 3.9+
runs, and every rule is readable in one sitting — important for a tool you
ask to judge your security posture.

### Limitations, plainly

- **Heuristic, not proof.** It is line-based text matching, not a structured
  config parser: unusual formatting can evade a rule, and comments/docs can
  match one. No findings ≠ safe config, and this is not a compliance
  certificate.
- **Static, not runtime.** It judges declared permissions, not behaviour.
  For runtime testing of agents you own, see the sibling
  [agent-pentest](https://github.com/criptografia-app/agent-pentest) and
  [prompt-injection-suite](https://github.com/criptografia-app/prompt-injection-suite).
- **Reports are still sensitive.** Secret *values* are redacted, but the
  report maps your permissions, tools and egress hosts — treat it like
  security documentation, not a public artifact.
- **It can't judge intent.** A shell tool in a sandboxed, approval-gated,
  single-purpose agent may be a deliberate, acceptable risk. The finding
  starts that conversation; it doesn't end it.

## Roadmap

Directions, not dated promises — this is beta software built in public:

- [ ] SARIF output for GitHub code-scanning annotations
- [ ] Structured JSON/YAML parsing alongside the line-based rules (fewer evasions, fewer false positives)
- [ ] Baseline / suppression file with expiry dates, so accepted risks are explicit and revisited
- [ ] Per-server permission diffing in PRs ("this change grants `shell` to `docs-reader`")
- [ ] More ecosystems: framework-specific agent configs, IaC-declared tool policies
- [ ] Policy profiles (e.g. read-only research agent, money-moving agent) with stricter defaults

## Research alignment — Anthropic `crypto-notes`

In December 2026 Anthropic published
[`crypto-notes`](https://github.com/anthropics/crypto-notes), a public set of
cryptography research notes (rough, unpolished, CC0/MIT). We track it because
it works on exactly the problems CRIPTOGRAFIA builds for: post-quantum
signatures, threshold signing, and what happens to custody when the
cryptography changes underneath it.

**Honest framing:** the constructions below are *research we align our
roadmap with* — they are **not implemented in this tool today**, and nothing
here is an endorsement by Anthropic. Where a note maps to something this
tool already does, we say so; where it is future work, we say that too.

agent-guardrails scans agent/MCP configs for wildcard permissions, shell
tools, approval bypasses, egress and secrets. The cryptography question
behind it: when an agent *is* allowed to act, how do you prove the
approval was real? Two notes are the reference track:

- [000007 — ML-DSA with a security proof on the machine code](https://github.com/anthropics/crypto-notes/blob/main/notes/000007-verified-ml-dsa/README.md)
  — a FIPS 204 ML-DSA implementation with a Lean security proof stated
  for the actual x86-64/AArch64 binaries. If agent actions and policy
  approvals are going to be signed — the direction our roadmap takes with
  signed decision receipts — the signer should be this boring: standard,
  constant-time, machine-checked. **Roadmap alignment; this tool does
  not sign anything today.**
- [000001 — Threshold ML-DSA](https://github.com/anthropics/crypto-notes/blob/main/notes/000001-threshold-ml-dsa/README.md) — approval by a
  quorum where no single party holds the key, verifying as one ordinary
  ML-DSA signature. That is the post-quantum shape of "a human approved
  this" for money-moving agents: several approvers, one verifiable
  signature, no key to steal.

What is true today: static config scanning in CI, severity-ranked
findings, secrets redacted. No signing, no keys, no post-quantum
cryptography in the tool itself.

## FAQ

**We use prompt-injection defences in the model. Isn't that enough?**
They help, but they're probabilistic. Permissions are deterministic. Defence
in depth means the injection that *does* get through finds a read-only,
egress-allowlisted, approval-gated agent — not a shell. This tool enforces
the deterministic half in CI.

**Will it flag our `${API_KEY}` env references or placeholder examples?**
Env references (`${…}`), `<…>` placeholders, `your-…`, `example`, `changeme`
and similar are excluded from `secret-in-config`; obvious fakes that still
look like literal values are downgraded to `low` rather than `critical`, as
the fixture output above shows.

**Is it safe to run on configs containing real secrets?**
The scan is local and offline, and evidence is redacted before reporting —
the test suite asserts the fixture secret never appears in output. Still,
rotate anything that was committed to git; redaction in a report doesn't
un-leak history.

**False positives — a doc mentions `auto_approve: true` as an anti-pattern.**
Expected with line-based heuristics. Gate on `critical`/`high` first, keep
anti-pattern examples out of scanned config paths, and watch for the
baseline/suppression roadmap item.

**How is this different from `mcp-audit` and `agent-pentest`?**
agent-guardrails is the CI lint: fast, static, per-line permission findings
across the whole repo. [mcp-audit](https://github.com/criptografia-app/mcp-audit)
goes deep per MCP server (blast-radius scoring: filesystem, network, env
names, auto-approved tools). [agent-pentest](https://github.com/criptografia-app/agent-pentest)
is runtime, authorized testing of a live agent you own. Lint first, audit
second, pentest third.

**What do we do with `egress-url` `low` findings?**
Treat them as your egress inventory: every host your agent can talk to,
listed. Confirm each is intended, then allowlist exactly those — and the
`unrestricted-network` finding that usually accompanies them goes away.

## Pricing & working with CRIPTOGRAFIA

| | Price | What you get |
|---|---|---|
| **agent-guardrails (this repo)** | **Free, MIT** | The scanner, the Action, the reports. Forever. |
| **Agent-security / PQC diagnosis** | **from US$400** | A reviewed assessment of your agent deployment — permissions, tools, egress, approval gates — with prioritised fixes. The human pass a heuristic scanner can't do. Entry point, scoped before you commit to more. |
| **Hardening & migration support** | Talk to us | Hands-on help: least-privilege redesign, sandboxing, egress allowlists, post-quantum migration. |

**CRIPTOGRAFIA is a Sec/AI-first company** — security for AI agents and
post-quantum migration. Cryptography is our wedge, inside the security
budget. We are pre-revenue and honest about it: the diagnosis is how we earn
the first clients, and the open-source tools are how you verify we know the
territory before paying anything.

| | |
|---|---|
| 🌐 Site | [criptografia.app](https://criptografia.app) |
| ✉️ Email | [marco@criptografia.app](mailto:marco@criptografia.app) |
| 🔎 Diagnosis | Agent-security / PQC diagnosis from **US$400** — email us with your agent stack and config count |

## The Sec/AI-first family

Ten small, sharp tools from CRIPTOGRAFIA. Each is beta, MIT, and honest about
its limits:

| Repo | What it does | |
|---|---|---|
| [pqc-scan](https://github.com/criptografia-app/pqc-scan) | Post-quantum crypto inventory for your repo — CBOM-style JSON + risk report vs 2030/2035 | |
| [agent-guardrails](https://github.com/criptografia-app/agent-guardrails) | Scan AI-agent & MCP configs for wildcard permissions, shell tools, approval bypasses, egress and secrets | ← **you are here** |
| [mcp-audit](https://github.com/criptografia-app/mcp-audit) | Per-server MCP blast radius: filesystem, network, env names, auto-approved tools — scored locally | |
| [agent-pentest](https://github.com/criptografia-app/agent-pentest) | Authorized, scoped, benign-canary pentest harness for agents you own | |
| [token-usage](https://github.com/criptografia-app/token-usage) | LLM cost by model, agent, feature and PR — with a CI budget gate | |
| [prompt-injection-suite](https://github.com/criptografia-app/prompt-injection-suite) | Benign canary cases for direct/indirect injection, tool abuse and exfiltration, with a scoring runner | |
| [private-desk-lite](https://github.com/criptografia-app/private-desk-lite) | Fail-closed policy engine between "the agent proposes" and "a human approves" | |
| [pqc-roadmap](https://github.com/criptografia-app/pqc-roadmap) | Turn a crypto inventory into a phased PQC migration plan vs 2030/2035 | |
| [secops-panel](https://github.com/criptografia-app/secops-panel) | Static SecOps dashboard demo: logs, token costs, anomalies, API keys | |
| [genesis-card-kit](https://github.com/criptografia-app/genesis-card-kit) | Genesis Card EVM cold-storage onboarding kit (EN + PT), no real keys in repo | |

## Contributing & tests

Issues and PRs welcome — especially new rules with a fixture that proves
them, and a clean-config case that proves no false positive. Run the suite
(6 tests, stdlib `unittest`, no installs):

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 CRIPTOGRAFIA.

<p align="center">
  <a href="https://criptografia.app"><img src="https://raw.githubusercontent.com/criptografia-app/www.criptografia.app/main/assets/img/logo-turing.png" alt="CRIPTOGRAFIA" width="44"></a><br>
  <sub><strong>CRIPTOGRAFIA</strong> · Sec/AI-first · security that can't lose your sats</sub>
</p>
