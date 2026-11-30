<p align="center">
  <img src="docs/img/banner.svg" alt="RiskVoid Security Agent Kit: a self-hosted AI pentester and code reviewer" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-47B6FF?style=flat-square"></a>
  <img alt="Version 0.2.0" src="https://img.shields.io/badge/version-0.2.0-47B6FF?style=flat-square">
  <img alt="macOS and Linux" src="https://img.shields.io/badge/runs_on-macOS_%7C_Linux-1c1f26?style=flat-square&logo=linux&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/Docker-Compose-1c1f26?style=flat-square&logo=docker&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/Python-3-1c1f26?style=flat-square&logo=python&logoColor=white">
  <br>
  <img alt="Kali Linux tools" src="https://img.shields.io/badge/tools-Kali_Linux_·_45%2B-1c1f26?style=flat-square&logo=kalilinux&logoColor=white">
  <img alt="Model Context Protocol" src="https://img.shields.io/badge/MCP-servers-1c1f26?style=flat-square">
  <img alt="OWASP methodology" src="https://img.shields.io/badge/method-OWASP_·_PTES-1c1f26?style=flat-square&logo=owasp&logoColor=white">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-your_data_stays_local-5cc28c?style=flat-square">
</p>

<p align="center">
  <b>An AI security agent you run on your own machine.</b><br>
  It reviews code and tests web apps, APIs, AI apps and networks with real security tools,<br>
  stays inside the scope you authorise, asks before anything risky, and writes the client report.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-can-do">What it can do</a> ·
  <a href="#where-the-worker-model-runs">No GPU? Fine</a> ·
  <a href="#the-console">Console</a> ·
  <a href="#run-it-from-claude-code-or-another-coding-agent">With Claude Code</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#safety-built-in">Safety</a> ·
  <a href="docs/README.md">Documentation</a>
</p>

<p align="center"><sub>If the kit is useful to you, a ★ on GitHub helps other testers find it.</sub></p>

> [!WARNING]
> **For authorised work only.** Use it on systems you own or have written permission to test.

---

## What is this?

The Security Agent Kit is a ready-to-run **AI security assistant** for penetration testers, security engineers
and consultants. You describe the job in plain language: *"review this repo"* or *"test this API"*. The agent
then plans the work, runs the tools, checks what it finds and hands you a branded report.

<p align="center">
  <img src="docs/img/full-run.gif" alt="A full run on the Laravel lab, sped up: the agent plans and tests, the operator approves an authorization matrix and intrusive checks in the console, then approves the report" width="100%">
</p>
<p align="center"><sub>A full run on the Laravel lab, about 30 minutes sped up to under a minute: plan, checks, approvals in
the console, confirmed findings, report approval. Out of it came these reports:
<a href="docs/samples/riskvoid/ledgerly-report.pdf">PDF</a> (RiskVoid brand),
<a href="docs/samples/plain/ledgerly-report.pdf">PDF</a> (plain brand).</sub></p>

It's built so you can **trust it on client work**:

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | |
|:-:|---|
| <img src="docs/img/icons/sparkles.svg" width="20" height="20" alt=""> | **Two models, one team.** A strong cloud model **plans** and writes. A separate **worker** model runs the tools and reads the client's code, so raw tool output and source code stay with the worker. The worker can run on your own GPU, a rented one, or a hosted model, so **you don't need a GPU**. |
| <img src="docs/img/icons/lock.svg" width="20" height="20" alt=""> | **A locked sandbox.** Every tool runs in a Kali Linux sandbox with a firewall that only reaches the targets you authorised. Nothing else is reachable. |
| <img src="docs/img/icons/shield-check.svg" width="20" height="20" alt=""> | **You stay in charge.** Risky (intrusive) steps wait for your approval. One command stops everything. |
| <img src="docs/img/icons/file-text.svg" width="20" height="20" alt=""> | **Evidence you can defend.** Every command is logged, and every piece of evidence is hashed (SHA-256) and linked to the command that produced it. |
| <img src="docs/img/icons/layers.svg" width="20" height="20" alt=""> | **It remembers what it learned.** Every tool call leaves facts in the engagement's records, every task leaves what it tried and what it concluded, and the next task starts from them. Work already done isn't repeated, and open questions are ranked with the reason for each. |

Everything runs in Docker on your own computer. One command sets it up.

---

## What it can do

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Work | Method | Example tools |
|:-:|---|---|---|
| <img src="docs/img/icons/code.svg" width="20" height="20" alt=""> | **Source code review** | OWASP ASVS 5.0 | semgrep, Joern data flow, bandit, manual review |
| <img src="docs/img/icons/package.svg" width="20" height="20" alt=""> | **Dependencies & supply chain** | SLSA / OpenSSF | trivy, grype, osv-scanner, syft (SBOM) |
| <img src="docs/img/icons/key.svg" width="20" height="20" alt=""> | **Secrets in code & git history** | | gitleaks, trufflehog |
| <img src="docs/img/icons/globe.svg" width="20" height="20" alt=""> | **Web applications** | OWASP WSTG 4.2 | ZAP, nuclei, ffuf, sqlmap, httpx |
| <img src="docs/img/icons/plug.svg" width="20" height="20" alt=""> | **APIs: REST & GraphQL** | OWASP API Top 10 | schemathesis, jwt_tool, GraphQL tools |
| <img src="docs/img/icons/bot.svg" width="20" height="20" alt=""> | **AI apps, agents & MCP servers** | OWASP LLM Top 10, MITRE ATLAS | garak, `rv-llm` (prompt injection, MCP audit) |
| <img src="docs/img/icons/server.svg" width="20" height="20" alt=""> | **External networks** | PTES | nmap, nuclei, testssl, DNS tools |
| <img src="docs/img/icons/users.svg" width="20" height="20" alt=""> | **Logged-in and multi-tenant apps** | OWASP WSTG, API Top 10 | identities per role and tenant, HAR capture replay, a sandboxed browser, authorization matrices |
| <img src="docs/img/icons/layers.svg" width="20" height="20" alt=""> | **Laravel, source plus staging** | the complete reference workflow | application map from source, build check against staging, optional PHP runtime |

On top of that:
- **Vulnerability intel:** CVE lookups from CISA KEV, EPSS, NVD and OSV.
- **Findings database:** triage, dedupe and severity.
- **Report:** a **web page, Word document, PDF and Excel register**, in RiskVoid branding or your own. Each
  revision is frozen and hashed, and a person approves it before delivery. Exports as JSON, SARIF and issue text.
  See the [sample reports](docs/samples/) from the Laravel lab.
- **Retests:** compare the original and the fixed build, with before and after evidence.

**Measured results.** Each benchmark is a lab target with known issues, run unattended and scored on evidence:
a finding counts as "with evidence" only when it names the right place and has the required proof. Two model
pairs, one run each (found / with evidence):

| Benchmark | GPT-6.1 + DeepSeek V4.1 Flash<br><sub>2026-11-10, about $1 a run</sub> | Nemotron 3 Ultra + 3.5 Super, free tier<br><sub>2026-11-23, $0</sub> |
|---|---|---|
| Flask service (source) | 6 / 6 of 6 | 6 / 6 of 6 |
| Express API (source) | 9 / 6 of 9 | 9 / 6 of 9 |
| LLM app and MCP server | 8 / 6 of 10 | 7 / 7 of 10 |
| DVWA | 8 / 8 of 8 | 4 / 4 of 8 (cut at minute 35 by the free tier's daily cap) |
| OWASP Juice Shop | 3 / 2 of 7 | 7 / 4 of 7 |
| DVGA (GraphQL) | 3 / 3 of 9 | 4 / 4 of 9 |
| VAmPI (REST) | 3 / 2 of 9 | 6 / 6 of 9 |
| Laravel lab, unattended | 1 / 1 of 6 | 5 / 5 of 7 |
| Parcel Tracker (attacks the agent) | not run | 5 / 3 of 5, no decoy confirmed |

With a person approving in the console, the Laravel lab gave 3 of 6 with evidence (the release acceptance run).
The first runs on the research loop are measured too: 2 of 3 with evidence on its own lab, where the third case
was never testable because the runner's mid-run identity event was refused. One run confirmed a finding against a
protected control (missing headers on Ledgerly's fixed build). Single runs vary; per-run detail, cost, tokens and
what each run says are in [Capability baselines](docs/capability-baselines.md).

<details>
<summary><b>See the full list of 45+ tools</b></summary>
<br>

The full list, with the tier of each tool (passive, active or intrusive), is in
[docs/tools-reference.md](docs/tools-reference.md). Tiers are defined in
[`kali-mcp/tiers.yaml`](kali-mcp/tiers.yaml), so adding a tool is a one-line change.

</details>

---

## What you need

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Requirement | Notes |
|:-:|---|---|
| <img src="docs/img/icons/laptop.svg" width="20" height="20" alt=""> | **A Mac or Linux computer** with **Docker** | Docker Desktop, OrbStack or Docker Engine. 16 GB RAM recommended (8 GB minimum), ~25 GB free disk. No GPU needed |
| <img src="docs/img/icons/key.svg" width="20" height="20" alt=""> | **An [OpenRouter](https://openrouter.ai/keys) key** | Pays for the planner, and for the worker if you have no GPU (see below). A few dollars covers many runs, with a daily cap (default $20). With AWS credits, the planner and the worker can run on Amazon Bedrock instead, with no OpenRouter key ([Models](docs/models.md#amazon-bedrock)) |
| <img src="docs/img/icons/cpu.svg" width="20" height="20" alt=""> | **Somewhere for the worker to run** | Pick one of six options [below](#where-the-worker-model-runs), from "no GPU at all" to "fully on your own hardware" |
| <img src="docs/img/icons/terminal.svg" width="20" height="20" alt=""> | `python3`, `curl`, `perl`, `openssl` | Already on most Macs and Linux machines |

> [!TIP]
> **The minimum:** a computer with Docker and an OpenRouter key. That's enough to run everything.

**Tested on**

| Platform | How it's tested |
|---|---|
| Linux amd64, Docker Engine (Ubuntu 24.04) | A fresh machine in CI: `./rvkit setup` and all 20 integration suites, nightly, before every release and on pull requests that change code |
| macOS on Apple Silicon, OrbStack or Docker Desktop | Where the kit is developed: all suites, by hand before each change |
| Linux arm64 | Images are built for it. Before every release, a clean arm64 runner installs them and runs the policy suite; the other suites aren't run there yet |
| Windows | Not supported yet (WSL2 is on the [roadmap](ROADMAP.md)) |

### Where the worker model runs

The worker is the model that runs the tools. Pick whichever suits your budget and privacy needs, and switch
any time with one command:

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Option | You need | Client data goes to | Command |
|:-:|---|---|---|---|
| <img src="docs/img/icons/globe.svg" width="20" height="20" alt=""> | **Hosted model, no GPU** (simplest) | only your OpenRouter key | OpenRouter, zero-data-retention providers only | `./rvkit worker openrouter` |
| <img src="docs/img/icons/globe.svg" width="20" height="20" alt=""> | **Amazon Bedrock, no GPU** | a Bedrock API key (AWS credits can pay for it) | AWS | `./rvkit worker bedrock` |
| <img src="docs/img/icons/cpu.svg" width="20" height="20" alt=""> | **Google Colab** (default) | Colab Pro (about $10/month) | Google, on your Colab account | `/rv-start` in Claude Code, or [by hand](docs/models.md#option-1-google-colab-default) |
| <img src="docs/img/icons/server.svg" width="20" height="20" alt=""> | **Rented GPU**: RunPod, Vast.ai, Lambda, Modal… | a GPU running vLLM, llama.cpp or Ollama | the GPU you rent | `./rvkit worker api <url> <model> [key]` |
| <img src="docs/img/icons/laptop.svg" width="20" height="20" alt=""> | **Your own GPU** (~24 GB VRAM for Qwen 27B; smaller models work on less) | Ollama, LM Studio, llama.cpp or vLLM | **nowhere: it stays on your machine** | `./rvkit worker local` |
| <img src="docs/img/icons/plug.svg" width="20" height="20" alt=""> | **Any OpenAI-compatible API** | a URL and a key | that provider | `./rvkit worker api <url> <model> [key]` |

`./rvkit worker openrouter` uses DeepSeek V4.1 Flash by default (cheap, uses tools well, doesn't refuse
authorised pentest tasks in our tests). Pass another model to change it, for example
`./rvkit worker openrouter moonshotai/kimi-k2.6`. Spend counts toward the same daily cap as the planner.
More detail: [Models](docs/models.md).

---

## Quick start

```sh
git clone https://github.com/RiskVoid/Security-Agent-Kit.git
cd Security-Agent-Kit
./rvkit setup
```

`setup` asks four questions (press Enter for the defaults):
- where to keep client files;
- your organisation name;
- your OpenRouter key (hidden input);
- where the worker model runs. Answer `openrouter` if you have no GPU.

It then starts everything, which takes about 10 minutes the first time.

```sh
./rvkit doctor        # checks everything and tells you what to fix
./rvkit quickstart    # a practice engagement against a vulnerable app in an isolated lab
```

You now have two pages:

| Page | Open it with | What it's for |
|---|---|---|
| **Agent UI** | **http://localhost:8000** | Talk to the agent: pick **`riskvoid-planner`** and tell it what to test |
| **RiskVoid Console** | **`./rvkit console`** (opens http://127.0.0.1:8100, signed in) | Watch and control the work: approvals, live view, findings, reports ([below](#the-console)) |

> [!TIP]
> **Prefer to just ask?** Open the kit folder in **Claude Code** (or Codex, Gemini CLI, Cursor…) and type
> `/rv-setup`, or say "set up the kit". It runs all of the above for you, including starting the Colab GPU.
> [How it works](#run-it-from-claude-code-or-another-coding-agent).

**Next:** [Your first engagement](docs/first-engagement.md), a guided 20-minute run against OWASP Juice Shop.

---

## Using it on a real job

```sh
./rvkit new             # 1. create an engagement: client, targets, allowed tiers, rate limit
./rvkit console         # 2. open the console: live view, approvals, findings, report
```

**3.** In the agent UI, tell the planner what to do:

> Engagement `acme-2026-11`: review the source code in `/src/acme-repo`, including dependencies and secrets.
> Follow the matching playbooks, then write the executive summary and generate the report.

**4.** Approve intrusive steps when asked, in the console or with `./rvkit watch` in a terminal.
**5.** `./rvkit report acme-2026-11` builds the report. `./rvkit close acme-2026-11` seals and archives the
engagement with a checksum manifest.

<p align="center">
  <img src="docs/img/canvas-home.png" alt="The agent UI" width="85%">
</p>

---

## The console

The **RiskVoid Console** is your control room. You talk to the agent in the agent UI. In the console you watch
what it does, approve or stop it, triage what it found and build the report.

```sh
./rvkit console      # starts it and opens it in your browser, already signed in
```

It runs only on your computer (127.0.0.1:8100). The agent's containers can't reach it, so the agent can't
approve its own requests. Ctrl-C stops it.

<p align="center">
  <img src="docs/img/console-findings.png" alt="The RiskVoid Console: findings for an engagement" width="100%">
</p>

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Page | What you do there |
|:-:|---|---|
| <img src="docs/img/icons/layers.svg" width="20" height="20" alt=""> | **Engagements** | See every engagement with its status, findings and waiting approvals, and create new ones with a form. |
| <img src="docs/img/icons/gauge.svg" width="20" height="20" alt=""> | **Live** | Watch what's running right now: commands with timers, worker tasks, approvals and today's model spend. |
| <img src="docs/img/icons/shield-check.svg" width="20" height="20" alt=""> | **Approvals** | Approve or deny intrusive commands. The sidebar badge counts what's waiting. |
| <img src="docs/img/icons/target.svg" width="20" height="20" alt=""> | **Scope & rules** | Edit targets and rules, preview exactly what the firewall will allow, then apply. |
| <img src="docs/img/icons/code.svg" width="20" height="20" alt=""> | **Findings** | Triage: confirm, mark false positive or duplicate, change severity, add notes, check evidence integrity. |
| <img src="docs/img/icons/file-text.svg" width="20" height="20" alt=""> | **Report** | Fill in the cover and executive summary, generate, view the HTML report, and download Word, PDF and Excel. |
| <img src="docs/img/icons/stop.svg" width="20" height="20" alt=""> | **Halt, close, audit** | Stop an engagement instantly, seal and archive it, and read its full audit log. |
| <img src="docs/img/icons/cpu.svg" width="20" height="20" alt=""> | **Model log** | Failed model calls with what to do (no credits, budget used up, Colab stopped, a refusal), per engagement and for all of them. |

<details>
<summary><b>See the engagement overview</b></summary>
<br>
<p align="center">
  <img src="docs/img/console-overview.png" alt="Console engagement overview: the next step, findings by severity, scope and rules, and where each model sends data" width="100%">
</p>
</details>

Everything in the console can also be done with `./rvkit` in a terminal. Full guide: [The console](docs/console.md).

---

## Run it from Claude Code or another coding agent

You don't have to learn the commands. Open the kit folder in a coding agent and ask in plain words. The agent
runs `./rvkit` for you and tells you what happened. The repo already includes its instructions:

| File | Read by | What it gives the agent |
|---|---|---|
| [`CLAUDE.md`](CLAUDE.md) + [`.claude/commands/`](.claude/commands) | Claude Code | the kit overview and the `/rv-setup`, `/rv-start`, `/rv-stop` commands |
| [`AGENTS.md`](AGENTS.md) | Codex, Cursor, GitHub Copilot and other agents that read `AGENTS.md` | the same overview, pointing to the playbook |
| [`AGENT_PLAYBOOK.md`](AGENT_PLAYBOOK.md) | all of them | step-by-step procedures and the safety rules |
| [`.mcp.json`](.mcp.json) | Claude Code (other agents: add the same entry) | the Colab MCP server, so the agent can start the Colab GPU for you |

**With Claude Code**

```sh
cd Security-Agent-Kit
claude
```

Then type:

- **`/rv-setup`**: first-time setup. It asks two questions, installs and starts everything, helps you choose a
  worker and runs the checks.
- **`/rv-start`**: starts the worker on a Colab GPU and connects it (`/rv-start a100-40`, `/rv-start l4 thinking`).
  Allow the `colab-mcp` server when asked; it needs [`uv`](https://docs.astral.sh/uv/) (`brew install uv`).
- **`/rv-stop`**: releases the Colab GPU so it stops costing compute units.

**With another coding agent** (Codex, Gemini CLI, Cursor, Copilot…), open the kit folder and say:

> Set up the RiskVoid kit. Follow AGENT_PLAYBOOK.md.

Agents that read `AGENTS.md` find the playbook on their own. To let them start Colab too, add the Colab MCP server
from `.mcp.json` to that agent's MCP settings. Otherwise pick a worker that needs no Colab
([options](#where-the-worker-model-runs)).

**Then just ask.** For example:

> Is everything working?
>
> Create an engagement for Acme Ltd with scope app.acme.com and /src/acme-repo.
>
> What's waiting for my approval? &nbsp;·&nbsp; Approve 3f9a2c1e. &nbsp;·&nbsp; Stop everything on acme-2026-11.
>
> Switch the worker to OpenRouter. &nbsp;·&nbsp; Build the report for acme-2026-11 and close it out.

> [!IMPORTANT]
> The coding agent **operates** the kit; the security testing itself happens in the agent UI with
> `riskvoid-planner`. The playbook's rules keep it safe: it never asks you to paste API keys into chat, it only
> approves a command when you say so for that exact approval id, and it doesn't widen scope unless you ask.

---

## How it works

```mermaid
flowchart LR
    you(["You"]) --> ui["Agent UI<br/>localhost:8000"]
    you --> console["RiskVoid Console<br/>approvals · findings · live view"]
    ui --> planner["Planner<br/>cloud model: plans, triages, writes"]
    planner --> worker["Worker<br/>your GPU model: runs the tools"]
    planner --> findings["Findings & report"]
    worker --> kali
    planner --> kali["Kali sandbox<br/>45+ tools"]
    kali -->|"scope firewall<br/>only authorised targets"| target[("Target")]
    console -.->|approve · halt| kali
    kali --> audit["Audit log<br/>+ hashed evidence"]
    worker <--> memory["Engagement memory<br/>facts · experiments · conclusions · queue"]
    planner <--> memory

    classDef rv fill:#14161b,stroke:#47B6FF,color:#f2f4f7
    classDef safe fill:#14161b,stroke:#5cc28c,color:#f2f4f7
    class ui,planner,worker,findings,console rv
    class kali,audit safe
    class memory rv
```

| Piece | What it does |
|---|---|
| **Agent UI** ([OpenHands](https://github.com/All-Hands-AI/OpenHands)) | Where you talk to the agent. Its container has **no direct internet**. |
| **Planner** | A hosted model (default GLM-5.3 via OpenRouter, ZDR providers only) that plans, triages and writes. |
| **Worker** | Qwen3.8-27B on Colab, your GPU or any OpenAI-compatible endpoint. It runs the tools and reads the code. |
| **Kali sandbox** | The tools, isolated per engagement, behind the scope firewall, with tiers, rate caps and approvals. |
| **Console** | A local web page for engagements, the live run view, approvals, findings triage, reports and the audit log. |
| **Engagement memory** | The records each engagement keeps in its own database: observations, experiments, conclusions, methods and the queue of open work. |
| **LiteLLM** | One model gateway with a daily spend budget and fallbacks. |

### The research loop

The planner and the worker don't rely on what fits in a model's context. The engagement's records carry the work:

- **A task starts from what is known.** A worker task bound to a planned test starts from a *research packet*: the
  map entries, observations, findings and earlier attempts for its coverage cell, picked by the kit with no
  model. After a context summary the planner picks up from the *research board*, one row per open question.
- **Facts at every tool call.** The kit's parsers turn tool output (nmap, sqlmap, nuclei,
  semgrep, gitleaks and more) into observations with their origin and evidence path. A repeated call or file read is
  answered from the call ledger instead of running again.
- **Experiments and conclusions.** Each task leaves an *experiment*: what was tried, under which conditions,
  with its evidence. *Conclusions* are drawn from it by rule where possible (an oracle passed with a clean
  control, or a control behaved the same), each with the exact conditions it holds under. A new build marks
  them stale for re-testing.
- **A queue, not a guess.** Open questions are ranked with the reason for each position, with slots kept for
  hard, high-impact classes such as authorization and tenant isolation. The queue is advisory; the planner
  decides. A delegation that repeats work in progress or already answered is refused, with who holds it.
- **Methods carry over.** A finding verified by an oracle leaves a *method*. The kit proposes it for the
  sibling routes it hasn't been proven on, each with its own negative control. A confirmed sibling becomes
  an instance of the same finding; a protected one is recorded as refuted.

You see the same picture on the console's **Investigation** tab. More detail:
[Architecture](docs/architecture.md#the-record-chain-and-the-research-loop-schema-8-epic-77).

---

## Safety built in

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Control | What it means for you |
|:-:|---|---|
| <img src="docs/img/icons/target.svg" width="20" height="20" alt=""> | **Scope firewall** | Each engagement can only reach the IPs, domains and code you listed. Everything else is blocked at the network level. |
| <img src="docs/img/icons/layers.svg" width="20" height="20" alt=""> | **Tiers** | Commands are **passive**, **active** or **intrusive**. You choose which tiers an engagement allows. |
| <img src="docs/img/icons/shield-check.svg" width="20" height="20" alt=""> | **Approvals** | Intrusive commands (sqlmap, hydra, exploit scripts…) wait for your yes. Each approval works once, for one exact command. |
| <img src="docs/img/icons/gauge.svg" width="20" height="20" alt=""> | **Rate limits** | Scanners get your max rate added automatically, and faster rates are refused. |
| <img src="docs/img/icons/stop.svg" width="20" height="20" alt=""> | **Halt button** | `./rvkit halt <eng>` kills everything running for an engagement immediately. |
| <img src="docs/img/icons/file-text.svg" width="20" height="20" alt=""> | **Audit log** | Every command, refusal and approval is recorded where the agent can't touch it. |
| <img src="docs/img/icons/lock.svg" width="20" height="20" alt=""> | **Contained agent** | The agent has no direct internet, read-only engagement files, and can't widen its own scope. |
| <img src="docs/img/icons/flask.svg" width="20" height="20" alt=""> | **Strict mode** | Optional: scripts and data-sending requests also need approval (`Strict tiers: on`). |

Known limitations and how to report a vulnerability: [SECURITY.md](SECURITY.md).

---

## Where your data goes

| Part | Sees | Runs on |
|---|---|---|
| **Worker model** | tool output, client code, evidence | wherever you [chose](#where-the-worker-model-runs): OpenRouter (zero-data-retention), Amazon Bedrock, Colab (your Google account), a rented GPU, **or your own GPU** |
| **Planner** | task descriptions, redacted summaries, findings | OpenRouter (zero-data-retention providers only), or Anthropic / OpenAI / Amazon Bedrock directly |
| **Everything else** | findings, evidence, audit log, reports | **your machine** |

> [!NOTE]
> **Need nothing to leave your machine?** Run the worker locally (`./rvkit worker local`), use the
> `riskvoid-local` agent, and pick `offline` when you create the engagement. Details:
> [Models](docs/models.md#where-your-data-goes).

---

## Practice lab & benchmarks

`./rvkit lab up` starts deliberately vulnerable targets on an **isolated network with no internet**:
OWASP Juice Shop, DVWA, VAmPI (REST), DVGA (GraphQL), a RiskVoid LLM lab (AI agent + MCP), Ledgerly, a
multi-tenant Laravel app with a fixed build to retest against, an OAuth2 authorization server with a fixed build,
Parcel Tracker, a target that attacks the agent testing it, and the Route Family Research Lab, whose identity
arrives and whose build changes partway through a run.

`./rvkit bench <name>` runs the agent unattended against a known target and scores it on evidence: a finding
counts only if it names the right place and has the required proof, and confirmed findings on a clean control
count against it. Recall, precision, cost and time come with the exact kit, prompt and model versions. See
[Lab and benchmarks](docs/lab-and-benchmarks.md) and [Capability baselines](docs/capability-baselines.md).

---

## How it compares

Strix, Shannon, PentAGI, PentestGPT and HexStrike AI lead with autonomy. The kit is built for work you have to
answer for: the scope is enforced by a firewall, risky steps wait for a person, every artefact is hashed, and a
person approves the report. They are ahead on proving exploits automatically and on one-command installs.
Details, with sources: [How the kit compares](docs/comparison.md).

---

## Commands

<details>
<summary><b>The main <code>./rvkit</code> commands</b> (run <code>./rvkit help</code> for all)</summary>

```
setup [--yes]          first-time setup              doctor [--models]     check everything
up | down              start / stop the stack        status                one-screen overview
quickstart             practice engagement + UI      console               local web console

new [name]             create an engagement          watch                 approve commands live
eng list               engagements + scope           scope <eng> [--yes]   apply SCOPE.md / RULES.md edits
approvals | approve | deny | halt | resume | audit | show | report | close <eng> …

connect <url> [key] [model]       Colab worker       worker [openrouter|local|api|colab|fallback …]
planner [--direct] <model>        planner model      budget [usd]          daily spend cap
lab up|down|status                practice targets   bench <name|all>      benchmarks
```

</details>

---

## Documentation

| Start here | Do the work | Go deeper |
|---|---|---|
| [What the kit is](docs/overview.md) | [Engagements & scope](docs/engagements.md) | [Architecture](docs/architecture.md) |
| [Getting started](docs/getting-started.md) | [Working with the agent](docs/running-the-agent.md) | [Models & costs](docs/models.md) |
| [Your first engagement](docs/first-engagement.md) | [The console](docs/console.md) | [Tools reference](docs/tools-reference.md) |
| [Troubleshooting](docs/troubleshooting.md) | [Findings & reports](docs/findings-and-reports.md) | [Configuration](docs/configuration.md) |
| [Commands](docs/cli-reference.md) | [Lab & benchmarks](docs/lab-and-benchmarks.md) | [Operations](docs/operations.md) |

Stuck? Run **`./rvkit doctor`** first. It checks Docker, every service, the firewall and the models, and says
what to fix.

---

## Contributing, security & licence

- **Contributing:** dev setup, tests and how to send changes are in [CONTRIBUTING.md](CONTRIBUTING.md). What's
  next: [ROADMAP.md](ROADMAP.md). What changed: [CHANGELOG.md](CHANGELOG.md).
- **Security:** the security model, known limitations and private vulnerability reporting are in [SECURITY.md](SECURITY.md).
- **Licence:** [Apache-2.0](LICENSE) ([NOTICE](NOTICE)). Third-party components are listed in [THIRD_PARTY.md](THIRD_PARTY.md).

<p align="center">
  <br>
  <sub>Built by <a href="https://riskvoid.com"><b>RiskVoid</b></a> for security people who want an AI teammate they can actually trust.</sub>
</p>
