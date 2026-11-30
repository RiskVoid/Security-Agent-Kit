# How the kit compares

Other open-source AI agents also run security tools. This page says how they differ from the kit, so you can
pick the right one. Each project's own README is the source. The projects change fast, so check their pages
before you decide.

**Checked on 2026-11-08** (ARTEX context added 2026-11-19; the PentAGI row and the ARTEX / sapper-v2 notes
below re-checked against their repos on 2026-11-30). Star counts are from 2026-11-08.

## The short version

The others lead with autonomy: give the agent a target and let it run. The kit is built for work you have to
answer for, such as a client engagement:
- the agent can only reach what you authorised, enforced by a firewall rather than by the prompt
- risky steps wait for a person
- every artefact is hashed
- the report goes through a human approval before delivery

If you want the most autonomous agent for a CTF or your own lab, one of the others may suit you better.

## At a glance

| Project | Licence | What it is | Safety controls stated in its README | Reports in the free version |
|---|---|---|---|---|
| **RiskVoid Security Agent Kit** | Apache-2.0 | A planner and a worker model, 45+ tools in a Kali sandbox, a local console | Network-enforced scope per engagement; passive, active and intrusive tiers; single-use approvals bound to the exact action and policy revision; halt; audit log out of the agent's reach; SHA-256 on every artefact; human report approval | HTML, Word, PDF and Excel register; JSON, SARIF and issue exports |
| [Strix](https://github.com/usestrix/strix) (74k stars) | Apache-2.0 | Autonomous agents in a Docker sandbox with Caido and Playwright; validates findings with proof-of-concept exploits; Cloud and Enterprise editions | Authorised-use warning; budgets. No scope enforcement, approvals, tiers or audit log mentioned | Local viewer; compliance reports in Enterprise |
| [Shannon](https://github.com/KeygraphHQ/shannon) (51k stars) | AGPL-3.0 | White-box: reads the source, exploits the running app ("no exploit, no report"); Playwright; Pro edition | Warnings, read-only source mount, rules-of-engagement config; audit logs in Pro | PDF, Markdown, JSON, SARIF; signed auditor report in Pro |
| [PentAGI](https://github.com/vxcontrol/pentagi) (34k stars) | MIT | Multi-agent system with a Kali container per flow, 20+ tools, Ollama, Grafana and Langfuse; Enterprise edition | Turn limits, repeated-call detection, sandbox. No scope enforcement, approvals or tiers described. A tool-call activity log ships in the free tier (since v2.1.0), but it is not a tamper-evident compliance log. The server and the installer phone home (update.pentagi.com: version and aggregate counts every 3 h; `UPDATE_CHECK_INTERVAL=0` stops the server's check, not the installer's) | Markdown and PDF; DOCX templates in Enterprise |
| [PentestGPT](https://github.com/GreyDGL/PentestGPT) (16k stars) | MIT | Drives Claude Code or Codex CLI; research paper at USENIX Security 2024 | Human in the loop in legacy mode; none stated for autonomous mode | Not stated |
| [HexStrike AI](https://github.com/0x4m4/hexstrike-ai) (13k stars) | MIT | An MCP server exposing 150+ tools over an HTTP API | None built in; the README advises adding oversight and authentication yourself | Vulnerability cards |

## Two unattended systems, for contrast

These two names come up next to the projects above. Neither is a detection rival — no head-to-head number
exists on a shared range — and each is included as an example of what an unattended graph-and-shell system
does and doesn't enforce. Versions are pinned because both change fast.

- **ARTEX** (the [BaaRai](https://github.com/BaaRai/ARTEX) continuation, v0.6.0, AGPL-3.0): an autonomous
  multi-agent pentest runner. The original author took it down in October 2026 after documented misuse, and
  public copies are independent forks that differ in safety defaults. Its human-approval layer and target
  gate are opt-in, off by default, and don't see a target built at runtime inside a subprocess — which is how
  nmap, nuclei and sqlmap actually run. Containment is a container, not a scope boundary.
- **sapper-v2** ([N1nEmAn/sapper-v2](https://github.com/N1nEmAn/sapper-v2) at `7b75e6f`, MIT): an
  attack-defense competition harness — a fact/intent graph with prerequisite edges, worker panes in tmux, and
  a watchdog that auto-accepts trust dialogs and rotates API keys across providers. Its
  `requires_confirmation` flag is a boolean on an intent, not a gate on the command that follows it, and
  there is no client deliverable. Impressive automation built for a different job.

## Where the kit is different

- **Scope is enforced by the network, not the prompt.** Each engagement gets its own firewall rules, so a tool
  can't reach a host outside the scope even if the model tries. See [Engagements and scope](engagements.md).
- **People make the risky decisions.** An approval covers one exact command or request, once, under one policy
  revision. Report delivery, exceptions and waivers need a person, and the agent can't make them. See
  [Regression matrix](regression-matrix.md) for the tests that guard each rule.
- **Evidence you can defend.** Every command's output is hashed and linked to the audited command that produced
  it. A report revision freezes its inputs, so a tampered or outdated revision can't be approved or exported.
- **Client code and raw tool output stay with the worker.** The planner sees redacted summaries. Run the worker on
  your own GPU and nothing leaves your machine. See [Models](models.md#where-your-data-goes).
- **Results measured on evidence.** Benchmarks count a finding only when it names the right place and has the
  required evidence, and they also check that clean controls stay clean. See
  [Capability baselines](capability-baselines.md).
- **Nothing gated.** Everything above is in the Apache-2.0 code; there is no paid edition of the kit.

## Where others are ahead today

The most capable autonomous frameworks — including ARTEX, which the FBI documented in November 2026 being used
for real intrusions from reconnaissance to exfiltration, and which its author has since closed — go further in
raw reach than the kit, and the kit says so plainly:

- **Exploitation and post-compromise.** Strix and Shannon report a finding with a working proof of concept;
  ARTEX-class frameworks chain web shells, Kerberoasting and cloud permission abuse into full compromise paths.
  The kit stops at verified: deterministic oracles prove the finding (a canary, a callback, a timing difference,
  a read-back) and every risky action needs a person. Governed exploitation, AD and cloud packs are the current
  focus of the [roadmap](../ROADMAP.md) (issues #139, #140, #141) — the reach, without giving up what follows.
- **Authenticated reach.** The kit's recon and sweeps run unauthenticated by default; most of a real
  application sits behind a login. Identity-driven recon is issue #135.
- **Autonomy.** Approvals pause the run by design. If you want an agent that never stops to ask, the kit isn't
  built for that — and a framework that doesn't stop is precisely what the FBI advisory describes being used
  against people who didn't ask at all.
- **Install.** Several of the others install with one package command. The kit needs Docker, 16 GB of RAM
  (8 GB minimum), about 25 GB of disk and an OpenRouter key.
- **Coverage.** No Active Directory, cloud account, Kubernetes or mobile playbooks yet. See
  [Capability baselines](capability-baselines.md#not-supported-as-complete-workflows).
- **Teams.** The kit is for one operator on one machine; there are no accounts or roles yet.

And where the kit is ahead: every finding it reports was decided by a check the kit ran, not the model's
opinion; every result it publishes names what was actually measured. The frameworks ahead in reach publish no
benchmark scores at all.

Found something out of date here? Open an issue or a pull request with a link to the source.
