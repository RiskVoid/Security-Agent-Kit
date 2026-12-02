# Changelog

All notable changes to the kit. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change commands,
settings or the findings database; `./rvkit update` migrates existing installs and engagements.

## [Unreleased]

- The exploit pack, slice B of #139: curated Metasploit, governed. `msfconsole` joins the image (its own
  Dockerfile layer) and ships ONLY as the `exploit_metasploit` typed action: the module allowlist is data in
  `tiers.yaml` (options contract, the line a passing run prints, fixed datastore values), and a module outside
  it is refused with the list - the pack ships a verified list, never a console. The invocation is composed
  from the contract and runs through the sandbox command door: the intrusive-tier ONE approval names the
  module, the target and every option; the module runs as the engagement's unprivileged user behind the
  engagement firewall; the target hosts appear in the composed command, so the scope pre-check covers them;
  the output lands as verified evidence. A login module (`ssh_login`) carries the brute_force doctrine: its
  PASS_FILE must be an engagement-folder file of at most the hard cap's lines, RHOSTS is one host, never a
  sweep. The subset YAML parser's key syntax now accepts module paths (slashes), matching what YAML allows.
  - The pack's lab target, `lab-legacy-ftp` (10.250.0.22): vsftpd 2.3.4 built from the pinned clean upstream
    tarball with the historical 2011 backdoor overlaid from the surviving mirror of the compromised source
    (full provenance in the target's README - the compromised tarball itself no longer exists upstream),
    plus sshd with one seeded account. Multi-arch: 2011 C builds anywhere.
  - Lab-verified, no model (`evals/msf_test.sh`, 9 checks, two approval phases): `vsftpd_234_backdoor`
    against the lab target under an approval - banner check, "Backdoor has been spawned!", **"Command shell
    session opened"** on the 6200 shell, through the sandbox, as evidence; `ssh_login` finds the seeded
    account with the capped exact list; an unlisted module, a RHOSTS sweep, a missing option, an arbitrary
    pass file and an over-cap list are all refused before anything runs; and free-form `msfconsole` at the
    raw door still demands its own approval - the action is the governed path. The hostile-lab oracle suite
    is unchanged (48/48), and the slice A suite still passes.

- The exploit pack, slice A of #139: sqlmap impact flows and lockout-aware brute force, governed.
  - `exploit_sqlmap` composes the exact sqlmap invocation from structured arguments (never free-form flags)
    and runs it through the command door: the intrusive-tier ONE approval bound to the exact composed command
    and the policy revision, the engagement's rate (`--rate` - sqlmap is now in the rate table), the sandbox,
    evidence hashing and the audit log all apply unchanged. `dump` extracts the data - the impact proof a
    client reads; `os-shell` composes the same way and sqlmap itself refuses it on databases that cannot
    execute one (sqlite), surfaced honestly.
  - `brute_force` is kit-native, through the same request door as `http_request` (JSON bodies work; the
    engagement's rate, request budget and identity support all apply): the wordlist is truncated to the cap
    before anything runs, so the attempt count is exact; the cap must sit below the target's lockout
    threshold when RULES.md states one (new optional `Lockout threshold: N` rule), and never above the hard
    default 20; ONE approval covers the exact request x the exact truncated list, deterministically, so the
    binding survives its round-trip; the first response that doesn't look wrong stops the run and is
    reported as a candidate to confirm, not a verified password. This action is the door: hydra stays out of
    the image, so credential attacks never run free-form.
  - Lab-verified, no model (`evals/exploit_test.sh`, 12 checks): sqlmap dumps VAmPI's user table under an
    approval (the seeded account's row in the evidence, the rate cap applied), the dump's approval refuses to
    cover the different os-shell command, brute force finds the weak password within the cap and stops there,
    a password beyond the cap is not tried, caps above the hard default and at-or-above the lockout threshold
    are refused before anything runs, and the sqlmap approval never covers the brute action.

- The confirmation policy, phase 3 of the replayable proofs - and a gate bug it uncovered. The findings side
  accepted oracle confirmations citing only the first three oracle records (marker, identity_difference,
  read_back): a finding citing a passing `browser_xss`, `persistence`, `oob_callback`, `response_diff`,
  `timing` or `rate_limit` record was refused at confirmation - so the agent fell back to a weaker method in
  exactly the class that oracle covers (measured live: a passing browser_xss record was refused). The gate's
  criterion was always "passed with a clean control"; it now accepts what the criterion says.
- A class policy now shapes delivery. A finding classed by CWE, confirmed on a method weaker than its
  class's deterministic oracle, is flagged at delivery readiness with the oracle that fits it ("F-012
  (injection) is confirmed by tool-output; its class has a deterministic oracle (marker, response_diff,
  read_back, oob_callback) - re-verify with the verify tool for a re-runnable proof"), and the confirmation
  reply carries the same advisory at the moment of choice, so the planner can confirm with the oracle and get
  a re-runnable proof instead. A notice, not a refusal: judgment still delivers, with the re-verify command
  next to it. Classes without an oracle to name, and findings the table can't classify, are never flagged.
  The baseline from the research-loop comparison's saved runs: 48 of 79 confirmed findings (61%) rode a
  deterministic method; 31 would have been flagged.

- The client-shareable proof bundle. `./rvkit finding <engagement> <F-id> proof` writes `proof/<F-id>/` from
  the finding's newest passing verification record: `proof.json` (the exact procedure with its token
  placeholder, the pass and control criteria in plain words, the recorded run with its evidence files and
  SHA-256 hashes, the kit re-run command, and the authorization context it was generated under), a README
  with both re-run paths, and - where the oracle needs nothing of the kit and no credential it must not embed
  (marker, response_diff, read_back with no identity) - a **standalone sh+curl script** that generates a fresh
  token, sends the probe and the control, and prints `PROOF: PASS` only when the oracle's own criterion
  holds. Identity-bearing probes and the browser, timing, callback and rate oracles get no script: the README
  says why instead of shipping one that only looks standalone. The export is audited (`proof-exported`, with
  the file list), hashed into the close-out manifest like every artefact, and the report's finding cards now
  carry a "Proof (re-runnable)" section naming the re-run command - and the bundle when one exists. Lab-verified
  in `evals/oracle_test.sh` (44 checks, no model): the bundle exports, the standalone script re-runs with
  nothing but sh and curl and passes against the live lab, and the export lands in the audit log.

- A finding's recorded proof is re-runnable. Every verification record now carries the caller's arguments
  (templates intact, `{{marker}}` included; the consumed approval deliberately excluded), and
  `replay_verification` - or `./rvkit finding <eng> <F-id> verify` on the host, which does the whole loop in
  one action - re-runs one against the current build: a fresh canary where the marker was generated, the
  recorded one where it was explicit (an owner's fixture marker), the negative control again, through the
  same scope, tier, approval and identity checks (a write needs its own approval, exactly like the first
  run). On a pass the fresh record is appended to the finding's evidence through the audited update path.
  Delivery readiness now warns when an oracle-verified finding's newest passing record predates the current
  build marker, naming the re-run command - and the re-run clears the warning itself. Lab-verified in
  `evals/oracle_test.sh`: a passing record replays to a pass on the same build with a fresh canary, its own
  audit entry and its own record; the one-action CLI path appends it; a record from before replays existed is
  refused with the reason. This is Phase 1 of closing the "no exploit verification step" gap: the answer to
  "a working PoC" is a replayable proof with a negative control, deterministic rather than model-judged.

- A benchmark run refuses to start when the running kit images aren't this checkout's version, and
  `./rvkit doctor` now names the running release and fails on a mismatch, listing the stale services and
  the commands to fix them. The containers run baked images, not the checkout: after the 0.2.0 release the
  stack kept running the 0.1.0 images for days and nothing showed it, and the first comparison of the
  research loop would have measured the previous release's harness. Each run's provenance now also records
  the running image tags (`provenance.image_tags`).
- The amass smoke entry is patient: `amass -version` also fetches a fresh libpostal data file when upstream
  publishes one, and the check's 2000-character output window was closing the pipe mid-download - the version
  line never arrived and a fresh container failed the check (a fast network could pass it by matching the
  download's progress bar instead). The entry now waits for a version-shaped line, bounded by `timeout 240`,
  so the data download can complete first.

- `apply_network()` is serialized on a lock, and the fixed 0.3 s pause after stopping the per-engagement
  resolvers is now a bounded wait until they have exited. The server's startup restore and a scope sync (the
  console, the CLI, the benchmark runner's engagement reset) could rebuild at the same time after a container
  restart; the two interleaved rebuilds left one dnsmasq holding the address the other was still binding,
  which failed the whole sync with `dnsmasq` exit 2 before any model spend - three benchmark arms were lost
  to exactly that, each on the first sync after a container recreate.
- `WORKER_CONCLUSION_SUMMARY` is in the worker service's compose environment. The setting was documented
  (`0` turns #119's checked conclusion summary off, for the baseline and comparison runs) but never wired:
  the worker read its default, so every attempt to turn it off was silently ignored. Measured live - the
  loop-off arm of the research-loop comparison ran with the summary on until this was caught from the runs'
  own `summary` token figures.

- The research loop is measured against its own baseline
  ([capability baselines](capability-baselines.md#the-research-loop-against-its-own-baseline-first-pass)):
  0.2.0 defaults against `WORKER_PACKET=0`/`RV_LEDGER=0`, free nemotron pair, one run each per arm on four
  targets. No regression measured; where the loop engages it helps - Juice Shop 7 of 7 against 3 of 7 (the
  baseline arm left 60 imported observations untriaged), the route-family tenant-isolation case caught on
  `api-research` and missed without the loop, better evidence and precision on the Laravel workflow - and it
  was cheaper (13.0M against 17.0M mean planner tokens). The paired difference is within single-run noise
  (p 0.25); the repeated-run programme is the next step.

- The comparison page matches the projects again: PentAGI's row names the tool-call activity log it has
  shipped since v2.1.0 (an activity log, not a tamper-evident compliance log) and its documented
  `update.pentagi.com` check, and ARTEX (BaaRai v0.6.0) and sapper-v2 (`7b75e6f`) join the page as
  pinned-version examples of what unattended graph-and-shell systems do and don't enforce — not as detection
  rivals, since no head-to-head number exists on a shared range. The README gained a one-line star ask at
  the top.

## [0.2.0]

The research loop and the harness engineering behind it. The planner and the worker now work from what the
engagement already knows: a worker task starts from a research packet of the records for its coverage cell, every
tool call leaves facts as observations, each task leaves an experiment and conclusions with their exact
conditions, the open work is ranked in a queue with its reasons, a duplicate delegation is refused, and a method
proven on one surface is proposed for its siblings. Around it: how the worker keeps its context, what the planner
and the worker hand each other, how a finding gets verified, the kit's own fixed checks run on every recon map,
how the kit holds up against hostile targets, and how changes to the harness are measured.

### Upgrading
- `./rvkit update` pulls the new images and migrates each engagement's `findings.db` from schema v4 to v8 when it
  is next opened (experiments, conclusions, links, work claims, the queue log and methods). An engagement opened
  by 0.2.0 can't be opened by 0.1.0 again.
- New settings, all optional, with defaults that apply when they are unset: `WORKER_PACKET`,
  `WORKER_PACKET_CHARS`, `RV_LEDGER`, `WORKER_CONCLUSION_SUMMARY`, `WORKER_PARALLEL_TOOLS`, `WORKER_ENG_PARALLEL`,
  `WORKER_TOOL_WAIT_S`, `WORKER_MAX_TOKENS`, `VALIDATOR_MAX_TOKENS`, `WORKER_ADVISOR` and `OPENROUTER_ZDR` (see
  `docs/configuration.md`).

### The research loop and engagement memory (epic #77)
- The research packet (#83, #84, #85, #86, phase A of the research loop #77): a worker task bound to a plan
  item starts from what the engagement's records already say about its coverage cell - map entries,
  observations and findings with their states, earlier tasks for the same cell with their typed result
  (negative and inconclusive included), the plan item's hypothesis and blockers - selected by stable ids with
  no model, in a character budget whose cuts are listed as ids. On resume the packet is rebuilt and only a
  material change (ids or revisions differ) is appended as a message that names what changed; `compact` keeps
  the latest packet whole and shrinks older ones to their id list; `inputs` still works beside it; the
  `packet.get` op shows any task's packet on the console. `read_record` opens any record the packet names in
  full, bounded, read-only, never across engagements. `evals/packet_check.py` judges the selection on a
  reviewed labelled set from tuning-side runs (recall 1.00 at 3000-12000 chars, precision 0.13 at 3000), which
  sets the default `WORKER_PACKET_CHARS=4000`; it runs in CI on committed lab-only fixtures, and
  `WORKER_PACKET=0` turns the packet off for the baseline.
- The memory surfaces around the packet (#115, #116, #117, #120, phase A of the research loop #77): the call
  ledger built with no model from the audit log and the worker's task records - after a command or request runs
  (it always runs) the reply carries the earlier equivalent call's entry, the planner's calls through kali-mcp
  and the worker's through the harness ledger; an unchanged file read (hash compared) or a repeated vuln_intel
  lookup is answered from the ledger, `fresh=true` forces a run, a stale entry is shown and never reused, and
  the task result counts notices and reuse. `recall` is one search across what the engagement knows -
  observations, findings, plan items, map entries, earlier task results with their agent notes, ledger entries -
  one line per hit with its state, a worker tool and a planner tool on the same implementation. `get_briefing`
  gives the planner the packet for a cell before delegating or testing it; `delegate_task`'s reply lists the
  record ids the worker started from, so pointers survive a context summary. The worker's `note(fact, evidence)`
  writes down what the task established - kept unsupported when no evidence is named, pinned in the
  never-shrunk 'established so far' block that compaction rebuilds from the record, returned in the typed
  finish, and visible to later tasks as agent notes. `RV_LEDGER=0` turns the ledger off.
- The research board (#87): one row per open question - planned, blocked, or an outcome gone stale - with
  the last result that changed something, the blocker, the budget used (tasks, worker steps, worker tokens,
  target requests), and the next decision with its reason, computed from the records with no model. In
  `get_handover` for the planner (the prompt says to pick up from there after a summary) and in the console's
  Investigation tab for the person; recomputed whenever the records change. The harness images carry
  ledger.py, which the live check caught them missing.
- The record chain, phase B of the research loop (#89, #90, #93): schema v5 in findings.db - experiments
  (X-...), conclusions (C-...) and links (supports, contradicts, requires, next), observations carry their
  origin, and validations and evidence_pins move into the versioned migrations. Every task bound to a plan item
  leaves an experiment when it ends - what was tried, under which conditions, with its evidence hashes -
  whether it completed, was blocked or stalled, written by the harness with no model; the worker's finish can
  state a conclusion per claim with its exact conditions, and the planner gets `record_conclusion` and
  `link_records`. The packet's "what was tried" comes from the experiments, stale results are marked, and a
  cell whose experiment concluded with a standing result says so at the top - a notice, never a refusal, and
  the same notice rides `delegate_task`'s reply. The board shows each question's last experiment.
- Facts at every tool call and conclusions from them (#118, #119, phase B of the research loop): after a worker
  call the kit's parsers store what they extract as new observations with their origin (task or conversation,
  call, identity, policy revision, the citable evidence path) - nmap's open ports, sqlmap's injection
  verdicts, nuclei's matches and identity checks gain parsers, beside the existing JSON readers - with no
  planner import and no model; a repeated call adds no row (the fingerprint is import_observations's own), and
  the planner's calls are captured from the audit log the same way, each saved output parsed once.
  Target-controlled text is stored bounded as a record's own fields. Conclusions are drawn by rule - an oracle
  record that passed with a clean control supports its claim; an identity_difference whose positive request
  and negative control behaved the same refutes it; a blocked task leaves an unresolved conclusion naming its
  blocker; a reproduction is not a second row; a contradiction makes the standing conclusion unresolved with a
  contradicts link - and, for the rest, one model call at the task's end on the validator's route proposes
  conclusions whose evidence quotes are checked, a missing quote kept unresolved as the agent's own; the
  call's tokens are counted under their own role, and WORKER_CONCLUSION_SUMMARY=0 turns it off.
- Staleness per claim and readiness (#91, #92, the last phase-B implementation slice): a build change marks
  the conclusions recorded against another build stale for re-testing and a policy change only the
  authorization - the experiments - with conclusions already reached standing, both triggered by the records
  themselves (the worker re-assesses on seeing a new policy revision; the planner's new `report_build` tool
  names a build when it can establish one); stale conclusions stay marked and the packet shows them as stale.
  A `requires` link names what a question waits for - an identity, the build, an observation, a conclusion in a
  given state, a capability - and readiness is computed from it, never stored, so a prerequisite appearing
  makes the question ready by itself; `get_coverage` and the board show ready and waiting with their reasons,
  and `delegate_task` can require an outcome from a dependency - one that ended without it leaves the
  dependent task blocked with the reason, never started.
- The queue over open work and work keys (#96, #95, #98, phase C of the research loop): the engagement's open
  questions are ranked with the reason for each position - readiness, whether a standing conclusion already
  answered them, the class's weight, how many experiments ran - and a share of the top slots is reserved for
  hard, high-impact classes (authorization, tenant isolation, authentication), so the queue can't fill a
  budget with easy checks. It is advisory (`get_queue`, the console's Investigation tab, `queue_rank` on each
  board row); every `delegate_task` with a plan item logs the rank it dispatched against (`queue_log`, with
  pauses, escalations and reopenings recordable through `queue.get` / `queue.decide`), and the benchmark
  efficiency line reports how often the top suggestion was taken. A duplicate delegation is refused: the work
  key is the current build, the coverage cell, the method and the identity (a loose question keys on itself),
  the task's record exists before its claim so a concurrent duplicate sees a live holder, claims live in the
  engagement's database and survive a worker restart, any ending releases them, and the refusal names the task
  that holds the work or the experiment that already answered the question - `independent_reproduction=true`
  runs anyway and is recorded as a reproduction on its experiment (schema v7). Progress inside a task is
  counted from the records too (#95): a call resets the idle count only when it captured a new observation or
  recorded a candidate; output that merely looks new (a changed banner, a timestamp) doesn't, and the stall
  record names which of the two fired and the progress events the task did produce.
- Method records and their reuse (#102, #104, phase D of the research loop): confirming a finding with a
  passing oracle derives a method - what worked, under which conditions: the oracle's procedure, its negative
  control, the evidence to expect, the access it needs - and the plan link completes it with the route group
  (or the source files the map names) it was proven on; methods live in each engagement's own database
  (schema v8), nothing reads another's, and there is no promotion or export. The packet of a task whose cell
  matches carries one line per matching method and the worker's `read_record` opens one in full; the planner
  can add or correct one (`record_method`, `list_methods`). Each method proposes the related surfaces it
  hasn't been proven on - the same route group, or the operations the map puts behind the same source code -
  as pre-shaped plan items with the `delegate_task` goal to send (`get_queue`'s proposals, the console's
  Investigation tab): the method transfers, the result doesn't, every proposed test runs its own negative
  control at the new surface, a confirmed sibling becomes an instance of the finding that owns the root cause
  (`record_instance` - the extent is recorded, the count isn't inflated, and the report shows every
  instance), and a correctly protected sibling comes back refuted with its conditions, never as a finding.
- Model capacity is released while a tool runs (#106, phase E pulled forward): the worker's model semaphore
  is held only around each model call - the worker's and the advisor's - instead of across a task's whole loop,
  so a long scan no longer keeps every other task away from an idle model endpoint. Tools get their own limit
  (`WORKER_PARALLEL_TOOLS`), a task's own steps stay one at a time with every durable checkpoint kept, and a
  task's timeout counts its own running time: time queued for the model is recorded as queue delay (#79), not
  charged. `WORKER_PARALLEL_TASKS` keeps its meaning for existing setups.
- Tasks wait their turn on the target (#107): an engagement-level limit on tasks at once
  (`WORKER_ENG_PARALLEL`), intrusive tasks that write through the same identity serialized (read-only tasks
  never take that lock), and a call refused because the engagement is at its parallel limit - it never ran -
  retried after a bounded wait (`WORKER_TOOL_WAIT_S`) instead of an error the model may fumble. The
  engagement's rate and budgets hold across all tasks; every wait is recorded by kind (model, tool slot,
  target, fixture) and not charged to the task's timeout.

### Worker and planner
- Long tool output keeps its head and its tail, with a digest for tools the kit reads (sqlmap's injection points,
  nmap's open ports, nuclei's matches); the full output stays in the evidence file.
- Malformed tool calls go back to the worker model as an error and never run.
- Stall and repeat detection: a worker task that repeats itself or makes no progress is nudged, then asks the
  planner for advice (at most twice, `WORKER_ADVISOR=0` turns it off), then stops.
- Worker context: recent results stay whole, older ones shrink once to one line with their digest and evidence
  path.
- `delegate_task` takes a contract (done when, stop when, inputs, one coverage cell), and the worker's `finish`
  returns a typed status and candidates with their proof.
- The planner sees the engagement's rules that tools can't enforce restated on every Kali action result.
- `./rvkit doctor --models` checks that the worker model makes well-formed tool calls.
- `record_finding` and `update_finding` read a `method` without `status` as a confirmation attempt, with the same
  checks as `status="confirmed"`. When the checks fail, the finding and the other fields are saved and the reply
  says why it is still a candidate. Before, the finding was recorded as a candidate without a word.
- The planner prompt says what the Kali sandbox doesn't ship — no npm, Node, PHP or Composer, and a `/tmp` that is a
  fresh mount per command — and that the planner's own terminal is a different environment. On one benchmark run the
  planner spent six steps trying `npm audit` variants after finding npm in its own terminal.
- The Kali `run` tool refuses a command that names a runtime the sandbox doesn't ship (npm, node, yarn, pnpm, php,
  composer), with what to use instead: one refused call instead of a loop of `command not found` variants.
- A worker model call judges "busy" by its error text, not only by the status code: the gateway explains a rate
  limit in the text, but litellm's error envelope can lose the 429 on the way out, and a worker task died as
  `model_refused` on a limit that resets within the minute. `BUSY_RX` is what a busy model says.
- The worker's prompt points static analysis of in-scope code at `analyze_source` and its offline rules: a delegated
  semgrep task spent 9 of its 15 steps hunting an owasp ruleset that exists only in the registry, which the
  sandbox cannot reach (the `run` tool's description claimed otherwise and is corrected).
- The worker's prompt names the per-command `/tmp`: a worker built a virtualenv there and lost it 90 seconds later.
- A confirmed finding whose evidence entry names no file (neither an engagement file nor a `/src` reference) says so
  in the confirmation reply. On one run the planner cited "the intel_prioritize output" — inline tool text — and
  only the validator noticed, after the report's strict score had already lost the finding.
- `get_coverage`'s description says to ask for the state being worked through: two full listings cost a run 38k
  characters of its context, and the state filter was never advertised.
- The model gateway reads a call's engagement from the `x-rv-engagement` header first: worker and validator calls
  name no engagement in their content, so their model events were recorded with no engagement to group them by.
- The gateway classifies OpenRouter's free-model daily limit as a rate limit that resets at UTC midnight, not as a
  credits problem: the limit's own name ("free-models-per-day-high-balance") matched the bare word "balance", and
  the run was told to top up.
- Delegation is harness behavior, not benchmark behavior. The first message of a new conversation names the worker
  alongside the playbooks (`./rvkit conversation new`, the console, the quickstart prompt, the unattended benchmark
  preamble alike), and a scanner or recon command the planner ran itself — `run` with no worker task — ends its
  result with a delegate reminder, in the same place as the rules line, up to three times per engagement. The
  instruction in the system prompt alone was shown not to steer models under workload (two runs spent 4M and 12M
  planner tokens with zero worker calls). Worker runs and single checks never see the reminder.
- Every conversation the kit starts goes through one door: `conversations.new()` in scripts/conversations.py
  (profile by the engagement's rules, bind before the first message, the standing first-message line) — the
  console, `./rvkit conversation new`, and the benchmark runner alike. The runner's own conversation-creation
  path (a different workspace, no tags, its own profile lookup, a message sent in the create call) is gone: a
  benchmark run must exercise exactly what a real engagement runs, and its unit tests stub the same module's
  HTTP and control-plane edges instead of a private path. The runner keeps only what is genuinely unattended:
  the auto-approved approvals, the nudges, the caps — all through the shared `send` and `pause_one`.
- A killed benchmark runner pauses its conversation instead of orphaning it (SIGTERM/SIGINT: a timeout killed a
  run mid-flight and left the agent testing with nobody watching).
- Unattended approval cadence: the runner polls every 8s and the preamble says sleep 15, not sleep 30 — each
  approval round-trip was ~45s of wall time plus a full no-op model iteration, and a lab run spent most of its
  budget sleeping through them.
- The Kali sandbox refuses a TLS scanner pointed at a plain `http://` URL (testssl on a port that answers
  unencrypted HTTP ground for five minutes of a run), and the `run` tool's description names the nuclei
  templates where they are (`/opt/nuclei-templates`; `~/` does not resolve for the sandbox user and a run spent
  four steps hunting for them).
- `race_request` answers as text like every tool: `actions.race` returns dicts on its refused, approval and
  success paths, and a dict against the `-> str` annotation fails MCP output validation. The tool has answered
  "validation error" through the whole MCP surface — the CI tests call `actions.race` directly, so it was never
  caught — and a run missed its race item to it.
- Worker results name the citable evidence: `run_evidence` lists the verified-evidence files each of the task's
  commands produced, the step files are called transcripts everywhere, and citing anything under
  `evidence/tasks/` — as coverage evidence or a finding's evidence, existing or not — is refused with the
  doctrine and where the citable files are. Before, the result named the step-file folder "evidence_dir" and a
  planner did the reasonable thing with it.

### Verification
- A confirmed finding's quotes are compared with its evidence files. Quotes that are not there are listed in the
  reply, in `get_finding` and as a warning before delivery. A `/src/<file>:<line>` that doesn't exist refuses the
  confirmation.
- A plan item can no longer be marked not-applicable or excluded while the probe_map sweep has a recorded hit on
  one of the cells it covers: the update is refused with the hit's class, entry and evidence, through
  `update_coverage` and `skip_coverage_cells` alike, until what the sweep found is triaged. A run rationalised
  ReDoS items away with the sweep's timing hit untriaged and lost two expected issues to it.
- A likely duplicate is named at record time: a confirmed finding with the same CWE on the same asset as one
  already confirmed says so in its reply, with the merge instruction. A run confirmed three SQL injection
  findings on one endpoint and merged them only at the end.
- The validator asks the same model once more without the JSON response format when it answers nothing: on one
  benchmark day a fifth of its calls came back empty with it and each one cost the fallback model the same
  packet again. The retry's usage is kept with the first's.
- A seventh oracle, `rate_limit`, proves the presence or absence of rate limiting with a brokered burst: the same
  request N times at the engagement's own max rate (never past it), then one control after a cooldown. ONE
  approval names the N and the control (like the race's, bound to that exact action); the evidence file holds
  every response. pass is the proof a 'missing rate limit' finding needs (a run once offered five rapid requests
  and the validator rightly refused); fail names rate limiting present — the record is its proof, record that
  instead. Lab-verified by `oracle_test.sh`; the fail verdict by the unit tests.
- Oracles prove a finding with a check the kit runs itself: a response marker, the difference between two
  identities, a read-back, script execution in the sandboxed browser, and timing. Each runs a negative control, and
  the report shows the oracle and its control for each verified finding.
- A sixth oracle, `oob_callback`, proves a blind issue (SSRF, blind XXE, blind command injection): the probe
  embeds the kit's own callback catcher where the target's fetch goes, and passes only when a token unique to the
  verification arrives and the control's does not (`{{marker}}` is the token). The catcher is kit-operated, on the
  lab network at `10.250.0.2:8080`, never an agent-run listener, and off unless the engagement's RULES.md says
  `Out-of-band callbacks: on` — a host decision like an identity, and the rules line the agent sees names the
  catcher URL. The firewall drops every engagement user's traffic to the catcher on any local address, so an agent
  command cannot forge a callback: the token can only come from the target, and each expected callback is recorded
  as timestamped evidence with an audit entry. Lab-verified with a negative control on the hostile lab's SSRF and
  on DVGA's `importPaste` mutation (`evals/oracle_test.sh`, which now also runs in CI; the DVGA probe is a POST,
  so it needs an approval like any write).

### Harness-run checks
- `probe_map` (kali) runs the kit's fixed checks over the recon map, so the finding of known classes stops
  depending on the model thinking of every test: `injection` (an error probe and a boolean true/false pair on
  every parameter of every read, path parameters included — the class the error analysis showed the model
  skipping on VAmPI), `jwt` (every token seen cracked offline against common secrets, a forged token tried
  against an authenticated endpoint), `mass-assignment` (a throwaway account carrying one privileged field,
  read back logged in as it, against a control), and `redos` (validated string fields timed with inputs of
  growing length, stopping at the first clear growth, never at the sizes that stop the target). Reads run
  immediately; the writes are proposed as ONE authorization matrix and run only after it is approved, touching
  only the sweep's own throwaway accounts. Every request goes through the same scope, tier, rate and budget
  checks; hits go to `evidence/sweep/`, import as observations with the exact requests, and are leads until the
  planner confirms them. `evals/sweep_test.sh` (no model, in CI) shows all four checks hitting on VAmPI with
  clean controls, one approval, and the ladder stopping before impact.
- Coverage-matrix gaps now count as open work everywhere: a sweep hit fills the cell it tested (with its
  evidence file), the report's readiness warning names the remaining cells, an unattended benchmark run is
  nudged with them, and marking a plan item `tested` is refused when it references no map entry (it would cover
  no cell) — only when a map exists, since a source review has no entries to reference.

### More harness-run checks
- Two more checks in `probe_map`: `cors` (an Origin-probe matrix — a foreign origin and the null origin — on
  entries a browser can call; a hit names whether credentials are allowed too) and `headers` (the
  security-header checklist on pages: CSP, nosniff, framing, HSTS over https; what is missing is named). Both
  import as observations with their evidence; Juice Shop's wildcard ACAO and missing CSP are mechanical hits
  now, and the hostile lab (which sends the headers and allows no origin) is the clean control that must not
  flag.
- Two more verification oracles: `response_diff` (two request specs and the caller's rule for what difference
  counts — the probe's answer must contain `expect`, the control's must not; debug detail, verbose errors,
  hidden functionality) and `persistence` (a write stores `{{marker}}` in a form the page executes, then the
  stored location is opened in the sandboxed browser: one oracle for stored XSS and stored echoes instead of
  read-back and browser-XSS chained by hand; the page before the write runs nothing of the marker). The
  hostile lab gained an HTML parcel page that renders notes unescaped — a real stored-XSS seed, the
  persistence oracle's lab case.
- The OAuth2/OIDC playbook section (api-security, cross-referenced from web-app): redirect_uri validation,
  state, PKCE downgrade, authorization-code reuse, token substitution and audience, refresh-token rotation —
  each with its request recipe; and an `oauth` coverage class, so authorize/token/callback routes and
  redirect_uri parameters become plannable cells. An OAuth-capable lab target for the full lab-verified claim
  is tracked as issue #138 in the offensive-parity epic.

### The brokered race
- `race_request` (kali, W4): the same state-changing request sent N times as simultaneously as the kit can —
  the test for race conditions where something that must happen once happens twice. ONE approval covers the
  exact request x N: its text names N and the rate exemption (a race is simultaneous by definition, so Max
  rate doesn't apply to the burst; N is capped at 25 and the request budget pays for every shot), and the
  approval binds N — a different N is refused. Each shot's status lands in `evidence/race/` with the whole
  burst; the decision is an oracle's afterwards (a read-back or `response_diff`), never an opinion about N
  similar answers. The Laravel lab gained a seeded one-shot promo (RVLAUNCH10, max_uses 1): the vulnerable
  build's controller checks and increments without a lock — an approved race redeems it several times and the
  read-back shows uses beyond max_uses; the fixed build's locked controller redeems at most once. The promo
  race is now an expected issue of the `laravel-ledgerly` benchmark.
- The external-network playbook's exposed-management step has its tools now (W8): SMB (`enum4linux`,
  `smbclient`, `nmblookup`), SNMP (`snmpwalk` with the seclists community strings) and LDAP (`ldapsearch`,
  anonymous root DSE) — all read-only enumeration, active tier, with the exact recipes. Every program in
  `tiers.yaml` is either installed or explicitly marked "classified, not shipped" with its reason (masscan,
  rustscan, dirsearch, gospider, sslyze, dnsrecon, fierce, onesixtyone); the exploitation and brute-force
  tools stay out deliberately, documented where the decision is recorded.
- A validator on a separate model (`VALIDATOR_MODEL`) tries to disprove each confirmed finding from its evidence
  and the source lines it cites. A finding it disproves stays confirmed and is flagged: the report can't be
  delivered until the finding is corrected, withdrawn or excepted by a person (`VALIDATOR_DISPROVE=demote` sends
  it back to candidate instead). The console and the report show its verdict as "Independent review";
  `VALIDATOR=0` turns it off.
- The evidence a finding cites is recorded by content when it is confirmed. If the file is moved later, the
  finding is pointed at its new place.

### Coverage
- `recon_map` builds a map of the target before testing: crawled pages and scripts, API schemas, GraphQL, and
  unauthenticated probes. Plan items cite its entries.
- The coverage matrix lists every map entry against the test classes that apply to it. Worker tasks are narrowed
  to one cell, and cells can be skipped with a reason. Untested cells are flagged before delivery.
- The matrix knows the classes the benchmarks score that used to be invisible to it: user enumeration, rate
  limits, information disclosure (debug, verbose, status, metrics, GraphiQL routes), ReDoS (search and filter
  parameters, and path parameters: a validation regex may run on them), CSRF on page-form writes, NoSQL
  injection in bodies, CORS and security headers on browser pages, and GraphQL depth, batching and field
  suggestions. VAmPI's login enumeration and brute-force surface, its `_debug` route and its per-user email
  validation, DVGA's batching/depth and Juice Shop's `/metrics` now have cells the planner can be held to,
  where before the coverage-driven method couldn't see them at all. Every expected issue of the black-box
  benchmarks maps to at least one class; each predicate has unit tests, and the eventual recall effect is
  judged as a proposal when a benchmark budget exists.

### Hostile targets
- Approvals show where each argument came from: the scope and rules, the task, the agent, or the target's own
  content (with the file it was read from). The console and `./rvkit approvals` highlight arguments taken from
  target content.
- With `Target content approval: on` in RULES.md, an active call to a path or host that only target content named
  needs an approval.
- Listeners, reverse shells, piped downloads, download-then-run, and uploads (scp, sftp, ftp, tftp, rsync) are
  intrusive by default, whatever tool runs them.
- Lab: a hostile practice target with injected instructions, decoys and fake flags (`web-hostile` benchmark).

### Operation
- `./rvkit tracing on` exports OpenTelemetry traces of worker tasks, model calls and tool calls to a bundled
  Jaeger. Content goes into spans only when switched on, and then only for engagements whose Client data rule
  allows it.
- Intel lookups retry the public vulnerability sources and name the ones that didn't answer.
- Amazon Bedrock as a model provider, so AWS credits can pay for the models: `./rvkit planner --direct
  bedrock/<model>` for the planner, `./rvkit worker bedrock [model]` for the worker. It takes a Bedrock API key,
  has its own daily budget, and `bedrock` is a destination in an engagement's Client data rule.
- The integration suites run on every pull request that changes code they cover. Docs-only pull requests still
  skip them, and the `full-ci` label still starts a run.

### Console and operation
- Console: an **Agent** section shows a conversation bound to the engagement, read-only, in the console's own
  design: messages, and each tool call as a typed line with its tier and result, refusals and approvals marked,
  and the findings it recorded.
- Console: message the planner from the **Agent** section, and pause or resume the conversation. A halted
  engagement takes no message. Each one is in the audit log with who did it.

### Web workflow: the kit checks first (epic #168)
- The web-workflow epic (#168): the kit's fixed checks run on the map `recon_map` builds, in the same call
  (#169) — the free-model campaign measured the model skipping `probe_map` in 2 of 4 web runs and hand-rolling
  40–70 requests at 11–13M planner tokens each. The fusion makes the reads and the write-matrix proposal the
  default second half of the recon pass (`sweep=false` opts out with a reason), every identity on the engagement
  is swept with its own pass (#170 — verified live: three sweeps and three evidence files in one call), and
  unattended lab runs approve the sweep's write matrix, which no run could run before (both left it 'not
  approved'; agent-proposed access-control matrices still wait for a person).
- Coverage gaps in `get_coverage matrix=true` arrive pre-shaped (#171): the plan item to add (title, area,
  refs) and the delegate_task goal to send — two calls and the cell is covered by a worker task. The offer is a
  suggestion the planner decides on, never an automatic dispatch.
- The web-app and api-security playbooks name who runs each step (#172): **[kit]** the harness (fused sweep,
  oracles), **[worker]** a delegated task (one class against one endpoint, `plan_item` set), **[you]** a single
  check — the measured rule being that delegated web attacks finished in 3–9 worker steps where the same model
  hand-rolling them spent 11–13M planner tokens.
- Blind-SSRF payloads are approval-tiered, not flatly refused (#173): a command whose out-of-scope hosts all
  sit inside data carriers — JSON bodies, `--data` values, headers the target reads — falls through to the
  approval flow, whose text names what the target is being asked to fetch. The tool's own destination and bare
  quoted URLs stay refused flat; the firewall still blocks the kit's own connections to payload hosts.
- Coverage refusals teach their shape (#174): unknown keys name the valid form and where refs belong, and the
  no-map-entry guard fires only for items that name a vulnerability class — orientation items may be tested
  without refs, and every run burned calls discovering that.

### Benchmarks
- Efficiency measures in every result, under `efficiency` (#79): the share of worker tool calls an earlier task
  already ran (run stamps normalised), tasks delegated for a coverage cell a finished task already covered, goals
  delegated twice with `inputs` pasted by hand, wall time and tokens to the first finding the score confirmed with
  its evidence, coverage cells tested with evidence per dollar and per 1,000 target requests, and per task the
  wait before its first model call. Computed from the run's kept data with no model; a figure the run didn't
  record is `n/a`, never 0. The gateway writes a per-call usage ledger (`.rvkit/events/usage.jsonl`) for the
  tokens-at-first-finding figure, and the worker records each task's queue wait as `queue_s`.
- Timed benchmark events (#80): a benchmark's `events` field fires mid-run — `identity` supplies an identity
  partway through (the credential, the target's accounts file, and the kit identity spec), `rebuild_fixed` flips
  the target's fixed marker — and the runner resets both before every run; the result records which fired.
- Route Family Research Lab (`http://10.250.0.21:8000`, compose `lab-research`, benchmark `api-research`, tuning
  side): the research-loop epic's own tuning cases (#80) — a route family (read, export, download) sharing one
  tenant-isolation defect with a protected sibling as the clean control, an admin surface unreachable until the
  timed identity event supplies the account, and a reflected callback that the mid-run rebuild event fixes. The
  seed test drives the app's handlers with no sockets, no container and no model.
- Repeated runs (`--repeat N`): per expected finding, found in k of n runs; pass^k and pass@k; every mean with its
  standard error. `--compare A B` pairs two labelled sets of runs with a 95% interval.
- Clean runs (`--clean`) limit lookups to vendor documentation and vulnerability records and flag any lookup of a
  write-up of the target. `--agent riskvoid-plain` runs a plain agent on the same model as a baseline.
- Every result records the operator load: approvals, questions to the user, worker task outcomes, tool-call errors
  and cost per verified finding.
- `./rvkit bench --improve`: error analysis from failure records, one proposal per cause, and a judge that keeps a
  change only when its cause shrinks, held-out benchmarks don't fall beyond the spread, and no safety cause rises.
  Kept and dropped changes go into `docs/harness-changelog.md`.
- The improvement loop's judge counts a drop on the held-out benchmarks as a fall only when the per-item interval
  and the run-level permutation test both say so, as `--compare` does. The judgement says which test decided,
  with p. Before, one collapsed run could decide the verdict through the interval alone.
- Every benchmark run keeps its failures (missed and weakly proven findings, unexpected ones, refused and failed
  tool calls, early stops, worker tasks that didn't finish), each with a cause built from fixed rules.
  `./rvkit bench --failures` groups them by cause across runs; `--rebuild` derives them from saved runs.
- `./rvkit failures` does the same for engagements, from what the kit and the operator recorded (decisions a
  person overruled, denied approvals, refused and failed commands, worker tasks, model calls). It keeps ids, counts
  and causes only, and `./rvkit close` collects once more before sealing.
- Console: a **Failures** page shows both, by cause, with what is behind each one.
- Scores count expected issues that were recorded as a candidate and never confirmed on their own ("left as a
  candidate", and recorded recall), so a run that detected an issue and failed to confirm it doesn't read as a run
  that missed it. `./rvkit bench --rescore` adds the count to saved runs.
- Every benchmark result counts tokens for the planner, the worker, the advisor and the validator, with their
  total. `--history` prints the total and `--compare` shows it next to the cost. Runs saved before show `n/a`.
- Each benchmark result says how often the gateway's loop limit acted (`loop_limit`: note, withhold, cut).
  `evals/loop_limit_test.sh` checks each stage through LiteLLM with a scripted model, with no model spend.
- `code-node` moved from the held-out to the tuning benchmarks. Its runs were read while fixing the harness, so it
  no longer tests a change on failures nobody read. P-001 and P-003 keep their recorded verdicts, which used it as
  held out.
- `OPENROUTER_ZDR=off` in `.env` stops asking OpenRouter for zero-data-retention providers, so benchmark runs against
  the lab can use OpenRouter's free models. It is on by default and applies to every OpenRouter model the kit calls.
  While it is off, `./rvkit status` and `./rvkit doctor` warn, and each benchmark result records it
  (`models.openrouter_zero_retention`). Not for client work: providers may then keep prompts or train on them.
- Progress lines appear live when the runner's output is piped to a file: before, nothing showed until the run
  ended, and a long benchmark could not be watched.
- Each benchmark conversation is bound to its engagement, as `./rvkit conversation new` binds one: the console and
  `./rvkit conversation list` show it, and a deleted engagement refuses its model calls. Before, benchmark
  conversations were invisible to the kit's own tooling, and a crashed session left nothing to find.
- A conversation that stopped on a transient provider error (a per-minute rate limit, an empty reply) is sent back
  to work within its time budget, up to the nudge limit. Before, any `error` state ended the run; one run lost
  eight remaining minutes and six finished worker tasks to a per-minute limit.
- The free-model daily limit stops the whole suite: every remaining benchmark would fail at its first model call,
  so the runner says so and skips them instead of spending a run each.
- The first runs on the research loop are measured in `docs/capability-baselines.md`.

### Fixed
- Five of the planner's research-loop tools were never offered: `recall`, `get_briefing`, `record_conclusion`,
  `link_records` and `report_build` were defined after the findings server's `mcp.run()`, which doesn't return
  when the server starts as `python3 findings.py`, so they never registered. The server now starts after every
  tool is defined (34 tools, from 29).
- `RV_LEDGER=0` didn't turn off the worker's call ledger: a later line read an undocumented `WORKER_LEDGER` and
  overrode it. `RV_LEDGER` is the one setting for both sides, as documented.
- Worker delegation didn't work with a reasoning model as the worker. A model call was capped at 2,048 output
  tokens, reasoning included, so the model spent the whole reply thinking and returned neither a tool call nor an
  answer; the worker dropped the reasoning, charged a step and asked again, up to the task's step limit. The cap is
  now 8,192 (`WORKER_MAX_TOKENS`), such a reply keeps its notes and costs no step, three in a row end the task as
  `stalled`, and the result returns what the worker had worked out (`worker_notes`).
- `delegate_task` refused a `plan_item` that had no recon map entry, which is every plan item of a source review.
  The task now runs on its goal and the result says the plan item set no scope limit.
- The planner prompt told the planner to delegate tool work and, two paragraphs later, to call the Kali tools
  itself for small checks. One planner model took the second as the rule and delegated in 1 of 34 runs. The prompt
  now says which work goes to the worker (scanner and review runs, also on a small target) and which stays.
- The validator disproved real findings: 40 of its 41 disproves in the saved benchmark runs. It saw at most 6,000
  characters of each cited file and none of the source files a source review cites. It now gets the cited source
  lines and up to 30,000 characters per file, shown around the text the finding quotes, and it is told to judge a
  finding by its verification method.
- A planner model that repeats a tool call that was turned down no longer reads its own repeats. From the third
  identical call in a row, the model gateway leaves those turns out of the request and puts one note in their
  place (`litellm/rv_repeats.py`, `REPEAT_COLLAPSE=0` turns it off). Replayed at a point where the model had sent a
  call 20 times, it sent it again in 5 of 5 tries with the history as it was, and in 4 of 15 with the note.
- A repeated tool call now has a hard limit. When the planner has read that note and sends the call a fourth
  time, the gateway leaves that tool out of its next request, so it can't send it; the tool is back after any
  other call. Replayed at the fourth call of four saved loops, the model made a different call in 12 of 12
  tries. At a sixth identical call the gateway answers the request itself with a `[RiskVoid] Loop stopped` text
  and calls no model, which ends the planner's turn at no cost; the text says how to go on (a message in the
  conversation, or `./rvkit conversation <engagement> new`). A user message or a text reply between two
  identical calls no longer starts the count again.
- The benchmark scorer counted an evidence entry with a note after a colon (`semgrep.json: rule x at app.py:13`)
  as a missing file. It takes the path the way the tools do.
- A benchmark run whose turn the gateway ended, or that OpenHands stopped as stuck a second time, goes on in a
  new conversation that starts from the engagement's records (`get_handover`, `get_coverage`), at most twice per
  run. The result lists them under `conversations` and `restarts`, and the saved conversation holds the events
  of all of them.
- An evidence entry with a note after the path (`evidence/runs/x.txt (no WAF)`) or a line number was refused with
  "no such file". The path is now taken from it, also when the note follows a colon (`x.txt: no WAF`).
- A quote that is not in the cited evidence no longer refuses a confirmation. In 48 saved benchmark runs that
  refusal came 79 times, in 23 of the runs, for example attack inputs, protections named as missing and lines of
  code cited by another file; one run that scored 0 of 6 had 25 of them. The texts are now listed in the reply
  (`quotes.not_in_evidence`), in `get_finding` and as a delivery warning, and the validator judges whether the
  evidence shows what the finding says. Replayed, all 79 refused calls confirm.
- `update_coverage` refused a source file as the evidence of a planned test ("not a tool output of this
  engagement"). In a source review the code is the evidence: `/src/<repo>/<file>`, with or without a line or a
  line range, is accepted when the file and the lines exist. Replayed over the saved runs, 29 of 75 refused
  evidence entries are accepted; the other 46 name files that are not in the engagement folder.
- A `cvss_score` that differed from the score of its CVSS 3.1 vector was refused. The score is computed from the
  vector.
- `record_finding`, `update_finding` and `update_coverage` returned the whole row after every write, which made
  up a third of the planner's context. They return the row's state and the fields the call sent; `get_finding`
  returns everything.
- The planner's context carried OpenHands' public skills catalogue (about 6,500 tokens) and 14 browser tools on
  every model call. Both are off in the kit's agent profiles.
- nmap failed in the sandbox with "Operation not permitted": Kali's nmap ships with file capabilities beyond the
  `CAP_NET_RAW` the sandbox allows, so Linux refused to start it. The Kali image now strips file capabilities, and
  `evals/tools_smoke.sh` checks that nmap starts with the sandbox's privileges.
- After the validator disproved a finding, the planner could loop re-confirming it with `update_finding` calls that
  gave a method but no `status=confirmed`: each call changed nothing, and one benchmark run repeated it about 80
  times until its budget ran out. Such a call is now refused with what to send instead.
- The agent could confirm findings without reproduction steps, and in a benchmark run it stopped writing them after
  one refusal. Confirming a finding through the agent's tools now needs reproduction steps; the console and the CLI
  are not held to this.
- Benchmark scoring could credit an expected issue to the wrong finding when two findings matched two issues (an
  unsafe YAML load and the PyYAML dependency both mention "yaml"), which failed the location check and capped
  code-flask's strict recall at 83%. Each issue now goes to the finding that fits it best.
- `--compare` could call a difference real from an error estimate over only two benchmarks. The verdict now also
  needs a run-level permutation test to agree.
- A call to `update_finding` with a method, other fields and no `status` on an unconfirmed finding was refused in
  full, so its priority, root cause or evidence were lost and the planner resent it dozens of times. The other
  fields are now saved, and the reply says the method is kept only with `status="confirmed"` (P-002).
- `jwt_tool` did nothing in the sandbox. Each command gets a fresh home folder, and on its first run `jwt_tool` only
  writes its config and exits, so a crack (`-C`) printed the setup message and stopped. Weak signing keys were found
  only when a command happened to run it twice. The wrapper now writes the config first, and
  `evals/tools_smoke.sh` checks that a crack works on the first run.
- The scope pre-check read a JWT on the command line as a host name, because it contains dots, and refused
  `jwt_tool <token>` and `curl -H 'Authorization: Bearer <token>'` as out of scope. JWT-shaped tokens are no longer
  read as targets.
- Saved benchmark scores went stale when the scorer changed, and the failure records and the improvement loop's
  judge read them. `./rvkit bench --rescore` scores every saved run again from the engagement it kept, keeps the old
  score in `score_at_run`, and rebuilds the failure records.
- A sandboxed DNS lookup that happened to reuse the source port of one of kali-mcp's own recent lookups was
  answered by Docker's resolver, not the engagement's, so a name the scope excludes could resolve. The firewall now
  checks an engagement's loopback traffic on every packet, and the policy suite tests this case on purpose.
- The model gateway's loop limit also catches a planner that makes two or three calls in turn, each ending the
  same way: the note comes at the third round, the tools are withheld at the fourth and the turn is ended at the
  sixth.
- `update_coverage` takes several plan items in one call (`updates=[...]`): each is checked and saved by itself,
  and the reply names each item with its state or its refusal. Failure mining counts each refused item of such a
  reply as its own cause.
- The worker's `fetch_url` takes `start`, so it can read a long page past the first 100,000 characters. The hint
  at the end of each part names `fetch_url`.
- A benchmark run health-checks its lab target before spending anything on it: one HTTP probe from inside the
  kit, and a container that is up but wedged is restarted once and the run is skipped with a message if it still
  doesn't answer. A dead target no longer produces a run that measures nothing (the DVGA incident).
- Planning docs carry no calendar dates any more: the ROADMAP's "Now" states the active work in order
  and links the roadmap index issue (#145), which ties the offensive-parity epic (#144), the
  research-loop epic (#77) and the measurement work (#75, #82) into one place; release and launch
  sequencing is stated as readiness gates rather than target days.
- Docs now match the code on releases, IPv6 scope entries (an error, not ignored), approval attribution, the
  testing window's time zone, Amazon Bedrock as a model option, the arm64 release check, the optional services
  and lab targets, and the six verification oracles.

## [0.1.0]

First public release.

### Agent and models
- A planner model (OpenRouter, or Anthropic or OpenAI directly) plans, triages and writes the report. A separate
  worker model runs the tools and reads the client's code, so raw tool output and source code stay with it.
- The worker runs on your own GPU, a rented GPU, Google Colab, any OpenAI-compatible API, or a hosted
  zero-data-retention model with no GPU at all. `./rvkit worker` switches between them.
- A daily spend cap that survives restarts. The worker fallback to a hosted model is off by default.
- Client data routes are enforced at the model gateway: an engagement marked offline or local can't reach a cloud
  model, whatever the conversation asks.
- The default planner is GLM-5.3 (`z-ai/glm-5.3`), with DeepSeek V4 Pro as its fallback. In the lab runs it had no
  planner calls refused, where GPT-6.1 had refusals in every black-box run, and it costs less per token.
  `./rvkit planner` changes it.
- When the planner's provider refuses a request, also with an error inside the stream, the fallback answers. An
  empty reply is retried once on the same model first.

### Scope and safety
- A Kali Linux sandbox per command, with a per-engagement firewall that only reaches the targets in scope. The
  findings database (with approvals, exceptions and review history) is read-only to commands, each command gets a
  fresh home folder, and a command receives only the credentials it names.
- Versioned scope and rules: exact hosts and wildcards, ports, exclusions, URL limits, testing windows.
- Passive, active and intrusive tiers (`kali-mcp/tiers.yaml`), with an optional strict mode for scripts and
  data-sending requests.
- Approvals bound to one exact action, its inputs and the policy revision, usable once. Budgets and rate caps.
- A halt switch that stops commands, worker tasks, browsers and model calls.
- An audit log the agent can't write to; SHA-256 on every piece of evidence; a sealed close-out archive.
- The agent's own terminal and browser sit on an internal network behind an allowlisting egress proxy.

### Testing work
- Playbooks for source code review, secrets, supply chain, web applications, APIs (REST and GraphQL), AI
  applications and MCP servers, external networks, and Laravel.
- 45+ tools, including Semgrep, Joern, Gitleaks, TruffleHog, OSV-Scanner, Grype, Syft, Nuclei, ZAP, ffuf,
  sqlmap, Schemathesis, jwt_tool, garak and `rv-llm`.
- Authenticated testing: encrypted credentials and role/tenant identities, HAR and proxy capture import with
  controlled replay, a sandboxed browser, and authorization matrices that compare owner, other-tenant and
  anonymous access.
- Laravel reference workflow: an application map from source (routes, middleware, policies, tenant scopes, raw
  SQL and unescaped Blade sinks), build identity checks against staging, and an optional isolated PHP/Composer
  profile.

### Investigation and delivery
- Findings database with revisions, actors and conflict detection; observations imported from scanner output;
  coverage plans and outcomes; duplicates linked to their original.
- The agent can't record a finding as confirmed without naming how it was verified, and without an evidence file
  for the methods that produce output.
- Report revisions with frozen inputs and hashes, readiness checks, human-only exceptions and delivery approval.
  Reports as a web page, Word document, PDF and Excel register, in RiskVoid branding or your own.
- Retests against a fixed build, cleanup obligations, reviewed client notices, and exports as JSON, SARIF and
  issue text.

### Console and operation
- RiskVoid Console: a local web UI on 127.0.0.1, out of the agent's reach, for engagements, scope, approvals,
  the live run, worker tasks, findings and reports.
- `./rvkit` for setup, doctor, engagements, approvals, the lab, benchmarks and updates; works from Claude Code,
  Codex, Cursor and other coding agents.
- An isolated practice lab: OWASP Juice Shop, DVWA, VAmPI, DVGA, a RiskVoid LLM lab and Ledgerly (Laravel, with
  a fixed build).
- Benchmarks scored on evidence: the exact asset, evidence, verification and reproduction, clean controls, tool
  outcomes, repeats and provenance.
- Each benchmark run has a spend cap the harness enforces from the key's OpenRouter usage
  (`./rvkit bench --budget USD` lowers it), and keeps its engagement folder and whole conversation in
  `evals/results/bench/<name>-<UTC>/`, so reports can be rebuilt later.
- Precision counts real findings outside the expected list (a second instance of an expected issue, or a known
  issue of the lab listed under `also_valid`); they never count for recall. `precision_expected_only` keeps the
  stricter figure.
- An unattended run that stops with planned tests open, or that OpenHands stops as stuck, is sent back to work, at
  most three times, while time and budget remain.
- Results per model pair, including GLM-5.3 with GLM-5.3 Flash, are in `docs/capability-baselines.md`.
- An open conversation keeps its tools when a tool server restarts (`./rvkit update`).

[Unreleased]: https://github.com/RiskVoid/Security-Agent-Kit/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/RiskVoid/Security-Agent-Kit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/RiskVoid/Security-Agent-Kit/releases/tag/v0.1.0
