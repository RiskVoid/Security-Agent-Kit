#!/usr/bin/env python3
"""The one-action re-run of a finding's proof: ./rvkit finding <engagement> <F-id> verify [--approval-id <id>]

Replays the finding's newest passing verification record against the current build - a fresh canary where the
marker was generated, the recorded one where it was explicit, the negative control again - through the same
scope, tier, approval and identity checks as the first run. A write asks for its own approval, exactly like
the first run: the id is printed; grant it with ./rvkit approve, then re-run with --approval-id.

On a pass, the fresh record is appended to the finding's evidence through the audited update path, so the
report's evidence chain and the delivery staleness check both see it. On a fail or an inconclusive re-run,
nothing is appended: the finding keeps its earlier proof and the person decides (a build change is the usual
reason - report it with the report_build tool so the rest of the kit sees it).
"""
import json, os, re, subprocess, sys

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _engagements_dir():
    for line in open(os.path.join(KIT, ".env")):
        if line.startswith("ENGAGEMENTS_DIR="):
            return os.path.expanduser(line.split("=", 1)[1].strip())
    return os.path.expanduser("~/riskvoid/engagements")


def _ops(op, req):
    """One call through the findings door (the same one the console and the CLI use)."""
    r = subprocess.run(["docker", "compose", "exec", "-T", "findings-mcp", "python3", "ops.py", op],
                       input=json.dumps(req), cwd=KIT, capture_output=True, text=True)
    try:
        return json.loads((r.stdout or "").strip().splitlines()[-1])
    except (IndexError, ValueError):
        raise SystemExit("error: the findings server gave no answer for " + op + ": "
                          + ((r.stderr or r.stdout or "").strip()[:300]))


def main(argv):
    if len(argv) < 3 or argv[0] in ("-h", "--help"):
        raise SystemExit("usage: finding_verify <engagement> <F-id> <actor> [--approval-id <id>]")
    eng, fid, actor = argv[0], argv[1], argv[2]
    ap = argv[argv.index("--approval-id") + 1] if "--approval-id" in argv else ""

    d = _ops("finding.list", {"engagement": eng, "actor": actor})
    if "error" in d:
        raise SystemExit("error: " + d["error"])
    row = next((f for f in (d.get("result") or []) if f.get("id") == fid), None)
    if row is None:
        raise SystemExit(f"error: no finding {fid} in {eng}")

    # the newest passing verification record the finding cites - what a replay re-runs
    eng_dir = os.path.join(_engagements_dir(), eng)
    best = None                                   # (at, relative path, carries replay arguments)
    for p in (row.get("evidence") or []):
        p = str(p).split(" ")[0]
        i = p.find("evidence/verify/")
        if i < 0:
            continue
        try:
            rec = json.load(open(os.path.join(eng_dir, p[i:])))
        except (OSError, ValueError):
            continue
        if rec.get("result") != "pass" or not rec.get("control_clean"):
            continue
        at = str(rec.get("at") or "")
        if best is None or at > best[0]:
            best = (at, p[i:], bool(rec.get("args")))
    if best is None:
        raise SystemExit(f"{fid}: no passing verification record is cited - nothing to replay. Confirm it "
                         "through the verify tool first (method=oracle)")
    if not best[2]:
        raise SystemExit(f"{fid}: its newest passing record ({best[1]}) predates replay support - re-verify "
                         "with the verify tool; the new record will be replayable")

    cmd = ["docker", "compose", "exec", "-T", "kali-mcp", "python3", "/opt/kali-mcp/rvctl.py",
           "--actor", actor, "replay", eng, best[1], "--finding", fid]
    if ap:
        cmd += ["--approval-id", ap]
    r = subprocess.run(cmd, cwd=KIT, capture_output=True, text=True)
    out = (r.stdout or r.stderr or "").strip()
    print(out)
    m = re.search(r"\[verification saved as verified evidence: (\S+?)\]", out)
    if r.returncode != 0 or "REFUSED" in out or not m:
        return 1                                   # an approval request, a refusal, or an error: printed above

    new_path = m.group(1)
    i = new_path.find("evidence/verify/")
    try:
        rec = json.load(open(os.path.join(eng_dir, new_path[i:])))
    except (OSError, ValueError):
        raise SystemExit(f"error: the fresh record was written but can't be read back: {new_path}")
    if rec.get("result") != "pass":
        print(f"\n{fid}: the re-run did not pass ({rec.get('result')}): {(rec.get('reason') or '')[:300]}\n"
              "The finding keeps its earlier proof. Was there a build change in between? A failure here is "
              "the retest signal: record a retest against this build, or re-verify by hand.")
        return 1

    ev = (row.get("evidence") or []) + [new_path]
    d = _ops("finding.update", {"engagement": eng, "actor": actor, "id": fid, "fields": {"evidence": ev},
                                "reason": f"replay of {best[1]} against the current build: pass"})
    if "error" in d:
        raise SystemExit("error: the fresh record is on disk but the finding wasn't updated: " + d["error"])
    print(f"\n{fid}: fresh verification appended ({new_path}), finding revision "
          f"{(d.get('result') or {}).get('revision')}. The proof now names the current build.")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
