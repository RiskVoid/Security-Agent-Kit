"""The client-shareable proof bundle (replayable proofs, phase 2).

A confirmed finding's strength is its verification record, but that record is the kit's own evidence format.
This module exports what a client can read and, where the oracle allows it, re-run without the kit:

  proof/<F-id>/proof.json      the procedure (the record's own arguments, templates intact), the pass and
                               control criteria, the run that passed with its evidence files and hashes,
                               the kit re-run command, and the authorization context it was generated under.
  proof/<F-id>/standalone.sh   for oracles that need no kit infrastructure and no credential of the kit's
                               (marker, response_diff, read_back with no identity in any request): a sh+curl
                               script that generates a fresh token, sends the probe and the control, and
                               prints PROOF: PASS only when the oracle's own criterion holds. Identity-bearing
                               probes, browser, timing, callback and rate oracles don't get a script: they
                               need the client's own credentials, a browser, statistics, the kit's catcher or
                               its rate broker. Their procedure is documented in full instead - a script that
                               can't run without the kit would only look standalone.
  proof/<F-id>/README.md      what this is, the authorization it was generated under, how to re-run both ways.

The bundle is written into the engagement folder, so the close-out manifest hashes it like every other
artefact. Generating it is an audited event (proof-exported), like every other host decision.
"""
import datetime, hashlib, json, os, re, shlex

import findings_db as db
from redact import redact

# what "pass" means per oracle, in the report's voice - the criterion a re-run must hold
CRITERIA = {
    "marker": "the probe's fresh token (or the expected text around it) is in the probe's response, and the "
              "control's response does not contain it",
    "identity_difference": "the attacker identity reaches the owner's fixture marker; the owner reaches it too "
                           "(the request works), and the request without an identity does not",
    "read_back": "the check request finds the probe's token only after the proof request ran - absent before, "
                 "present after",
    "browser_xss": "script carrying the fresh token runs in a real browser when the page opens; the control "
                   "token does not run",
    "response_diff": "the probe's answer contains the expected text; the control's does not",
    "persistence": "the stored location executes the stored token when read in a browser, and runs nothing "
                   "before the write",
    "timing": "every probe sample is slower than every control sample, beyond the recorded delay and the noise",
    "oob_callback": "the fresh token arrives at the kit's own callback catcher, and the control's does not",
    "rate_limit": "every response of the burst is answered at the engagement's own max rate: no limiter is "
                  "present (the burst record is the proof)",
}
STANDALONE = ("marker", "response_diff", "read_back")   # runnable with sh+curl, nothing of the kit's
WHY_NOT_STANDALONE = {
    "identity_difference": "the probe runs as the attacker identity and reads the owner's fixture record: "
                           "re-running it needs the two accounts' credentials, which are the client's to "
                           "provide, not the kit's to embed. The procedure in proof.json shows the exact "
                           "requests; the identity named in them is the credential header to supply.",
    "browser_xss": "script execution is proven in the kit's sandboxed browser; a curl re-run would only show "
                   "the reflection, not the execution.",
    "persistence": "stored execution is proven in the kit's sandboxed browser; see the record's check step.",
    "timing": "the criterion is statistical (every probe sample slower than every control sample, beyond the "
              "recorded delay and the noise) - the kit's oracle runs the samples and compares them.",
    "oob_callback": "the callback must arrive at the kit's own catcher, which a client network cannot reach "
                    "by design: the catcher is proof the token came from the target and nowhere else.",
    "rate_limit": "the burst must respect the engagement's own max rate - the kit's broker enforces it; the "
                  "burst record is the proof.",
}


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _sha(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for b in iter(lambda: fh.read(65536), b""):
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def _record(eng, f):
    """The newest passing verification record a finding cites, as (at, relative path, record) - or None."""
    best = None
    for p in (f.get("evidence") or []):
        p = str(p).split(" ")[0]
        i = p.find("evidence/verify/")
        if i < 0:
            continue
        try:
            rec = json.load(open(os.path.join(db.engagement_dir(eng), p[i:])))
        except (OSError, ValueError):
            continue
        if rec.get("result") != "pass" or not rec.get("control_clean"):
            continue
        at = str(rec.get("at") or "")
        if best is None or at > best[0]:
            best = (at, p[i:], rec)
    return best


def _shell(value, token_var):
    """One string as shell text, with {{marker}} spliced as a live token variable (quote-spliced, so the
    token never needs escaping)."""
    parts = str(value or "").split("{{marker}}")
    out = []
    for i, part in enumerate(parts):
        if i:
            out.append(f'"${token_var}"')
        if part:
            out.append(shlex.quote(part))
    return "".join(out) or '""'


def _curl(request, token_var, out_file):
    """The curl line for one request spec, its {{marker}} live as the token variable."""
    r = dict(request or {})
    parts = [f"curl -s --max-time 20 -X {shlex.quote(str(r.get('method') or 'GET').upper())}",
             _shell(r.get("url"), token_var)]
    for k, v in (r.get("headers") or {}).items():
        parts.append(f"-H {_shell(f'{k}: {v}', token_var)}")
    if r.get("body"):
        parts.append(f"--data {_shell(r['body'], token_var)}")
    parts.append(f"-o {shlex.quote(out_file)}")
    return " ".join(parts)


def _want(args):
    """The fixed text the oracle looked for, as a shell argument: the expect with the probe's token live,
    the literal expect, or the probe's token alone."""
    expect = str(args.get("expect") or "")
    if "{{marker}}" in expect:
        return _shell(expect, "TOKEN")
    return shlex.quote(expect) if expect else '"$TOKEN"'


def _origin(request):
    m = re.match(r"https?://[^/]+", str((request or {}).get("url") or ""))
    return m.group(0) if m else "the authorized target"


def _script(eng, f, rec, args):
    """standalone.sh for the oracles that run with sh+curl alone; None when they can't (and why_not carries
    the reason). The criteria mirror the oracles' own code: the marker oracle checks the probe's token
    absent from the control's response; read_back checks absent-before and present-after."""
    oracle = rec.get("oracle")
    if oracle not in STANDALONE:
        return None
    req = args.get("request") or {}
    if req.get("identity") or (args.get("check") or {}).get("identity") \
            or (args.get("control") or {}).get("identity"):
        return None                                   # the kit injects the identity's credential: never embed it
    if oracle == "response_diff" and not (args.get("control") or {}).get("url"):
        return None                                   # needs the caller's control pair; documented instead
    if oracle == "read_back" and not (args.get("check") or {}).get("url"):
        return None
    client = _meta(db.engagement_dir(eng)).get("client") or "the client"
    lines = [
        "#!/bin/sh",
        f"# Standalone proof for {f['id']}: {f['title']}",
        f"# Authorized target: {_origin(req)} - run this only against the target "
        f"{client} authorized for testing.",
        f"# Generated from the verification recorded {rec.get('at')} (oracle: {oracle}). Each run generates a",
        "# fresh token: PASS means the probe's token behaves as recorded, in a run the client controls.",
        "# Requirements: sh, curl. Every response is saved next to this script for inspection.",
        'cd "$(dirname "$0")" || exit 1',
        "TOKEN=\"rv$(dd if=/dev/urandom bs=12 count=1 2>/dev/null | od -An -tx1 | tr -d ' \\n')\"",
        "CONTROL=\"rvc$(dd if=/dev/urandom bs=12 count=1 2>/dev/null | od -An -tx1 | tr -d ' \\n')\"",
        'echo "probe token: $TOKEN  (control token: $CONTROL)"',
        "",
    ]
    want = _want(args)
    if oracle == "read_back":
        check = args.get("check")
        lines += ["# control: the check before the proof must not see the token (it is not there yet)",
                  _curl(check, "TOKEN", "control-check-before.txt"), "",
                  "# proof: the request that writes (or reads) the token",
                  _curl(req, "TOKEN", "probe.txt"), "",
                  "# the read-back the oracle judged",
                  _curl(check, "TOKEN", "check-after.txt"), "",
                  f'if grep -qF {want} check-after.txt && ! grep -qF {want} control-check-before.txt; then',
                  '  echo "PROOF: PASS - the token is found only after the proof ran"',
                  "  exit 0",
                  "else",
                  '  echo "PROOF: FAIL - the token was already there, or never appeared: inspect the saved responses"',
                  "  exit 1",
                  "fi"]
    else:
        control_req = args.get("control") or req       # the kit's own control: the same request, other token
        lines += ["# probe", _curl(req, "TOKEN", "probe.txt"), "",
                  "# control: the same class of request with the control token",
                  _curl(control_req, "CONTROL", "control.txt"), "",
                  f'if grep -qF {want} probe.txt && ! grep -qF {want} control.txt; then',
                  '  echo "PROOF: PASS - the probe\'s token came back; the control\'s response does not contain it"',
                  "  exit 0",
                  "else",
                  '  echo "PROOF: FAIL - the token did not come back, or the control saw it too: inspect the '
                  'saved responses"',
                  "  exit 1",
                  "fi"]
    return "\n".join(lines) + "\n"


def _meta(eng_dir):
    m = {}
    p = os.path.join(eng_dir, "report", "meta.txt")
    if os.path.isfile(p):
        for line in open(p):
            if ":" in line:
                k, v = line.split(":", 1)
                m[k.strip().lower()] = v.strip()
    return m


def _scope_lines(eng_dir):
    try:
        return [l.strip() for l in open(os.path.join(eng_dir, "SCOPE.md"))
                if l.strip() and not l.lstrip().startswith("#")]
    except OSError:
        return []


def export(eng, actor, finding_id):
    """Write proof/<F-id>/ for one oracle-verified finding. Returns the bundle summary. Raises ValueError
    with the honest reason when there is nothing replayable to export."""
    f = db.get(eng, finding_id)
    eng_dir = db.engagement_dir(eng)
    best = _record(eng, f)
    if best is None:
        raise ValueError(f"{finding_id} cites no passing verification record: there is no replayable proof to "
                         "export. Confirm it through the verify tool first (method=oracle)")
    at, rel, rec = best
    args = rec.get("args") if isinstance(rec.get("args"), dict) else None
    if not args or "request" not in args:
        raise ValueError(f"{finding_id}'s newest passing record ({rel}) predates replayable records - re-verify "
                         "with the verify tool first; the new record will export")
    oracle = rec.get("oracle")
    out_dir = os.path.join(eng_dir, "proof", f["id"])
    os.makedirs(out_dir, exist_ok=True)
    evidence = []
    for step in rec.get("steps") or []:
        p = step.get("evidence")
        if p:
            rel_p = str(p).replace(f"/work/{eng}/", "")
            evidence.append({"path": rel_p, "sha256": _sha(os.path.join(eng_dir, rel_p))})
    meta = _meta(eng_dir)
    proof = {
        "finding": {"id": f["id"], "title": f["title"], "severity": f["severity"], "asset": f.get("asset"),
                    "method": f.get("verified_method"), "reproduction": f.get("reproduction")},
        "oracle": oracle,
        "criterion": CRITERIA.get(oracle),
        "procedure": {k: args[k] for k in ("request", "marker", "expect", "identities", "check", "control",
                                           "samples", "min_delay", "timeout") if k in args},
        "control_criterion": "the control runs the same class of request without the defect: the probe's token "
                             "must not appear in it",
        "run": {"record": rel, "at": at, "result": rec.get("result"), "marker": rec.get("marker"),
                "evidence": evidence},
        "kit_rerun": f"./rvkit finding <engagement> {finding_id} verify   # fresh canary + control; a write "
                      "needs its own approval",
        "authorization": {"engagement": eng, "client": meta.get("client"),
                          "scope": _scope_lines(eng_dir), "generated": _now(), "generated_by": actor},
    }
    json.dump(proof, open(os.path.join(out_dir, "proof.json"), "w"), indent=1)
    script = _script(eng, f, rec, args)
    files = [f"proof/{f['id']}/proof.json"]
    if script:
        p = os.path.join(out_dir, "standalone.sh")
        open(p, "w").write(script)
        os.chmod(p, 0o755)
        files.append(f"proof/{f['id']}/standalone.sh")
    open(os.path.join(out_dir, "README.md"), "w").write(_readme(eng, f, rec, proof, script is not None))
    files.append(f"proof/{f['id']}/README.md")
    return {"id": f["id"], "oracle": oracle, "record": rel, "standalone": script is not None, "files": files,
            "why_no_script": None if script else (WHY_NOT_STANDALONE.get(oracle) or
                                                  "the request carries an identity: its credential is not the "
                                                  "kit's to embed")}


def _readme(eng, f, rec, proof, standalone):
    meta = _meta(db.engagement_dir(eng))
    ev = ", ".join(e["path"] for e in proof["run"]["evidence"][:4] if e.get("sha256")) or "see the record"
    rows = [f"# Proof bundle for {f['id']}: {f['title']}", "",
            f"Generated {proof['authorization']['generated']} from the verification recorded "
            f"{rec.get('at')} (oracle: {rec.get('oracle')}).",
            "",
            "## What this shows", "",
            f"{proof['criterion']}. A re-run must hold the same criterion with its own fresh token.", "",
            "## Authorization", "",
            f"This proof was recorded under the engagement '{eng}'"
            + (f" for {meta.get('client')}" if meta.get("client") else "") + ". Its authorized scope was:", ""]
    rows += [f"- {l}" for l in proof["authorization"]["scope"][:10]]
    rows += ["", "Run the procedure only against that scope.", "", "## Re-running the proof", ""]
    if standalone:
        rows += ["With nothing but sh and curl (a fresh token is generated each run):", "",
                 "    ./standalone.sh", "",
                 "PASS prints one line; every response is saved next to it for inspection.", ""]
    else:
        rows += ["No standalone script is generated for this proof: "
                 + (WHY_NOT_STANDALONE.get(rec.get("oracle"))
                    or "the request carries an identity, whose credential is not the kit's to embed") + ".", ""]
    rows += ["With the kit (a fresh canary, the negative control again, the same scope and approval checks - "
             "a write needs its own approval):", "",
             f"    ./rvkit finding <engagement> {f['id']} verify", "",
             "## Files", "",
             "- proof.json: the procedure (the exact requests, the token placeholder where one is generated), "
             "the criteria, the recorded run with its evidence files and hashes.",
             "- README.md: this file."]
    if standalone:
        rows += ["- standalone.sh: the re-run script."]
    rows += [f"- the recorded run's evidence: {ev}",
             "- the verification record itself: " + proof["run"]["record"]]
    return redact("\n".join(rows)) + "\n"
