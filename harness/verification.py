"""Verification records on the findings side (epic #52, issues #42 and #44).

kali-mcp's verify tool writes one record per oracle run under evidence/verify/. A finding confirmed with
method=oracle must cite a record whose oracle passed with a clean control; the report shows the oracle and the
control of each finding that has one.

The confirmation policy (phase 3 of the replayable proofs): which verification methods can carry a confirmed
finding of an oracle-covered class to delivery without a flag. A weaker method still delivers - the readiness
warning (and the confirmation reply) names the oracle that fits the class, so the finding can be re-verified
into a re-runnable proof instead of shipping on judgment.
"""
import json, os, re

import findings_db as db

# every oracle kali-mcp ships. The gate's criterion is a record that passed with a clean control, which all
# nine produce; the list here once stopped at the first three, so a finding citing a passing browser_xss,
# persistence, oob_callback, response_diff, timing or rate_limit record was refused at confirmation and the
# agent fell back to a weaker method in exactly the class that oracle covers.
ORACLES = ("marker", "identity_difference", "read_back", "browser_xss", "timing", "oob_callback",
           "response_diff", "persistence", "rate_limit")

# a recorded procedure the kit (re-)ran, negative control included: carries any class to delivery
DETERMINISTIC = ("oracle", "replay", "retest")

# class -> (the CWEs that name it, the oracle that fits it, the methods that carry it without a flag).
# Classed by CWE: a finding with no CWE, or one this table doesn't know, is never flagged - we can't
# classify it, so we don't guess.
CLASS_POLICY = {
    "xss": (("79",), "marker (reflection), browser_xss (execution), persistence (stored)", DETERMINISTIC),
    "injection": (("89", "78", "77", "917", "94", "564", "843"),
                  "marker, response_diff, read_back, oob_callback (blind)", DETERMINISTIC),
    "authz": (("639", "862", "863", "284", "668", "732"), "identity_difference",
              DETERMINISTIC + ("authorization-matrix",)),   # the matrix is kit-run with valid-session controls
    "ssrf": (("918",), "oob_callback", DETERMINISTIC),
    "rate-limit": (("307", "770", "799"), "rate_limit", DETERMINISTIC),
    "race": (("362", "367"), "read_back or response_diff after race_request", DETERMINISTIC),
}


def _cwe_digits(cwe):
    m = re.search(r"\d+", str(cwe or ""))
    return (m.group(0).lstrip("0") or None) if m else None


def weak_method(cwe, method):
    """{"class", "oracle", "method"} when a finding of this class rides a verification weaker than the
    deterministic oracle its class has - the advisory to show at delivery (and in the confirmation reply).
    None when the class has no oracle to name, or the method carries it."""
    d = _cwe_digits(cwe)
    if not d:
        return None
    for name, (cwes, oracle, carries) in CLASS_POLICY.items():
        if d in cwes:
            return None if (method or "") in carries else \
                {"class": name, "oracle": oracle, "method": method or "not stated"}
    return None


def method_advisory(cwe, method):
    """One line for a reply, or None: this class has a deterministic oracle, a weaker method is flagged at
    delivery readiness, and confirming with the oracle makes the proof re-runnable."""
    w = weak_method(cwe, method)
    if not w:
        return None
    return (f"this class ({w['class']}) has a deterministic oracle - {w['oracle']}. Confirm with method=oracle "
            "citing its passing record and the proof becomes re-runnable; a weaker method is flagged at "
            "delivery readiness")


def _path(engagement, e):
    p = re.split(r"\s", str(e or "").strip(), maxsplit=1)[0] if str(e or "").strip() else ""
    if "evidence/verify/" not in p or not p.endswith(".json"):
        return None
    base = os.path.realpath(os.path.join(db.WORK, engagement))
    if p.startswith("/work/"):
        p = os.path.join(db.WORK, p[len("/work/"):])
    full = os.path.realpath(p if os.path.isabs(p) else os.path.join(base, p))
    return full if full.startswith(base + os.sep) and os.path.isfile(full) else None


def records(engagement, evidence):
    """[(evidence path as cited, record)] for the verification records a finding cites."""
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except ValueError:
            evidence = [evidence]
    out = []
    for e in evidence or []:
        full = _path(engagement, e)
        if not full:
            continue
        try:
            rec = json.load(open(full))
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("oracle") in ORACLES:
            out.append((str(e).split()[0], rec))
    return out


def problem(engagement, evidence):
    """Why a finding may not be confirmed by method=oracle with this evidence (None: it may)."""
    recs = records(engagement, evidence)
    if not recs:
        return ("a finding confirmed by oracle needs the verification record of a passing oracle: the "
                "/work/<engagement>/evidence/verify/... file the kali verify tool printed")
    if not any(r.get("result") == "pass" and r.get("control_clean") for _, r in recs):
        got = "; ".join(f"{r.get('oracle')} {r.get('result')}: {r.get('reason')}" for _, r in recs)[:400]
        return f"no cited verification passed with a clean control ({got}). Record it as a candidate"
    return None


def summary(engagement, evidence):
    """What the report shows for a finding: each cited oracle, its result and its control."""
    out = []
    for path, r in records(engagement, evidence):
        ctl = [s for s in r.get("steps") or [] if "control" in str(s.get("role"))]
        out.append({"oracle": r.get("oracle"), "result": r.get("result"), "reason": r.get("reason"), "record": path,
                    "controls": [{"role": s.get("role"), "status": s.get("status"), "evidence": s.get("evidence")}
                                 for s in ctl], "at": r.get("at")})
    return out
