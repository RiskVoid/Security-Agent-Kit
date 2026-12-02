"""Validated operations on an engagement's records, shared by the console, ./rvkit and the findings MCP server.

Each interface is an adapter over the same functions, so a finding, the report cover details or the executive
summary are checked the same way whoever changes them. Only the operations in OPS exist: callers name one and pass
JSON; nothing here runs code a caller supplies.

Every change names its actor (console:<user>, cli:<user>, agent:<name>) and can carry the revision the caller read
(expected_revision for a finding, expected_digest for a file). If the record changed since, the operation fails with
a conflict instead of overwriting the other change. A change returns an "event" (what changed, who, revisions
before and after): the console and ./rvkit record it in the engagement's audit log (rvctl record).

Command line (inside the findings-mcp container):
  python3 ops.py <operation>      request JSON on stdin: {"engagement": ..., "actor": ..., ...}
  prints {"result": ..., "event": {...} | null} or {"error": "...", "code": 400 | 404 | 409}; exit 0, 1 or 3
"""
import hashlib, json, os, sys

import findings_db as db
import workspace as ws

OPS = {}
META_KEYS = {"client": "Client", "prepared by": "Prepared by", "version": "Version", "classification": "Classification"}
FINDING_EDITABLE = tuple(f for f in db.FIELDS if f != "source")  # source records who created it
SUMMARY_MAX = 200_000


class OpError(ValueError):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


def op(name, mutates=True):
    def deco(fn):
        OPS[name] = (fn, mutates)
        return fn
    return deco


def digest(text):
    return hashlib.sha256((text or "").encode()).hexdigest()[:16]


def _path(eng, *parts):
    return os.path.join(db.engagement_dir(eng), *parts)


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _check_digest(current, expected, what):
    if expected is not None and expected != digest(current):
        raise OpError(f"{what}: changed by someone else since you loaded it. Reload and apply your change again", 409)


def _event(name, actor, target, before, after, **extra):
    return {"event": name, "actor": actor, "target": target, "before": before, "after": after, **extra}


# ---------------------------------------------------------------- findings
@op("finding.list", mutates=False)
def finding_list(engagement, actor=None, status=None, severity=None):
    import validator
    rows, last = db.list_(engagement, status, severity), validator.latest(engagement)
    for r in rows:
        if r["id"] in last:
            r["validation"] = last[r["id"]]
    return rows, None


@op("finding.record")
def finding_record(engagement, actor, fields, method=None):
    if not isinstance(fields, dict):
        raise OpError("fields must be an object")
    unknown = set(fields) - set(db.FIELDS)
    if unknown:
        raise OpError(f"unknown fields: {', '.join(sorted(unknown))}")
    try:
        row = db.record(engagement, actor=actor, method=method, **_limit(fields))
    except ValueError as e:
        raise OpError(str(e))
    derived = None
    if row.get("status") == "confirmed":   # #102: a verified finding leaves the method that proved it
        m = ws.method_from_finding(engagement, actor, row["id"])
        derived = (m or {}).get("id")
    return row, _event("finding-recorded", actor, row["id"], None, row["revision"],
                       **({"derived_method": derived} if derived else {}))


def _limit(fields):
    return {k: (v[:20_000] if isinstance(v, str) else v) for k, v in fields.items()}


@op("finding.update")
def finding_update(engagement, actor, id, fields, expected_revision=None, reason=None, method=None):
    if not isinstance(fields, dict):
        raise OpError("fields must be an object")
    unknown = set(fields) - set(FINDING_EDITABLE)
    if unknown:
        raise OpError(f"these fields can't be changed here: {', '.join(sorted(unknown))}")
    fields = _limit(fields)
    if fields.get("duplicate_of") == "":
        fields.pop("duplicate_of")
    if fields.get("title") is not None and not str(fields["title"]).strip():
        raise OpError("title can't be empty")
    if expected_revision is not None and not isinstance(expected_revision, int):
        raise OpError("expected_revision must be a number")
    if reason is not None and not isinstance(reason, str):
        raise OpError("reason must be text")
    was = None
    if fields.get("status") == "confirmed":      # #102: the method is derived when the status moves
        try:
            was = db.get(engagement, id).get("status")
        except ValueError:
            was = None
    try:
        row = db.update(engagement, id, expected_revision=expected_revision, actor=actor,
                        reason=(reason or "")[:2000] or None, method=method, **fields)
    except db.Conflict as e:
        raise OpError(str(e), 409)
    before = row.pop("previous_revision")
    derived = None
    if fields.get("status") == "confirmed" and was != "confirmed":
        m = ws.method_from_finding(engagement, actor, id)
        derived = (m or {}).get("id")
    return row, _event("finding-updated", actor, id, before, row["revision"], fields=sorted(fields),
                       **({"reason": reason[:300]} if reason else {}), **({"method": method} if method else {}),
                       **({"derived_method": derived} if derived else {}))


@op("finding.history", mutates=False)
def finding_history(engagement, actor=None, id=None):
    import validator
    return {**db.history(engagement, id or ""), "validations": validator.history(engagement, id or "")}, None


@op("finding.not_reproducible")
def finding_not_reproducible(engagement, actor, id, reason):
    row = db.mark_not_reproducible(engagement, id, actor, reason)
    return row, _event("finding-not-reproducible", actor, id, None, row["revision"], reason=reason[:300])


@op("proof.export")
def proof_export(engagement, actor, id):
    """The client-shareable proof bundle: the recorded procedure, its criteria and evidence, and - where the
    oracle allows it - a standalone sh+curl re-run script. proof/<F-id>/ in the engagement."""
    import proofs
    out = proofs.export(engagement, actor, id)
    row = db.get(engagement, id)
    return out, _event("proof-exported", actor, id, None, row["revision"], oracle=out["oracle"],
                      files=out["files"], standalone=out["standalone"])


# ---------------------------------------------------------------- observations (RW-016)
def _ids(ids):
    if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i.startswith("O-") for i in ids):
        raise OpError("ids: a list of observation ids (O-001...)")
    return ids[:500]


@op("observation.import")
def observation_import(engagement, actor, path, tool=None):
    r = ws.import_file(engagement, path, actor, tool or None)
    return r, _event("observations-imported", actor, r["file"], None, r["import"], parser=r["parser"],
                     observations=r["observations"], new=r["new"], errors=len(r["errors"]))


@op("observation.add")
def observation_add(engagement, actor, title, location, detail="", severity="info", evidence=None, tool="manual"):
    r = ws.add_manual(engagement, actor, title, location, detail, severity, evidence, tool)
    return r, _event("observation-added", actor, r["id"], None, None, tool=tool)


@op("observation.list", mutates=False)
def observation_list(engagement, actor=None, status=None, tool=None, group_key=None):
    return {"observations": ws.list_observations(engagement, status, tool, group_key),
            "imports": ws.imports(engagement), "groups": ws.suggest_groups(engagement)}, None


@op("observation.link")
def observation_link(engagement, actor, ids, finding_id):
    row = ws.link(engagement, actor, _ids(ids), finding_id)
    return row, _event("observations-linked", actor, finding_id, None, row["revision"], observations=ids)


@op("observation.dismiss")
def observation_dismiss(engagement, actor, ids, reason):
    return ws.dismiss(engagement, actor, _ids(ids), reason), _event("observations-dismissed", actor, ",".join(ids),
                                                                    None, None, reason=str(reason)[:300])


@op("observation.duplicate")
def observation_duplicate(engagement, actor, ids, of):
    return ws.duplicate(engagement, actor, _ids(ids), of), _event("observations-duplicate", actor, ",".join(ids),
                                                                  None, of)


@op("observation.reopen")
def observation_reopen(engagement, actor, ids):
    return ws.reopen(engagement, actor, _ids(ids)), _event("observations-reopened", actor, ",".join(ids), None, None)


# ---------------------------------------------------------------- coverage (RW-015)
@op("plan.add")
def plan_add(engagement, actor, items):
    ids = ws.plan_add(engagement, actor, items)
    return {"ids": ids}, _event("plan-items-added", actor, ",".join(ids[:20]), None, None, count=len(ids))


@op("plan.from_playbook")
def plan_from_playbook(engagement, actor, playbook):
    name = os.path.basename(str(playbook)).removesuffix(".md")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "playbooks", name + ".md")
    if not os.path.isfile(path):
        raise OpError(f"unknown playbook {name!r}")
    version, items = ws.playbook_items(_read(path), name)
    have = {(i["playbook"], i["title"]) for i in ws.plan_list(engagement)}
    items = [i for i in items if (i["playbook"], i["title"]) not in have]
    ids = ws.plan_add(engagement, actor, items) if items else []
    return ({"playbook": name, "version": version, "ids": ids, "already_planned": len(have)},
            _event("plan-items-added", actor, name, None, version, count=len(ids)))


@op("plan.update")
def plan_update(engagement, actor, id, fields, expected_revision=None):
    if not isinstance(fields, dict):
        raise OpError("fields must be an object")
    if str(fields.get("state") or "").lower() in ("not-applicable", "excluded"):
        problem = na_contradiction(engagement, id)
        if problem:
            raise OpError(problem)
    try:
        r = ws.plan_update(engagement, actor, id, expected_revision, **fields)
    except db.Conflict as e:
        raise OpError(str(e), 409)
    if fields.get("finding_id"):   # #102: the plan link names the position the method was proven on - the
        ws.method_from_finding(engagement, actor, fields["finding_id"])   # derivation completes with it
    return r, _event("coverage-updated", actor, id, None, r["revision"], state=r["state"])


def na_contradiction(engagement, item_id):
    """Why an item may not be marked not-applicable or excluded: a probe_map sweep already hit the same class on
    one of the entries the item covers. Rationalising recorded evidence away is how a run misses an issue it had
    already found (a benchmark run marked ReDoS items not-applicable with the sweep's timing hit untriaged).
    None when nothing contradicts, or when there is no map to check against."""
    import reconmap
    try:
        m = reconmap.matrix(engagement)
    except Exception:  # noqa: BLE001 - no map or a broken one: the guard is best effort
        return None
    hits = [{"class": c["class"], "method": c["method"], "path": c["path"], "evidence": c["swept"]}
            for c in (m or {}).get("cells") or []
            if item_id in (c.get("items") or []) and c.get("swept")]
    if not hits:
        return None
    h = hits[0]
    where = f"{h['method']} {h['path']}".strip()
    more = f" (and {len(hits) - 1} more cell(s))" if len(hits) > 1 else ""
    return (f"{item_id} can't be not-applicable or excluded: the probe_map sweep hit {h['class']} on {where}{more}, "
            f"in {', '.join(h['evidence'][:2])}. Triage what the sweep found (import_observations, then link it to "
            "a finding or dismiss it with the reason); only then can the item be not-applicable, with a rationale "
            "that says why the hit doesn't apply.")


@op("map.get", mutates=False)
def map_get(engagement, actor=None):
    import reconmap
    return reconmap.build(engagement), None


@op("coverage.matrix", mutates=False)
def coverage_matrix(engagement, actor=None):
    import reconmap
    return reconmap.matrix(engagement), None


@op("plan.list", mutates=False)
def plan_list(engagement, actor=None, state=None):
    return {"items": ws.plan_list(engagement, state), "coverage": ws.coverage(engagement)}, None


@op("packet.get", mutates=False)
def packet_get(engagement, actor=None, goal="", plan_item=None, chars=None):
    """#83: the packet a worker task with this goal and plan item would start from. The worker sends it
    automatically at dispatch (#84); this op is the console's way to see the same thing
    (findings-mcp: python3 ops.py packet.get, with engagement, goal and plan_item on stdin)."""
    try:
        return ws.packet(engagement, goal or "", plan_item or None, chars or None), None
    except ValueError as e:
        raise OpError(str(e))


@op("coverage.reassess")
def coverage_reassess(engagement, actor, build=None, policy_revision=None):
    r = ws.reassess(engagement, actor, build, policy_revision)
    return r, _event("coverage-reassessed", actor, "coverage", None, None, stale=r["stale"],
                     build=build, policy_revision=policy_revision)


# ---------------------------------------------------------------- objective and handover (RW-018)
@op("workspace.objective")
def workspace_objective(engagement, actor, text, expected_digest=None):
    if not isinstance(text, str) or len(text) > 4000:
        raise OpError("the objective is text, up to 4000 characters")
    try:
        r = ws.set_value(engagement, actor, "objective", text.strip(), expected_digest)
    except db.Conflict as e:
        raise OpError(str(e), 409)
    return r, _event("objective-set", actor, "objective", None, r["digest"])


@op("handover.get", mutates=False)
def handover_get(engagement, actor=None):
    h = ws.handover(engagement)
    return {**h, "markdown": ws.handover_markdown(engagement, h)}, None


@op("investigation.get", mutates=False)
def investigation_get(engagement, actor=None):
    """Everything the console's Investigation view shows, in one call."""
    h = ws.handover(engagement)
    return {"handover": {**h, "markdown": ws.handover_markdown(engagement, h)},
            "objective": h["objective"] or "", "objective_digest": digest(h["objective"] or ""),
            "plan": ws.plan_list(engagement), "coverage": ws.coverage(engagement),
            "queue": ws.queue(engagement, limit=50), "queue_log": ws.queue_log_rows(engagement)[-50:],
            "methods": ws.methods_of(engagement), "proposals": ws.method_proposals(engagement),
            "observations": ws.list_observations(engagement), "imports": ws.imports(engagement),
            "groups": ws.suggest_groups(engagement)}, None


@op("handover.save")
def handover_save(engagement, actor, text, expected_digest=None):
    if not isinstance(text, str) or len(text) > SUMMARY_MAX:
        raise OpError(f"the handover note is text, up to {SUMMARY_MAX} characters")
    try:
        r = ws.set_value(engagement, actor, "handover", text, expected_digest)
    except db.Conflict as e:
        raise OpError(str(e), 409)
    return r, _event("handover-saved", actor, "handover", None, r["digest"])


# ---------------------------------------------------------------- evidence preview (sanitized)
PREVIEW_MAX = 256 * 1024


@op("evidence.preview", mutates=False)
def evidence_preview(engagement, actor=None, path=""):
    """The start of an evidence file as text, with secrets redacted (the file itself is unchanged)."""
    from redact import redact
    base = db.engagement_dir(engagement)
    try:
        rel, _ = ws._rel(engagement, str(path).split(" ")[0])  # an evidence entry may carry a note after a space
    except ValueError as e:
        raise OpError(str(e), 404)
    raw = open(os.path.join(base, rel), "rb").read(PREVIEW_MAX + 1)
    binary = b"\0" in raw[:4096]
    text = "" if binary else redact(raw[:PREVIEW_MAX].decode("utf-8", "replace"))
    return {"path": rel, "binary": binary, "truncated": len(raw) > PREVIEW_MAX, "text": text,
            "size": os.path.getsize(os.path.join(base, rel)),
            "sha256": hashlib.sha256(open(os.path.join(base, rel), "rb").read()).hexdigest()}, None


# ---------------------------------------------------------------- report cover details and executive summary
def _meta(text):
    out = {}
    for line in text.splitlines():
        if ":" in line and not line.lstrip().startswith("#"):
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


@op("meta.get", mutates=False)
def meta_get(engagement, actor=None):
    text = _read(_path(engagement, "report", "meta.txt"))
    return {"meta": _meta(text), "digest": digest(text)}, None


@op("meta.set")
def meta_set(engagement, actor, fields, expected_digest=None):
    if not isinstance(fields, dict) or set(fields) - set(META_KEYS):
        raise OpError(f"cover details are: {', '.join(META_KEYS)}")
    p = _path(engagement, "report", "meta.txt")
    cur = _read(p)
    _check_digest(cur, expected_digest, "The cover details")
    vals = {k: str(v).replace("\r", " ").replace("\n", " ").strip()[:200] for k, v in fields.items()}
    out, seen = [], set()
    for line in cur.splitlines():
        k = line.split(":", 1)[0].strip().lower() if ":" in line and not line.lstrip().startswith("#") else None
        if k in vals:
            out.append(f"{META_KEYS[k]}: {vals[k]}"); seen.add(k)
        else:
            out.append(line)
    out += [f"{META_KEYS[k]}: {v}" for k, v in vals.items() if k not in seen]
    new = "\n".join(out) + "\n"
    _write(p, new)
    return ({"meta": _meta(new), "digest": digest(new)},
            _event("meta-updated", actor, "report/meta.txt", digest(cur), digest(new), fields=sorted(vals)))


@op("summary.get", mutates=False)
def summary_get(engagement, actor=None):
    text = _read(_path(engagement, "report", "executive-summary.md"))
    return {"text": text, "digest": digest(text)}, None


@op("summary.set")
def summary_set(engagement, actor, text, expected_digest=None):
    if not isinstance(text, str):
        raise OpError("text must be a string")
    if len(text) > SUMMARY_MAX:
        raise OpError(f"the executive summary is limited to {SUMMARY_MAX} characters")
    p = _path(engagement, "report", "executive-summary.md")
    cur = _read(p)
    _check_digest(cur, expected_digest, "The executive summary")
    _write(p, text)
    return ({"digest": digest(text)},
            _event("summary-updated", actor, "report/executive-summary.md", digest(cur), digest(text)))


# ---------------------------------------------------------------- report and evidence (report.py, this image only)
@op("report.build")
def report_build(engagement, actor):
    """A new report revision: built, its inputs frozen and its files hashed (delivery.py)."""
    import delivery
    r = delivery.generate(engagement, actor)
    return r, _event("report-generated", actor, r["id"], None, r["state"], files=sorted(r["artifacts"]),
                     findings=r["report"].get("findings"))


# ---------------------------------------------------------------- delivery (RW-019 to RW-021)
def _dl():
    import delivery
    return delivery


@op("report.revisions", mutates=False)
def report_revisions(engagement, actor=None):
    d = _dl()
    return {"revisions": d.revisions(engagement), "readiness": d.readiness(engagement),
            "exceptions": d.exceptions(engagement, active=False), "exceptable": list(d.EXCEPTABLE),
            "retests": d.retests(engagement), "obligations": d.obligations(engagement),
            "notices": d.notices(engagement)}, None


@op("report.exception")
def report_exception(engagement, actor, check=None, rationale=None, revoke=None):
    d = _dl()
    if revoke is not None:
        r = d.revoke_exception(engagement, actor, revoke)
        return r, _event("report-exception-revoked", actor, str(revoke), None, None)
    r = d.add_exception(engagement, actor, check, rationale)
    return r, _event("report-exception", actor, str(check), None, r["id"], reason=str(rationale)[:300])


@op("report.approve")
def report_approve(engagement, actor, revision, note=""):
    r = _dl().approve(engagement, actor, revision, note)
    return r, _event("report-approved", actor, revision, "ready", "approved", reason=str(note)[:300])


@op("report.verify", mutates=False)
def report_verify(engagement, actor=None, revision=None):
    return _dl().verify(engagement, revision), None


@op("report.rebuild")
def report_rebuild(engagement, actor, revision):
    r = _dl().rebuild(engagement, revision)
    return r, _event("report-rebuilt", actor, revision, None, r["html_identical"])


@op("report.transmitted")
def report_transmitted(engagement, actor, revision, to, channel, note=""):
    r = _dl().record_transmission(engagement, actor, revision, to, channel, note)
    return r, _event("report-transmitted", actor, revision, None, str(channel)[:100])


@op("retest.record")
def retest_record(engagement, actor, finding_id, retest_build, outcome, cases, reauthorization="", note=""):
    r = _dl().record_retest(engagement, actor, finding_id, retest_build, outcome, cases, reauthorization, note)
    return r, _event("retest-recorded", actor, finding_id, None, r["finding"]["revision"], state=outcome,
                     build=retest_build)


@op("cleanup.add")
def cleanup_add(engagement, actor, kind, what, due=None):
    r = _dl().add_obligation(engagement, actor, kind, what, due)
    return r, _event("cleanup-added", actor, r["id"], None, "open", tool=kind)


@op("cleanup.update")
def cleanup_update(engagement, actor, id, state, note=""):
    r = _dl().update_obligation(engagement, actor, id, state, note)
    return r, _event("cleanup-updated", actor, id, None, state, reason=str(note)[:300])


@op("notice.prepare")
def notice_prepare(engagement, actor, finding_id):
    r = _dl().prepare_notice(engagement, actor, finding_id)
    return r, _event("notice-prepared", actor, r["id"], None, finding_id)


@op("notice.review")
def notice_review(engagement, actor, id):
    r = _dl().review_notice(engagement, actor, id)
    return r, _event("notice-reviewed", actor, id, "draft", "reviewed")


@op("export.build")
def export_build(engagement, actor, revision=None, draft=False):
    r = _dl().export(engagement, actor, revision, bool(draft))
    return r, _event("findings-exported", actor, r["revision"], None, r["state"], files=sorted(r["files"]))


@op("evidence.index", mutates=False)
def evidence_index(engagement, actor=None):
    import report
    f = [x for x in db.list_(engagement) if x["status"] not in ("false-positive", "duplicate")]
    items, issues = report.evidence_index(engagement, f)
    return {"items": items, "issues": issues}, None


# ---------------------------------------------------------------- dispatch
def call(name, req):
    """Run one operation. req: {"engagement", "actor", ...operation arguments}. Returns (result, event)."""
    if name not in OPS:
        raise OpError(f"unknown operation {name!r}", 404)
    if not isinstance(req, dict):
        raise OpError("the request must be a JSON object")
    fn, mutates = OPS[name]
    req = dict(req)
    eng, actor = req.pop("engagement", None), req.pop("actor", None)
    if mutates and not (isinstance(actor, str) and db.ACTOR_RX.match(actor)):
        raise OpError("changes need an actor: <console|cli|agent>:<name>")
    db.engagement_dir(eng or "")  # validates the name and that it exists
    try:
        return fn(eng, actor, **req)
    except TypeError as e:  # missing or unexpected arguments
        raise OpError(f"{name}: {e}")


def main(argv):
    if len(argv) != 1:
        print(__doc__); return 1
    try:
        req = json.load(sys.stdin)
        result, event = call(argv[0], req)
        print(json.dumps({"result": result, "event": event}, default=str)); return 0
    except OpError as e:
        print(json.dumps({"error": str(e), "code": e.code})); return 3 if e.code == 409 else 1
    except ValueError as e:  # findings_db validation, unknown engagement, bad JSON
        print(json.dumps({"error": str(e), "code": 400})); return 1


@op("experiment.list", mutates=False)
def experiment_list(engagement, actor=None, plan_item=None):
    return {"experiments": ws.experiments_of(engagement, plan_item=plan_item)}, None


@op("conclusion.record")
def conclusion_record(engagement, actor, claim, state, conditions="", experiment=None, plan_item=None):
    return ws.conclusion_record(engagement, actor, claim, state, conditions or "", experiment or None,
                                plan_item or None, origin=actor), _event("conclusion-recorded", actor,
                                str(claim)[:40], None, state)


@op("conclusion.list", mutates=False)
def conclusion_list(engagement, actor=None, plan_item=None, experiment=None):
    return {"conclusions": ws.conclusions_of(engagement, plan_item=plan_item, experiment=experiment)}, None


@op("link.record")
def link_record(engagement, actor, src, dst, kind, note=None):
    r = ws.link_record(engagement, actor, src, dst, kind, note)
    return r, _event("link-recorded", actor, f"{src}->{dst}", None, kind)


# ---------------------------------------------------------------- the queue (#96)
@op("queue.get", mutates=False)
def queue_get(engagement, actor=None, limit=20):
    """The engagement's open work ranked with reasons, and the decisions taken on it so far."""
    limit = max(1, min(int(limit or 20), 200))
    return {"queue": ws.queue(engagement, limit=limit), "log": ws.queue_log_rows(engagement)[-50:]}, None


@op("queue.decide")
def queue_decide(engagement, actor, item, action, reason="", rank=None):
    """Record one decision on the queue: suggested, paused, escalated or reopened (dispatched is written by
    delegate_task itself, when a task actually starts). The log is what the queue proposed against what the
    planner did, so a pause or an escalation belongs in it as much as a dispatch."""
    if action == "dispatched":
        raise OpError("dispatched is written by delegate_task; record one of suggested, paused, "
                       "escalated, reopened")
    try:
        ws.queue_log(engagement, item, action, rank=rank, reason=reason, actor=actor)
    except ValueError as e:
        raise OpError(str(e))
    return {"item": item, "action": action}, _event(f"queue-{action}", actor, item, None, action,
                                                   reason=str(reason or "")[:200])

# ---------------------------------------------------------------- methods (#102, #104)
@op("method.list", mutates=False)
def method_list(engagement, actor=None, vclass=None, group=None):
    """The engagement's own methods and the related surfaces they haven't been proven on (#104's proposals)."""
    return {"methods": ws.methods_of(engagement, vclass, group),
            "proposals": ws.method_proposals(engagement)}, None


@op("method.record")
def method_record(engagement, actor, title, vclass, groups=None, code=None, assumes="", access="",
                  procedure="", expect="", control="", finding=None, experiment=None, origin=None):
    try:
        r = ws.method_record(engagement, actor, title, vclass, groups, code, assumes, access, procedure,
                             expect, control, finding, experiment, origin)
    except ValueError as e:
        raise OpError(str(e))
    return r, _event("method-recorded", actor, r["id"], None, r["revision"], vclass=vclass)


@op("method.update")
def method_update(engagement, actor, id, fields, expected_revision=None):
    """Correct a method the harness derived, or amend one you recorded: fields are title, vclass, groups,
    code, assumes, access, procedure, expect, control."""
    if not isinstance(fields, dict):
        raise OpError("fields must be an object")
    try:
        r = ws.method_update(engagement, actor, id, expected_revision, **fields)
    except db.Conflict as e:
        raise OpError(str(e), 409)
    except ValueError as e:
        raise OpError(str(e))
    return r, _event("method-updated", actor, id, None, r["revision"], fields=sorted(fields))


@op("finding.instance")
def finding_instance(engagement, actor, id, where, evidence=None, experiment=None, note=""):
    """#104: a confirmed result at a related surface becomes an instance of the finding that owns the root
    cause - the extent is recorded, the count isn't inflated."""
    try:
        row = ws.finding_add_instance(engagement, actor, id, where, evidence, experiment, note)
    except ValueError as e:
        raise OpError(str(e))
    return row, _event("finding-instance-added", actor, id, None, row["revision"], where=str(where)[:200])



if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
