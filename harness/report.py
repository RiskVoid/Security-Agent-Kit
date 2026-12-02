"""Branded assessment report from an engagement's findings database (RiskVoid design by default).

  python3 report.py <engagement>      (on the host: ./rvkit report <engagement>)

Writes /work/<eng>/report/<eng>-report-<date>.html (self-contained, the report as a web page), .docx, a PDF copy
and a findings register (.xlsx).
Inputs, all optional, written by the planner or the consultant:
  /work/<eng>/report/meta.txt               "Client: ...", "Prepared by: ...", "Version: ..." (template created on
                                            the first run)
  /work/<eng>/report/executive-summary.md   executive summary (required for a final report)
  /work/<eng>/report/methodology.md         extra methodology text (the tool/tier summary is automatic)
  /work/<eng>/report/conclusion.md          closing remarks
Branding (name, logo, colours, fonts) comes from REPORT_BRAND / ORG_NAME / REPORT_BRAND_DIR: see branding.py.
Only confirmed, fixed and accepted-risk findings are reported. Evidence is checked against the kali audit log
(evidence_provenance): every file gets its SHA-256 and the command that produced it. The report is marked DRAFT
while anything blocks delivery (missing summary, open candidates, missing/modified evidence).
"""
import asyncio, datetime, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "brand"))
import rv_brand as rvb  # noqa: E402
from rv_brand import run_props, el, P  # noqa: E402
import branding  # noqa: E402
from docx.shared import Pt, Twips  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamablehttp_client  # noqa: E402
import findings_db as db  # noqa: E402
import report_html  # noqa: E402
import workspace  # noqa: E402
import validator  # noqa: E402
import verification  # noqa: E402
from redact import redact  # noqa: E402

KALI_MCP = os.environ.get("KALI_MCP_URL", "http://kali-mcp:8090/mcp")
SEV_ORDER = {s: i for i, s in enumerate(db.SEVERITIES)}
REPORTED = ("confirmed", "fixed", "accepted-risk")
STATUS_LABEL = {"confirmed": "Open", "fixed": "Resolved", "accepted-risk": "Accepted risk"}
META_TEMPLATE = """Client:
Prepared by: {prepared_by}
Version: 1.0
Classification: Confidential
"""


# ---------------------------------------------------------------- inputs
def kali(tool, args):
    async def go():
        async with streamablehttp_client(KALI_MCP, timeout=30, sse_read_timeout=600) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize()
                res = await s.call_tool(tool, args)
                return "\n".join(c.text for c in res.content if getattr(c, "text", None))
    out = asyncio.run(go())
    try:
        return json.loads(out)
    except ValueError:
        raise ValueError(f"kali-mcp {tool}: {out[:300]}") from None


def read_opt(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


def meta(eng, prepared_by):
    p = Path(db.WORK, eng, "report", "meta.txt")
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(META_TEMPLATE.format(prepared_by=prepared_by))
    out = {}
    for line in p.read_text().splitlines():
        if ":" in line and not line.lstrip().startswith("#"):
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


def norm_path(eng, item):
    """Evidence item -> (path, note). Workspace paths (/projects/engagements/<eng>/...) map to /work/<eng>/..."""
    s = str(item).strip()
    path, _, note = s.partition(" ")
    path = re.sub(r"^/projects/engagements/", "/work/", path)
    return path, note.strip().strip("()")


def evidence_index(eng, findings):
    """Per finding: [{path, note, sha256, status, produced_by, at}], plus readiness issues."""
    items, files = {}, []
    for f in findings:
        items[f["id"]] = [dict(zip(("path", "note"), norm_path(eng, e))) for e in (f.get("evidence") or [])]
        files += [i["path"] for i in items[f["id"]] if not i["path"].startswith("/src/")]
    prov = {p["given"]: p for p in kali("evidence_provenance", {"engagement": eng, "paths": sorted(set(files))})} \
        if files else {}
    issues = []
    for fid, lst in items.items():
        if not lst:
            issues.append(f"{fid} has no evidence")
        for i in lst:
            if i["path"].startswith("/src/"):
                i["status"] = "code reference"
                continue
            p = prov.get(i["path"], {})
            i.update(sha256=p.get("sha256"), status=p.get("status", "missing"), produced_by=p.get("produced_by"),
                     at=p.get("at"))
            if i["status"] == "missing" or i["status"].startswith("MODIFIED") or i["status"].startswith("not an"):
                issues.append(f"{fid}: evidence {i['path']} is {i['status']}")
    return items, issues


# ---------------------------------------------------------------- docx helpers
def integrity_label(status):
    if status == "verified":
        return "Pass"
    if status == "code reference":
        return "Code ref"
    if status.startswith("not produced"):
        return "Not audited"
    return "Fail"


def code_block(d, text):
    for line in text.rstrip("\n").split("\n"):
        p = d._p()
        r = p.add_run(line or " ")
        run_props(r, rvb.FONT_M, 8, P["INK0"])
        pf = p.paragraph_format
        pf.space_after = Pt(0)
        pf.space_before = Pt(0)
        p._p.get_or_add_pPr().append(el("w:shd", val="clear", color="auto", fill=P["PAPER1"]))


INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`)")


def rich(p, text):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            p.add_run(part[2:-2]).bold = True
        elif part.startswith("`") and part.endswith("`"):
            run_props(p.add_run(part[1:-1]), rvb.FONT_M, 9, P["INK0"])
        else:
            p.add_run(part)


def md(d, text):
    """Small markdown subset: paragraphs, - / * / 1. lists, ``` code, ## / ### headings, **bold**, `code`."""
    text = redact(text or "")
    lines, i, para = text.split("\n"), 0, []

    def flush():
        if para:
            rich(d._p(), " ".join(para))
            para.clear()
    while i < len(lines):
        ln = lines[i]
        if ln.strip().startswith("```"):
            flush()
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith("```"):
                j += 1
            code_block(d, "\n".join(lines[i + 1:j]))
            d._p().paragraph_format.space_after = Pt(2)
            i = j + 1
            continue
        m = re.match(r"\s*(?:[-*]|\d+[.)])\s+(.*)", ln)
        if m:
            flush()
            p = d.doc.add_paragraph(style="List Bullet")
            p.paragraph_format.left_indent = Twips(960 + 720)
            p.paragraph_format.right_indent = Twips(960)
            rich(p, m.group(1))
        elif ln.startswith("#"):
            flush()
            (d.h3 if ln.startswith("###") else d.h2)(ln.lstrip("#").strip())
        elif not ln.strip():
            flush()
        else:
            para.append(ln.strip())
        i += 1
    flush()


def cover(d, title, description, pairs):
    d.cover(title, description=description, meta=[k for k, _ in pairs])
    t = d.doc.tables[-1]
    for n, (_, v) in enumerate(pairs):
        cell = t.rows[n // 2].cells[n % 2]
        cell.paragraphs[1].runs[0].text = v or " "


def fmt_ts(ts):
    return (ts or "")[:16].replace("T", " ") + (" UTC" if ts else "")


# ---------------------------------------------------------------- build
def collect(eng):
    """Everything a report is built from, as plain data: frozen with a report revision so the same report can be
    rebuilt from it later (delivery.py)."""
    brand = branding.load()  # fails before anything is written if the brand is misconfigured
    db.engagement_dir(eng)
    info = kali("engagement_info", {"engagement": eng})
    act = kali("engagement_activity", {"engagement": eng})
    # program names only: the audit's first word can be a fragment of an inline script (print(json.loads(...)
    act["tools"] = {k: v for k, v in act["tools"].items() if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", k)
                    and not re.fullmatch(r"[\d.]+", k)}
    rdir = Path(db.WORK, eng, "report")
    allf = db.list_(eng)
    reported = [redact(f) for f in allf if f["status"] in REPORTED]
    ev, issues = evidence_index(eng, reported)
    # the test plan, so the report can say what was not tested and why (and a rebuild says the same)
    keep = ("id", "title", "area", "refs", "state", "stale", "stale_reason", "rationale", "finding_id")
    plan = [redact({k: i.get(k) for k in keep}) for i in workspace.plan_list(eng)]
    return {"engagement": eng, "date": datetime.date.today().isoformat(), "info": info, "activity": act,
            "coverage": {"items": plan},
            "meta": meta(eng, brand.prepared_by),
            "texts": {n: read_opt(rdir / n) for n in ("executive-summary.md", "methodology.md", "conclusion.md")},
            "findings": allf, "evidence": ev, "evidence_issues": issues, "readiness_issues": [],
            # the oracle runs each reported finding cites, with their controls (#44)
            "verification": {f["id"]: verification.summary(eng, f.get("evidence")) for f in reported},
            # the disprove-only validator's latest verdict on each reported finding (#45)
            "validation": {k: redact({x: v.get(x) for x in ("verdict", "reason", "evidence_ref", "model", "revision", "at")})
                           for k, v in validator.latest(eng).items() if k in {f["id"] for f in reported}}}


def print_pdf(html_path, pdf_path):
    """The PDF is the HTML report printed page by page (its print styles: cover, then sections), so both look the same.
    Headless Chromium with name resolution blocked: the page is self-contained (fonts and logo are inlined), has no
    script of its own and every piece of agent-written text in it is escaped. Scripts can't be switched off: headless
    printing needs them and writes no file without. --no-sandbox because the container runs it as root; the container
    is the boundary. Returns "" when the PDF was written, else why not."""
    exe = shutil.which("chromium") or shutil.which("chromium-browser")
    if not exe:
        return "no chromium in this image"
    pdf_path = Path(pdf_path)
    pdf_path.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as profile:
        try:
            r = subprocess.run([exe, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                                f"--user-data-dir={profile}", "--host-resolver-rules=MAP * ~NOTFOUND",
                                "--no-pdf-header-footer",
                                f"--print-to-pdf={pdf_path}", Path(html_path).resolve().as_uri()],
                               capture_output=True, text=True, timeout=180, env={**os.environ, "HOME": profile})
        except (OSError, subprocess.TimeoutExpired) as e:
            return f"chromium: {e}"
    return "" if pdf_path.exists() and pdf_path.stat().st_size else f"chromium: {r.stderr[-300:]}"


def build(eng, inp=None, out_dir=None):
    """Render the report from collected inputs (collect() now, or a revision's frozen inputs) into out_dir
    (report/ by default)."""
    brand = branding.load()
    inp = inp or collect(eng)
    info, act, m = inp["info"], inp["activity"], inp["meta"]
    rdir = Path(out_dir) if out_dir else Path(db.WORK, eng, "report")
    rdir.mkdir(parents=True, exist_ok=True)
    exec_md, meth_md, concl_md = (inp["texts"].get(n, "") for n in ("executive-summary.md", "methodology.md",
                                                                     "conclusion.md"))
    allf = inp["findings"]
    findings = sorted([f for f in allf if f["status"] in REPORTED],
                      key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["id"]))
    findings = [redact(f) for f in findings]
    ev, issues = inp["evidence"], list(inp["evidence_issues"])
    verif = inp.get("verification") or {}   # reports frozen before #44 have none
    valid = inp.get("validation") or {}     # and before #45
    cands = [f for f in allf if f["status"] == "candidate"]
    fps = [f for f in allf if f["status"] == "false-positive"]
    dups = [f for f in allf if f["status"] == "duplicate"]
    if not exec_md:
        issues.insert(0, "no executive summary (report/executive-summary.md)")
    if cands:
        issues.append(f"{len(cands)} candidate finding(s) not yet triaged: " + ", ".join(f["id"] for f in cands))
    if not m.get("client"):
        issues.append("client name not set (report/meta.txt)")
    issues += [i for i in inp.get("readiness_issues", []) if i not in issues]
    draft = bool(issues)
    today = inp["date"]
    period = f"{fmt_ts(act['first'])[:10]} to {fmt_ts(act['last'])[:10]}" if act["first"] else "n/a"
    sc = info["scope"]
    scope_short = ", ".join(sc["domains"] + sc["nets"] + [os.path.basename(p) for p in sc["paths"]])[:120]

    d = brand.doc(header_tag="SECURITY ASSESSMENT")
    # rv_brand bug workaround: the default template's theme-font attributes (asciiTheme etc.) override the named
    # brand fonts in Word and LibreOffice, so headings render in the theme font. Strip them from every style.
    for rf in d.doc.styles.element.iter(qn("w:rFonts")):
        for att in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            rf.attrib.pop(qn(att), None)
    description = (f"Results of the security assessment of {scope_short or 'the agreed scope'}: findings ranked by "
                   "severity, with evidence and remediation guidance.")
    cover_pairs = [("Client", m.get("client")), ("Engagement", eng), ("Testing period", period),
                   ("Report date", today), ("Prepared by", m.get("prepared by", brand.prepared_by)),
                   ("Version / status", f"{m.get('version', '1.0')} · {'DRAFT' if draft else 'Final'}"),
                   ("Classification", m.get("classification") or "Confidential")]
    cover(d, "Security Assessment Report", description, cover_pairs)

    if draft:
        d.guidance("DRAFT, not for client delivery. Resolve before sending: " + "; ".join(issues) + ".")

    # 1. executive summary
    d.h1("Executive summary")
    if exec_md:
        md(d, exec_md)
    else:
        d.guidance("Write 3–5 paragraphs in report/executive-summary.md: what was assessed and why, overall risk "
                   "posture, the most important findings in business terms, and the top remediation priorities.")
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in db.SEVERITIES}
    d.h2("Findings at a glance")
    d.table(["Severity", "Findings", "Open"], rows=[[s.capitalize(), str(counts[s]),
                                                     str(sum(1 for f in findings if f["severity"] == s
                                                             and f["status"] == "confirmed"))]
                                                    for s in db.SEVERITIES], col_weights=[1.4, 1, 1])
    if findings:
        d.body("")
        d.table(["ID", "Severity", "Finding", "Asset", "Status"],
                rows=[[f["id"], f["severity"].capitalize(), f["title"], f.get("asset") or "",
                       STATUS_LABEL[f["status"]]] for f in findings], col_weights=[0.9, 1.1, 4, 2, 1.2])
    else:
        d.body("No vulnerabilities were confirmed within the assessed scope.")

    # 2. scope and rules
    d.h1("Scope and rules of engagement")
    d.body("Testing was limited to the targets below. The limits were enforced technically: every command ran in "
           "a per-engagement sandbox whose network access was restricted to these targets, at or below the agreed "
           "intensity, and every command was recorded in an audit log.")
    rows = [list(x) for x in report_html.scope_rows(info)]
    d.table(["Type", "Target"], rows=rows or [["n/a", "no targets"]], col_weights=[1.4, 4])
    r = info["rules"]
    d.body("")
    d.table(["Rule", "Value"], rows=[
        ["Allowed testing tiers", ", ".join(r["tiers"])],
        ["Maximum request rate", f"{r['max_rate']} per second"],
        ["Network access", r["network"]],
        ["Testing window", report_html.time_rule(r)],
        ["Testing period", period]], col_weights=[1.4, 4])

    # 3. methodology
    d.h1("Methodology")
    if meth_md:
        md(d, meth_md)
    d.body("Each activity is classified by tier: passive (code and configuration analysis, research), active "
           "(scanning, crawling, fingerprinting) and intrusive (exploitation, brute force). Intrusive commands "
           "require explicit, single-use approval. Automated tool output was triaged by a consultant: only "
           "findings confirmed against the evidence are reported.")
    d.body(report_html.commands_line(act))
    extra = report_html.activity_line(act)
    if extra:
        d.body(extra)
    rows = report_html.tool_rows(act)
    if rows:
        d.table(["Tool", "Used for", "Runs"], rows=[[k, why or "—", str(v)] for k, why, v in rows],
                col_weights=[2, 4, 1])
    d.h2("Severity rating")
    d.body("Severity reflects the impact and likelihood of exploitation in this environment. For known "
           "vulnerabilities in third-party components, the CVSS base score is adjusted using CISA's Known "
           "Exploited Vulnerabilities catalogue (exploitation observed in the wild) and the FIRST EPSS "
           "probability of exploitation.")

    # coverage and limitations (left out for inputs frozen before the plan was part of them)
    cv = report_html.coverage_view(inp.get("coverage"))
    if cv:
        d.h1("Coverage and limitations")
        d.body(cv["summary"])
        if cv["areas"]:
            d.table(report_html.COVERAGE_AREAS_HEAD, rows=[[str(x) for x in r] for r in cv["areas"]],
                    col_weights=[3, 1, 1, 1.2, 1, 1, 1])
        if cv["gaps"]:
            d.h2("Not tested, and why")
            d.body(report_html.COVERAGE_GAPS_INTRO)
            d.table(report_html.COVERAGE_GAPS_HEAD, rows=[list(r) for r in cv["gaps"]], col_weights=[1.2, 3, 1.3, 3])
            if cv["more"]:
                d.body(f"And {cv['more']} more, listed in the engagement's test plan.")

    # 4. findings
    d.h1("Findings")
    if not findings:
        d.body("No findings.")
    for f in findings:
        d.h2(f"{f['id']}  {f['title']}")
        cvss = f"{f['cvss_score']:.1f}" if f.get("cvss_score") is not None else "n/a"
        d.table(["Severity", "CVSS", "CWE", "Status"],
                rows=[[f["severity"].capitalize(), cvss, f.get("cwe") or "n/a", STATUS_LABEL[f["status"]]]],
                col_weights=[1.2, 0.8, 1.6, 1.2])
        if f.get("asset"):
            d.body("")
            p = d._p()
            p.add_run("Affected asset: ").bold = True
            p.add_run(f["asset"])
        if f.get("cvss_vector"):
            p = d._p()
            p.add_run("CVSS vector: ").bold = True
            run_props(p.add_run(f["cvss_vector"]), rvb.FONT_M, 8.5, P["INK1"])
        for label, key in (("Description", "description"), ("Impact", "impact"),
                           ("Steps to reproduce", "reproduction"), ("Remediation", "remediation")):
            if f.get(key):
                d.h3(label)
                md(d, f[key])
        inst = []
        if isinstance(f.get("instances"), str):
            try:
                inst = json.loads(f.get("instances") or "[]")
            except ValueError:
                inst = []
        if inst:   # #104: the same root cause proven at related surfaces - instances, not more findings
            d.h3("Also affected (instances of the same root cause)")
            d.table(["Operation", "Evidence", "Seen at"],
                    rows=[[str(i.get("location") or i) + (f" — {i['observation']}" if i.get("observation") else ""),
                           ", ".join(i.get("evidence") or []) or "not recorded", fmt_ts(i.get("at"))]
                          for i in inst], col_weights=[3, 2.4, 1])
        d.h3("Evidence")
        lst = ev.get(f["id"], [])
        if lst:
            d.table(["Evidence", "SHA-256", "Integrity"],
                    rows=[[i["path"] + (f"  ({i['note']})" if i["note"] else ""),
                           (i.get("sha256") or "")[:16] + ("…" if i.get("sha256") else "n/a"),
                           integrity_label(i["status"])] for i in lst], col_weights=[4, 1.6, 1])
        else:
            d.body("No evidence recorded.")
        checks = verif.get(f["id"]) or []
        if checks:
            d.h3("Verification")
            d.table(["Oracle", "Result", "Negative control"],
                    rows=[[c["oracle"].replace("_", " "), f"{c['result']}: {c.get('reason') or ''}",
                           "; ".join(f"{x['role']}: status {x.get('status')}" for x in c["controls"]) or "none"]
                          for c in checks], col_weights=[1.2, 3, 2.4])
        if (f.get("verified_method") or "") == "oracle":
            d.h3("Proof (re-runnable)")
            d.body("This proof can be re-run on demand: a fresh canary, the negative control again, against "
                   f"the current build, with one approval for a write - ./rvkit finding <engagement> {f['id']} "
                   "verify.")
            if os.path.isdir(os.path.join(db.WORK, eng, "proof", f["id"])):
                d.body(f"A client-shareable bundle is attached at proof/{f['id']}/: the recorded procedure "
                       "and criteria, the evidence files with their hashes, and - where the oracle needs "
                       "nothing of the kit - a standalone re-run script.")
        v = valid.get(f["id"])
        if v:
            d.h3("Independent review")
            d.body(f"{report_html.VERDICT_LABEL.get(v['verdict'], v['verdict'])}: {v.get('reason') or ''}"
                   + (f" ({v['evidence_ref']})" if v.get("evidence_ref") else ""))

    if concl_md:
        d.h1("Conclusion")
        md(d, concl_md)

    # appendices
    d.h1("Appendix A: Evidence integrity")
    d.body("SHA-256 of each evidence file at report time, and the audited command that produced exactly that "
           "content. Pass: the file is unchanged since the sandbox produced it. Not audited: the file exists and "
           "is hashed, but was written outside the audited sandbox (for example a worker transcript). Code ref: a "
           "location in the client's source code.")
    rows = []
    for f in findings:
        for i in ev.get(f["id"], []):
            rows.append([f["id"], i["path"], i.get("sha256") or "n/a",
                         ((lambda c: c if len(c) <= 90 else c[:89] + "…")(i.get("produced_by") or ""))
                         + (f"  [{fmt_ts(i['at'])}]" if i.get("at") else ""),
                         integrity_label(i["status"])])
    d.table(["Finding", "File", "SHA-256", "Produced by", "Integrity"], rows=rows or [["", "none", "", "", ""]],
            col_weights=[0.8, 2, 2.5, 2.5, 1.2])

    d.h1("Appendix B: Activity summary")
    d.table(["Measure", "Value"], rows=[
        ["First / last activity", f"{fmt_ts(act['first'])} / {fmt_ts(act['last'])}"],
        ["Commands run", str(act["commands_run"])],
        ["Commands refused by policy", str(act["commands_refused"])],
        ["Evidence files recorded", str(act["evidence_files"])],
        ["Approvals requested / approved / denied",
         f"{act['approvals']['requested']} / {act['approvals']['approved']} / {act['approvals']['denied']}"],
        ["Emergency halts", str(act["halts"])],
        ["Scope changes", str(act["scope_changes"])],
        ["Results triaged as false positives", str(len(fps))],
        ["Results merged as duplicates", str(len(dups))]], col_weights=[2.5, 3])

    # output
    rdir.mkdir(parents=True, exist_ok=True)
    stem = f"{eng}-report-{today}" + ("-DRAFT" if draft else "")
    for old in rdir.glob(f"{eng}-report-{today}*"):
        old.unlink()
    docx = rdir / f"{stem}.docx"
    d.save(str(docx))
    html = report_html.write(rdir / f"{stem}.html", {
        "brand": brand, "engagement": eng, "client": m.get("client") or "", "date": today, "draft": draft,
        "issues": issues, "classification": m.get("classification") or "Confidential",
        "version": m.get("version", "1.0"), "description": description, "cover": cover_pairs[:6],
        "exec_md": redact(exec_md), "meth_md": redact(meth_md), "concl_md": redact(concl_md),
        "findings": findings, "evidence": ev, "activity": act, "info": info, "period": period,
        "coverage": inp.get("coverage"), "verification": verif, "validation": valid,
        "status_label": STATUS_LABEL, "fmt_ts": fmt_ts, "n_fp": len(fps), "n_dup": len(dups),
        "proofs": {f["id"]: os.path.isdir(os.path.join(db.WORK, eng, "proof", f["id"]))
                   for f in findings if (f.get("verified_method") or "") == "oracle"}})

    cols = [("ID", 9), ("Severity", 12), ("Finding", 46), ("Asset", 28), ("CWE", 14), ("CVSS", 8),
            ("Status", 14), ("Remediation", 60)]
    wb = brand.workbook("Findings Register", meta=["Client", "Engagement", "Report date"], columns=cols,
                     n_rows=max(len(findings), 1))
    ws = wb.active
    hdr = next(r for r in range(1, 30) if ws.cell(row=r, column=1).value == "ID")
    for n, v in enumerate((m.get("client") or "", eng, today)):
        ws.cell(row=3 + n, column=2).value = v
    for k, f in enumerate(findings):
        vals = [f["id"], f["severity"].capitalize(), f["title"], f.get("asset") or "", f.get("cwe") or "",
                f.get("cvss_score"), STATUS_LABEL[f["status"]], (f.get("remediation") or "")[:1000]]
        for j, v in enumerate(vals, start=1):
            ws.cell(row=hdr + 1 + k, column=j).value = v
    xlsx = rdir / f"{eng}-findings-{today}.xlsx"
    wb.save(str(xlsx))

    pdf = rdir / f"{stem}.pdf"
    err = print_pdf(html, pdf)
    if err:  # no browser in this image, or it failed: fall back to converting the Word file
        r = subprocess.run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", str(rdir), str(docx)],
                           capture_output=True, text=True, timeout=300,
                           env={**os.environ, "HOME": "/tmp"})
        err = "" if pdf.exists() else f"{err}; {r.stderr[-300:]}"
    return {"html": html, "docx": str(docx), "pdf": str(pdf) if pdf.exists() else f"PDF conversion failed: {err}",
            "xlsx": str(xlsx), "status": "DRAFT" if draft else "final", "issues": issues,
            "findings": len(findings), "excluded": {"candidate": len(cands), "false-positive": len(fps), "duplicate": len(dups)}}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    try:
        r = build(sys.argv[1])
    except ValueError as e:
        print("error:", e, file=sys.stderr)
        sys.exit(1)
    print(json.dumps(r, indent=1))
