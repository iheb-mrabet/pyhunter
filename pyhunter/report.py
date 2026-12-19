"""Produce evidence-rich JSON and escaped, standalone HTML reports."""
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path


def digest(path):
    p = Path(path)
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return {"file": p.name, "sha256": h.hexdigest(), "bytes": p.stat().st_size}


def build_report(events, alerts, inputs, rules_path, online=False):
    return {
        "project": "PyHunter — CyberOps", "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Offline file analysis; alerts are detection hypotheses, not confirmed incidents.",
        "enrichment_mode": "online_allowlist" if online else "offline",
        "inputs": [digest(p) for p in inputs], "rules": digest(rules_path),
        "summary": {"normalized_events": len(events), "alerts": len(alerts), "severity": dict(Counter(a["severity"] for a in alerts))},
        "timeline": [{"alert_id": a["alert_id"], "first_seen": a["first_seen"], "last_seen": a["last_seen"], "rule_id": a["rule_id"], "title": a["title"], "source": a["source"]} for a in alerts],
        "alerts": alerts,
        "limitations": ["SYN-based scan heuristic can identify legitimate scanners; repeated failures can be typing mistakes.", "High DNS-label entropy is not proof of C2; review query context before deciding.", "Offline cache fixtures are synthetic, not a live reputation verdict.", "Response actions are recommendations only; PyHunter does not modify systems."],
    }


def safe(value):
    return escape(str(value), quote=True)


def html_report(report):
    """Render the same investigation evidence as a readable, offline case file."""
    def table(headers, rows, css=""):
        head = "".join(f"<th scope='col'>{safe(v)}</th>" for v in headers)
        body = "".join("<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in rows)
        return f"<div class='table-wrap'><table class='{css}'><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"

    def label(value):
        return safe(str(value).replace("_", " ").capitalize())

    def severity(value):
        name = str(value).lower()
        cls = name if name in {"high", "medium", "low"} else "other"
        return f"<span class='severity {cls}'>{safe(name.upper())}</span>"

    def enrichment(items):
        if not items:
            return "<p class='muted'>No indicators enriched.</p>"
        rows = []
        for i in items:
            description = i.get("note") or i.get("reason") or ""
            stats = i.get("analysis_stats")
            if stats:
                description = " · ".join(f"{key}: {value}" for key, value in stats.items())
            rows.append([safe(i.get("type", "")), f"<code>{safe(i.get('value', ''))}</code>",
                         label(i.get("status", "")), safe(i.get("provider", "—")),
                         safe(i.get("retrieved_from", "—")), safe(description)])
        return table(["Type", "Indicator", "Status", "Provider", "Retrieved", "Result / note"], rows, "ioc")

    summary = report["summary"]
    metrics = "".join(f"<div><strong>{safe(v)}</strong><span>{safe(k)}</span></div>"
                      for k,v in [("Events analyzed", summary["normalized_events"]),
                                  ("Suspected alerts", summary["alerts"]),
                                  ("High severity", summary["severity"].get("high", 0))])
    files = [[safe(x["file"]), safe(kind), safe(f"{x['bytes']:,}"), f"<code>{safe(x['sha256'])}</code>"]
             for kind, x in [*(("Evidence", i) for i in report["inputs"]), ("Rules", report["rules"])]]
    integrity = table(["File", "Role", "Bytes", "SHA-256"], files, "files")
    findings, sections = [], []
    for n, a in enumerate(report["alerts"], 1):
        aid = safe(a["alert_id"])
        services = ", ".join(sorted({str(e["service"]).upper() for e in a["evidence"] if e.get("service")}))
        title = safe(a["title"]) + (f" ({safe(services)})" if services else "")
        findings.append([f"<a href='#alert-{n}'>{aid}</a>", title, severity(a["severity"]),
                         f"<code>{safe(a['source'])}</code>", safe(a["mitre"])])
        evidence = table(["UTC timestamp", "Reference", "Flow", "Detail"],
                         [[safe(e["time"]), f"<code>{safe(e['source'])}:{safe(e['ref'])}</code>",
                           safe(f"{e['src']} → {e['dst']}"), safe(e["port"] or e["domain"] or e["service"])]
                          for e in a["evidence"]], "evidence")
        details = "".join(f"<div><dt>{label(k)}</dt><dd>{safe(v)}</dd></div>" for k, v in a["details"].items())
        response = "".join(f"<li><strong>{label(k)}.</strong> {safe(v)}</li>" for k,v in a["response"].items())
        sections.append(f"""<article id="alert-{n}">
<div class="article-top"><span class="reference">{aid} / {safe(a['rule_id'])}</span>{severity(a['severity'])}</div>
<h2>{title}</h2><p class="muted">{safe(a['status'])}</p>
<dl class="facts"><div><dt>Source</dt><dd>{safe(a['source'])}</dd></div><div><dt>Target</dt><dd>{safe(a['target'])}</dd></div><div><dt>MITRE ATT&amp;CK</dt><dd>{safe(a['mitre'])}</dd></div></dl>
<p class="period">UTC period: <time>{safe(a['first_seen'])}</time> → <time>{safe(a['last_seen'])}</time></p>
<h3>Detection criteria</h3><dl class="criteria">{details}</dl>
<h3>Evidence timeline</h3>{evidence}
<h3>IOC enrichment</h3>{enrichment(a.get('enrichment', []))}
<h3>Recommended analyst response</h3><ol class="response">{response}</ol></article>""")
    overview = table(["Alert", "Finding", "Severity", "Source", "ATT&CK"], findings, "findings") if findings else "<p>No thresholds crossed in these inputs.</p>"
    limitations = "".join(f"<li>{safe(v)}</li>" for v in report["limitations"])
    css = """
:root{color:#1e292c;background:#f7f7f3;font:15px/1.6 "Segoe UI",Arial,sans-serif;--ink:#1e292c;--muted:#60706e;--accent:#245d52;--line:#d6dbd5;}
*{box-sizing:border-box}body{margin:0}a{color:var(--accent);text-decoration-thickness:1px;text-underline-offset:3px}a:hover{text-decoration-thickness:2px}a:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:4px}
.masthead{border-bottom:1px solid var(--line);background:#fff}.masthead-inner{max-width:1250px;margin:auto;padding:17px 36px;display:flex;align-items:center;justify-content:space-between;gap:16px}.brand{font-weight:750;color:var(--ink);font-size:21px;letter-spacing:-.7px}.course{font-size:12px;color:var(--muted);margin-left:14px}.json{font-size:13px;font-weight:600}
.layout{max-width:1250px;margin:0 auto;display:grid;grid-template-columns:180px minmax(0,1fr);gap:44px;padding:38px 36px 68px}nav{position:sticky;top:24px;align-self:start;padding:9px 14px 0 0;border-right:1px solid var(--line);font-size:14px}nav strong{font-size:12px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted)}nav a{display:block;color:var(--ink);text-decoration:none;padding:7px 4px}nav a:hover{text-decoration:underline;color:var(--accent)}
main{min-width:0}h1{font-size:36px;font-weight:650;line-height:1.15;letter-spacing:-1.3px;margin:0 0 12px}h2{font-size:24px;letter-spacing:-.45px;line-height:1.25;margin:0 0 10px}h3{font-size:15px;margin:27px 0 9px;font-weight:650}p{margin:0 0 12px}.muted{color:var(--muted)}.scope{max-width:730px}.metadata{font-size:13px;color:var(--muted);margin-top:14px}.metadata b{color:var(--ink);font-weight:600}
.metrics{border-top:1px solid var(--line);border-bottom:1px solid var(--line);display:flex;margin:25px 0 35px;padding:16px 0;gap:0}.metrics div{flex:1;padding:0 25px;border-right:1px solid var(--line)}.metrics div:first-child{padding-left:0}.metrics div:last-child{border:0}.metrics strong{font-size:41px;line-height:1.1;letter-spacing:-1.4px;color:var(--accent);display:block;font-variant-numeric:tabular-nums}.metrics span{display:block;color:var(--muted);margin-top:3px;font-size:13px}
section{margin:0 0 40px;scroll-margin-top:24px}.table-wrap{overflow-x:auto;border-top:1px solid var(--line)}table{border-collapse:collapse;font-size:13px;width:100%;text-align:left;background:#fff}th{font-weight:650;white-space:nowrap;background:#e9ede8;color:#35433e}th,td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}td code{font:12px/1.5 Consolas,monospace;overflow-wrap:anywhere}table.files td:last-child{min-width:225px;max-width:400px}.findings td:nth-child(2){min-width:180px}.evidence td:first-child{white-space:nowrap;font-variant-numeric:tabular-nums}.evidence td:nth-child(3){min-width:170px}.evidence td:last-child{overflow-wrap:anywhere}.ioc td:nth-child(2){min-width:115px;max-width:260px;overflow-wrap:anywhere}
.severity{font-weight:750;font-size:11px;letter-spacing:.25px;white-space:nowrap}.severity.high{color:#912f29}.severity.medium{color:#855514}.severity.low,.severity.other{color:#405a53}.reference{font:12px Consolas,monospace;color:var(--muted)}
article{border-top:2px solid #253d36;padding:23px 0 36px;margin:0 0 22px;scroll-margin-top:25px}.article-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}.facts,.criteria{display:flex;flex-wrap:wrap;gap:14px 28px;margin:16px 0;padding:14px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}.facts div{min-width:145px}.facts dt,.criteria dt{color:var(--muted);font-size:12px}.facts dd,.criteria dd{margin:2px 0 0;font-weight:600;overflow-wrap:anywhere}.criteria div{min-width:105px}.period{font-size:13px;color:var(--muted);overflow-wrap:anywhere}.response{padding-left:20px;margin-top:8px}.response li{margin:7px 0}.limitations{padding-left:20px}.limitations li{margin:6px 0}.end{border-top:1px solid var(--line);padding-top:16px;font-size:12px;color:var(--muted)}
@media(max-width:850px){.layout{grid-template-columns:minmax(0,1fr);padding:24px 20px;gap:18px}nav{position:static;border:0;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:0 0 12px}nav strong{display:none}.masthead-inner{padding:14px 20px}.course{display:none}h1{font-size:29px}.metrics div{padding:0 12px}.metrics strong{font-size:32px}.metrics span{font-size:12px}}
@media print{body{background:white}.masthead-inner,.layout{padding:0;max-width:none}.layout{display:block}nav,.json{display:none}a{color:inherit;text-decoration:none}.table-wrap{overflow:visible}table{font-size:9pt}th,td{padding:5px}h1{font-size:23pt}article{break-before:page}tr{break-inside:avoid}.facts,.criteria{break-inside:avoid}.evidence td:first-child{white-space:normal}}
"""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>PyHunter | Investigation report</title><style>{css}</style></head>
<body><header class="masthead"><div class="masthead-inner"><div><span class="brand">PyHunter</span><span class="course">TEK-UP / CyberOps Project 2</span></div><a class="json" href="report.json">Open JSON report ↗</a></div></header>
<div class="layout"><nav aria-label="Report navigation"><strong>Contents</strong><a href="#overview">Overview</a><a href="#integrity">Evidence integrity</a><a href="#investigation">Investigation</a>{''.join(f'<a href="#alert-{i}">{safe(a["alert_id"])} · {safe(a["rule_id"])}</a>' for i,a in enumerate(report['alerts'],1))}<a href="#limitations">Limitations</a></nav>
<main><section id="overview"><h1>PyHunter | Investigation report</h1><p class="scope">{safe(report['scope'])}</p><p class="metadata"><b>Generated (UTC):</b> {safe(report['generated_at'])}<br><b>Enrichment mode:</b> {safe(report['enrichment_mode'])}</p><div class="metrics">{metrics}</div><h2>Findings at a glance</h2>{overview}</section>
<section id="integrity"><h2>Evidence integrity</h2><p class="muted">SHA-256 fingerprints of the input files and the rule configuration used for this analysis.</p>{integrity}</section>
<section id="investigation"><h2>Investigation details</h2><p class="muted">Each finding links the detection criteria to the corresponding event records.</p>{''.join(sections) or '<p>No findings to investigate.</p>'}</section>
<section id="limitations"><h2>Limitations</h2><ul class="limitations">{limitations}</ul></section><footer class="end">PyHunter · Read-only local investigation. Verify alert context before acting.</footer></main></div></body></html>"""


def save_report(report, output):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "report.html").write_text(html_report(report), encoding="utf-8")
