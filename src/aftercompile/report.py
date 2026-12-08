"""Render reports without embedding source text or active HTML from projects."""
from html import escape
from pathlib import Path
import json
from .pdf_report import render_pdf
from .outputs import REPORT_NAMES
from .guidance import finding_entries, master_sections
from .report_design import group_findings, severity_counts
from .report_clipboard import COPY_SCRIPT, script_hash

REPORT_CSS = ":root{color-scheme:light;--ink:#172331;--muted:#516171;--line:#d9e2ea;--paper:#fff;--bg:#f3f6f8;--teal:#126c66}*{box-sizing:border-box}body{font:16px/1.6 system-ui;margin:0;background:var(--bg);color:var(--ink)}main{max-width:76rem;margin:auto;padding:clamp(1rem,4vw,2.5rem)}header{background:#142c36;color:#fff;border-radius:16px;padding:clamp(1.25rem,4vw,2.5rem);margin-bottom:1.5rem}h1,h2,h3{line-height:1.2}h1{font-size:clamp(1.8rem,4vw,3rem);margin:.4rem 0}h2{margin-top:2rem}h3{margin:.15rem 0 .7rem}.eyebrow{text-transform:uppercase;letter-spacing:.12em;font-size:.78rem;font-weight:700;color:#9edfd2}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:.8rem}.tile,article,details,.notice{background:var(--paper);border:1px solid var(--line);border-radius:12px;padding:1rem;overflow-wrap:anywhere}.tile strong{display:block;font-size:1.8rem;font-variant-numeric:tabular-nums}.tile span{font-size:.9rem;color:var(--muted)}.notice{border-left:4px solid var(--teal);margin:1rem 0}.meta{color:var(--muted);font-size:.9rem}article,details{margin:1rem 0}article{border-left:4px solid #64748b}article.critical{border-left-color:#81233e}article.high{border-left-color:#b42318}article.medium{border-left-color:#a15c0b}article.low{border-left-color:#255e85}summary{cursor:pointer;font-weight:650}code{overflow-wrap:anywhere}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.55rem;border-bottom:1px solid var(--line);overflow-wrap:anywhere}th{font-size:.85rem;background:#edf2f5}nav{display:flex;gap:1rem;flex-wrap:wrap}a{color:#075e58;text-underline-offset:.18em}header a{color:#a7f3e3}a:focus-visible,summary:focus-visible{outline:3px solid #147d75;outline-offset:3px}.table-scroll{overflow-x:auto}.table-scroll table{min-width:34rem}.master-prompt{white-space:pre-wrap;overflow-wrap:anywhere;background:#fff;border:1px solid var(--line);padding:1rem;border-radius:8px;font:14px/1.55 system-ui}.finding-top{display:flex;align-items:center;gap:.75rem;margin-bottom:.75rem;flex-wrap:wrap}.severity{font-size:.75rem;font-weight:750;letter-spacing:.08em;padding:.25rem .55rem;border-radius:4px}.critical .severity,.severity-tile.critical{color:#81233e;background:#faedf1}.high .severity,.severity-tile.high{color:#b42318;background:#fdeeeB}.medium .severity,.severity-tile.medium{color:#87510b;background:#fcf3e1}.low .severity,.severity-tile.low{color:#255e85;background:#eaf2f8}.severity-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:.7rem;margin:1rem 0 1.5rem}.severity-tile{padding:1rem;border-radius:6px}.severity-tile strong{display:block;font-size:1.7rem;line-height:1.2}.severity-tile span{font-size:.85rem;font-weight:650}.evidence{padding:.65rem .8rem;margin:.85rem 0 0;background:#f5f7f9;border:0;border-radius:5px;font-size:.88rem}.evidence ul{padding-left:1.3rem}.evidence li{margin:.3rem 0}article h3{font-size:1.15rem}article p{margin:.65rem 0}.downloads{margin-top:2rem;padding:1.5rem;background:#fff;border:1px solid var(--line);border-radius:10px}.downloads h2{margin:0 0 .5rem}.download-pdf{display:inline-block;background:#142c42;color:#fff;padding:.7rem 1.1rem;border-radius:5px;text-decoration:none;font-weight:650}.download-pdf:hover{background:#25566b}.download-actions{display:flex;gap:.75rem;flex-wrap:wrap;align-items:center}.copy-master{font:inherit;font-weight:650;color:#142c42;background:white;border:1px solid #142c42;border-radius:5px;padding:.62rem 1.1rem;cursor:pointer}.copy-master:hover{background:#edf4f8}.copy-master:disabled{opacity:.65;cursor:default}.copy-master:focus-visible{outline:3px solid #147d75;outline-offset:3px}.copy-status{min-height:1.5em;color:#116c67;font-size:.9rem;font-weight:600}.downloads .meta{margin-bottom:0}footer{margin-top:2rem;color:var(--muted);font-size:.85rem}@media print{body{background:white}header{background:white;color:#172331}header a,.eyebrow{color:#172331}article{break-inside:avoid}}"

STATUS_LABELS = {
    "needs_review": "Needs review",
    "no_issue_detected": "No issue in narrow structural check",
    "no_signal": "No signal from evaluated heuristic",
    "not_verified": "Not verified",
}
EVIDENCE_INPUTS = {
    "advisory_input": "Dependency advisories",
    "dependency_policy": "Dependency policy",
    "runtime_measurements": "Runtime measurements",
    "project_contracts": "Project contracts",
    "review_evidence": "Review observations",
}

def tile(value, label):
    return f'<div class="tile"><strong>{escape(str(value))}</strong><span>{escape(label)}</span></div>'

def dashboard(report, intro):
    version = escape(str(report.get("scanner_version", "unknown")))
    metrics = [("catalogue_count", "Catalogue rules"), ("rules_evaluated", "Rules evaluated"), ("finding_count", "Findings"), ("files_read", "Text files read"), ("files_skipped", "Skipped text files")]
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="Local application audit report"><meta http-equiv="Content-Security-Policy" content="default-src &apos;none&apos;; style-src &apos;unsafe-inline&apos;; script-src &apos;'+script_hash()+'&apos;; base-uri &apos;none&apos;; form-action &apos;none&apos;; object-src &apos;none&apos;"><title>Aftercompile audit report</title><style>'+REPORT_CSS+'</style></head><body><main>',
        '<header><p class="eyebrow">Aftercompile / Evidence report</p><h1>Application audit report</h1><p>Scanner version '+version+'</p><nav aria-label="Report sections"><a href="#summary">Summary</a><a href="#findings">Findings</a><a href="#coverage">Rule coverage</a><a href="#master-prompt">Master fix prompt</a><a href="#downloads">Downloads</a></nav></header>',
        '<div class="notice"><strong>Review required — not a security certificate.</strong><p>'+escape(intro)+'</p></div>',
        '<section id="summary"><h2>Audit overview</h2><div class="grid">',
    ]
    parts.extend(tile(report[key], label) for key, label in metrics)
    parts.append('</div><h2>Rule status</h2><div class="grid">')
    parts.extend(tile(report["summary"].get(key,0),label) for key,label in STATUS_LABELS.items())
    parts.append('</div><h2>Evidence inputs</h2>')
    used = [(label,report.get(key)) for key,label in EVIDENCE_INPUTS.items() if report.get(key) is not None]
    if used:
        for label,data in used:
            parts.append('<div class="notice"><strong>'+escape(label)+'</strong><p>'+escape(str(data.get("limitations","External evidence is not independently verified.")))+'</p></div>')
    else:
        parts.append('<p>No optional external evidence supplied. Runtime and external checks may remain unverified.</p>')
    parts.append('</section><section id="findings"><h2>Findings — priority order</h2>')
    return parts



def md(s):
    s = str(s).replace('\n',' ').replace('\r',' ')
    # Treat repository paths as text, not Markdown links or HTML.
    return ''.join('&#'+str(ord(c))+';' if c in '&<>`[]|*_\\!' else c for c in s)


def generate(report, out):
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    # Exclusive file creation prevents overwriting existing reports or following report symlinks.
    paths=REPORT_NAMES
    if any((out/p).exists() or (out/p).is_symlink() for p in paths):
        raise FileExistsError('Choose a fresh output directory; reports already exist')
    intro='Static audit and optional imported evidence. No signal is not a security guarantee. No submitted code was executed. Not verified includes unresolved, inapplicable or missing evidence.'
    lines=['# Aftercompile audit report','',intro,'',f"Catalogue: {report['catalogue_count']} | Rules evaluated: {report['rules_evaluated']} | Findings: {report['finding_count']} | Text files: {report['files_read']} | Skipped: {report['files_skipped']}",'','## Status summary','']
    lines += [f'- {k}: {v}' for k,v in report['summary'].items()]
    lines += ['','## Evidence inputs','']
    for key,label in EVIDENCE_INPUTS.items():
        if report.get(key) is not None:
            lines.append(f'- {label}: {md(report[key].get("limitations", "External evidence is not independently verified."))}')
    if not any(report.get(key) is not None for key in EVIDENCE_INPUTS):
        lines.append('No optional external evidence supplied.')
    lines += ['','## Findings','']
    html_parts=dashboard(report,intro)
    entries=finding_entries(report)
    master=master_sections(report,entries)
    master_text='# Master remediation prompt\n\n'+'\n\n'.join(master)+'\n'
    html_parts.append('<p class="meta">Review signals, not confirmed defects. Related observations are grouped without removing any finding IDs.</p><div class="severity-grid">'+''.join(f'<div class="severity-tile {level}"><strong>{count}</strong><span>{level.capitalize()}</span></div>' for level,count in severity_counts(entries))+'</div>')
    for fid,r,f,explanation in entries:
        heading=f"{fid} | {r['id']} - {r['name']}"
        lines += [f"### {md(heading)}",f"- Location: {md(f['path'])}:{f['line']}",f"- Severity: {f['severity']} | Confidence: {f['confidence']}",f"- Explanation: {explanation}",f"- Evidence: {md(f['explanation'])}",f"- Suggested fix: {md(f['remediation'])}",'']
    for r,f,explanation,locations in group_findings(entries):
        level=f["severity"]
        html_parts.append(f'<article class="{escape(level)}"><div class="finding-top"><span class="severity">{escape(level.upper())}</span><span class="meta">{escape(r["id"])} · {len(locations)} location(s) · {escape(f["confidence"])} confidence</span></div><h3>{escape(r["name"])}</h3><p><strong>Explanation:</strong> {escape(explanation)}</p><p><strong>Suggested fix:</strong> {escape(f["remediation"])}</p><details class="evidence"><summary>Evidence &amp; affected locations</summary><p>{escape(f["explanation"])} · {escape(f.get("evidence_kind","heuristic"))}</p><ul>')
        for fid,path,line in locations:
            html_parts.append(f'<li><code>{escape(fid)} · {escape(path)}:{line}</code></li>')
        html_parts.append('</ul></details></article>')
    if not entries:
        lines+=['No findings from implemented checks. This does not establish deployment readiness.','']
        html_parts.append('<p>No findings from implemented checks. This does not establish deployment readiness.</p>')
    lines+=['## Complete rule coverage','','| Rule | Check | Status |','|---|---|---|']
    html_parts.append('</section><section id="coverage"><h2>Complete rule coverage</h2><p>Expand a category to inspect rule status and method.</p>')
    for category in dict.fromkeys(r['category'] for r in report['rules']):
        html_parts.append(f'<details><summary>{escape(category)}</summary><div class="table-scroll"><table><thead><tr><th>Rule</th><th>Check</th><th>Status</th><th>Method</th></tr></thead><tbody>')
        for r in report['rules']:
            if r['category']!=category: continue
            lines.append(f"| {r['id']} | {md(r['name'])} | {r['status']} |")
            html_parts.append(f'<tr><td>{r["id"]}</td><td>{escape(r["name"])}</td><td>{escape(r["status"])}</td><td>{escape(r.get("method","unknown"))}</td></tr>')
        html_parts.append('</tbody></table></div></details>')
    html_parts.append('</section>')
    lines += ['','## Master remediation prompt',''] + [md(block) for block in master]
    html_parts.append('<section id="master-prompt"><h2>Master remediation prompt</h2><p>Copy the text below or use the separate master_fix_prompt.md file with your coding agent.</p><pre class="master-prompt" id="master-text">'+escape(master_text)+'</pre></section>')
    html_parts.append('<section id="downloads" class="downloads"><h2>Download report</h2><p>Save the complete PDF audit, including all findings and the master remediation prompt.</p><div class="download-actions"><a class="download-pdf" href="report.pdf" download="report.pdf">Download PDF</a><button class="copy-master" id="copy-master" type="button" disabled>Copy Master Prompt</button></div><p class="copy-status" id="copy-status" role="status" aria-live="polite"></p><noscript><p>Copy the prompt manually or open master_fix_prompt.md.</p></noscript><p class="meta">If your browser opens the PDF instead, use its download or save control. Keep the PDF beside this HTML file.</p></section>')
    html_parts.append('<footer>Aftercompile · Local-first · Evidence, not certification.</footer></main><script>'+COPY_SCRIPT+'</script></body></html>')
    outputs={'report.json':json.dumps(report,indent=2)+'\n','report.md':'\n'.join(lines)+'\n','report.html':'\n'.join(html_parts),'master_fix_prompt.md':master_text}
    pdf_bytes = render_pdf(report, entries, intro, EVIDENCE_INPUTS, master)
    for name,content in outputs.items():
        with (out/name).open('x',encoding='utf-8') as stream: stream.write(content)

    with (out/'report.pdf').open('xb') as stream:
        stream.write(pdf_bytes)
