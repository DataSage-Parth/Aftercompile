"""Offline PDF rendering of the same structured audit evidence as HTML and JSON."""
from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, LongTable, TableStyle, PageBreak

NAVY = colors.HexColor("#213b50")
TEAL = colors.HexColor("#126c66")
MUTED = colors.HexColor("#526575")
LINE = colors.HexColor("#dce3e9")
STYLES = {
    "title": ParagraphStyle("Title", fontName="Helvetica-Bold", fontSize=24, leading=29, textColor=NAVY, spaceAfter=12),
    "heading": ParagraphStyle("Heading", fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=TEAL, spaceBefore=14, spaceAfter=8, keepWithNext=True),
    "finding": ParagraphStyle("Finding", fontName="Helvetica-Bold", fontSize=11, leading=15, textColor=NAVY, spaceBefore=10, spaceAfter=4, keepWithNext=True),
    "body": ParagraphStyle("Body", fontName="Helvetica", fontSize=10, leading=14, textColor=NAVY, spaceAfter=6, splitLongWords=True),
    "small": ParagraphStyle("Small", fontName="Helvetica", fontSize=8.5, leading=11, textColor=MUTED, splitLongWords=True),
    "cell": ParagraphStyle("Cell", fontName="Helvetica", fontSize=8.5, leading=11, textColor=NAVY, splitLongWords=True),
    "header": ParagraphStyle("Header", fontName="Helvetica-Bold", fontSize=9, leading=12, textColor=colors.white),
}

def plain(value):
    # Standard PDF fonts need no downloaded fonts. Preserve unusual characters
    # as visible escapes; the JSON and HTML retain their original Unicode.
    return escape(" ".join(str(value).split()).encode("ascii", "backslashreplace").decode("ascii"))

def paragraph(value, style="body"):
    return Paragraph(plain(value), STYLES[style])

def grid(headers, rows, widths, section_rows=()):
    data = [[paragraph(h, "header") for h in headers]]
    data.extend([paragraph(v, "cell") for v in row] for row in rows)
    table = LongTable(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    styles = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f7f9")]),
        ("LINEBELOW", (0, 0), (-1, -1), 0.35, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for row in section_rows:
        styles.extend([("SPAN", (0, row), (-1, row)),
                       ("BACKGROUND", (0, row), (-1, row), colors.HexColor("#dce9ec")),
                       ("LINEBELOW", (0, row), (-1, row), 0.7, TEAL)])
    table.setStyle(TableStyle(styles))
    return table

def page_chrome(canvas, doc):
    canvas.saveState()
    width, height = A4
    canvas.setTitle("Aftercompile audit report")
    canvas.setAuthor("Aftercompile")
    canvas.setStrokeColor(LINE)
    canvas.line(42, height - 31, width - 42, height - 31)
    canvas.line(42, 35, width - 42, 35)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.setFillColor(TEAL)
    canvas.drawString(42, height - 23, "AFTERCOMPILE / EVIDENCE REPORT")
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(42, 23, "Local audit - evidence, not certification")
    canvas.drawRightString(width - 42, 23, f"Page {doc.page}")
    canvas.restoreState()

def render_pdf(report, entries, intro, evidence_inputs, master):
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=42, rightMargin=42,
                            topMargin=47, bottomMargin=48, title="Aftercompile audit report",
                            author="Aftercompile", allowSplitting=1)
    width = A4[0] - 96
    story = [
        paragraph("Application audit report", "title"),
        paragraph("Scanner version: " + str(report.get("scanner_version", "unknown")), "small"),
        paragraph(intro),
        paragraph("Audit overview", "heading"),
        grid(["Metric", "Value"], [
            ["Catalogue rules", report["catalogue_count"]],
            ["Rules evaluated", report["rules_evaluated"]],
            ["Findings", report["finding_count"]],
            ["Text files read", report["files_read"]],
            ["Skipped text files", report["files_skipped"]],
        ], [width * .72, width * .28]),
        paragraph("Rule status", "heading"),
        grid(["Status", "Count"], list(report["summary"].items()), [width * .72, width * .28]),
        paragraph("Evidence inputs", "heading"),
    ]
    supplied = False
    for key, label in evidence_inputs.items():
        data = report.get(key)
        if data is not None:
            supplied = True
            story.append(paragraph(label + ": " + str(data.get("limitations", "External evidence is not independently verified."))))
    if not supplied:
        story.append(paragraph("No optional external evidence supplied."))
    story.append(paragraph("Findings - priority order", "heading"))
    for fid, rule, finding, explanation in entries:
        story.extend([
            paragraph(fid + " | " + rule["id"] + " - " + rule["name"], "finding"),
            paragraph(f'{finding["severity"]} / {finding["confidence"]} confidence / {finding.get("evidence_kind", "heuristic")}', "small"),
            paragraph(f'Location: {finding["path"]}:{finding["line"]}', "small"),
            paragraph("In simple English: " + explanation),
            paragraph("What the scanner noticed: " + finding["explanation"]),
            paragraph("Suggested fix: " + finding["remediation"]),
            paragraph("Verify the evidence in the actual code before changing it.", "small"),
        ])
    if not entries:
        story.append(paragraph("No findings from implemented checks. This does not establish deployment readiness."))
    story.append(paragraph("Complete rule coverage", "heading"))
    rows = []
    section_rows = []
    for category in dict.fromkeys(r["category"] for r in report["rules"]):
        section_rows.append(len(rows) + 1)
        rows.append([category, "", "", ""])
        rows.extend([r["id"], r["name"], r["status"], r.get("method", "unknown")]
                    for r in report["rules"] if r["category"] == category)
    story.append(grid(["Rule", "Check", "Status", "Method"], rows,
                      [width * .10, width * .43, width * .20, width * .27], section_rows))
    story.extend([PageBreak(), paragraph("Master remediation prompt", "title"),
                  paragraph("Copy this complete prompt into your coding agent, or use master_fix_prompt.md.")])
    for block in master:
        story.append(paragraph(block))
    doc.build(story, onFirstPage=page_chrome, onLaterPages=page_chrome)
    return buffer.getvalue()
