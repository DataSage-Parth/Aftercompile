"""Professional offline audit document, with traceable grouped findings."""
from html import escape
from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, LongTable, Table, TableStyle, PageBreak, Spacer, KeepTogether
from .report_design import PALETTE, STATUS_LABELS, SEVERITIES, group_findings, severity_counts

NAVY = colors.HexColor("#142C42")
INK = colors.HexColor("#243649")
TEAL = colors.HexColor("#116C67")
MUTED = colors.HexColor("#536678")
LINE = colors.HexColor("#DCE4EB")
SOFT = colors.HexColor("#F1F5F8")
WHITE = colors.white
WIDTH = A4[0] - 100

def style(name, size, leading, color=INK, bold=False, after=0, before=0):
    return ParagraphStyle(name, fontName="Helvetica-Bold" if bold else "Helvetica",
                          fontSize=size, leading=leading, textColor=color,
                          spaceAfter=after, spaceBefore=before, splitLongWords=True)

STYLES = {
    "title": style("Title", 30, 35, NAVY, True, 12),
    "heading": style("Heading", 20, 24, NAVY, True, 12, 6),
    "subheading": style("Subheading", 12, 16, NAVY, True, 6, 10),
    "body": style("Body", 10.5, 15, INK, False, 6),
    "small": style("Small", 8.5, 12, MUTED, False, 4),
    "cell": style("Cell", 8.5, 12),
    "header": style("Header", 9, 12, WHITE, True),
    "cardtitle": style("CardTitle", 13, 17, NAVY, True, 5),
    "cardbody": style("CardBody", 10, 14, INK, False, 5),
    "number": style("Number", 26, 31, NAVY, True, 3),
    "label": style("Label", 9, 12, MUTED, True),
    "prompt": style("Prompt", 9.5, 14, INK, False, 6),
}

def plain(value):
    return escape(" ".join(str(value).split()).encode("ascii", "backslashreplace").decode("ascii"))

def paragraph(value, kind="body"):
    return Paragraph(plain(value), STYLES[kind])

def labeled(label, value, kind="cardbody"):
    return Paragraph("<b>" + plain(label) + "</b> " + plain(value), STYLES[kind])

def grid(headers, rows, widths, section_rows=()):
    data = [[paragraph(h, "header") for h in headers]]
    data.extend([paragraph(v, "cell") for v in row] for row in rows)
    table = LongTable(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    commands = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, SOFT]),
        ("LINEBELOW", (0, 0), (-1, -1), .35, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]
    for row in section_rows:
        commands.extend([("SPAN", (0, row), (-1, row)),
                         ("BACKGROUND", (0, row), (-1, row), colors.HexColor("#DCE9EC"))])
    table.setStyle(TableStyle(commands))
    return table

def metric_strip(report):
    values = [(report["finding_count"], "Findings"), (report["rules_evaluated"], "Rules evaluated"),
              (report["catalogue_count"], "Catalogue rules"), (report["files_read"], "Files read")]
    cells = [[paragraph(v, "number"), paragraph(label, "label")] for v, label in values]
    table = Table([cells], colWidths=[WIDTH / 4] * 4, hAlign="LEFT")
    table.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,-1), SOFT),
                               ("BOX", (0,0), (-1,-1), .5, LINE),
                               ("INNERGRID", (0,0), (-1,-1), .5, LINE),
                               ("VALIGN", (0,0), (-1,-1), "TOP"),
                               ("LEFTPADDING", (0,0), (-1,-1), 11),
                               ("TOPPADDING", (0,0), (-1,-1), 13),
                               ("BOTTOMPADDING", (0,0), (-1,-1), 13)]))
    return table

def severity_strip(entries):
    cells, commands = [], []
    for index, (level, count) in enumerate(severity_counts(entries)):
        fg, bg = map(colors.HexColor, PALETTE[level])
        cells.append([Paragraph(str(count), style("SeverityNumber", 24, 28, fg, True)),
                      Paragraph(level.upper(), style("SeverityLabel", 9, 12, fg, True))])
        commands.append(("BACKGROUND", (index,0), (index,0), bg))
    table = Table([cells], colWidths=[WIDTH/4]*4, hAlign="LEFT")
    table.setStyle(TableStyle(commands + [("VALIGN",(0,0),(-1,-1),"TOP"),
                    ("LEFTPADDING",(0,0),(-1,-1),11), ("TOPPADDING",(0,0),(-1,-1),10),
                    ("BOTTOMPADDING",(0,0),(-1,-1),10)]))
    return table

def page_chrome(canvas, doc):
    canvas.saveState()
    width, height = A4
    canvas.setFillColor(NAVY)
    canvas.rect(0, height-8, width, 8, fill=1, stroke=0)
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawString(44, height-30, "aftercompile.")
    canvas.setFillColor(MUTED)
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(width-44, height-30, "APPLICATION AUDIT  /  LOCAL REPORT")
    canvas.setStrokeColor(LINE)
    canvas.line(44, 36, width-44, 36)
    canvas.drawString(44, 24, "Confidentiality: review before sharing")
    canvas.drawRightString(width-44, 24, f"AFTERCOMPILE  /  {doc.page:02d}")
    canvas.restoreState()

def summary(report, entries, intro, evidence_inputs):
    blocks = [paragraph("Application audit report", "title"),
              paragraph("Scanner version " + str(report.get("scanner_version", "unknown")), "small"),
              Spacer(1, 8), metric_strip(report), Spacer(1, 16),
              paragraph("Severity overview", "subheading"), severity_strip(entries), Spacer(1, 8),
              paragraph("Assessment coverage", "subheading"),
              grid(["Assessment", "Rules"], [(STATUS_LABELS.get(k,k),v) for k,v in report["summary"].items()],
                   [WIDTH*.76, WIDTH*.24]),
              Spacer(1, 8),
              labeled("Scope.", f'{report["files_skipped"]} supported text files skipped. ' + intro),
              paragraph("Evidence inputs", "subheading")]
    used = [(label, report.get(key)) for key, label in evidence_inputs.items() if report.get(key) is not None]
    if used:
        blocks.extend(labeled(label + ".", data.get("limitations", "External evidence is not independently verified.")) for label, data in used)
    else:
        blocks.append(paragraph("No optional external evidence supplied."))
    blocks.extend([paragraph("Reading order", "subheading"),
                   paragraph("01  Prioritized findings    02  Rule coverage    03  Master remediation prompt"),
                   paragraph("Each finding is a review signal, not a confirmed defect. Validate the evidence before editing.", "small")])
    return blocks

def finding_card(rule, finding, explanation, locations):
    level = finding["severity"]
    fg, bg = map(colors.HexColor, PALETTE.get(level, PALETTE["low"]))
    heading = Paragraph(plain(level.upper() + "  /  " + rule["id"]), style("Priority", 9, 12, fg, True, 5))
    blocks = [heading, paragraph(rule["name"], "cardtitle"),
              paragraph(f'{len(locations)} location(s) | {finding["confidence"].capitalize()} confidence', "small"),
              labeled("Explanation:", explanation), labeled("Suggested fix:", finding["remediation"]),
              labeled("Evidence:", finding["explanation"], "small"),
              paragraph("Affected locations", "label")]
    for fid, path, line in locations:
        blocks.append(paragraph(f"{fid}  |  {path}:{line}", "small"))
    # Keep cards together where they fit; the fallback permits long paths to flow across pages.
    header = Table([[heading]], colWidths=[WIDTH], hAlign="LEFT")
    header.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),bg),
                               ("LINEBEFORE",(0,0),(0,0),3,fg),
                               ("LEFTPADDING",(0,0),(-1,-1),9),
                               ("TOPPADDING",(0,0),(-1,-1),6),
                               ("BOTTOMPADDING",(0,0),(-1,-1),3)]))
    return KeepTogether([header, Spacer(1,6)] + blocks[1:] + [Spacer(1,12)])

def coverage(report):
    rows, sections = [], []
    for category in dict.fromkeys(r["category"] for r in report["rules"]):
        sections.append(len(rows)+1)
        rows.append([category, "", "", ""])
        rows.extend([r["id"],r["name"],STATUS_LABELS.get(r["status"],r["status"]),r.get("method","unknown")]
                    for r in report["rules"] if r["category"] == category)
    return grid(["Rule", "Check", "Status", "Method"], rows,
                [WIDTH*.10,WIDTH*.43,WIDTH*.20,WIDTH*.27], sections)

def render_pdf(report, entries, intro, evidence_inputs, master):
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=44, rightMargin=44,
                            topMargin=48, bottomMargin=49, title="Aftercompile audit report",
                            author="Aftercompile", allowSplitting=1)
    story = summary(report, entries, intro, evidence_inputs)
    story.extend([PageBreak(), paragraph("01 / Prioritized findings", "heading"),
                  paragraph("Repeated observations with identical evidence and fixes are grouped. Every original finding ID and location is retained.", "small")])
    for rule, finding, explanation, locations in group_findings(entries):
        # Bound individual cards to keep the layout readable on large projects.
        for start in range(0, len(locations), 6):
            story.append(finding_card(rule, finding, explanation, locations[start:start+6]))
    if not entries:
        story.append(paragraph("No findings from implemented checks. This does not establish deployment readiness."))
    story.extend([PageBreak(), paragraph("02 / Complete rule coverage", "heading"), coverage(report),
                  PageBreak(), paragraph("03 / Master remediation prompt", "heading"),
                  paragraph("Use the full text below or the separate master_fix_prompt.md file with your coding agent.", "small")])
    for block in master:
        if block.startswith(("FINDING CHECKLIST", "UNVERIFIED CHECKLIST", "FINAL ACCEPTANCE")):
            story.append(paragraph(block, "subheading"))
        else:
            story.append(paragraph(block, "prompt"))
    doc.build(story, onFirstPage=page_chrome, onLaterPages=page_chrome)
    return buffer.getvalue()
