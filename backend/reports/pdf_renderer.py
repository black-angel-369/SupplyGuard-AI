"""
PDF rendering of a "supplyguard-report/1.0" dict (Phase 7, reportlab).

render_pdf(report) -> bytes. Layout: title page (project, date, input
hash, manifests per ecosystem, disclaimer), table of contents, executive
summary with a risk gauge (reportlab graphics), one section per report
section with severity-coloured tables grouped by ecosystem, evidence
code blocks in a monospace font, and a footer with the page number and
the disclaimer on every page.

Every string in the report can be package-controlled (names, file
paths, code snippets, descriptions). Paragraph text is always passed
through xml.sax.saxutils.escape, so reportlab markup in a package
string renders literally; code blocks use Preformatted, which does not
interpret markup at all. Characters outside the built-in fonts'
Latin-1 range are shown as \\u{XXXX} escapes (look-alike characters stay
visible instead of turning into blank glyphs). The evidence appendix
shows at most PDF_EVIDENCE_LIMIT findings and points to the JSON report
for the rest.
"""

import io
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Line, String, Wedge
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.doctemplate import BaseDocTemplate, NextPageTemplate, PageTemplate
from reportlab.platypus.frames import Frame
from reportlab.platypus.tableofcontents import TableOfContents


RENDERER_VERSION = "pdf-1.0"

PDF_EVIDENCE_LIMIT = 200

MAX_TABLE_ROWS = 150

FOOTER_DISCLAIMER = (
    "Heuristic suspicion / prioritization score - not CVSS, not a vulnerability rating, not proof of maliciousness."
)

LEVEL_COLORS = {
    "critical": colors.HexColor("#b71c1c"),
    "high": colors.HexColor("#e65100"),
    "medium": colors.HexColor("#f9a825"),
    "low": colors.HexColor("#2e7d32"),
    "info": colors.HexColor("#546e7a"),
    "not_analyzed": colors.HexColor("#757575"),
}

LEVEL_BACKGROUNDS = {
    "critical": colors.HexColor("#ffebee"),
    "high": colors.HexColor("#fff3e0"),
    "medium": colors.HexColor("#fffde7"),
    "low": colors.HexColor("#e8f5e9"),
    "info": colors.HexColor("#eceff1"),
    "not_analyzed": colors.HexColor("#f5f5f5"),
}

HEADER_BACKGROUND = colors.HexColor("#263238")

ECOSYSTEM_TITLES = {"npm": "npm", "pypi": "PyPI"}


# ============================================================
# TEXT SAFETY
# ============================================================

def printable(value) -> str:
    """
    A str safe for the built-in Latin-1 fonts: control characters
    dropped (newline and tab kept), other non-Latin-1 characters shown
    as \\u{XXXX}.
    """

    text = "" if value is None else str(value)
    out = []

    for character in text:

        code = ord(character)

        if character in "\n\t":
            out.append(character)
        elif code < 32 or 0x7F <= code <= 0x9F:
            continue
        elif code > 0xFF:
            out.append(f"\\u{{{code:04X}}}")
        else:
            out.append(character)

    return "".join(out)


def safe(value, limit=None) -> str:
    """
    Escaped Paragraph text: package-controlled markup renders literally.
    """

    text = printable(value)

    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "..."

    return escape(text).replace("\n", "<br/>")


def number(value, digits=2):

    if value is None:
        return "-"

    return f"{value:.{digits}f}" if isinstance(value, float) else str(value)


# ============================================================
# DOCUMENT
# ============================================================

class ReportDocument(BaseDocTemplate):
    """
    Registers H1 / H2 headings with the table of contents.
    """

    def __init__(self, buffer, metadata, **kwargs):

        super().__init__(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm,
                         bottomMargin=20 * mm, title="SupplyGuard Security Report", author="SupplyGuard",
                         subject=FOOTER_DISCLAIMER, **kwargs)
        self.metadata = metadata
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body")
        self.addPageTemplates([
            PageTemplate(id="title", frames=[frame], onPage=self.title_footer),
            PageTemplate(id="body", frames=[frame], onPage=self.footer),
        ])

    def afterFlowable(self, flowable):

        level = getattr(flowable, "toc_level", None)

        if level is not None:
            text = flowable.getPlainText()
            # Stable across the multiBuild passes (same flowable objects).
            key = f"toc-{id(flowable)}"
            self.canv.bookmarkPage(key)
            self.notify("TOCEntry", (level, text, self.page, key))

    def footer(self, canvas, document):

        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#555555"))
        canvas.drawString(self.leftMargin, 10 * mm, FOOTER_DISCLAIMER)
        canvas.drawRightString(self.leftMargin + self.width, 10 * mm, f"Page {document.page}")
        canvas.drawString(
            self.leftMargin, 6.5 * mm,
            printable(f"SupplyGuard report - scan {self.metadata.get('scan_id') or ''}")[:120],
        )
        canvas.restoreState()

    def title_footer(self, canvas, document):

        self.footer(canvas, document)


def styles():

    sheet = getSampleStyleSheet()
    base = sheet["BodyText"]

    return {
        "title": ParagraphStyle("Title", parent=sheet["Title"], fontSize=26, leading=32, spaceAfter=12),
        "subtitle": ParagraphStyle("Subtitle", parent=base, fontSize=13, leading=17, alignment=TA_CENTER,
                                   textColor=colors.HexColor("#37474f")),
        "h1": ParagraphStyle("H1", parent=sheet["Heading1"], fontSize=16, leading=20, spaceBefore=6, spaceAfter=8,
                             textColor=HEADER_BACKGROUND),
        "h2": ParagraphStyle("H2", parent=sheet["Heading2"], fontSize=12.5, leading=16, spaceBefore=8, spaceAfter=4),
        "h3": ParagraphStyle("H3", parent=sheet["Heading3"], fontSize=10.5, leading=13, spaceBefore=6, spaceAfter=3),
        "body": ParagraphStyle("Body", parent=base, fontSize=9, leading=12),
        "small": ParagraphStyle("Small", parent=base, fontSize=7.5, leading=9.5),
        "cell": ParagraphStyle("Cell", parent=base, fontSize=7.5, leading=9.2),
        "cell_header": ParagraphStyle("CellHeader", parent=base, fontSize=7.5, leading=9.2,
                                      textColor=colors.white, fontName="Helvetica-Bold"),
        "disclaimer": ParagraphStyle("Disclaimer", parent=base, fontSize=9, leading=12, borderColor=colors.HexColor(
            "#b71c1c"), borderWidth=0.8, borderPadding=6, backColor=colors.HexColor("#fff8f8")),
        "code": ParagraphStyle("Code", parent=base, fontName="Courier", fontSize=7, leading=8.6,
                               backColor=colors.HexColor("#f4f4f4"), borderPadding=3, leftIndent=4),
        "toc1": ParagraphStyle("TOC1", parent=base, fontSize=10, leading=14, leftIndent=8),
        "toc2": ParagraphStyle("TOC2", parent=base, fontSize=8.5, leading=11, leftIndent=24),
    }


def heading(text, style, level):

    paragraph = Paragraph(safe(text), style)
    paragraph.toc_level = level

    return paragraph


def table(header, rows, widths, st, level_column=None):
    """
    A table of escaped Paragraph cells; level_column colours rows by
    severity / level.
    """

    if not rows:
        return Paragraph("<i>None.</i>", st["body"])

    shown = rows[:MAX_TABLE_ROWS]
    data = [[Paragraph(safe(cell), st["cell_header"]) for cell in header]]
    data += [[Paragraph(safe(cell, 600), st["cell"]) for cell in row] for row in shown]

    commands = [
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_BACKGROUND),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b0bec5")),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]

    if level_column is not None:
        for index, row in enumerate(shown, 1):
            level = str(row[level_column]).lower()

            if level in LEVEL_BACKGROUNDS:
                commands.append(("BACKGROUND", (0, index), (-1, index), LEVEL_BACKGROUNDS[level]))
                commands.append(("TEXTCOLOR", (level_column, index), (level_column, index), LEVEL_COLORS[level]))

    result = Table(data, colWidths=widths, repeatRows=1)
    result.setStyle(TableStyle(commands))

    if len(rows) > MAX_TABLE_ROWS:
        return KeepTogether([result, Paragraph(
            safe(f"{len(rows) - MAX_TABLE_ROWS} more rows are in the JSON report."), st["small"])])

    return result


def gauge(score, level):
    """
    Semicircular 0-100 gauge with the four level bands and a needle.
    """

    drawing = Drawing(220, 125)
    cx, cy, radius = 110, 18, 92
    bands = ((0, 40, "low"), (40, 70, "medium"), (70, 90, "high"), (90, 100, "critical"))

    for start, end, name in bands:
        drawing.add(Wedge(cx, cy, radius, 180 - end * 1.8, 180 - start * 1.8, radius1=radius - 22,
                          fillColor=LEVEL_COLORS[name], strokeColor=colors.white, strokeWidth=1))

    if score is not None:
        import math

        angle = math.radians(180 - max(0.0, min(100.0, score)) * 1.8)
        drawing.add(Line(cx, cy, cx + (radius - 8) * math.cos(angle), cy + (radius - 8) * math.sin(angle),
                         strokeColor=colors.black, strokeWidth=2.5))

    drawing.add(String(cx, cy - 14, "-" if score is None else f"{score:.1f} / 100", textAnchor="middle",
                       fontName="Helvetica-Bold", fontSize=13))
    drawing.add(String(cx, cy + radius + 6, printable(str(level).upper()), textAnchor="middle",
                       fontName="Helvetica-Bold", fontSize=11,
                       fillColor=LEVEL_COLORS.get(str(level), colors.black)))

    return drawing


# ============================================================
# SECTIONS
# ============================================================

def title_page(report, st):

    metadata = report["report_metadata"]
    flow = [
        Spacer(1, 35 * mm),
        Paragraph("SupplyGuard Security Report", st["title"]),
        Paragraph(safe(metadata.get("project_name") or "Unnamed project"), st["subtitle"]),
        Spacer(1, 12 * mm),
    ]

    rows = [
        ["Scan ID", metadata.get("scan_id")],
        ["Scan created", metadata.get("scan_created_at")],
        ["Report generated", metadata.get("generated_at")],
        ["Mode", metadata.get("mode")],
        ["Input", metadata.get("input_name")],
        ["Input SHA-256", metadata.get("input_sha256")],
        ["Maintainer history as of", metadata.get("as_of") or "present"],
        ["Tool version", metadata.get("tool_version")],
        ["Report format", report["report_format"]],
    ]

    for ecosystem, manifests in (metadata.get("manifests") or {}).items():
        rows.append([f"{ECOSYSTEM_TITLES.get(ecosystem, ecosystem)} manifests", ", ".join(manifests) or "(named packages)"])

    flow.append(table(["Field", "Value"], rows, [45 * mm, 125 * mm], st))
    flow.append(Spacer(1, 12 * mm))
    flow.append(Paragraph("<b>Disclaimer.</b> " + safe(report["executive_summary"]["disclaimer"]) + " " + safe(
        report["limitations"]["interpretation"]["confirmed_malicious"]), st["disclaimer"]))

    return flow


def executive_section(report, st):

    summary = report["executive_summary"]
    flow = [heading("1. Executive summary", st["h1"], 0)]
    facts = table(
        ["Measure", "Value"],
        [
            ["Project score", number(summary["project_score"])],
            ["Level", summary["level"]],
            ["Confidence", number(summary["confidence"])],
            ["Packages", summary["coverage"]["packages_total"]],
            ["Analyzed / not analyzed", f"{summary['coverage']['analyzed']} / {summary['coverage']['not_analyzed']}"],
            ["Behavioral coverage", f"{number(summary['coverage']['behavioral_percent'])} %"],
            ["Completion", "partial (time budget)" if summary["partial"] else "complete"],
        ],
        [38 * mm, 40 * mm],
        st,
    )
    flow.append(Table([[gauge(summary["project_score"], summary["level"]), facts]], colWidths=[85 * mm, 90 * mm],
                      style=TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE")])))
    flow.append(Spacer(1, 4 * mm))
    flow.append(Paragraph("<b>Key statement.</b> " + safe(summary["key_statement"]), st["body"]))

    for statement in summary["statements"] + summary["partial_reasons"]:
        flow.append(Paragraph("&bull; " + safe(statement), st["body"]))

    flow.append(Spacer(1, 3 * mm))
    distribution = summary.get("distribution") or {}
    flow.append(table(
        ["Ecosystem", "Score", "Level", "Confidence", "Critical", "High", "Medium", "Low", "Not analyzed"],
        [["all", number(summary["project_score"]), summary["level"], number(summary["confidence"])]
         + [distribution.get(name, 0) for name in ("critical", "high", "medium", "low", "not_analyzed")]]
        + [
            [ECOSYSTEM_TITLES.get(ecosystem, ecosystem), number(entry["project_score"]), entry["level"],
             number(entry["confidence"])]
            + [(entry.get("distribution") or {}).get(name, 0) for name in ("critical", "high", "medium", "low",
                                                                              "not_analyzed")]
            for ecosystem, entry in summary["ecosystems"].items()
        ],
        [20 * mm, 17 * mm, 20 * mm, 19 * mm, 16 * mm, 16 * mm, 16 * mm, 16 * mm, 20 * mm],
        st,
        level_column=2,
    ))

    flow.append(heading("Highest review priorities", st["h2"], 1))
    flow.append(table(
        ["Ecosystem", "Package", "Level", "Priority", "Suspicion", "Confidence"],
        [[item["ecosystem"], f"{item['package']}@{item['version']}", item["level"], number(item["priority"]),
          number(item["suspicion"]), number(item["confidence"])] for item in summary["top_packages"]],
        [20 * mm, 70 * mm, 20 * mm, 20 * mm, 20 * mm, 22 * mm],
        st,
        level_column=2,
    ))

    return flow


def scan_section(report, st):

    summary = report["scan_summary"]
    flow = [heading("2. Scan summary", st["h1"], 0)]
    flow.append(table(
        ["Ecosystem", "Packages", "Graph", "Manifests", "Limitations"],
        [[ECOSYSTEM_TITLES.get(ecosystem, ecosystem), entry["packages"],
          "yes" if entry["graph_available"] else "no", ", ".join(entry["manifests"]),
          "; ".join(entry["limitations"])] for ecosystem, entry in summary["ecosystems"].items()],
        [20 * mm, 18 * mm, 14 * mm, 50 * mm, 72 * mm],
        st,
    ))
    flow.append(Spacer(1, 3 * mm))
    flow.append(table(
        ["Engine", "Status", "Detail"],
        [[engine, entry["status"], entry["detail"] or ""] for engine, entry in summary["engines"].items()],
        [35 * mm, 25 * mm, 114 * mm],
        st,
    ))

    return flow


def per_ecosystem(title, section, st, render):

    flow = [heading(title, st["h1"], 0)]

    if not section:
        flow.append(Paragraph("<i>No entries.</i>", st["body"]))
        return flow

    for ecosystem, items in section.items():
        flow.append(heading(f"{title.split('. ', 1)[-1]} - {ECOSYSTEM_TITLES.get(ecosystem, ecosystem)}", st["h2"], 1))
        flow.extend(render(items))

    return flow


def build_story(report):

    st = styles()
    story = title_page(report, st)
    story.append(PageBreak())

    toc = TableOfContents()
    toc.levelStyles = [st["toc1"], st["toc2"]]
    story.append(Paragraph("Contents", st["h1"]))
    story.append(toc)
    story.append(PageBreak())

    story.extend(executive_section(report, st))
    story.extend(scan_section(report, st))

    story.extend(per_ecosystem("3. Suspicious behaviors", report["suspicious_behaviors"], st, lambda items: [table(
        ["Severity", "Package", "Category", "Title", "New?", "Files"],
        [[item["severity"], f"{item['package']}@{item['version']}", item["category"], item["title"],
          {True: "introduced", False: "pre-existing", None: "no baseline"}[item["introduced"]],
          ", ".join(item["files"][:3])] for item in items],
        [16 * mm, 32 * mm, 24 * mm, 58 * mm, 18 * mm, 26 * mm], st, level_column=0)]))

    story.extend(per_ecosystem("4. Package code changes", report["package_code_changes"], st, lambda items: [table(
        ["Package", "Baseline", "Status", "Signal", "Confidence", "Diff summary"],
        [[f"{item['package']}@{item['version']}", item["baseline_version"] or "none", item["status"],
          number(item["package_signal"]), number(item["confidence"]),
          ", ".join(f"{key}: {value}" for key, value in sorted(item["diff_summary"].items())
                    if not isinstance(value, (dict, list)))]
         for item in items],
        [38 * mm, 20 * mm, 24 * mm, 14 * mm, 18 * mm, 60 * mm], st)]))

    story.extend(per_ecosystem("5. Maintainer warnings", report["maintainer_warnings"], st, lambda items: [table(
        ["Level", "Package", "Risk", "Confidence", "Warnings"],
        [[item["level"], f"{item['package']}@{item['version']}", number(item["maintainer_risk"]),
          number(item["confidence"]), "; ".join(warning["title"] for warning in item["warnings"])]
         for item in items],
        [16 * mm, 40 * mm, 14 * mm, 18 * mm, 86 * mm], st, level_column=0)]))

    story.extend(per_ecosystem("6. Typosquatting findings", report["typosquatting_findings"], st, lambda items: [table(
        ["Status", "Package", "Likely target", "Signal", "Confidence", "Attack types", "Context"],
        [[item["status"], item["package"], item["likely_target"] or "", number(item["signal"]),
          number(item["confidence"]), ", ".join(item["attack_types"]), item["context_status"] or ""]
         for item in items],
        [22 * mm, 32 * mm, 30 * mm, 14 * mm, 18 * mm, 32 * mm, 26 * mm], st)]))

    def impact(entry):
        if entry["status"] != "completed":
            return [Paragraph(safe(f"Exposure {entry['status']}: {entry.get('detail') or ''}"), st["body"])]

        return [table(
            ["Package", "Exposure", "Scope", "Entry points", "Dependents", "Example path"],
            [[f"{item['package']}@{item['version']}", number(item["exposure_signal"]), item["exposure_scope"],
              item["entry_points"] if isinstance(item["entry_points"], str) else ", ".join(item["entry_points"][:5]),
              item["reverse_dependents_count"],
              " -> ".join(item["root_paths"][0]["packages"]) if item["root_paths"] else ""]
             for item in entry["packages"]],
            [32 * mm, 15 * mm, 22 * mm, 33 * mm, 17 * mm, 55 * mm], st)]

    story.extend(per_ecosystem("7. Dependency impact", report["dependency_impact"], st, impact))

    story.extend(per_ecosystem("8. Risk scores and confidence", report["risk_scores"], st, lambda items: [table(
        ["Level", "Package", "Priority", "Suspicion", "Conf.", "Behav.", "Maint.", "Typo.", "Integ.", "Gaps"],
        [[item["level"], f"{item['package']}@{item['version']}", number(item["priority"]), number(item["suspicion"]),
          number(item["confidence"])]
         + [number(item["engine_signals"][engine]["signal"]) if item["engine_signals"][engine]["status"] == "ran"
            else item["engine_signals"][engine]["status"].replace("_", " ")
            for engine in ("behavioral", "maintainer", "typosquat", "integrity")]
         + [len(item["coverage_gaps"])]
         for item in sorted(items, key=lambda item: (item["status"] != "analyzed", -(item["priority"] or 0)))],
        [17 * mm, 38 * mm, 14 * mm, 15 * mm, 12 * mm, 15 * mm, 15 * mm, 15 * mm, 15 * mm, 10 * mm], st,
        level_column=0)]))

    story.extend(evidence_section(report, st))
    story.extend(mitigation_section(report, st))
    story.extend(limitations_section(report, st))

    return story


def evidence_section(report, st):

    appendix = report["evidence_appendix"]
    flow = [heading("9. Evidence appendix", st["h1"], 0)]
    shown = appendix["findings"][:PDF_EVIDENCE_LIMIT]

    if appendix["total"] > PDF_EVIDENCE_LIMIT:
        flow.append(Paragraph(safe(
            f"Showing the top {PDF_EVIDENCE_LIMIT} of {appendix['total']} findings by package priority; the JSON "
            "report (report.json) contains all of them."), st["body"]))

    if not shown:
        flow.append(Paragraph("<i>No findings.</i>", st["body"]))

    for ecosystem in ("npm", "pypi"):

        items = [finding for finding in shown if finding["ecosystem"] == ecosystem]

        if not items:
            continue

        flow.append(heading(f"Evidence - {ECOSYSTEM_TITLES[ecosystem]}", st["h2"], 1))

        for finding in items:
            block = [
                Paragraph(safe(f"[{finding['severity'].upper()}] {finding['package']}@{finding['version']} - "
                               f"{finding['title']}", 300), st["h3"]),
                Paragraph(safe(f"{finding['engine']} / {finding['category']} - signal {finding['signal_strength']}, "
                               f"confidence {finding['confidence']} - id {finding['id'][:16]}"), st["small"]),
                Paragraph(safe(finding["description"], 900), st["body"]),
            ]

            for evidence in finding["evidence"][:3]:
                location = evidence.get("file") or ""

                if evidence.get("line") is not None:
                    location += f":{evidence['line']}"

                block.append(Paragraph(safe(f"{evidence['kind']}: {evidence['description']}"
                                            + (f" ({location})" if location else ""), 400), st["small"]))

                if evidence.get("snippet"):
                    block.append(Preformatted(printable(evidence["snippet"]), st["code"], maxLineLength=110))

            flow.append(KeepTogether(block[:3]))
            flow.extend(block[3:])
            flow.append(Spacer(1, 2 * mm))

    return flow


def mitigation_section(report, st):

    flow = [heading("10. Mitigation and investigation plan", st["h1"], 0)]
    flow.append(table(
        ["Step", "Level", "Action", "Rationale", "Effort", "Packages"],
        [[item["step"], item["level"], item["action"], item["rationale"], item["effort"],
          ", ".join(item["packages"][:6]) + (f" (+{len(item['packages']) - 6})" if len(item["packages"]) > 6 else "")]
         for item in report["mitigation_plan"]],
        [10 * mm, 16 * mm, 55 * mm, 50 * mm, 13 * mm, 30 * mm], st, level_column=1))

    return flow


def limitations_section(report, st):

    limits = report["limitations"]
    flow = [heading("11. Limitations and interpretation", st["h1"], 0)]
    flow.append(Paragraph(safe(limits["disclaimer"]), st["disclaimer"]))
    flow.append(Spacer(1, 3 * mm))

    for key, title in (("suspicious_indicator", "Suspicious indicator"),
                       ("corroborated_suspicious_change", "Corroborated suspicious change"),
                       ("confirmed_malicious", "Confirmed malicious")):
        text = limits["interpretation"][key].split(": ", 1)[-1]
        flow.append(Paragraph(f"<b>{title}.</b> " + safe(text[:1].upper() + text[1:]), st["body"]))

    for text in [limits["weights"], limits["coverage"]] + limits["statements"] + limits["flat_input_limitations"]:
        flow.append(Paragraph("&bull; " + safe(text), st["body"]))

    if limits["pypi_applicability"]:
        flow.append(heading("PyPI applicability of maintainer signals", st["h2"], 1))
        flow.append(table(
            ["Signal", "npm", "PyPI", "PyPI data source"],
            [[item["signal"], item["npm"], item["pypi"], item["pypi_source"]] for item in limits["pypi_applicability"]],
            [12 * mm, 42 * mm, 45 * mm, 75 * mm], st))

    methodology = limits.get("methodology") or {}

    if methodology:
        flow.append(heading("Methodology", st["h2"], 1))

        for key in ("suspicion", "priority", "level", "escalation_guard", "confidence", "project_score",
                    "weights_origin"):
            if key in methodology:
                flow.append(Paragraph(f"<b>{escape(key.replace('_', ' '))}</b>: " + safe(methodology[key]),
                                      st["body"]))

    return flow


def render_pdf(report) -> bytes:
    """
    The report as PDF bytes (two build passes for the table of contents).
    """

    buffer = io.BytesIO()
    document = ReportDocument(buffer, report["report_metadata"])
    story = build_story(report)

    # The title page uses the "title" template, the rest "body".
    first_break = next(index for index, item in enumerate(story) if isinstance(item, PageBreak))
    story.insert(first_break, NextPageTemplate("body"))

    document.multiBuild(story)

    return buffer.getvalue()
