"""Renderers: HTML preview, PDF (ReportLab) and DOCX (python-docx). ReportLab was chosen over WeasyPrint because it is
pure-Python (no Cairo/Pango system libraries), so it installs reliably on Windows, macOS and Linux."""
from __future__ import annotations

import html
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

SEV_COLORS = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309", "low": "#15803d", "info": "#5a5853"}
SEV_BG = {"critical": "#fee2e2", "high": "#fee2e2", "medium": "#fef3c7", "low": "#dcfce7", "info": "#ecebe6"}
BRAND = "#185a44"


def _cell_text(c) -> str:
    return c["text"] if isinstance(c, dict) else str(c)


# ============================================================================= HTML
def render_html(m: dict, standalone: bool = True) -> str:
    cv = m["cover"]
    e = html.escape
    status_cls = "approved" if cv["status"] == "APPROVED" else "draft"
    out = [f"""<style>
.rp{{font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#1e2120;line-height:1.5;max-width:860px;margin:0 auto;padding:24px;background:#fff}}
.rp h1{{color:{BRAND};font-size:26px;margin:0 0 4px}} .rp h2{{color:{BRAND};border-bottom:2px solid {BRAND};padding-bottom:4px;margin-top:28px;font-size:18px}}
.rp h3{{font-size:14px;margin:14px 0 4px;color:#3a3d3b}} .rp table{{width:100%;border-collapse:collapse;table-layout:fixed;font-size:12px;margin:8px 0}}
.rp th{{background:{BRAND};color:#fff;text-align:left;padding:6px}} .rp td{{border:1px solid #e2ded4;padding:6px;word-break:break-word;overflow-wrap:anywhere;vertical-align:top}}
.rp .cover{{border:1px solid #e2ded4;border-left:6px solid {BRAND};padding:16px 20px;margin-bottom:12px}} .rp .meta{{display:grid;grid-template-columns:150px 1fr;gap:2px 12px;font-size:13px}}
.rp .meta b{{color:#5a5853}} .rp .badge{{display:inline-block;padding:2px 10px;border-radius:12px;font-size:12px;font-weight:700}}
.rp .badge.draft{{background:#fef3c7;color:#92400e}} .rp .badge.approved{{background:#dcfce7;color:#166534}}
.rp .disc{{font-size:11px;color:#6e6c65;border-top:1px solid #e2ded4;margin-top:24px;padding-top:8px}}
</style><div class="rp">
<div class="cover"><div style="font-size:12px;color:#6e6c65;letter-spacing:.08em">{e(cv['confidentiality'])} &middot; {e(cv['report_type'].upper())}</div>
<h1>{e(cv['title'])}</h1><span class="badge {status_cls}">{e(cv['status'])}</span>
<div class="meta" style="margin-top:12px"><b>Customer</b><span>{e(cv['customer'])}</span><b>Case ID</b><span>{e(cv['case_id'])}</span>
<b>Severity</b><span style="color:{SEV_COLORS.get(cv['severity'], '#111')};font-weight:700">{e(cv['severity'].upper())}</span>
<b>Incident start (UTC)</b><span>{e(str(cv['incident_start']))}</span><b>Analyst</b><span>{e(cv['analyst'])}</span>
<b>Generated (UTC)</b><span>{e(m['generated_at'])}</span><b>Version</b><span>v{m['version']}</span>
{f"<b>Approved by</b><span>{e(cv['approved_by'])} at {e(str(cv['approved_at'])[:19].replace('T', ' '))} UTC</span>" if cv.get('approved_by') else ''}</div></div>"""]
    for s in m["sections"]:
        out.append(f"<h2>{e(s['title'])}</h2>")
        for b in s["blocks"]:
            t = b["type"]
            if t == "paragraph":
                out.append(f"<p>{e(b['text'])}</p>")
            elif t == "heading3":
                out.append(f"<h3>{e(b['text'])}</h3>")
            elif t == "bullets":
                out.append("<ul>" + "".join(f"<li>{e(i)}</li>" for i in b["items"]) + "</ul>")
            elif t == "table":
                total = sum(b["widths"])
                cols = "".join(f'<col style="width:{w / total * 100:.1f}%">' for w in b["widths"])
                head = "".join(f"<th>{e(h)}</th>" for h in b["header"])
                rows = ""
                for r in b["rows"]:
                    tds = ""
                    for c in r:
                        if isinstance(c, dict) and c.get("severity"):
                            tds += f'<td style="background:{SEV_BG.get(c["severity"], "#fff")};color:{SEV_COLORS.get(c["severity"], "#111")};font-weight:700">{e(c["text"])}</td>'
                        else:
                            tds += f"<td>{e(_cell_text(c))}</td>"
                    rows += f"<tr>{tds}</tr>"
                out.append(f"<table><colgroup>{cols}</colgroup><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>")
    out.append(f'<div class="disc">{e(m["disclaimer"])}</div></div>')
    body = "".join(out)
    return f"<!doctype html><html><head><meta charset='utf-8'><title>{e(cv['title'])}</title></head><body style='margin:0;background:#efede8'>{body}</body></html>" if standalone else body


# ============================================================================= PDF
def render_pdf(m: dict, path: Path) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import KeepTogether, ListFlowable, ListItem, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    cv = m["cover"]
    brand = colors.HexColor(BRAND)
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13, alignment=TA_LEFT, wordWrap="CJK")
    cell = ParagraphStyle("cell", parent=body, fontSize=8, leading=10)
    cellh = ParagraphStyle("cellh", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=26, leading=30, textColor=brand, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=14, textColor=brand, spaceBefore=14, spaceAfter=6, keepWithNext=1)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontName="Helvetica-Bold", fontSize=10.5, textColor=colors.HexColor("#3a3d3b"), spaceBefore=8, spaceAfter=3, keepWithNext=1)
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=10, textColor=colors.HexColor("#6e6c65"))
    page_w, page_h = A4
    margin = 2 * cm
    avail = page_w - 2 * margin
    approved = cv["status"] == "APPROVED"

    def decorate(canvas, doc):
        canvas.saveState()
        if doc.page > 1:
            canvas.setFillColor(brand)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.drawString(margin, page_h - 1.2 * cm, f"{cv['confidentiality']}  |  {cv['title'][:70]}")
            canvas.setFont("Helvetica", 8)
            canvas.drawRightString(page_w - margin, page_h - 1.2 * cm, ("APPROVED by " + str(cv["approved_by"])) if approved else "DRAFT - not approved")
            canvas.setStrokeColor(colors.HexColor("#e2ded4"))
            canvas.line(margin, page_h - 1.4 * cm, page_w - margin, page_h - 1.4 * cm)
        canvas.setFillColor(colors.HexColor("#6e6c65"))
        canvas.setFont("Helvetica", 8)
        canvas.drawString(margin, 1.1 * cm, f"IncidentReplay  |  Case {cv['case_id'][:8]}  |  v{m['version']}")
        canvas.drawRightString(page_w - margin, 1.1 * cm, f"Page {doc.page}")
        if not approved:
            canvas.setFillColor(colors.Color(0.8, 0.1, 0.1, alpha=0.07))
            canvas.setFont("Helvetica-Bold", 90)
            canvas.translate(page_w / 2, page_h / 2)
            canvas.rotate(40)
            canvas.drawCentredString(0, 0, "DRAFT")
        canvas.restoreState()

    story: list = []
    sev_col = colors.HexColor(SEV_COLORS.get(cv["severity"], "#111111"))
    story += [Spacer(1, 3 * cm), Paragraph(f"{cv['confidentiality']} &middot; {xml_escape(cv['report_type'].upper())}", small), Spacer(1, 6),
              Paragraph(xml_escape(cv["title"]), h1), Spacer(1, 10)]
    meta = [["Customer", cv["customer"]], ["Case ID", cv["case_id"]], ["Severity", cv["severity"].upper()], ["Incident start (UTC)", str(cv["incident_start"])],
            ["Analyst", cv["analyst"]], ["Generated (UTC)", m["generated_at"]], ["Version", f"v{m['version']}"],
            ["Status", ("APPROVED by " + str(cv["approved_by"]) + " at " + str(cv["approved_at"])[:19].replace("T", " ") + " UTC") if approved else "DRAFT"]]
    mt = Table([[Paragraph(f"<b>{xml_escape(k)}</b>", body), Paragraph(xml_escape(str(v)), body)] for k, v in meta], colWidths=[4.5 * cm, avail - 4.5 * cm])
    mt.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#ecebe6")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("TEXTCOLOR", (1, 2), (1, 2), sev_col)]))
    story += [mt, Spacer(1, 1 * cm), Paragraph(xml_escape(m["disclaimer"]), small), PageBreak()]

    for s in m["sections"]:
        story.append(Paragraph(xml_escape(s["title"]), h2))
        for b in s["blocks"]:
            t = b["type"]
            if t == "paragraph":
                story.append(Paragraph(xml_escape(b["text"]), body))
                story.append(Spacer(1, 4))
            elif t == "heading3":
                story.append(Paragraph(xml_escape(b["text"]), h3))
            elif t == "bullets":
                bullet = ParagraphStyle("bullet", parent=body, leftIndent=14, bulletIndent=3, spaceAfter=3)
                for i in b["items"]:  # plain Paragraphs (not ListFlowable) so headings can keep-with-next
                    story.append(Paragraph(xml_escape(i), bullet, bulletText="\u2022"))
                story.append(Spacer(1, 4))
            elif t == "table":
                total = sum(b["widths"])
                widths = [avail * w / total for w in b["widths"]]
                data = [[Paragraph(xml_escape(h), cellh) for h in b["header"]]]
                styles = [("BACKGROUND", (0, 0), (-1, 0), brand), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2ded4")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                          ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]), ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]
                for ri, r in enumerate(b["rows"], 1):
                    row = []
                    for ci, c in enumerate(r):
                        if isinstance(c, dict) and c.get("severity"):
                            st = ParagraphStyle("sv", parent=cell, textColor=colors.HexColor(SEV_COLORS.get(c["severity"], "#111")), fontName="Helvetica-Bold")
                            styles.append(("BACKGROUND", (ci, ri), (ci, ri), colors.HexColor(SEV_BG.get(c["severity"], "#fff"))))
                            row.append(Paragraph(xml_escape(c["text"]), st))
                        else:
                            row.append(Paragraph(xml_escape(_cell_text(c)), cell))
                    data.append(row)
                tbl = Table(data, colWidths=widths, repeatRows=1)
                tbl.setStyle(TableStyle(styles))
                story.append(tbl)
                story.append(Spacer(1, 6))
    story += [Spacer(1, 12), Paragraph(xml_escape(m["disclaimer"]), small)]
    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=margin, rightMargin=margin, topMargin=2 * cm, bottomMargin=1.8 * cm,
                            title=cv["title"], author="IncidentReplay", subject=cv["report_type"])
    doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    _ = KeepTogether  # imported for potential future use


# ============================================================================= DOCX
def render_docx(m: dict, path: Path) -> None:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    cv = m["cover"]
    doc = Document()
    sec = doc.sections[0]
    sec.left_margin = sec.right_margin = Cm(2)
    doc.styles["Normal"].font.name = "Calibri"
    doc.styles["Normal"].font.size = Pt(10)
    avail_cm = 21 - 4

    def shade(cell, hex_color: str) -> None:
        tcPr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), hex_color.lstrip("#"))
        tcPr.append(shd)

    def field(run, instr: str) -> None:
        for kind, text in (("begin", None), (None, instr), ("end", None)):
            if kind:
                el = OxmlElement("w:fldChar")
                el.set(qn("w:fldCharType"), kind)
            else:
                el = OxmlElement("w:instrText")
                el.set(qn("xml:space"), "preserve")
                el.text = text
            run._r.append(el)

    status_text = f"APPROVED by {cv['approved_by']}" if cv["status"] == "APPROVED" else "DRAFT - not approved"
    hp = sec.header.paragraphs[0]
    hp.text = f"{cv['confidentiality']}  |  {cv['title'][:70]}  |  {status_text}"
    hp.runs[0].font.size = Pt(8)
    hp.runs[0].font.color.rgb = RGBColor.from_string(BRAND.lstrip("#"))
    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    r = fp.add_run(f"IncidentReplay | v{m['version']} | Page ")
    r.font.size = Pt(8)
    field(fp.add_run(), "PAGE")

    p = doc.add_paragraph()
    run = p.add_run(f"{cv['confidentiality']} · {cv['report_type'].upper()}")
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor(0x6E, 0x6C, 0x65)
    t = doc.add_heading(cv["title"], level=0)
    for r_ in t.runs:
        r_.font.color.rgb = RGBColor.from_string(BRAND.lstrip("#"))
    meta = [("Customer", cv["customer"]), ("Case ID", cv["case_id"]), ("Severity", cv["severity"].upper()), ("Incident start (UTC)", str(cv["incident_start"])),
            ("Analyst", cv["analyst"]), ("Generated (UTC)", m["generated_at"]), ("Version", f"v{m['version']}"), ("Status", status_text)]
    mt = doc.add_table(rows=0, cols=2)
    mt.style = "Table Grid"
    for k, v in meta:
        cells = mt.add_row().cells
        cells[0].text, cells[1].text = k, str(v)
        cells[0].paragraphs[0].runs[0].bold = True
        shade(cells[0], "#f1f5f9")
        cells[0].width, cells[1].width = Cm(4.5), Cm(avail_cm - 4.5)
    doc.add_paragraph()
    dp = doc.add_paragraph(m["disclaimer"])
    dp.runs[0].font.size = Pt(8)
    dp.runs[0].italic = True
    doc.add_page_break()

    for s in m["sections"]:
        doc.add_heading(s["title"], level=1)
        for b in s["blocks"]:
            t = b["type"]
            if t == "paragraph":
                doc.add_paragraph(b["text"])
            elif t == "heading3":
                doc.add_heading(b["text"], level=3)
            elif t == "bullets":
                for i in b["items"]:
                    doc.add_paragraph(i, style="List Bullet")
            elif t == "table":
                total = sum(b["widths"])
                tbl = doc.add_table(rows=1, cols=len(b["header"]))
                tbl.style = "Table Grid"
                tbl.autofit = False
                widths = [Cm(avail_cm * w / total) for w in b["widths"]]
                for ci, h in enumerate(b["header"]):
                    c = tbl.rows[0].cells[ci]
                    c.text = h
                    shade(c, BRAND)
                    c.paragraphs[0].runs[0].font.color.rgb = RGBColor(255, 255, 255)
                    c.paragraphs[0].runs[0].bold = True
                    c.paragraphs[0].runs[0].font.size = Pt(8)
                    c.width = widths[ci]
                for r_ in b["rows"]:
                    cells = tbl.add_row().cells
                    for ci, c in enumerate(r_):
                        cells[ci].text = _cell_text(c)
                        cells[ci].width = widths[ci]
                        if cells[ci].paragraphs[0].runs:
                            cells[ci].paragraphs[0].runs[0].font.size = Pt(8)
                        if isinstance(c, dict) and c.get("severity"):
                            shade(cells[ci], SEV_BG.get(c["severity"], "#ffffff"))
                            cells[ci].paragraphs[0].runs[0].bold = True
                            cells[ci].paragraphs[0].runs[0].font.color.rgb = RGBColor.from_string(SEV_COLORS.get(c["severity"], "#111111").lstrip("#"))
                doc.add_paragraph()
    d2 = doc.add_paragraph(m["disclaimer"])
    d2.runs[0].font.size = Pt(8)
    d2.runs[0].italic = True
    doc.save(str(path))
