"""
fortigate_reports.py - Report writers for fortigate_audit.py: HTML, Word (.docx) and PDF.

All three use only the Python standard library:
  * HTML is a single self-contained file.
  * Word documents are built directly as Office Open XML (a zip of XML parts).
  * PDF is made by printing the HTML report with Microsoft Edge (or Chrome) in headless mode,
    which is present on every Windows 10/11 machine.

`results` everywhere is a list of (path, meta, findings) tuples, as produced by fortigate_audit.
"""
from __future__ import annotations

import datetime
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from xml.sax.saxutils import escape as _xml_escape

import fortigate_audit as engine

TOOL_NAME = "FortiGate Auditor"
TOOL_VERSION = "1.0"
TOOL_AUTHOR = "F1lby"
TOOL_URL = "https://github.com/f1lby/"
TOOL_LICENCE = "CC0 1.0 Universal"
SEVERITIES = engine.SEVERITIES
SEV_HEX = {"critical": "B91C1C", "high": "C2410C", "medium": "A16207", "low": "1D4ED8", "info": "4B5563"}
FOOTNOTE = (engine.NOTE + " CLI examples are illustrative: adapt names and addresses, and test changes "
            "in a maintenance window.")


def device_name(path: str, meta: dict) -> str:
    return meta.get("hostname") or os.path.basename(path)


def _now() -> str:
    return datetime.datetime.now().strftime("%d %B %Y, %H:%M")


def _paragraphs(text: str):
    """Split detailed text into ('cli', block) and ('text', paragraph) parts."""
    for para in text.split("\n\n"):
        yield ("cli" if engine.is_cli_block(para) else "text"), para


# =========================================================================== HTML

REPORT_CSS = """
*{box-sizing:border-box}body{margin:0;font-family:"Segoe UI",Arial,sans-serif;color:#1f2937;background:#f3f4f6;line-height:1.45}
header{background:#1f2937;color:#fff;padding:28px 40px}header h1{margin:0 0 6px;font-size:24px;font-weight:600}
header p{margin:0;color:#cbd5e1;font-size:13px}main{max-width:1240px;margin:0 auto;padding:24px 40px}
.device{background:#fff;border-radius:8px;box-shadow:0 1px 3px rgba(0,0,0,.08);padding:20px 24px;margin-bottom:24px}
.device>h2{margin:0 0 4px;font-size:20px}.meta{margin:0 0 14px;color:#6b7280;font-size:13px}
h3.part{font-size:15px;margin:26px 0 10px;padding-bottom:6px;border-bottom:2px solid #e5e7eb}
.chips{margin-bottom:8px}.chip,.badge{display:inline-block;border-radius:999px;color:#fff;font-size:12px;font-weight:600}
.chip{padding:4px 12px;margin-right:6px}.badge{padding:2px 10px;white-space:nowrap}
.critical{background:#b91c1c}.high{background:#c2410c}.medium{background:#a16207}.low{background:#1d4ed8}.info{background:#4b5563}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:#6b7280;font-weight:600;
border-bottom:2px solid #e5e7eb;padding:8px}td{border-bottom:1px solid #eef0f2;padding:9px 8px;vertical-align:top}
td.id{font-family:Consolas,monospace;white-space:nowrap}td.id a{color:#1d4ed8;text-decoration:none}
.none{color:#6b7280}
.finding{border:1px solid #e5e7eb;border-left-width:5px;border-radius:6px;padding:14px 18px;margin:14px 0}
.finding.critical,.finding.high,.finding.medium,.finding.low,.finding.info{background:#fff}
.finding.critical{border-left-color:#b91c1c}.finding.high{border-left-color:#c2410c}
.finding.medium{border-left-color:#a16207}.finding.low{border-left-color:#1d4ed8}.finding.info{border-left-color:#4b5563}
.finding h4{margin:0 0 6px;font-size:16px}.finding h4 .id{font-family:Consolas,monospace;color:#6b7280;font-weight:400;font-size:13px}
.finding h5{margin:14px 0 4px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#4b5563}
.finding p{margin:4px 0 8px;font-size:14px}
dl.facts{display:grid;grid-template-columns:110px 1fr;gap:3px 12px;margin:8px 0;font-size:13px}
dl.facts dt{color:#6b7280;font-weight:600}dl.facts dd{margin:0}
.glance{background:#f8fafc;border-radius:6px;padding:8px 12px}
code{font-family:Consolas,monospace;font-size:12.5px}
pre{background:#f3f4f6;border-radius:6px;padding:10px 14px;font-family:Consolas,monospace;font-size:12.5px;overflow-x:auto;margin:6px 0 10px;white-space:pre-wrap}
ul.refs{margin:4px 0 0;padding-left:20px;font-size:13px}ul.refs a{color:#1d4ed8}
footer{color:#6b7280;font-size:12px;padding:8px 0 32px}
@page{size:A4;margin:12mm 12mm 14mm}
@media print{*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{background:#fff;font-size:11px;line-height:1.4}header{padding:14px 18px}header h1{font-size:20px}
main{max-width:none;padding:10px 0}
.device{box-shadow:none;border:none;border-radius:0;padding:0;margin:0}
.device+.device{break-before:page}.device>h2{font-size:17px;margin-top:6px}
table{font-size:10px}td,th{padding:5px 4px}.badge,.chip{font-size:10px}
.finding{padding:10px 12px;margin:10px 0;break-inside:auto}
.finding h4{font-size:13px;break-after:avoid}.finding h5{font-size:10.5px;margin-top:10px;break-after:avoid}
.finding p,dl.facts{font-size:11px}pre{font-size:9.5px;padding:7px 10px;break-inside:avoid}
dl.facts{break-inside:avoid}tr{break-inside:avoid}h3.part{break-after:avoid;font-size:13px}
ul.refs{font-size:10.5px}}
"""


def _html_long(text: str) -> str:
    esc, parts = html.escape, []
    for kind, para in _paragraphs(text):
        if kind == "cli":
            parts.append(f"<pre>{esc(para)}</pre>")
        else:
            parts.append("<p>" + "<br>".join(esc(line) for line in para.splitlines()) + "</p>")
    return "".join(parts)


def render_html(results, scope_text: str = "") -> str:
    esc = html.escape
    out = [f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
           f'<title>FortiGate configuration audit</title><style>{REPORT_CSS}</style></head><body>'
           f'<header><h1>FortiGate configuration audit</h1>'
           f'<p>Generated {esc(_now())} by {TOOL_NAME} {TOOL_VERSION}. {esc(scope_text)}</p></header><main>']
    n = 0
    for path, meta, findings in results:
        counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
        chips = "".join(f'<span class="chip {s}">{counts[s]} {s.title()}</span>' for s in SEVERITIES)
        build = f" build {esc(meta['build'])}" if meta.get("build") else ""
        out.append(f'<section class="device"><h2>{esc(device_name(path, meta))}</h2>'
                   f'<p class="meta">File: {esc(path)} &middot; Model: {esc(meta.get("model") or "-")} '
                   f'&middot; FortiOS: {esc(meta.get("version") or "-")}{build}</p><div class="chips">{chips}</div>')
        if not findings:
            out.append('<p class="none">No findings match the selected filters.</p></section>')
            continue
        start = n
        out.append('<h3 class="part">Summary of findings</h3>'
                   "<table><thead><tr><th>Severity</th><th>ID</th><th>Finding</th><th>Description</th>"
                   "<th>Risk</th><th>Remediation</th></tr></thead><tbody>")
        for i, f in enumerate(findings, start):
            out.append(f'<tr><td><span class="badge {f.severity}">{f.severity.title()}</span></td>'
                       f'<td class="id"><a href="#f{i}">{esc(f.check_id)}</a></td>'
                       f'<td><strong>{esc(f.title)}</strong></td><td>{esc(f.summary)}</td>'
                       f'<td>{esc(f.risk_summary)}</td><td>{esc(f.fix_summary or f.recommendation)}</td></tr>')
        out.append("</tbody></table>")
        out.append('<h3 class="part">Detailed findings</h3>')
        for i, f in enumerate(findings, start):
            refs = "".join(f'<li><a href="{esc(r["url"], quote=True)}">{esc(r["title"])}</a></li>'
                           for r in f.references)
            out.append(
                f'<article class="finding {f.severity}" id="f{i}">'
                f'<h4><span class="badge {f.severity}">{f.severity.title()}</span> {esc(f.title)} '
                f'<span class="id">{esc(f.check_id)}</span></h4>'
                f'<dl class="facts glance"><dt>Description</dt><dd>{esc(f.summary)}</dd>'
                f'<dt>Risk</dt><dd>{esc(f.risk_summary)}</dd>'
                f'<dt>Remediation</dt><dd>{esc(f.fix_summary or f.recommendation)}</dd></dl>'
                f'<dl class="facts"><dt>Location</dt><dd><code>{esc(f.location)}</code></dd>'
                f'<dt>Evidence</dt><dd>{esc(f.detail)}</dd></dl>'
                + (f"<h5>Description</h5>{_html_long(f.description)}" if f.description else "")
                + (f"<h5>Risk</h5>{_html_long(f.risk)}" if f.risk else "")
                + (f"<h5>Remediation</h5>{_html_long(f.remediation)}" if f.remediation else "")
                + (f'<h5>More information (Fortinet)</h5><ul class="refs">{refs}</ul>' if refs else "")
                + "</article>")
        n = start + len(findings)
        out.append("</section>")
    out.append(f"<footer>{esc(FOOTNOTE)}</footer></main></body></html>\n")
    return "".join(out)


# =========================================================================== PDF

class PdfError(RuntimeError):
    pass


def find_browser() -> str | None:
    """Locate Microsoft Edge (or Google Chrome) for headless PDF printing."""
    candidates = []
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
        if base:
            candidates += [os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                           os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")]
    for c in candidates:
        if os.path.isfile(c):
            return c
    for name in ("msedge", "chrome", "google-chrome", "chromium"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _pdf_complete(path: str) -> bool:
    """True once the browser has finished writing a PDF (it ends with the %%EOF marker)."""
    try:
        if os.path.getsize(path) < 100:
            return False
        with open(path, "rb") as fh:
            fh.seek(-1024, os.SEEK_END)
            return b"%%EOF" in fh.read()
    except OSError:
        return False


def write_pdf(results, target: str, scope_text: str = "", timeout: int = 120) -> None:
    """Print the HTML report to PDF with a headless browser. Raises PdfError on failure.

    Some Edge versions hand the job to another process and return straight away, so this waits
    for the finished PDF to appear rather than trusting the launcher's exit.
    """
    browser = find_browser()
    if not browser:
        raise PdfError("Microsoft Edge or Google Chrome is needed to create PDFs, and neither was found. "
                       "Export an HTML report and print it to PDF instead.")
    target = os.path.abspath(target)
    tmp = tempfile.mkdtemp(prefix="fgaudit-pdf-")
    try:
        page = os.path.join(tmp, "report.html")
        out = os.path.join(tmp, "report.pdf")
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(render_html(results, scope_text))
        cmd = [browser, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
               "--disable-extensions", f"--user-data-dir={os.path.join(tmp, 'profile')}",
               "--no-pdf-header-footer", "--print-to-pdf-no-header", f"--print-to-pdf={out}",
               "file:///" + page.replace("\\", "/")]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        deadline = time.monotonic() + timeout
        try:
            subprocess.run(cmd, timeout=timeout, capture_output=True, creationflags=flags, check=False)
        except subprocess.TimeoutExpired as exc:
            raise PdfError("The browser took too long to create the PDF.") from exc
        except OSError as exc:
            raise PdfError(f"Could not start {os.path.basename(browser)}: {exc}") from exc
        while not _pdf_complete(out):
            if time.monotonic() > deadline:
                raise PdfError("The browser did not produce a PDF.")
            time.sleep(0.25)
        for _ in range(20):  # the browser may still hold the file briefly
            try:
                shutil.copyfile(out, target)
                break
            except PermissionError:
                time.sleep(0.25)
        else:
            shutil.copyfile(out, target)
    finally:
        _remove_later(tmp)


def _remove_later(folder: str) -> None:
    """Delete the temporary folder; the headless browser can hold its profile for a few seconds."""
    for _ in range(12):  # try for up to ~3 s here, so a command-line run that exits next still cleans up
        shutil.rmtree(folder, ignore_errors=True)
        if not os.path.exists(folder):
            return
        time.sleep(0.25)

    def worker():
        for _ in range(40):
            shutil.rmtree(folder, ignore_errors=True)
            if not os.path.exists(folder):
                return
            time.sleep(0.5)
    threading.Thread(target=worker, daemon=True).start()


# =========================================================================== Word (.docx)

_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_HYPERLINK = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
_BAD_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
PAGE_W, PAGE_H, MARGIN = 11906, 16838, 1000          # A4 portrait, twips
TEXT_W = PAGE_W - 2 * MARGIN


def _x(text) -> str:
    return _xml_escape(_BAD_XML.sub("", str(text)), {'"': "&quot;"})


class _Docx:
    """A tiny Office Open XML writer: paragraphs, runs, tables and hyperlinks."""

    def __init__(self):
        self.body: list[str] = []
        self.links: list[str] = []

    # ---- inline
    @staticmethod
    def run(text, bold=False, italic=False, color=None, size=None, font=None, style=None, shade=None) -> str:
        props = ""
        if style:
            props += f'<w:rStyle w:val="{style}"/>'
        if font:
            props += f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>'
        if bold:
            props += "<w:b/>"
        if italic:
            props += "<w:i/>"
        if color:
            props += f'<w:color w:val="{color}"/>'
        if size:
            props += f'<w:sz w:val="{size * 2}"/><w:szCs w:val="{size * 2}"/>'
        if shade:
            props += f'<w:shd w:val="clear" w:color="auto" w:fill="{shade}"/>'
        parts = []
        for i, line in enumerate(str(text).split("\n")):
            if i:
                parts.append("<w:br/>")
            parts.append(f'<w:t xml:space="preserve">{_x(line)}</w:t>')
        return f"<w:r>{'<w:rPr>' + props + '</w:rPr>' if props else ''}{''.join(parts)}</w:r>"

    def link(self, text, url) -> str:
        self.links.append(url)
        rid = f"rIdL{len(self.links)}"
        return f'<w:hyperlink r:id="{rid}" w:history="1">{self.run(text, style="Hyperlink")}</w:hyperlink>'

    # ---- blocks
    @staticmethod
    def para(runs, style=None, keep_next=False, align=None, space_after=None, indent=None) -> str:
        props = ""
        if style:
            props += f'<w:pStyle w:val="{style}"/>'
        if keep_next:
            props += "<w:keepNext/>"
        if space_after is not None:
            props += f'<w:spacing w:after="{space_after}"/>'
        if indent:
            props += f'<w:ind w:left="{indent}"/>'
        if align:
            props += f'<w:jc w:val="{align}"/>'
        if isinstance(runs, str) and not runs.startswith("<w:"):
            runs = _Docx.run(runs)
        return f"<w:p>{'<w:pPr>' + props + '</w:pPr>' if props else ''}{runs}</w:p>"

    def add(self, xml: str):
        self.body.append(xml)

    @staticmethod
    def table(rows, widths, header=False, borders=True, cell_margin=80) -> str:
        """rows: list of rows; each cell is (paragraphs_xml, fill_hex_or_None)."""
        grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
        border = ('<w:tblBorders>' + "".join(
            f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="D1D5DB"/>'
            for side in ("top", "left", "bottom", "right", "insideH", "insideV")) + "</w:tblBorders>"
            if borders else "")
        out = [f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/>{border}'
               f'<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="{cell_margin}" w:type="dxa"/>'
               f'<w:left w:w="100" w:type="dxa"/><w:bottom w:w="{cell_margin}" w:type="dxa"/>'
               f'<w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>{grid}</w:tblGrid>']
        for r, row in enumerate(rows):
            tr = "<w:trPr><w:cantSplit/>" + ("<w:tblHeader/>" if header and r == 0 else "") + "</w:trPr>"
            cells = []
            for (content, fill), w in zip(row, widths):
                shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ""
                cells.append(f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shd}</w:tcPr>{content}</w:tc>')
            out.append(f"<w:tr>{tr}{''.join(cells)}</w:tr>")
        out.append("</w:tbl>")
        return "".join(out)

    # ---- package
    def save(self, target: str, title: str):
        body = "".join(self.body) + _Docx.para("")
        sect = (f'<w:sectPr><w:footerReference w:type="default" r:id="rIdFooter"/>'
                f'<w:pgSz w:w="{PAGE_W}" w:h="{PAGE_H}"/><w:pgMar w:top="{MARGIN}" w:right="{MARGIN}" '
                f'w:bottom="{MARGIN}" w:left="{MARGIN}" w:header="500" w:footer="500" w:gutter="0"/></w:sectPr>')
        document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                    f'<w:document xmlns:w="{_W}" xmlns:r="{_R}"><w:body>{body}{sect}</w:body></w:document>')
        rels = "".join(f'<Relationship Id="rIdL{i}" Type="{_HYPERLINK}" Target="{_x(u)}" TargetMode="External"/>'
                       for i, u in enumerate(self.links, 1))
        doc_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                    '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                    'relationships/styles" Target="styles.xml"/>'
                    '<Relationship Id="rIdFooter" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                    f'relationships/footer" Target="footer1.xml"/>{rels}</Relationships>')
        footer = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:ftr xmlns:w="{_W}" xmlns:r="{_R}">'
                  '<w:p><w:pPr><w:pStyle w:val="Footer"/><w:jc w:val="right"/></w:pPr>'
                  f'{_Docx.run("FortiGate configuration audit  |  Page ", color="6B7280")}'
                  '<w:fldSimple w:instr=" PAGE "><w:r><w:rPr><w:color w:val="6B7280"/></w:rPr><w:t>1</w:t></w:r>'
                  '</w:fldSimple></w:p></w:ftr>')
        core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
                'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                f'<dc:title>{_x(title)}</dc:title><dc:creator>{TOOL_NAME} {TOOL_VERSION}</dc:creator>'
                f'<dcterms:created xsi:type="dcterms:W3CDTF">'
                f'{datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}</dcterms:created>'
                '</cp:coreProperties>')
        content_types = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-'
            'officedocument.wordprocessingml.document.main+xml"/>'
            '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-'
            'officedocument.wordprocessingml.styles+xml"/>'
            '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-'
            'officedocument.wordprocessingml.footer+xml"/>'
            '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-'
            'package.core-properties+xml"/></Types>')
        root_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                     '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                     '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                     'relationships/officeDocument" Target="word/document.xml"/>'
                     '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/'
                     'metadata/core-properties" Target="docProps/core.xml"/></Relationships>')
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", content_types)
            z.writestr("_rels/.rels", root_rels)
            z.writestr("docProps/core.xml", core)
            z.writestr("word/document.xml", document)
            z.writestr("word/styles.xml", _STYLES)
            z.writestr("word/footer1.xml", footer)
            z.writestr("word/_rels/document.xml.rels", doc_rels)


def _style(sid, name, kind="paragraph", ppr="", rpr="", based="Normal", extra="") -> str:
    based_xml = f'<w:basedOn w:val="{based}"/>' if based else ""
    return (f'<w:style w:type="{kind}" w:styleId="{sid}"><w:name w:val="{name}"/>{based_xml}{extra}'
            f'<w:qFormat/>{"<w:pPr>" + ppr + "</w:pPr>" if ppr else ""}{"<w:rPr>" + rpr + "</w:rPr>" if rpr else ""}'
            "</w:style>")


_STYLES = (
    f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="{_W}">'
    '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri" '
    'w:eastAsia="Calibri"/><w:sz w:val="20"/><w:szCs w:val="20"/><w:color w:val="1F2937"/><w:lang w:val="en-GB"/>'
    '</w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="80" w:line="264" w:lineRule="auto"/>'
    '</w:pPr></w:pPrDefault></w:docDefaults>'
    + _style("Normal", "Normal", based=None, extra="<w:uiPriority w:val='0'/>".replace("'", '"'))
    + _style("Title", "Title", ppr='<w:spacing w:after="60"/>', rpr='<w:b/><w:sz w:val="40"/><w:color w:val="111827"/>')
    + _style("Subtitle", "Subtitle", ppr='<w:spacing w:after="240"/>', rpr='<w:color w:val="6B7280"/>')
    + _style("Heading1", "heading 1", ppr='<w:keepNext/><w:pageBreakBefore/><w:spacing w:before="0" w:after="80"/>'
             '<w:outlineLvl w:val="0"/>', rpr='<w:b/><w:sz w:val="32"/><w:color w:val="111827"/>')
    + _style("Heading2", "heading 2", ppr='<w:keepNext/><w:spacing w:before="320" w:after="120"/>'
             '<w:pBdr><w:bottom w:val="single" w:sz="8" w:space="2" w:color="E5E7EB"/></w:pBdr><w:outlineLvl w:val="1"/>',
             rpr='<w:b/><w:sz w:val="26"/><w:color w:val="111827"/>')
    + _style("Heading3", "heading 3", ppr='<w:keepNext/><w:spacing w:before="280" w:after="80"/><w:outlineLvl w:val="2"/>',
             rpr='<w:b/><w:sz w:val="23"/><w:color w:val="111827"/>')
    + _style("Label", "Section Label", ppr='<w:keepNext/><w:spacing w:before="140" w:after="40"/>',
             rpr='<w:b/><w:caps/><w:sz w:val="17"/><w:color w:val="4B5563"/>')
    + _style("Code", "Code Block", ppr='<w:spacing w:before="40" w:after="120" w:line="240" w:lineRule="auto"/>'
             '<w:shd w:val="clear" w:color="auto" w:fill="F3F4F6"/><w:ind w:left="200" w:right="200"/>',
             rpr='<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/><w:sz w:val="17"/>')
    + _style("Small", "Small Text", rpr='<w:sz w:val="16"/><w:color w:val="6B7280"/>')
    + _style("TableText", "Table Text", ppr='<w:spacing w:after="0" w:line="240" w:lineRule="auto"/>',
             rpr='<w:sz w:val="17"/>')
    + _style("Footer", "footer", rpr='<w:sz w:val="16"/>')
    + _style("Hyperlink", "Hyperlink", kind="character", based=None,
             rpr='<w:color w:val="1D4ED8"/><w:u w:val="single"/>')
    + "</w:styles>"
)


def write_docx(results, target: str, scope_text: str = "") -> None:
    d = _Docx()
    P, R = _Docx.para, _Docx.run
    d.add(P(R("FortiGate configuration audit"), style="Title"))
    d.add(P(R(f"Generated {_now()} by {TOOL_NAME} {TOOL_VERSION}. {scope_text}".strip()), style="Subtitle"))

    # Overview of all devices
    total = {s: sum(f.severity == s for _, _, fs in results for f in fs) for s in SEVERITIES}
    d.add(P(R("Overview"), style="Heading2"))
    w = [2600, 1900, 1100] + [int((TEXT_W - 5600) / 5)] * 5
    head = [(P(R(t, bold=True, size=9), style="TableText"), "F3F4F6")
            for t in ("Device", "Model", "FortiOS")] + \
           [(P(R(s.title(), bold=True, size=9, color="FFFFFF"), style="TableText", align="center"), SEV_HEX[s])
            for s in SEVERITIES]
    rows = [head]
    for path, meta, fs in results:
        rows.append([(P(R(device_name(path, meta), bold=True), style="TableText"), None),
                     (P(R(meta.get("model") or "-"), style="TableText"), None),
                     (P(R(meta.get("version") or "-"), style="TableText"), None)] +
                    [(P(R(str(sum(f.severity == s for f in fs))), style="TableText", align="center"), None)
                     for s in SEVERITIES])
    rows.append([(P(R("Total", bold=True), style="TableText"), "F9FAFB"), (P(""), "F9FAFB"), (P(""), "F9FAFB")] +
                [(P(R(str(total[s]), bold=True), style="TableText", align="center"), "F9FAFB") for s in SEVERITIES])
    d.add(_Docx.table(rows, w, header=True))

    for path, meta, findings in results:
        d.add(P(R(device_name(path, meta)), style="Heading1"))
        build = f" build {meta['build']}" if meta.get("build") else ""
        d.add(P(R(f"File: {path}   |   Model: {meta.get('model') or '-'}   |   "
                  f"FortiOS: {meta.get('version') or '-'}{build}", color="6B7280", size=9)))
        counts = [R(f" {sum(f.severity == s for f in findings)} {s.title()} ", bold=True, color="FFFFFF",
                    size=9, shade=SEV_HEX[s]) + R("  ") for s in SEVERITIES]
        d.add(P("".join(counts), space_after=120))
        if not findings:
            d.add(P(R("No findings match the selected filters.", italic=True, color="6B7280")))
            continue

        # Summary table
        d.add(P(R("Summary of findings"), style="Heading2"))
        w = [1000, 1200, 1750, 1950, 1950, TEXT_W - 7850]
        rows = [[(P(R(t, bold=True, size=9), style="TableText"), "F3F4F6")
                 for t in ("Severity", "ID", "Finding", "Description", "Risk", "Remediation")]]
        for f in findings:
            rows.append([
                (P(R(f.severity.title(), bold=True, color="FFFFFF", size=9), style="TableText"), SEV_HEX[f.severity]),
                (P(R(f.check_id, font="Consolas", size=8), style="TableText"), None),
                (P(R(f.title, bold=True), style="TableText"), None),
                (P(R(f.summary), style="TableText"), None),
                (P(R(f.risk_summary), style="TableText"), None),
                (P(R(f.fix_summary or f.recommendation), style="TableText"), None)])
        d.add(_Docx.table(rows, w, header=True))

        # Detailed findings
        d.add(P(R("Detailed findings"), style="Heading2"))
        for f in findings:
            d.add(P(R(f" {f.severity.upper()} ", bold=True, color="FFFFFF", shade=SEV_HEX[f.severity], size=10)
                    + R("  " + f.title) + R(f"   {f.check_id}", color="6B7280", font="Consolas", size=9),
                    style="Heading3"))
            facts = [("Description", f.summary), ("Risk", f.risk_summary),
                     ("Remediation", f.fix_summary or f.recommendation), ("Location", f.location),
                     ("Evidence", f.detail)]
            rows = [[(P(R(k, bold=True, color="4B5563"), style="TableText"), "F8FAFC"),
                     (P(R(v, font="Consolas" if k == "Location" else None,
                          size=9 if k == "Location" else None), style="TableText"),
                      "F8FAFC" if k in ("Description", "Risk", "Remediation") else None)]
                    for k, v in facts]
            d.add(_Docx.table(rows, [1500, TEXT_W - 1500], borders=False, cell_margin=40))
            for label, text in (("Description", f.description), ("Risk", f.risk), ("Remediation", f.remediation)):
                if not text:
                    continue
                d.add(P(R(label), style="Label"))
                for kind, para in _paragraphs(text):
                    if kind == "cli":
                        d.add(P(R(para), style="Code"))
                    else:
                        for line in para.splitlines():
                            numbered = re.match(r"\d+\.\s", line)
                            d.add(P(R(line), indent=280 if numbered else None, space_after=60 if numbered else None))
            if f.references:
                d.add(P(R("More information (Fortinet)"), style="Label"))
                for ref in f.references:
                    d.add(P(R("•  ") + d.link(ref["title"], ref["url"]), indent=200, space_after=40))
    d.add(P(R(FOOTNOTE), style="Small"))
    d.save(target, "FortiGate configuration audit")


# =========================================================================== dispatcher

FORMATS = {".html": "HTML report", ".htm": "HTML report", ".docx": "Word document", ".pdf": "PDF",
           ".csv": "CSV", ".json": "JSON", ".txt": "Text"}


def export(results, target: str, scope_text: str = "", detailed_text: bool = True) -> None:
    """Write `results` to `target`; the format follows the file extension."""
    ext = os.path.splitext(target)[1].lower()
    if ext == ".docx":
        write_docx(results, target, scope_text)
    elif ext == ".pdf":
        write_pdf(results, target, scope_text)
    else:
        if ext == ".csv":
            content, encoding = engine.render_csv(results), "utf-8-sig"  # BOM so Excel reads UTF-8
        elif ext == ".json":
            content, encoding = engine.render_json(results), "utf-8"
        elif ext == ".txt":
            content, encoding = engine.render_text(results, detailed=detailed_text), "utf-8"
        elif ext in (".html", ".htm"):
            content, encoding = render_html(results, scope_text), "utf-8"
        else:
            raise ValueError(f"Unsupported report type '{ext}'. Use one of: {', '.join(sorted(FORMATS))}")
        with open(target, "w", encoding=encoding, newline="") as fh:
            fh.write(content)


if __name__ == "__main__":
    sys.exit("Run fortigate_audit.py or fortigate_audit_gui.py instead.")
