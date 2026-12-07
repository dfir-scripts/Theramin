"""The client report's copies: a PDF made on the case server, and the Markdown and PDF kept with the case.

The summary's Client report page builds the report in the browser (script.js reportDoc / reportMarkdown). Served by
the case server it can ask for a PDF (POST /report/pdf) and save copies (POST /report/save, listed by GET
/report/saved, fetched by GET /report/file). The PDF is the page's own print layout: the report's HTML in a page with
the summary's CSS, printed by headless Chromium (chrome-headless-shell, installed by install-forensic-tools.sh). The
HTML the page sends is never printed as sent: `clean()` rebuilds it from an allow-list (the report's own elements,
class attributes, a column's width), so no script, meta refresh, link, image or frame reaches Chromium, and the page
also carries a Content-Security-Policy that loads nothing. (Chromium's own scriptEnabled=false switch can't be used:
with it, chrome-headless-shell's --print-to-pdf writes no file.) Copies go to the case's reports folder: the service's state folder for the case
(/var/lib/theramin-cases/state/<case>/Reports -- the service never writes in case folders), or <case>/Reports for the
one-case server run by hand.
"""
from __future__ import annotations

import html
from html.parser import HTMLParser
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Optional

PAGE_DIR = Path(__file__).resolve().parent / "page"
REPORTS_DIR = "Reports"
MAX_HTML = 4 * 1024 * 1024
PDF_SECONDS = 90
CHROME_PLACES = ["/opt/chrome-headless-shell/chrome-headless-shell"]
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,120}\.(md|pdf)$")
# Nothing loads: no script, no fetch, no image or font from anywhere but the page itself (data: images)
PDF_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:"


class ReportError(Exception):
    """Said to the page as is."""


# The elements reportDoc() writes, and nothing else: no script, style, link, meta, img, iframe, form, a
ALLOWED = {"article", "section", "div", "h1", "h2", "h3", "h4", "p", "dl", "dt", "dd", "table", "colgroup", "col",
           "thead", "tbody", "tr", "th", "td", "pre", "span", "strong", "em", "b", "i", "ul", "ol", "li", "br", "code"}
VOID = {"col", "br"}
DROP_WITH_CONTENT = {"script", "style", "template", "noscript", "title", "head", "iframe", "object", "svg", "math"}
CLASS = re.compile(r"^[A-Za-z0-9 _-]{0,120}$")
COL_WIDTH = re.compile(r"^width:\s*\d{1,3}%;?$")


class _Clean(HTMLParser):
    """Rebuilds HTML from ALLOWED elements: class attributes (plain names), <col style="width:N%">, escaped text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.open: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in DROP_WITH_CONTENT:
            self.skip += 1
            return
        if self.skip or tag not in ALLOWED:
            return
        kept = []
        for k, v in attrs:
            if k == "class" and v and CLASS.match(v):
                kept.append(f' class="{html.escape(v)}"')
            elif k == "style" and tag == "col" and v and COL_WIDTH.match(v.strip()):
                kept.append(f' style="{html.escape(v.strip())}"')
        self.out.append(f"<{tag}{''.join(kept)}>")
        if tag not in VOID:
            self.open.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID and self.open and self.open[-1] == tag:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag in DROP_WITH_CONTENT:
            self.skip = max(0, self.skip - 1)
            return
        if self.skip or tag not in ALLOWED or tag in VOID or tag not in self.open:
            return
        while self.open:
            t = self.open.pop()
            self.out.append(f"</{t}>")
            if t == tag:
                break

    def handle_data(self, data):
        if not self.skip:
            self.out.append(html.escape(data, quote=False))


def clean(report_html: str) -> str:
    """The report's HTML with only ALLOWED elements and attributes (see _Clean); every element closed."""
    c = _Clean()
    c.feed(report_html)
    c.close()
    return "".join(c.out) + "".join(f"</{t}>" for t in reversed(c.open))


def find_chrome() -> Optional[str]:
    """chrome-headless-shell: THERAMIN_CHROME, the installer's place, else on PATH."""
    env = os.environ.get("THERAMIN_CHROME")
    if env:
        return env if os.access(env, os.X_OK) else None
    for p in CHROME_PLACES:
        if os.access(p, os.X_OK):
            return p
    return shutil.which("chrome-headless-shell")


def page_css() -> str:
    """The summary's theme and layout CSS: the report's print rules are in style.css."""
    return "\n".join((PAGE_DIR / f).read_text(encoding="utf-8") for f in ("theme.css", "style.css"))


def wrap(report_html: str, title: str) -> str:
    """A whole page around the report's article, printed as the summary prints it (body.reportmode, light theme)."""
    return ("<!doctype html><html lang='en' data-theme='light'><head><meta charset='utf-8'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"{PDF_CSP}\">"
            f"<title>{html.escape(title)}</title><style>{page_css()}</style></head>"
            f"<body class='reportmode'><main id='main'>{clean(report_html)}</main></body></html>")


def render_pdf(report_html: str, title: str = "Report", chrome: Optional[str] = None) -> bytes:
    """The report as PDF bytes; ReportError when it can't be made."""
    if not isinstance(report_html, str) or not report_html.strip():
        raise ReportError("No report to print")
    if len(report_html.encode("utf-8")) > MAX_HTML:
        raise ReportError(f"The report is larger than {MAX_HTML // 1048576} MB")
    chrome = chrome or find_chrome()
    if not chrome:
        raise ReportError("This server has no chrome-headless-shell to make PDFs (install-forensic-tools.sh installs it); "
                          "Print / Save as PDF in the browser makes the same PDF")
    with tempfile.TemporaryDirectory(prefix="th-report-") as tmp:
        page, pdf = Path(tmp) / "report.html", Path(tmp) / "report.pdf"
        page.write_text(wrap(report_html, title), encoding="utf-8")
        cmd = [chrome, "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-extensions",
               f"--user-data-dir={tmp}/profile", "--no-pdf-header-footer",
               f"--print-to-pdf={pdf}", page.as_uri()]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=PDF_SECONDS, env={**os.environ, "HOME": tmp})
        except subprocess.TimeoutExpired:
            raise ReportError(f"Making the PDF took longer than {PDF_SECONDS} s") from None
        except OSError as exc:
            raise ReportError(f"chrome-headless-shell didn't start: {exc}") from None
        if not pdf.exists() or pdf.stat().st_size == 0:
            raise ReportError("chrome-headless-shell wrote no PDF: " + (r.stderr.strip().splitlines() or ["no output"])[-1][:300])
        return pdf.read_bytes()


def file_stem(title: str) -> str:
    """A file name from the report's title and the time: 'Forensic triage report CASE 2026-11-11T1805Z'."""
    stem = re.sub(r"\s+", " ", re.sub(r"[^A-Za-z0-9 ._-]+", " ", title or "report")).strip(" ._-")[:80] or "report"
    return f"{stem} {time.strftime('%Y-%m-%dT%H%MZ', time.gmtime())}"


def save(folder: Path, title: str, markdown: Optional[str], report_html: Optional[str]) -> dict:
    """Markdown and/or PDF copies in folder (made if needed): {"saved": [names], "pdf_error": text or None}."""
    if not markdown and not report_html:
        raise ReportError("Nothing to save")
    folder.mkdir(parents=True, exist_ok=True)
    stem, saved, pdf_error = file_stem(title), [], None
    if markdown:
        if len(markdown.encode("utf-8")) > MAX_HTML:
            raise ReportError(f"The Markdown is larger than {MAX_HTML // 1048576} MB")
        _write(folder / f"{stem}.md", markdown.encode("utf-8"))
        saved.append(f"{stem}.md")
    if report_html:
        try:
            _write(folder / f"{stem}.pdf", render_pdf(report_html, title))
            saved.append(f"{stem}.pdf")
        except ReportError as exc:
            pdf_error = str(exc)
    return {"saved": saved, "pdf_error": pdf_error, "folder": str(folder)}


def _write(path: Path, data: bytes) -> None:
    new = path.with_name(path.name + ".new")
    new.write_bytes(data)
    os.chmod(new, 0o640)
    new.replace(path)


def saved(folder: Optional[Path]) -> list[dict]:
    """The copies kept for the case, newest first: name, kind, size, modified (UTC)."""
    if folder is None or not folder.is_dir():
        return []
    out = []
    for p in folder.iterdir():
        if p.is_file() and not p.is_symlink() and NAME.match(p.name):
            st = p.stat()
            out.append({"name": p.name, "kind": p.suffix[1:], "size": st.st_size,
                        "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime))})
    return sorted(out, key=lambda x: x["modified"], reverse=True)


def saved_file(folder: Optional[Path], name: str) -> Optional[Path]:
    """One kept copy by its name (only a plain .md/.pdf name in the folder itself), or None."""
    if folder is None or not NAME.match(name or ""):
        return None
    p = folder / name
    try:
        if p.is_file() and not p.is_symlink() and p.resolve().parent == folder.resolve():
            return p
    except OSError:
        return None
    return None


__all__ = ["clean", "MAX_HTML", "REPORTS_DIR", "ReportError", "file_stem", "find_chrome", "page_css", "render_pdf", "save",
           "saved", "saved_file", "wrap"]
