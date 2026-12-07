"""theramin's look, shared by the case summary (case_report/page/) and the case server's pages (case_query.py): the
logo (logo.png, 128 px, shown at 30: a shape only, used as a CSS mask filled with the theme's --accent, so it takes
each theme's colour and follows the toggle), the favicon (favicon.png, 64 px, the dark theme's colours), the
light and dark theme (theme.css) and the script that picks the theme and runs its toggle (theme.js). The files are in
case_report/page/, packaged with the summary's own; the images go into each page as data: URLs (the pages' CSP
allows img-src data:, and a summary is one self-contained file)."""
from __future__ import annotations

import base64
import hashlib
import html
from pathlib import Path
from typing import Optional

PAGE_DIR = Path(__file__).resolve().parent / "case_report" / "page"


def _read(name: str) -> str:
    """A page file; "" when it isn't there (a standalone copy of this file without them: pages without the look)."""
    try:
        return (PAGE_DIR / name).read_text(encoding="utf-8")
    except OSError:
        return ""


def _png(name: str) -> str:
    """A page image as a data: URL; "" when it isn't there."""
    try:
        return "data:image/png;base64," + base64.b64encode((PAGE_DIR / name).read_bytes()).decode("ascii")
    except OSError:
        return ""


NAME = "Theramin"   # the name beside the logo
_LOGO = _png("logo.png")
LOGO_IMG = f'<i class="logo" aria-hidden="true" style="--logo:url({_LOGO})"></i>' if _LOGO else ""
FAVICON_LINK = f'<link rel="icon" type="image/png" href="{_png("favicon.png")}">' if _png("favicon.png") else ""
THEME_CSS = _read("theme.css")
THEME_JS = _read("theme.js").strip()
THEME_SCRIPT = f"<script>{THEME_JS}</script>"
# For a Content-Security-Policy that allows this script and no other: script-src {THEME_SCRIPT_SOURCE}
THEME_SCRIPT_SOURCE = "'sha256-" + base64.b64encode(hashlib.sha256(THEME_JS.encode("utf-8")).digest()).decode() + "'"
TOGGLE = '<button class="theme-toggle" type="button" aria-label="Switch between the light and dark theme">☾</button>'


def brand(href: Optional[str] = None) -> str:
    """The logo and the name; a link when href is given."""
    inner = f'{LOGO_IMG}<span>{NAME}</span>'
    if href is None:
        return f'<span class="brand">{inner}</span>'
    return f'<a class="brand" href="{html.escape(href, quote=True)}" title="{NAME}">{inner}</a>'
