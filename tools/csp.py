#!/usr/bin/env python3
"""Pone en cada página una política de seguridad de contenido (CSP).

GitHub Pages no deja mandar cabeceras propias, así que la política va en un
<meta>. Solo se ejecuta el código que ya está en la página: cada <script> se
autoriza por su huella SHA-256, y cualquier otro (inyectado o de fuera) lo
bloquea el navegador.

  python3 tools/csp.py          reescribe las páginas
  python3 tools/csp.py --check  falla si alguna quedó desfasada

Hay que ejecutarlo después de tocar cualquier <script> de una página.
"""
import base64
import hashlib
import html
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.S | re.I)
HANDLER = re.compile(r"""\son[a-z]+="([^"]*)\"""", re.I)
META = re.compile(r'[ \t]*<meta http-equiv="Content-Security-Policy"[^>]*>\n?(?:[ \t]*<meta name="referrer"[^>]*>\n?)?')
CHARSET = re.compile(r'([ \t]*)<meta charset="?utf-8"?\s*/?>\n?', re.I)


def sha(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def policy(page: str) -> str:
    scripts = {sha(m.group(2)) for m in SCRIPT.finditer(page) if "json" not in m.group(1)}
    bare = SCRIPT.sub("", page)
    handlers = {sha(html.unescape(h)) for h in HANDLER.findall(bare)}
    src = sorted(scripts) + (["'unsafe-hashes'"] + sorted(handlers) if handlers else [])
    return "; ".join([
        "default-src 'none'",
        "script-src " + (" ".join(src) or "'none'"),
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "media-src 'self' data: blob:",
        "font-src 'self' data:",
        "connect-src 'none'",
        "manifest-src 'self'",
        "object-src 'none'",
        "frame-src 'none'",
        "worker-src 'none'",
        "form-action 'none'",
        "base-uri 'none'",
        "upgrade-insecure-requests",
    ])


def main() -> int:
    check = "--check" in sys.argv
    bad = []
    for f in sorted(ROOT.rglob("*.html")):
        page = f.read_bytes().decode()
        clean = META.sub("", page)
        m = CHARSET.search(clean)
        if not m:
            bad.append(f"{f.relative_to(ROOT)}: sin <meta charset>")
            continue
        pad = m.group(1)
        tag = (f'{pad}<meta http-equiv="Content-Security-Policy" content="{policy(clean)}">\n'
               f'{pad}<meta name="referrer" content="strict-origin-when-cross-origin">\n')
        at = m.end()
        out = clean[:at] + ("" if clean[:at].endswith("\n") else "\n") + tag + clean[at:]
        if out == page:
            continue
        if check:
            bad.append(str(f.relative_to(ROOT)))
        else:
            f.write_bytes(out.encode())
    print("\n".join(bad) or "CSP: todas las páginas al día")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
