"""Scan files and websites for secrets; redact them in place."""
import hashlib
import re
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .detectors import find_secrets
from .locations import iter_files

CHUNK = 8 * 1024 * 1024
OVERLAP = 4096  # longer than any key, so nothing is cut in half between chunks


@dataclass
class Leak:
    detector: object
    value: str
    places: dict = field(default_factory=dict)  # (tool, location) -> times seen

    @property
    def fingerprint(self):
        return hashlib.sha256(self.value.encode()).hexdigest()[:10]

    @property
    def total(self):
        return sum(self.places.values())


class Results:
    def __init__(self):
        self.leaks = {}          # value -> Leak
        self.files_scanned = 0
        self.bytes_scanned = 0
        self.files_with_leaks = {}  # path -> set(values)

    def add(self, det, value, tool, location, path=None):
        leak = self.leaks.setdefault(value, Leak(det, value))
        key = (tool, str(location))
        leak.places[key] = leak.places.get(key, 0) + 1
        if path is not None:
            self.files_with_leaks.setdefault(str(path), set()).add(value)

    def sorted(self):
        return sorted(self.leaks.values(), key=lambda l: (-len(l.places), -l.total))


def _scan_text(text, results, tool, location, path=None):
    for det, value, _, _ in find_secrets(text):
        results.add(det, value, tool, location, path)


def scan_file(path, tool, results):
    try:
        with open(path, "rb") as f:
            tail = b""
            found_here = set()
            while True:
                block = f.read(CHUNK)
                if not block:
                    break
                buf = tail + block
                # latin-1 maps bytes 1:1 to characters, so keys survive any encoding
                for det, value, _, _ in find_secrets(buf.decode("latin-1")):
                    if value not in found_here:
                        found_here.add(value)
                        results.add(det, value, tool, path, path)
                tail = buf[-OVERLAP:]
                results.bytes_scanned += len(block)
    except OSError:
        return
    results.files_scanned += 1


def scan_paths(spots, results=None, on_file=None):
    """spots: [(tool name, path)]."""
    results = results or Results()
    for tool, root in spots:
        for path in iter_files(root):
            if on_file:
                on_file(path)
            scan_file(path, tool, results)
    return results


_SCRIPT_SRC = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)


def _fetch(url, limit=5 * 1024 * 1024):
    req = urllib.request.Request(url, headers={"User-Agent": "leakwire (secret self-check)"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read(limit).decode("utf-8", "replace")


def scan_site(url, results=None, max_scripts=40):
    """Scan a live page and the JavaScript it ships to every visitor."""
    results = results or Results()
    if not re.match(r"^https?://", url):
        url = "https://" + url
    html = _fetch(url)
    _scan_text(html, results, "Live site (HTML)", url)
    host = urllib.parse.urlparse(url).netloc
    seen = set()
    for src in _SCRIPT_SRC.findall(html):
        full = urllib.parse.urljoin(url, src)
        if urllib.parse.urlparse(full).netloc != host or full in seen:
            continue  # only the site's own bundles, not third-party CDNs
        seen.add(full)
        if len(seen) > max_scripts:
            break
        try:
            _scan_text(_fetch(full), results, "Live site (JavaScript)", full)
        except OSError:
            continue
    return results


def redact(results, values=None):
    """Overwrite each leaked key with same-length '*' in every file it was found in.

    Same length keeps JSON lines, SQLite databases and offsets intact.
    Returns (files changed, replacements made).
    """
    values = set(values or results.leaks)
    files = changes = 0
    for path, found in results.files_with_leaks.items():
        targets = [v for v in found if v in values]
        if not targets:
            continue
        p = Path(path)
        try:
            data = bytearray(p.read_bytes())
        except OSError:
            continue
        n = 0
        for v in targets:
            raw = v.encode("latin-1")
            star = raw[:4] + b"*" * (len(raw) - 4)
            start = 0
            while (i := data.find(raw, start)) != -1:
                data[i:i + len(raw)] = star
                start = i + len(raw)
                n += 1
        if n:
            with open(p, "r+b") as f:
                f.write(data)
            files += 1
            changes += n
    return files, changes
