"""leakwire: find the API keys your AI tools quietly saved, and wipe them.

    leakwire                 scan every AI tool on this machine
    leakwire ./my-project    also scan folders (repos, .env files)
    leakwire --site URL      also scan a live website's JavaScript
    leakwire --fix           wipe found keys from AI chat logs and history
"""
import argparse
import json
import os
import sys
import time

from . import __version__
from .detectors import mask
from .locations import ai_locations
from .scanner import Results, redact, scan_paths, scan_site

USE_COLOR = (sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))) and os.environ.get("NO_COLOR") is None


def c(code, text):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def red(t): return c("1;31", t)
def pink(t): return c("1;35", t)
def cyan(t): return c("36", t)
def dim(t): return c("2", t)
def bold(t): return c("1", t)
def green(t): return c("1;32", t)


def short(path, home):
    s = str(path)
    return "~" + s[len(home):] if s.lower().startswith(home.lower()) else s


def print_report(results, spots, elapsed, home):
    leaks = results.sorted()
    mb = results.bytes_scanned / 1e6
    print()
    print(pink("  leakwire") + dim(f"  v{__version__}  ·  your AI remembers every key you ever gave it"))
    print(dim(f"  scanned {results.files_scanned:,} files ({mb:,.0f} MB) in {elapsed:.1f}s across {len(spots)} places"))
    print()
    if not leaks:
        print(green("  ✓ No leaked keys found. Your AI has been keeping its mouth shut."))
        print()
        return
    print(red(f"  ✗ {len(leaks)} leaked key{'s' if len(leaks) != 1 else ''} found") +
          dim(f" in {len(results.files_with_leaks)} file{'s' if len(results.files_with_leaks) != 1 else ''}"))
    print()
    for i, leak in enumerate(leaks, 1):
        d = leak.detector
        print(f"  {bold(str(i) + '.')} {bold(d.service)}  {cyan(mask(leak.value))}")
        print(f"     {dim('risk:')}   {d.danger}")
        tools = {}
        for (tool, loc), n in leak.places.items():
            tools.setdefault(tool, []).append((loc, n))
        for tool, locs in tools.items():
            copies = sum(n for _, n in locs)
            print(f"     {dim('found:')}  {tool} " + dim(f"({copies} cop{'ies' if copies != 1 else 'y'})"))
            for loc, _ in locs[:2]:
                print(dim(f"             {short(loc, home)}"))
            if len(locs) > 2:
                print(dim(f"             …and {len(locs) - 2} more"))
        print(f"     {dim('fix:')}    rotate it now → {cyan(d.rotate_url)}")
        print()
    print(bold("  What to do"))
    print("  1. Rotate (delete and replace) every key above using the links. Wiping logs does not")
    print("     un-leak a key that was already copied; only rotating makes the old one worthless.")
    print(f"  2. Then run {pink('leakwire --fix')} to wipe the old copies from your AI chat logs.")
    print("  3. Next time, give your AI an env var name (like $OPENAI_API_KEY), never the key itself.")
    print()


def to_json(results):
    return {
        "files_scanned": results.files_scanned,
        "leaks": [{
            "service": l.detector.service,
            "id": l.detector.id,
            "masked": mask(l.value),
            "fingerprint": l.fingerprint,
            "rotate_url": l.detector.rotate_url,
            "found_in": [{"tool": t, "location": loc, "count": n} for (t, loc), n in l.places.items()],
        } for l in results.sorted()],
    }


def _utf8_console():
    # Windows consoles default to a legacy codepage that can't print ✓ or …
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    if sys.platform == "win32":
        os.system("")  # turns on ANSI colors in classic Windows consoles


def main(argv=None):
    _utf8_console()
    ap =argparse.ArgumentParser(prog="leakwire", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="extra folders or files to scan (repos, .env files)")
    ap.add_argument("--site", action="append", default=[], metavar="URL",
                    help="scan a live website and its JavaScript bundles (repeatable)")
    ap.add_argument("--home", metavar="DIR",
                    help="scan the AI tools of another user profile (default: yours)")
    ap.add_argument("--no-ai", action="store_true", help="skip AI tool folders; scan only what you name")
    ap.add_argument("--fix", action="store_true", help="wipe found keys from AI chat logs and history")
    ap.add_argument("--yes", action="store_true", help="with --fix: don't ask for confirmation")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--version", action="version", version=f"leakwire {__version__}")
    args = ap.parse_args(argv)

    home = os.path.abspath(args.home) if args.home else os.path.expanduser("~")
    if not os.path.isdir(home):
        print(f"No such folder: {home}", file=sys.stderr)
        return 2
    spots = [] if args.no_ai else ai_locations(home)
    spots += [("Folder you named", os.path.abspath(p)) for p in args.paths]
    if not spots and not args.site:
        print("Nothing to scan: no AI tools found and no paths given.")
        return 0

    if not args.json:
        print(dim(f"  scanning {len(spots)} places" + (f" + {len(args.site)} site(s)" if args.site else "") + "…"),
              file=sys.stderr)
    start = time.monotonic()
    results = scan_paths(spots, Results())
    for url in args.site:
        try:
            scan_site(url, results)
        except OSError as e:
            print(red(f"  could not fetch {url}: {e}"), file=sys.stderr)
    elapsed = time.monotonic() - start

    if args.json:
        print(json.dumps(to_json(results), indent=2))
    else:
        print_report(results, spots, elapsed, home)

    if args.fix and results.leaks:
        ai_values = {v for v, l in results.leaks.items()
                     if any(not t.startswith(("Folder", "Live site")) for t, _ in l.places)}
        if not ai_values:
            print("  Nothing to wipe in AI tool folders. Keys in your own folders or site need a code fix.")
            return 1
        print(bold(f"  --fix will overwrite {len(ai_values)} key(s) with ***** inside AI tool files."))
        print("  Close Claude Code, Cursor, Codex and other AI apps first so they don't write them back.")
        if not args.yes:
            if input("  Type 'wipe' to continue: ").strip().lower() != "wipe":
                print("  Cancelled. Nothing changed.")
                return 1
        ai_only = Results()
        ai_only.files_with_leaks = {
            p: vals for p, vals in results.files_with_leaks.items()
            if not any(p.startswith(os.path.abspath(x)) for x in args.paths)
        }
        files, n = redact(ai_only, ai_values)
        print(green(f"  ✓ Wiped {n} cop{'ies' if n != 1 else 'y'} from {files} file(s).") +
              " Now make sure you rotated them.")
    return 1 if results.leaks else 0


if __name__ == "__main__":
    sys.exit(main())
