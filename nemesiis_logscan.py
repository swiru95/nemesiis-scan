#!/usr/bin/env python3
"""
nemesiis_logscan.py -- find NemesIIS (CVE-2026-142748) exploitation attempts
in IIS access logs and HTTP.sys error logs.

Matches the fingerprints of the writeup's gadget chain in:

  * W3C extended IIS logs written to
    %SystemDrive%\\inetpub\\logs\\LogFiles\\W3SVC*\\*.log (and any custom path).
  * HTTP.sys error logs, %SystemRoot%\\System32\\LogFiles\\HTTPERR\\httperr*.log.
    These carry `cs-uri` (path and query together) instead of cs-uri-stem /
    cs-uri-query, plus `s-reason`. When there is no cs-uri-stem the script
    splits cs-uri on the first `?`, and keeps s-reason in the row.

Plain `.log` and `.log.gz` files are read. The script reads the "#Fields:"
directive, so it works no matter which field order you have set.

How IIS writes such requests to the log is not documented by the writeup.
IIS normally logs cs-uri-stem percent-decoded (non-ASCII as UTF-8) and
cs-uri-query raw, so every check runs on the encoded form *and* on the
decoded form. The target is percent-decoded repeatedly until it stops
changing (at most 3 passes), so double-encoding (`%252e`) is caught too.

Signals (the name that appears in the output is in backticks):

  * `triple_dot_traversal`: a path segment made only of three or more dots
    (`/.../`), delimited by `/` or `\\` or the start/end of the string. Checked
    in the path and in the query. "Gadget A". `q=wait...` does not match.
  * `cookieless_segment`: an ASP.NET cookieless-session segment anywhere in
    the path, any identifier letter, including multi-part tokens such as
    `/(X(A))/`, `/(S(id))/` or `/(A(x)S(y)F(z))/`. "Gadget B" starts with
    one. Legitimate cookieless sessions use it too, so alone it is weak.
  * `backslash_dotdot`: `\\..` anywhere in the path or query. Gadget B's
    backslash traversal after the `?`. Legitimate URLs do not need it.
  * `curly_quote_left`, `curly_quote_right`, `fullwidth_quote`: U+201C, U+201D,
    U+FF02, either as the raw characters or percent-encoded (`%E2%80%9C`,
    `%E2%80%9D`, `%EF%BC%82`). These three are ONE scoring category, because
    legitimate search queries contain paired curly quotes.
  * `line_sep_u2028`: U+2028, raw or `%E2%80%A8`.
  * `winsxs_reference`: the path or query references `/Windows/WinSxS/`.
  * `overlong_path(N)`: the path (cs-uri-stem only, not the query) is 260
    characters or longer once percent-decoded. The overlong path is what
    defeats the physical-path check; long query strings do not count.

Severity:

  * LIKELY: a WinSxS reference; or a triple-dot segment; or two or more
    distinct categories fire and at least one of them is backslash-dotdot,
    a unicode quote, or U+2028. So cookieless + backslash-dotdot (Gadget B
    on its own) is LIKELY, and a lone `\\..` is not.
  * suspect: anything else that fires.

--since is applied while scanning, so rows older than the date are not
counted anywhere (matches, top-IP table, status distribution, exit code).
Console output escapes non-ASCII and control characters as \\uXXXX so a log
entry cannot inject terminal escapes. By default every match is printed
(LIKELY first) and then the totals; --summary prints only the totals and the
top-IP table; -v prints the full untruncated path, query and user agent.
Exit code 1 only when a LIKELY row remains after filtering.

The script is read-only: it never writes to the logs.
"""

from __future__ import annotations

import argparse
import csv
import glob
import gzip
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote

# Raw (still percent-encoded) markers -- cheap first pass on the logged text.
RAW_MARKERS = {
    "curly_quote_left":  "%E2%80%9C",
    "curly_quote_right": "%E2%80%9D",
    "fullwidth_quote":   "%EF%BC%82",
    "line_sep_u2028":    "%E2%80%A8",
}
# The same characters after decoding (or logged raw by IIS).
DECODED_MARKERS = {
    "curly_quote_left":  "\u201c",
    "curly_quote_right": "\u201d",
    "fullwidth_quote":   "\uff02",
    "line_sep_u2028":    "\u2028",
}
# Scoring: the three quote characters are one category.
QUOTE_SIGNALS = {"curly_quote_left", "curly_quote_right", "fullwidth_quote"}

WINSXS_RE = re.compile(r"/windows/winsxs/", re.IGNORECASE)
# A cookieless segment anywhere in the path: (X(A)), (S(id)), (A(x)S(y)F(z)), ...
COOKIELESS_RE = re.compile(r"(?:^|/)\((?:[A-Za-z]\([^()/\\]*\))+\)(?:/|$)")
BACKSLASH_DOTS_RE = re.compile(r"\\\.\.")  # literal `\..`
# Three or more dots as a whole segment, delimited by / or \ or string start/end.
DOTDOTDOT_RE = re.compile(r"(?:^|[/\\])\.{3,}(?:$|[/\\])")

OVERLONG_THRESHOLD = 259  # path of 260+ characters (MAX_PATH)
MAX_DECODE_PASSES = 3


def iter_lines(path: str):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                yield i, line.rstrip("\r\n")
    except OSError as exc:
        print(f"skip {path}: {exc}", file=sys.stderr)


def parse_fields(line: str) -> list[str]:
    # "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query ..."
    return line[len("#Fields:"):].split()


def decode_stable(s: str, passes: int = MAX_DECODE_PASSES) -> str:
    """Percent-decode until the text stops changing (max `passes` rounds)."""
    for _ in range(passes):
        try:
            nxt = unquote(s)
        except Exception:
            break
        if nxt == s:
            break
        s = nxt
    return s


def show(s: str) -> str:
    """Console-safe text: printable ASCII as is, everything else as \\uXXXX."""
    out = []
    for ch in s:
        if ch.isascii() and ch.isprintable():
            out.append(ch)
        else:
            out.append(ch.encode("unicode_escape").decode("ascii"))
    return "".join(out)


def analyse(stem: str, query: str) -> tuple[int, list[str]]:
    """Return (severity, signal names). Severity: 0 none, 1 suspicious, 2 likely."""
    signals: list[str] = []

    def add(name: str):
        if name not in signals:
            signals.append(name)

    query = "" if query == "-" else query
    raw_target = f"{stem}?{query}" if query else stem
    dec_stem = decode_stable(stem)
    dec_query = decode_stable(query)
    decoded = f"{dec_stem}?{dec_query}" if query else dec_stem

    # Unicode markers: percent-encoded in the logged text, or decoded characters.
    low = raw_target.lower()
    for name, marker in RAW_MARKERS.items():
        if marker.lower() in low:
            add(name)
    for name, ch in DECODED_MARKERS.items():
        if ch in decoded:
            add(name)

    if DOTDOTDOT_RE.search(dec_stem) or DOTDOTDOT_RE.search(dec_query):
        add("triple_dot_traversal")
    if BACKSLASH_DOTS_RE.search(decoded):
        add("backslash_dotdot")
    if WINSXS_RE.search(decoded.replace("\\", "/")):
        add("winsxs_reference")
    if COOKIELESS_RE.search(dec_stem):
        add("cookieless_segment")
    # Path only: ordinary long query strings must not fire.
    path_len = len(unquote(stem))
    if path_len > OVERLONG_THRESHOLD:
        add(f"overlong_path({path_len})")

    # Scoring by distinct category. Quote characters are one category.
    cats = set()
    for s in signals:
        base = s.split("(")[0]
        cats.add("unicode_quote" if base in QUOTE_SIGNALS else base)
    strong = {"backslash_dotdot", "unicode_quote", "line_sep_u2028"}

    if "winsxs_reference" in cats or "triple_dot_traversal" in cats or \
            (len(cats) >= 2 and cats & strong):
        return 2, signals  # likely exploitation attempt
    if signals:
        return 1, signals  # suspicious; worth reviewing
    return 0, signals


def _try_date(s: str):
    try:
        return datetime.strptime(s, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return None


def scan_file(path: str, hits: list, counters: dict, since=None):
    fields = None
    idx = {}
    seen_header = False

    for lineno, line in iter_lines(path):
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                fields = parse_fields(line)
                idx = {name: i for i, name in enumerate(fields)}
                seen_header = True
            continue

        if not seen_header:
            continue

        parts = line.split(" ")
        if len(parts) < len(fields):
            continue  # malformed

        def f(name: str) -> str:
            i = idx.get(name)
            return parts[i] if i is not None and i < len(parts) else ""

        # --since is applied here, before anything is analysed or counted.
        if since is not None:
            d = _try_date(f("date"))
            if d is None:
                counters["undated"] += 1
                continue
            if d < since:
                continue

        stem = f("cs-uri-stem")
        query = f("cs-uri-query")
        if not stem or stem == "-":
            # HTTP.sys error logs: cs-uri holds path and query together.
            uri = f("cs-uri")
            if not uri or uri == "-":
                continue
            stem, _, query = uri.partition("?")
            if not stem:
                continue

        severity, signals = analyse(stem, query)
        if severity == 0:
            continue

        row = {
            "file":       path,
            "lineno":     lineno,
            "date":       f("date"),
            "time":       f("time"),
            "client_ip":  f("c-ip"),
            "method":     f("cs-method"),
            "stem":       stem,
            "query":      query,
            "status":     f("sc-status"),
            "substatus":  f("sc-substatus"),
            "win32_status": f("sc-win32-status"),
            "reason":     f("s-reason"),
            "user_agent": f("cs(User-Agent)"),
            "severity":   severity,
            "signals":    signals,
        }
        hits.append(row)
        counters["by_ip"][row["client_ip"] or "-"] += 1
        counters["by_sev"][severity] += 1
        counters["by_status"][row["status"]] += 1


def print_row(row: dict, verbose: bool):
    sv = "LIKELY " if row["severity"] == 2 else "suspect"
    extra = f" reason={show(row['reason'])}" if row["reason"] else ""
    head = (f"  [{sv}] {row['date']} {row['time']} {show(row['client_ip'])} "
            f"{show(row['method'])}")
    if verbose:
        print(f"{head} status={show(row['status'])}"
              f" sub={show(row['substatus'])} win32={show(row['win32_status'])}{extra}")
        print(f"      file   : {row['file']}:{row['lineno']}")
        print(f"      stem   : {show(row['stem'])}")
        print(f"      query  : {show(row['query'])}")
        print(f"      ua     : {show(row['user_agent'])}")
        print(f"      signals: {','.join(row['signals'])}")
    else:
        target = row["stem"]
        if row["query"] and row["query"] != "-":
            target += "?" + row["query"]
        target = show(target)
        if len(target) > 160:
            target = target[:160] + "..."
        print(f"{head} {target} status={show(row['status'])}"
              f"{extra} signals={','.join(row['signals'])}")


def expand_paths(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        if any(ch in p for ch in "*?["):
            out.extend(glob.glob(p, recursive=True))
        elif os.path.isdir(p):
            for root, _, files in os.walk(p):
                for name in files:
                    if name.endswith(".log") or name.endswith(".log.gz"):
                        out.append(os.path.join(root, name))
        else:
            out.append(p)
    return sorted(set(out))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Scan IIS logs for CVE-2026-142748 (NemesIIS) attack patterns.")
    ap.add_argument("paths", nargs="+",
                    help="log files, globs, or directories (recurses, .log/.log.gz)")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--csv", dest="csv_out")
    ap.add_argument("--summary", action="store_true",
                    help="print only the totals and top source IPs, no per-line rows")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show full untruncated path, query and user agent for each match")
    ap.add_argument("--since",
                    help="only scan entries on/after this UTC date (YYYY-MM-DD); "
                         "filtered rows are not counted anywhere")
    args = ap.parse_args(argv)

    since = None
    if args.since:
        try:
            since = datetime.strptime(args.since, "%Y-%m-%d").date()
        except ValueError:
            print(f"bad --since value: {args.since}", file=sys.stderr)
            return 2

    paths = expand_paths(args.paths)
    if not paths:
        print("no log files found", file=sys.stderr)
        return 2

    print(f"NemesIIS log scan -- {len(paths)} file(s)")
    hits: list[dict] = []
    counters = {
        "by_ip": Counter(),
        "by_sev": Counter(),
        "by_status": Counter(),
        "undated": 0,
    }

    for p in paths:
        scan_file(p, hits, counters, since)

    # LIKELY first; stable, so file/line order is kept inside each group.
    hits.sort(key=lambda h: -h["severity"])

    if not args.summary and hits:
        print()
        for row in hits:
            print_row(row, args.verbose)

    print(f"\nTotal matches: {len(hits)} "
          f"(likely={counters['by_sev'][2]}, suspect={counters['by_sev'][1]})")
    print(f"HTTP status distribution: "
          f"{dict(counters['by_status'].most_common())}")
    if since and counters["undated"]:
        print(f"note: {counters['undated']} line(s) had no parseable date and were "
              f"skipped because --since is set", file=sys.stderr)

    if counters["by_ip"]:
        print("\nTop source IPs:")
        for ip, n in counters["by_ip"].most_common(20):
            print(f"  {n:>6}  {show(ip)}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"timestamp": datetime.now(timezone.utc).isoformat(),
                       "matches": hits}, fh, indent=2)
        print(f"wrote {args.json_out}")
    if args.csv_out:
        cols = ["file", "lineno", "date", "time", "client_ip", "method",
                "stem", "query", "status", "substatus", "win32_status",
                "reason", "user_agent", "severity", "signals"]
        with open(args.csv_out, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for row in hits:
                r = dict(row); r["signals"] = ",".join(row["signals"]); w.writerow(r)
        print(f"wrote {args.csv_out}")

    return 1 if counters["by_sev"][2] else 0


if __name__ == "__main__":
    sys.exit(main())
