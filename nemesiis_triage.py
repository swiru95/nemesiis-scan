#!/usr/bin/env python3
"""
nemesiis_triage.py -- exposure triage for NemesIIS / CVE-2026-142748.

Answers one question per target: "is this asset running the stack that
CVE-2026-142748 affects, and therefore does it need its patch state verified
on the host?"

It sends only benign, well-formed requests:

  1. GET /                  -- read Server / X-AspNet-Version / X-Powered-By
  2. GET /<16 hex>.aspx     -- a random nonexistent .aspx page. ASP.NET
                               Framework answers it (usually 404) and adds
                               X-AspNet-Version, which a static default
                               document on `/` does not carry. If the header
                               (or X-AspNetMvc-Version) is there, the Framework
                               counts as identified exactly as if it had been
                               on `/`; the verdict text says it came from the
                               .aspx probe. The status is recorded as
                               `aspx_probe_status`. A failed request here
                               changes nothing.
  3. GET /(S(<hex>))/       -- does the ASP.NET cookieless-session filter
                               (aspnet_filter.dll) rewrite the URL? Its
                               presence is one of the writeup's preconditions.
  4. GET /<hex>/            -- control: a random nonexistent path of similar
                               shape without the cookieless syntax. A
                               catch-all site answers it exactly like the
                               probe, which makes the probe inconclusive
                               ("unknown") instead of "yes".

So up to four requests per target, plus up to five redirect hops on request 1.
No traversal, no overlong URL, no payload.
--passive sends only request 1 (and its redirect hops). --no-follow turns the
redirect following off.

Redirects of `GET /` (301/302/303/307/308 with a Location) are followed only
while the host name stays the same (case-insensitive; scheme, port and path may
change), at most 5 hops. Headers are taken over all hops, so a Framework header
on the redirect response counts. If the chain ends on another scheme or port of
the same host, the probes go there. A redirect to another host name is never
followed; it is recorded as `redirect_other_host`.

Cookieless probe when `/` is a redirect: the probe counts as "yes" if
`/(S(<token>))/` returns the same status and the same Location as `/` (a
`(S(<token>))` segment inside the Location is ignored) and the control `/<hex>/`
does NOT return that same status and Location (and does not merely echo its
own path into Location). Anything else stays "unknown".

Without an explicit scheme, a bare port 80 is tried as http then https; any
other bare port as https then http; no port as https:443 then http:80.

Verdicts: IN_SCOPE, IN_SCOPE_UNCONFIRMED, NON_IIS_BANNER, UNREACHABLE.
`Server: Microsoft-HTTPAPI/2.0` means HTTP.sys (Windows) answered itself, which
is typical when the site is bound to a host name and the scan used an IP. That
is IN_SCOPE_UNCONFIRMED (never NON_IIS_BANNER): rescan by host name.
NON_IIS_BANNER means the front end says it is not IIS; an IIS origin behind a
reverse proxy cannot be excluded from outside, so confirm from inventory. It
does not set exit code 1 but is counted separately in the summary, as is
UNREACHABLE (unreachable from the scanner is not the same as not exposed).

Headers: only X-AspNet-Version / X-AspNetMvc-Version identify the ASP.NET
Framework pipeline. `X-Powered-By: ASP.NET` is added by IIS through its default
custom headers, on static content and ASP.NET Core apps too; it indicates IIS,
not the Framework.

It does NOT attempt exploitation. A verdict here is an inventory result, not
a statement about exploitability -- confirm with Get-NemesIISHostState.ps1 on
the host, which is authoritative.

Reference: https://www.slcyber.io/research/nemesiis-writeup
"""

from __future__ import annotations

import argparse
import concurrent.futures as futures
import csv
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import unquote, urljoin, urlsplit

UA = "nemesiis-triage/1.0 (defensive inventory)"
BODY_CAP = 8192

# Headers that identify the ASP.NET *Framework* pipeline. ASP.NET Core is not
# affected per the writeup. X-Powered-By is deliberately NOT here: IIS adds
# `X-Powered-By: ASP.NET` through its default custom headers, also on static
# content and on Core apps, so it indicates IIS but not the Framework.
ASPNET_FW_HEADERS = ("x-aspnet-version", "x-aspnetmvc-version")

NOT_IIS_HINTS = (
    "nginx", "apache", "kestrel", "openresty", "litespeed", "caddy",
    "gunicorn", "envoy", "jetty", "tomcat", "lighttpd",
)

V_IN_SCOPE = "IN_SCOPE"
V_UNCONFIRMED = "IN_SCOPE_UNCONFIRMED"
V_NON_IIS = "NON_IIS_BANNER"
V_UNREACHABLE = "UNREACHABLE"

COLOUR = {
    V_IN_SCOPE: "\033[1;31m",
    V_UNCONFIRMED: "\033[1;33m",
    V_NON_IIS: "\033[0;32m",
    V_UNREACHABLE: "\033[0;90m",
}
RESET = "\033[0m"


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def parse_target(raw: str):
    """'host', 'host:port', 'https://host/path', '[::1]:8443' -> (scheme|None, host, port|None)."""
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")

    if "://" in raw:
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https"):
            raise ValueError(f"unsupported scheme: {parts.scheme}")
        if not parts.hostname:
            raise ValueError("no host in URL")
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        return parts.scheme, host, parts.port

    # bare host[:port], with IPv6 in brackets
    if raw.startswith("["):
        close = raw.find("]")
        if close == -1:
            raise ValueError("unterminated IPv6 literal")
        host = raw[: close + 1]
        rest = raw[close + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else None
        return None, host, port

    if raw.count(":") == 1:
        host, _, port_s = raw.partition(":")
        return None, host, int(port_s)
    if raw.count(":") > 1:  # bare IPv6
        return None, f"[{raw}]", None
    return None, raw, None


def host_header(scheme: str, host: str, port: int) -> str:
    default = 443 if scheme == "https" else 80
    return host if port == default else f"{host}:{port}"


def request(scheme: str, host: str, port: int, path: str, timeout: float,
            verify_tls: bool) -> dict:
    """One benign GET. Returns dict with status/headers/body_hash, or raises."""
    bare = host.strip("[]")
    if scheme == "https":
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        kwargs = {"context": ctx, "timeout": timeout}
        if not is_ip_literal(bare):
            kwargs["server_hostname"] = bare  # explicit SNI
        conn = http.client.HTTPSConnection(host, port, **kwargs)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    try:
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header(scheme, host, port))
        conn.putheader("User-Agent", UA)
        conn.putheader("Accept", "*/*")
        conn.putheader("Accept-Encoding", "identity")
        conn.putheader("Connection", "close")
        conn.endheaders()

        resp = conn.getresponse()
        body = resp.read(BODY_CAP)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return {
            "status": resp.status,
            "headers": headers,
            "body_len": len(body),
            "body_hash": hashlib.sha256(body).hexdigest()[:16],
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


REDIRECTS = (301, 302, 303, 307, 308)
MAX_REDIRECTS = 5


def follow_root(scheme, host, port, root, timeout, verify_tls, follow=True) -> dict:
    """Follow same-host redirects of GET / (at most MAX_REDIRECTS hops).

    `root` is the answer to GET / on (scheme, port). A redirect is followed only
    when its Location resolves to the same host name (case-insensitive); the
    scheme, port and path may change. A cross-host redirect is not followed and
    its host name is returned as redirect_other_host. Returns a dict with:

      scheme, port        -- origin the .aspx and cookieless probes use
      baseline            -- GET / answer on that origin (the cookieless baseline)
      headers             -- union over all hops, first non-empty value wins
      redirected_to       -- final URL when a redirect was followed, else None
      redirect_other_host -- Location host of a cross-host redirect, else None
      redirect_other_url  -- full Location URL of that redirect, else None
    """
    out = {"scheme": scheme, "port": port, "baseline": root,
           "headers": dict(root["headers"]),
           "redirected_to": None, "redirect_other_host": None,
           "redirect_other_url": None}
    if not follow:
        return out

    bare = host.strip("[]").lower()
    hops = [(scheme, port, "/", root)]  # (scheme, port, path, response)
    for _ in range(MAX_REDIRECTS):
        csch, cport, cpath, cur = hops[-1]
        loc = cur["headers"].get("location")
        if cur["status"] not in REDIRECTS or not loc:
            break
        cur_url = f"{csch}://{host_header(csch, host, cport)}{cpath}"
        try:
            target = urlsplit(urljoin(cur_url, loc.strip()))
            nport = target.port or (443 if target.scheme == "https" else 80)
        except ValueError:
            break
        if target.scheme not in ("http", "https") or not target.hostname:
            break
        if target.hostname.lower() != bare:
            out["redirect_other_host"] = target.hostname
            out["redirect_other_url"] = target.geturl()
            break
        npath = (target.path or "/") + (f"?{target.query}" if target.query else "")
        try:
            nresp = request(target.scheme, host, nport, npath, timeout, verify_tls)
        except Exception:
            break  # a failed hop is not a followed redirect
        hops.append((target.scheme, nport, npath, nresp))

    fsch, fport, fpath, _ = hops[-1]
    if len(hops) > 1:
        out["redirected_to"] = f"{fsch}://{host_header(fsch, host, fport)}{fpath}"
    # The cookieless baseline is the GET / answer on the final origin; if the
    # chain never requested / there, it stays the original answer.
    out["baseline"] = next((h[3] for h in reversed(hops)
                            if h[:2] == (fsch, fport) and h[2] == "/"), root)
    merged = {}
    for h in hops:
        for k, v in h[3]["headers"].items():
            if v and not merged.get(k):
                merged[k] = v
    # Server: an IIS banner on any hop decides (the redirect itself is often the
    # only answer that carries it); otherwise the page the chain ended on.
    servers = [h[3]["headers"].get("server") for h in hops]
    servers = [v for v in servers if v]
    iis = [v for v in servers if "microsoft-iis" in v.lower()]
    if servers:
        merged["server"] = iis[0] if iis else servers[-1]
    out.update(scheme=fsch, port=fport, headers=merged)
    return out


def probe_aspx(scheme, host, port, timeout, verify_tls):
    """GET /<16 hex>.aspx: does ASP.NET Framework answer with its version headers?

    Returns (status, {header: value}) with only the headers in ASPNET_FW_HEADERS
    that were present. A failed request gives (None, {}) and must not change
    the verdict.
    """
    try:
        r = request(scheme, host, port, f"/{secrets.token_hex(8)}.aspx",
                    timeout, verify_tls)
    except Exception:
        return None, {}
    found = {h: r["headers"][h] for h in ASPNET_FW_HEADERS if r["headers"].get(h)}
    return r["status"], found


def _same_as_root(r: dict, root: dict) -> bool:
    return (r["status"] == root["status"] and r["body_hash"] == root["body_hash"]
            and root["body_len"] > 0)


def _norm_location(value, token: str) -> str:
    """Location without a `(S(<token>))` segment, percent-decoded."""
    loc = unquote(value or "")
    return re.sub(r"\(S\(" + re.escape(token) + r"\)\)/?", "", loc,
                  flags=re.IGNORECASE)


def probe_cookieless(scheme, host, port, timeout, verify_tls, root: dict):
    """Benign check for the ASP.NET cookieless-session URL rewriter.

    /(S(<token>))/ is a normal ASP.NET cookieless URL. If aspnet_filter.dll is
    rewriting, the token is stripped and the root document comes back; without
    it the path does not exist and the server 404s.

    A catch-all site answers every path with the same body, so a second
    request to a random nonexistent path (/<hex>/, no cookieless syntax) is
    the control. Returns (state, probe_status, control_status, note) where
    state is "yes", "no" or "unknown" (inconclusive).
    """
    token = secrets.token_hex(8)
    ctoken = secrets.token_hex(8)
    try:
        r = request(scheme, host, port, f"/(S({token}))/", timeout, verify_tls)
    except Exception:
        return "unknown", None, None, "probe request failed"
    try:
        c = request(scheme, host, port, f"/{ctoken}/", timeout, verify_tls)
    except Exception:
        return "unknown", r["status"], None, \
            "control request failed; cannot rule out a catch-all site"

    # Redirect form: the token is carried into Location, the control's is not.
    if r["status"] in REDIRECTS:
        loc = unquote(r["headers"].get("location") or "").lower()
        cloc = unquote(c["headers"].get("location") or "").lower()
        if f"(s({token}))" in loc:
            if ctoken in cloc:
                return "unknown", r["status"], c["status"], \
                    "Location echoes any path; inconclusive"
            return "yes", r["status"], c["status"], ""
        # Redirecting root: the filter strips the segment, so the probe gets the
        # same redirect as `/`, while a random path does not.
        if root["status"] in REDIRECTS and r["status"] == root["status"]:
            rloc = _norm_location(root["headers"].get("location"), token)
            if rloc and _norm_location(r["headers"].get("location"), token) == rloc:
                if c["status"] == root["status"] and \
                        _norm_location(c["headers"].get("location"), token) == rloc:
                    return "unknown", r["status"], c["status"], \
                        "catch-all redirect: a random path redirects like /; inconclusive"
                if ctoken in cloc:
                    return "unknown", r["status"], c["status"], \
                        "Location echoes any path; inconclusive"
                return "yes", r["status"], c["status"], ""
        return "unknown", r["status"], c["status"], ""

    if _same_as_root(r, root):
        if _same_as_root(c, root):
            return "unknown", r["status"], c["status"], \
                "catch-all: a random path returns the same page as /; inconclusive"
        return "yes", r["status"], c["status"], ""
    if r["status"] in (404, 400, 403):
        return "no", r["status"], c["status"], ""
    return "unknown", r["status"], c["status"], ""


def classify(info: dict) -> tuple[str, str]:
    server = (info.get("server") or "").lower()
    headers = info.get("headers", {})
    root_fw = [h for h in ASPNET_FW_HEADERS if headers.get(h)]
    # Headers seen only on the .aspx probe count the same, but say where from.
    aspx_hdrs = info.get("aspx_headers") or {}
    aspx_fw = [h for h in ASPNET_FW_HEADERS if aspx_hdrs.get(h) and h not in root_fw]
    fw_hdrs = root_fw + aspx_fw
    fw_desc = ", ".join(root_fw + [f"{h} on the .aspx probe" for h in aspx_fw])
    powered = (headers.get("x-powered-by") or "").lower()

    is_iis = "microsoft-iis" in server
    # Only X-AspNet-Version / X-AspNetMvc-Version identify the Framework
    # pipeline. X-Powered-By: ASP.NET comes from IIS default custom headers
    # (static content and Core apps too): it indicates IIS, nothing more.
    is_aspnet_fx = bool(fw_hdrs)
    powered_aspnet = "asp.net" in powered

    if is_iis and is_aspnet_fx:
        return V_IN_SCOPE, (
            "IIS + ASP.NET Framework identified by headers "
            f"({fw_desc}) -- verify patch state on host"
        )
    if is_iis:
        return V_IN_SCOPE, (
            "IIS identified; ASP.NET Framework to be confirmed on host "
            "(Framework headers absent or stripped"
            + ("; X-Powered-By: ASP.NET is added by IIS itself, not Framework evidence"
               if powered_aspnet else "") + ")"
        )
    if is_aspnet_fx:
        return V_IN_SCOPE, (
            f"ASP.NET Framework headers present ({fw_desc}) behind a proxy/LB -- "
            "find the origin IIS host and verify there"
        )
    if powered_aspnet:
        return V_IN_SCOPE, (
            "X-Powered-By: ASP.NET indicates IIS (IIS adds it via default custom "
            "headers); ASP.NET Framework to be confirmed on host"
        )
    if info.get("cookieless") == "yes":
        return V_IN_SCOPE, (
            "cookieless-session URL rewriting observed (aspnet_filter.dll) "
            "despite no ASP.NET headers -- verify on host"
        )
    if "microsoft-httpapi" in server:
        return V_UNCONFIRMED, (
            "HTTP.sys (Windows) answered itself (Server: Microsoft-HTTPAPI/2.0); "
            "the site is probably bound to another host name -- rescan the "
            "target by host name instead of by IP"
        )
    if any(h in server for h in NOT_IIS_HINTS):
        return V_NON_IIS, (
            f"front end banner is not IIS ({info.get('server')}); an IIS origin "
            "behind a reverse proxy cannot be excluded from outside -- "
            "confirm from inventory"
        )
    return V_UNCONFIRMED, (
        "no identifying headers -- cannot rule the stack out from outside; "
        "treat as in scope until checked on the host"
    )


def scan_one(raw: str, timeout: float, verify_tls: bool, passive: bool,
             follow: bool = True) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    result = {
        "target": raw, "scheme": None, "host": None, "port": None,
        "verdict": V_UNREACHABLE, "detail": "", "server": None,
        "aspnet_version": None, "powered_by": None, "mvc_version": None,
        "root_status": None, "cookieless_rewrite": "unknown",
        "cookieless_probe_status": None, "cookieless_control_status": None,
        "cookieless_note": "", "aspx_probe_status": None,
        "redirected_to": None, "redirect_other_host": None, "redirect_other_url": None,
        "redirected_from": None, "error": None, "timestamp": now,
    }

    try:
        scheme, host, port = parse_target(raw)
    except ValueError as exc:
        result["verdict"] = V_UNREACHABLE
        result["error"] = f"bad target: {exc}"
        result["detail"] = result["error"]
        return result

    result["host"] = host
    attempts = []
    if scheme:
        attempts.append((scheme, port or (443 if scheme == "https" else 80)))
    elif port:
        # Port 80 is almost always plain http; anything else is more likely TLS.
        order = ("http", "https") if port == 80 else ("https", "http")
        attempts = [(sch, port) for sch in order]
    else:
        attempts = [("https", 443), ("http", 80)]

    errors = []
    root = None
    for sch, prt in attempts:
        try:
            root = request(sch, host, prt, "/", timeout, verify_tls)
            result["scheme"], result["port"] = sch, prt
            break
        except (socket.timeout, TimeoutError):
            errors.append(f"{sch}:{prt} timeout")
        except (ssl.SSLError, ConnectionError, OSError, http.client.HTTPException) as exc:
            errors.append(f"{sch}:{prt} {type(exc).__name__}: {exc}")

    if root is None:
        result["error"] = "; ".join(errors) or "unreachable"
        result["detail"] = result["error"]
        return result

    result["root_status"] = root["status"]
    fol = follow_root(result["scheme"], host, result["port"], root, timeout,
                      verify_tls, follow=follow)
    result["redirected_to"] = fol["redirected_to"]
    result["redirect_other_host"] = fol["redirect_other_host"]
    result["redirect_other_url"] = fol["redirect_other_url"]
    hdrs = fol["headers"]
    result["server"] = hdrs.get("server")
    result["aspnet_version"] = hdrs.get("x-aspnet-version")
    result["powered_by"] = hdrs.get("x-powered-by")
    result["mvc_version"] = hdrs.get("x-aspnetmvc-version")

    info = {"headers": hdrs, "server": result["server"]}

    if not passive:
        # Probes go to the origin the redirect chain ended on (same as the start
        # unless the chain changed scheme or port).
        astatus, aspx_hdrs = probe_aspx(
            fol["scheme"], host, fol["port"], timeout, verify_tls)
        result["aspx_probe_status"] = astatus
        if aspx_hdrs:
            info["aspx_headers"] = aspx_hdrs
            result["aspnet_version"] = result["aspnet_version"] or \
                aspx_hdrs.get("x-aspnet-version")
            result["mvc_version"] = result["mvc_version"] or \
                aspx_hdrs.get("x-aspnetmvc-version")
        state, pst, cst, note = probe_cookieless(
            fol["scheme"], host, fol["port"], timeout, verify_tls, fol["baseline"])
        result["cookieless_rewrite"] = state
        result["cookieless_probe_status"] = pst
        result["cookieless_control_status"] = cst
        result["cookieless_note"] = note
        info["cookieless"] = state

    result["verdict"], result["detail"] = classify(info)
    if result["redirect_other_host"]:
        result["detail"] += (f" / redirects to {result['redirect_other_host']}; "
                             "triage that host separately")
    return result


def confirm_other_hosts(pairs) -> bool:
    """Ask once whether to triage redirect targets on other hosts.

    pairs: [(source target, redirect URL)]. Only "y" / "yes" (any case) is yes;
    EOF or Ctrl-C is no.
    """
    try:
        ans = input(f"Triage these {len(pairs)} redirect target(s) as well? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return ans.strip().lower() in ("y", "yes")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="NemesIIS / CVE-2026-142748 exposure triage (no exploitation).")
    ap.add_argument("targets", nargs="*", help="URL or host[:port]")
    ap.add_argument("-f", "--file", help="file of targets, one per line (# comments ok)")
    ap.add_argument("--passive", action="store_true",
                    help="only GET / (and its same-host redirect hops) -- skip the "
                         ".aspx probe, the cookieless probe and its control request")
    ap.add_argument("--no-follow", action="store_true",
                    help="do not follow redirects of GET /")
    ap.add_argument("--follow-other-host", action="store_true",
                    help="triage redirect targets on other host names without asking")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--threads", type=int, default=16)
    ap.add_argument("--verify-tls", action="store_true")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--csv", dest="csv_out")
    args = ap.parse_args(argv)

    targets = list(args.targets)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
        except OSError as exc:
            print(f"cannot read {args.file}: {exc}", file=sys.stderr)
            return 2

    if not targets:
        ap.print_usage(sys.stderr)
        print("\nno targets given", file=sys.stderr)
        return 2

    tty = sys.stdout.isatty()
    print("NemesIIS exposure triage -- CVE-2026-142748 (patched 2026-12-08)")
    if args.passive:
        print("Benign requests only (--passive): GET / . No exploitation.")
    else:
        print("Benign requests only: GET /, GET /<hex>.aspx, one cookieless-session "
              "URL /(S(<hex>))/, and a control GET /<hex>/. No exploitation.")
    print("Run only against systems you are authorised to test.")
    print(f"Targets: {len(targets)}\n")

    def scan_batch(items, sources=None):
        sources = sources or {}
        out = []
        with futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
            jobs = {pool.submit(scan_one, t, args.timeout, args.verify_tls,
                                args.passive, follow=not args.no_follow): t
                    for t in items}
            for job in futures.as_completed(jobs):
                try:
                    res = job.result()
                except Exception as exc:  # never let one target kill the run
                    res = {"target": jobs[job], "verdict": V_UNREACHABLE,
                           "detail": f"internal error: {exc}", "error": str(exc),
                           "timestamp": datetime.now(timezone.utc).isoformat()}
                res["redirected_from"] = sources.get(res["target"])
                out.append(res)
                v = res["verdict"]
                tag = f"{COLOUR.get(v, '')}{v:<22}{RESET}" if tty else f"{v:<22}"
                srv = res.get("server") or "-"
                print(f"  {tag} {res['target']:<32} {srv:<24} {res.get('detail','')}")
                if res.get("redirected_to"):
                    print(f"  {'':<22} {'':<32} {'':<24} "
                          f"note: / answered HTTP {res.get('root_status')} -> "
                          f"{res['redirected_to']} (followed, same host)")
                if res.get("redirect_other_url"):
                    print(f"  {'':<22} {'':<32} {'':<24} "
                          f"note: / redirects to another host, not followed: "
                          f"{res['redirect_other_url']}")
                if res.get("cookieless_rewrite") == "yes":
                    print(f"  {'':<22} {'':<32} {'':<24} "
                          "note: cookieless URL rewriting active (attack-surface precondition)")
                elif res.get("cookieless_note"):
                    print(f"  {'':<22} {'':<32} {'':<24} "
                          f"note: cookieless probe unknown -- {res['cookieless_note']}")
        return out

    results = scan_batch(targets)

    # Redirects to other host names: ask once (or follow with --follow-other-host).
    # Only hosts that were not scanned themselves; the added targets are triaged
    # one level only, so their own cross-host redirects are recorded, not asked about.
    scanned = {(r.get("host") or "").strip("[]").lower() for r in results}
    pairs, seen = [], set()
    for r in results:
        url = r.get("redirect_other_url")
        if not url or url in seen:
            continue
        if (r.get("redirect_other_host") or "").lower() in scanned:
            continue
        seen.add(url)
        pairs.append((r["target"], url))
    if pairs:
        print(f"\n{len(pairs)} redirect target(s) on other host names were not followed:")
        for src, url in pairs:
            print(f"  {src} -> {url}")
        if args.follow_other_host:
            go = True
        elif not args.no_follow and sys.stdin is not None and sys.stdin.isatty():
            go = confirm_other_hosts(pairs)
        else:
            go = False
            print("Not asking (no terminal or --no-follow). Add them as targets, "
                  "or pass --follow-other-host.")
        if go:
            sources = {url: src for src, url in pairs}
            results += scan_batch([url for _, url in pairs], sources)

    order = {V_IN_SCOPE: 0, V_UNCONFIRMED: 1, V_NON_IIS: 2, V_UNREACHABLE: 3}
    results.sort(key=lambda r: (order.get(r["verdict"], 9), r["target"]))

    in_scope = [r for r in results if r["verdict"] in (V_IN_SCOPE, V_UNCONFIRMED)]
    print(f"\n{len(in_scope)} of {len(results)} target(s) need host-level patch verification.")
    if in_scope:
        print("Next: run Get-NemesIISHostState.ps1 on each, and nemesiis_logscan.py "
              "over their IIS logs to check for exploitation attempts.")
    non_iis = [r for r in results if r["verdict"] == V_NON_IIS]
    unreachable = [r for r in results if r["verdict"] == V_UNREACHABLE]
    if non_iis:
        print(f"{len(non_iis)} target(s) are {V_NON_IIS}: the front end is not IIS, "
              "but an IIS origin behind a proxy cannot be excluded from outside "
              "-- confirm from inventory. Not counted above.")
    if unreachable:
        print(f"WARNING: {len(unreachable)} target(s) are {V_UNREACHABLE}. "
              "Unreachable from this scanner is not the same as not exposed "
              "(firewall, source-IP allow-lists, wrong port) -- check them another way.")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        print(f"wrote {args.json_out}")
    if args.csv_out:
        cols = ["timestamp", "target", "scheme", "host", "port", "verdict", "detail",
                "server", "aspnet_version", "powered_by", "mvc_version",
                "root_status", "redirected_to", "redirect_other_host", "redirect_other_url",
                "redirected_from", "aspx_probe_status", "cookieless_rewrite", "cookieless_probe_status",
                "cookieless_control_status", "cookieless_note", "error"]
        with open(args.csv_out, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            for r in results:
                w.writerow(r)
        print(f"wrote {args.csv_out}")

    return 1 if in_scope else 0


if __name__ == "__main__":
    sys.exit(main())
