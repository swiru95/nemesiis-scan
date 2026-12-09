# Detection: is it exploitable now, and was it already hit

## Is it exploitable now? -- `nemesiis_verify.py`

**Usage**

```
python3 nemesiis_verify.py <host[:port]|url> [--marker TOKEN]
                           [--winsxs-component NAME ...] [--winsxs-version VER ...]
                           [--timeout 30] [--verify-tls] [--dry-run]
                           [--no-follow] [--follow-other-host]
```

`--winsxs-version` takes a component version such as `4.0.15806.0`; the script
derives the x86 and amd64 directory names from it (the hash at the end of the
name is computed from the name, version, key token and architecture). The built-in
list has 27 versions (Windows Server 2016 to 2025, Windows 10 and 11, the
.NET 4.6.2 to 4.8.1 offline installers, the Windows 8 / Server 2012 family, and
the .NET 2.0/3.5 copy of the same component). Each entry in the script is
marked `lab` (this script returned `VULNERABLE` there) or `public` (taken from
public checkers for this CVE, not run here). A host where nothing matches gets
up to 54 requests.

**Redirects.** If `GET /` redirects within the same host (`http` to `https`,
`/` to `/login`), the redirect is followed and the test runs against where it
ended up. If it redirects to another host, the script asks before sending the
test there; without a terminal the answer is no. `--follow-other-host` answers
yes without asking, `--no-follow` turns following off.

**What it does.** For systems you own only. One plain `GET /` before and after,
as a health check. In between, one verification request per WinSxS component
name, until the response carries the `X-Marker` header with this run's token.
Built-in names: the public writeup's one and the two Windows Server 2022
(build 20348) ones (x86 and amd64). A name that is not on the host answers 404.
On other Windows builds, take the name from `WinSxSCandidates` in the host check
and pass `--winsxs-component` (repeatable). `--marker` accepts 1-64 characters
of `A-Z a-z 0-9 . _ -`. `--dry-run` prints the requests and sends nothing.

**Verdicts**

| verdict | exit code | meaning |
|---|---|---|
| `VULNERABLE` | 1 | the marker came back |
| `NOT_CONFIRMED` | 0 | the server answered but sent no marker. Not proof of a patch: 404 = component name not on the host, or Request Filtering denied it; 400 = patched, legacy path handling off, or cookieless filter removed |
| `INCONCLUSIVE` | 3 | every request was redirected or refused before ASP.NET (3xx, 401/403, 429, 502-504); test the real URL |
| `ERROR` | 2 | no HTTP answer, or bad arguments |

A negative result from a remote probe proves only that *this* component was not at *that* path. The installed `System.Web.dll` version from the host check is the authoritative answer.

**Side effects.** Each successful run compiles one page on the target (a file
under `Temporary ASP.NET Files`, loaded until the app pool recycles) and leaves
a `LIKELY` line in the IIS log with user agent `nemesiis-verify/1.0`.

**Lab result (2026-12-09).** Windows Server 2022 build 20348, `System.Web.dll`
4.8.4805.0, default site, run with no arguments: the writeup's component name
answered 404; the Server 2022 x86 name answered 200 with the marker, verdict
`VULNERABLE`; the amd64 name works too. With the `...` Request Filtering rule,
every attempt is 404 and the verdict is `NOT_CONFIRMED`. With the cookieless
filter removed, the attempts answer 400. `w3wp.exe` kept the same PID through
about 40 runs. Raw output: [`examples/verify-output.txt`](../examples/verify-output.txt).

## Was it already hit? -- `nemesiis_logscan.py`

Have any of the in-scope hosts already been hit?

```
python3 nemesiis_logscan.py <path|glob|dir> ...
                            [--since YYYY-MM-DD] [--summary] [-v]
                            [--json out.json] [--csv out.csv]
```

Reads W3C IIS logs (plain `.log` or `.log.gz`) and HTTP.sys error logs
(`%SystemRoot%\System32\LogFiles\HTTPERR\httperr*.log`), parses `#Fields:`
so field order doesn't matter. HTTPERR files have `cs-uri` (path and query
together) instead of `cs-uri-stem`/`cs-uri-query`: with no `cs-uri-stem` the
script splits `cs-uri` on the first `?`, and `s-reason` is kept as `reason`
in the row (also in JSON/CSV).

IIS normally logs `cs-uri-stem` decoded (non-ASCII as UTF-8) and
`cs-uri-query` raw, and the writeup does not say how these requests are
logged, so every check runs on the encoded and on the decoded form; the target
is percent-decoded repeatedly until stable (at most 3 passes, catching
`%252e`). Signals:

- `triple_dot_traversal`: three or more dots as a whole segment delimited by
  `/` or `\` or the string start/end (Gadget A). `q=wait...` does not match.
- `cookieless_segment`: an ASP.NET cookieless segment anywhere in the path,
  any identifier letter, including multi-part tokens such as
  `/(A(x)S(y)F(z))/` (Gadget B starts with one; legitimate sessions use it
  too)
- `backslash_dotdot`: `\..` in the path or query (Gadget B)
- `curly_quote_left`, `curly_quote_right`, `fullwidth_quote`: U+201C, U+201D,
  U+FF02, raw or percent-encoded
- `line_sep_u2028`: U+2028, raw or percent-encoded
- `winsxs_reference`: `/Windows/WinSxS/`
- `overlong_path(N)`: the path (`cs-uri-stem` only; long query strings do not
  count) is 260 characters or longer once decoded

Scoring: the three quote characters are **one** category (legitimate search
queries contain paired curly quotes). `LIKELY` when there is a WinSxS
reference, or a triple-dot segment, or two or more distinct categories fire
and at least one of them is backslash-dotdot, a unicode quote or U+2028. So
cookieless + backslash-dotdot (Gadget B on its own) is `LIKELY`. Everything
else that fires is `suspect`. Exit 1 only when a `LIKELY` row remains.

`--since` is applied while scanning, before anything is counted: older rows
are absent from the matches, the top-IP table, the status distribution and
the exit code (lines without a parseable date are skipped and reported on
stderr).

Output: by default every match (`LIKELY` first), then the totals and the
top-IP table. `--summary` prints only the totals and the top-IP table, no
per-line rows. `-v` shows the full untruncated path, query and user agent for
each match (default rows truncate the target at 160 characters). Non-ASCII
and control characters are printed as `\uXXXX`.

### What to do with a LIKELY line

Treat any `LIKELY` line on
a host that was unpatched at the time as a serious incident candidate,
whatever the status code: the injected code runs before the request
fails, so a successful attempt can be logged as 500, and code that runs
can set any status it likes. `404` with substatus 5 or 18 means Request
Filtering stopped it. Then look for new files under the per-app
`Temporary ASP.NET Files` tree, `w3wp.exe` starting `vbc.exe` or a shell,
scheduled tasks, and outbound connections from the worker.

## Limitations

Found in code review on 2026-12-09. Not fixed yet. Until they are, read the tools' output with these in mind.

`nemesiis_verify.py`

- Run against patched hosts on 2026-12-09 (Windows Server 2016, 2019 and
  2025 images that already contained the fix, `Get-NemesIISHostState.ps1`
  reported `PATCHED`): every attempt answered `400` and the verdict was
  `NOT_CONFIRMED`, with the component names of those hosts in the list. A
  `400` is therefore the expected answer of a patched host, but also of a
  host with legacy path handling off, so it is not proof of a patch by
  itself.
- Built-in component names cover only the writeup's example and Windows
  Server 2022.
- Tests the site root only, not an application in a sub-path.
- The HTTPS code path was not exercised on the lab (it exposes port 80 only).
- No unit tests yet.

`nemesiis_logscan.py`

- `%uXXXX` is not decoded. `cs-uri-query` and HTTPERR entries are logged
  raw, so `%u005c..` in a query is not flagged.
- U+2028 is the only line-break signal. Microsoft's own signature also
  counts U+2029 and U+0085, fullwidth comma, digits and bracket, and the
  `",1)` breakout itself, none of which are signals here.
- IIS replaces any field longer than 4096 bytes with `...`. A request with
  such a query string is reported as `LIKELY triple_dot_traversal`.
- The cookieless pattern needs a whole segment with no `(` inside the value:
  `/(X(A(B))/`, which ASP.NET's own parser accepts, is not matched.
- `overlong_path` uses 260 on the URL path alone, while the limit that
  matters is on the physical path (webroot plus URL path).
