# NemesIIS defender kit (CVE-2026-142748)

Three tools, three layers. No exploitation traffic is sent — the authoritative
answer about patch state comes from the host itself, not a remote probe.

Reference: <https://www.slcyber.io/research/nemesiis-writeup>
Patched by Microsoft on 2026-12-08.

## Why not a remote exploit probe?

The writeup's one-shot RCE depends on hitting a specific `WinSxS` component
path (one example given, differs between Windows builds). A negative result
from a remote probe proves only that *this* component was not at *that* path
— it does not say the host is patched. The authoritative check is the
installed `System.Web.dll` file version, which only the host can see.

## 1. External triage -- `nemesiis_triage.py`

Decide which assets are in scope for the CVE at all.

```
python3 nemesiis_triage.py <host[:port]|url> ... [-f targets.txt]
                           [--passive] [--timeout 8] [--threads 16]
                           [--verify-tls] [--json out.json] [--csv out.csv]
```

Sends only benign GETs: `GET /`, one `GET /(S(<random>))/` and one control
`GET /<random hex>/` per host. No traversal sequences, no overlong URLs, no
payloads. `--passive` sends only `GET /` (no cookieless probe, no control).

Looks at `Server`, `X-AspNet-Version` / `X-AspNetMvc-Version`,
`X-Powered-By`, and whether the ASP.NET cookieless-session filter rewrites
URLs (Gadget B's precondition).

- Only `X-AspNet-Version` / `X-AspNetMvc-Version` identify the ASP.NET
  *Framework* pipeline. `X-Powered-By: ASP.NET` is added by IIS through its
  default custom headers (also on static content and ASP.NET Core apps), so
  it indicates IIS but does not confirm the Framework. Such hosts stay in
  scope with "ASP.NET Framework to be confirmed on host".
- Cookieless probe, `cookieless_rewrite` in the output: `yes`, `no` or
  `unknown`. A catch-all site returns the same page for any path, so the
  control request (a random path without the cookieless syntax) must differ:
  if the control answers like `/` the same way the probe does, the result is
  `unknown`, never `yes`. The redirect form counts as `yes` when the probe
  returns 3xx with a `Location` containing the `(S(<token>))` segment while
  the control's `Location` does not echo the control token. Both statuses
  and a note are in the JSON/CSV (`cookieless_probe_status`,
  `cookieless_control_status`, `cookieless_note`).
- Scheme guessing without an explicit scheme: no port is `https:443` then
  `http:80`; port 80 is tried as `http` then `https`; any other port as
  `https` then `http`. An explicit `http://` / `https://` is used as given.

Verdicts:

| | meaning |
|---|---|
| `IN_SCOPE` | IIS indicated (`Server: Microsoft-IIS`, `X-Powered-By: ASP.NET`, or observed cookieless rewriting), or Framework headers behind a proxy. The detail says whether the Framework is identified (`X-AspNet-Version`) or still to be confirmed on the host. Run the host check. |
| `IN_SCOPE_UNCONFIRMED` | no banner, no rewrite -- cannot rule out; treat as in scope. |
| `NON_IIS_BANNER` | the front end says it is not IIS (nginx, kestrel, ...). An IIS origin behind a reverse proxy cannot be excluded from outside, so confirm from inventory. Does not set exit code 1; counted separately in the final summary. |
| `UNREACHABLE` | TCP/TLS failure, included with the error. Counted in the final summary with a warning: unreachable from the scanner is not the same as not exposed. |

(`NOT_APPLICABLE` no longer exists; it was replaced by `NON_IIS_BANNER`.)

Exit code is 1 if anything is `IN_SCOPE` or `IN_SCOPE_UNCONFIRMED`.

## 2. Host check -- `Get-NemesIISHostState.ps1`

Runs on each in-scope host; this is the authoritative patch answer.
Compatible with Windows PowerShell 5.1.

```powershell
.\Get-NemesIISHostState.ps1 [-ComputerName web01,web02]
                            [-FixedSystemWebVersion '<one per .NET branch, from the MS advisory>', ...]
                            [-OutputJson state.json]
```

Reports: IIS/.NET inventory, `System.Web.dll` file versions (the
`Framework`/`Framework64` v4.* directories and the GAC copies under
`Microsoft.NET\assembly\GAC_32` / `GAC_64`), legacy path handling per
application, any `maxUrlLength` above 260, presence of the specific `WinSxS`
component the writeup exploits, recent `.NET`/IIS hotfixes, and whether a
reboot is pending.

**Legacy path handling** (`Switch.System.IO.UseLegacyPathHandling`, needed
for Gadget A) is on when the app's target framework is below 4.6.2. For
ASP.NET that is `<httpRuntime targetFramework>`, not `<compilation
targetFramework>`. It is evaluated per application root (each site's
physical path plus each application's physical path from `Get-WebApplication`;
virtual directory paths are swept for nested `web.config` files). Each entry
in `LegacyTargetFrameworkApps` carries `Config` (the app root path when no
`web.config` exists), `TargetFramework` (may be null) and `Reason`:

| application root | result |
|---|---|
| no `web.config` | flagged (defaults to legacy behaviour) |
| no `httpRuntime` / no `targetFramework` | flagged, "unset -- defaults to legacy behaviour" |
| `httpRuntime targetFramework` below 4.6.2 | flagged, value in the reason |
| `<runtime><AppContextSwitchOverrides>` `Switch.System.IO.UseLegacyPathHandling=true` | flagged regardless of the framework |
| same switch `=false` | not flagged; listed in `LegacyPathHandlingExplicitlyOff` |
| unparseable `web.config` or `targetFramework` | flagged for manual check |

Nested (non-root) `web.config` files are flagged only for an explicit
`httpRuntime targetFramework` below 4.6.2. XPath is namespace-tolerant
(`xmlns` on `<configuration>` is fine); DTDs are refused. The flags are
conservative: an unset value may be inherited from a parent site/application
or machine-level config, which the script does not merge.

**Patch verdict.** `-FixedSystemWebVersion` is a `string[]`: pass one fixed
`System.Web.dll` version per .NET branch present, taken from Microsoft's
advisory for CVE-2026-142748 (no fixed versions are listed in this kit). The
branch key is `Major.Minor` plus the thousands digit of the build, for example
`4.8.4xxx` (.NET 4.8) and `4.8.9xxx` (.NET 4.8.1), and each file is compared
only with the supplied version of its own branch. The version comes from the
numeric file version parts (so `4.8.4084.0 built by: NET48REL1` is handled);
the raw string is kept next to it.

| scope | verdict |
|---|---|
| per file | `PATCHED`, `UNPATCHED`, `NO_FIXED_VERSION_FOR_BRANCH` (or `UNKNOWN_VERSION` if no version could be read) |
| host | `UNPATCHED` if any file is `UNPATCHED`; `PATCHED` only if every file matched a supplied branch and is at or above it, and every supplied version parsed; otherwise `NEEDS_MANUAL_REVIEW` with a note naming the branches that had no fixed version supplied |
| host, nothing to judge | `NOT_APPLICABLE` (no IIS, ASP.NET Core only) |

A supplied value that does not parse (it needs at least `major.minor.build`)
is a note and `NEEDS_MANUAL_REVIEW`, never `PATCHED`. Without
`-FixedSystemWebVersion` the script prints `NEEDS_MANUAL_REVIEW` and the file
versions.

**`PendingReboot`** is true when `Component Based Servicing\RebootPending` or
`WindowsUpdate\Auto Update\RebootRequired` exists, or
`PendingFileRenameOperations` is non-empty. It adds a note that an installed
update may not be active until the host restarts, and is shown in the console
summary.

## 3. Log triage -- `nemesiis_logscan.py`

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

## Runbook

1. `python3 nemesiis_triage.py -f assets.txt --json triage.json`
2. For each `IN_SCOPE` / `IN_SCOPE_UNCONFIRMED` host, run
   `Get-NemesIISHostState.ps1` with one `-FixedSystemWebVersion` value per
   .NET branch from Microsoft's advisory, and apply the December 2026
   cumulative update where a file is `UNPATCHED`. Check `NON_IIS_BANNER` and
   `UNREACHABLE` targets against your inventory (an IIS origin may sit behind
   them); reboot hosts that report `PendingReboot`.
3. Pull the last 30 days of W3C logs (and HTTPERR logs) from each in-scope
   host and run `nemesiis_logscan.py` over them. Any `LIKELY` line with HTTP 200 is a
   serious incident candidate — grab the matching request body, treat
   the host as potentially compromised, and look for new files under
   the per-app `Temporary ASP.NET Files` tree, scheduled tasks, and
   outbound connections from the `w3wp.exe` worker.
