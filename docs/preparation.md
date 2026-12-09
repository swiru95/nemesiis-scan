# Preparation: know what you run and whether it is patched

## 1. External triage -- `nemesiis_triage.py`

Decide which assets are in scope for the CVE at all.

```
python3 nemesiis_triage.py <host[:port]|url> ... [-f targets.txt]
                           [--passive] [--no-follow] [--follow-other-host]
                           [--timeout 8] [--threads 16]
                           [--verify-tls] [--json out.json] [--csv out.csv]
```

Sends only benign GETs: `GET /`, one `GET /(S(<random>))/` and one control
`GET /<random hex>/` per host. No traversal sequences, no overlong URLs, no
payloads. `--passive` sends only `GET /` (no cookieless probe, no control).

Redirects of `GET /` (301, 302, 303, 307, 308 with a `Location`) are followed
while the host name stays the same (a different scheme, port or path is fine),
at most 5 hops. The verdict headers are taken over all hops, so a
`Server: Microsoft-IIS` on the redirect response counts. If the chain ends on
another scheme or port of the same host, the probes go to that origin. A
redirect to another host name is not followed: it is recorded in
`redirect_other_host` / `redirect_other_url`, and the detail text says
"triage that host separately". After all targets are scanned, the tool lists
the distinct other-host redirect targets (source -> URL) and asks once,
`Triage these N redirect target(s) as well? [y/N]`, only when run from a
terminal. `y` or `yes` triages them (one level: their own cross-host redirects
are only recorded); anything else, EOF or Ctrl-C does not. `--follow-other-host`
triages them without asking; without a terminal nothing is followed unless
that flag is given. `--no-follow` turns all redirect following off. Results
of added targets carry `redirected_from` (the original target). Fields:
`redirected_to` (final same-host URL, else null), `redirect_other_host` and
`redirect_other_url` (cross-host redirect, else null), `redirected_from`
(null for ordinary targets).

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

## Fixed versions

Fixed `System.Web.dll` builds, as listed by <https://nemesiis.org/> on
2026-12-08 (third party; cross-check with the
[MSRC advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)).
These are the values for `-FixedSystemWebVersion`:

| .NET Framework | fixed `System.Web.dll` |
|---|---|
| 4.8.1 | `4.8.9366.0` (Windows 11 26H2: `4.8.10011.0`) |
| 4.8 | `4.8.4813.0` |
| 4.6.2 to 4.7.2 | `4.7.4152.0` |
| 3.5 | `2.0.50727.9192` (Server 2022 / 2025, Windows 10 21H2+ and 11), `2.0.50727.9077` (Server 2019 / 1809), `2.0.50727.8990` (Server 2016 / 1607) |

Server 2016 needs two updates when both 3.5 and 4.8 are enabled.

## Limitations

`Get-NemesIISHostState.ps1`

- .NET Framework 3.5 is affected but not checked: only `v4.*` directories
  and the v4 GAC are read. A host with only 3.5 is reported `NOT_APPLICABLE`,
  and a host with both can be reported `PATCHED` while
  `v2.0.50727\System.Web.dll` is still old.
- The fixed 3.5 build differs per Windows version (`.9192`, `.9077`,
  `.8990`), which one `-FixedSystemWebVersion` value per branch cannot
  express across a mixed `-ComputerName` list.
- The version is read from disk. A host patched but not restarted has the
  new file on disk and the old one loaded in `w3wp.exe`; `PendingReboot`
  does not always show that.
- Legacy path handling: the `<appSettings>` form
  `AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling`, which is the
  documented way to set the switch for ASP.NET, is not read; only
  `<runtime><AppContextSwitchOverrides>` is.

`nemesiis_triage.py`

- `Server: Microsoft-HTTPAPI/2.0` (HTTP.sys answering for a site bound to
  another host name, usual when scanning by IP) ends up as
  `IN_SCOPE_UNCONFIRMED` with "no identifying headers" instead of pointing
  at the host name.
- The Framework is identified only from headers on `/`, which a static
  default document does not carry. One more benign `GET /<random>.aspx`
  would show `X-AspNet-Version` or the ASP.NET 404 page.
- A `/` that redirects to another host name (for example a login host) is
  not followed. The cookieless result then describes only the redirecting
  host, and the other host needs its own triage (or `--follow-other-host`).

The test lab is described in [lab/README.md](../lab/README.md).
