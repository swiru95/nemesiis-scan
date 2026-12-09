# NemesIIS defender kit (CVE-2026-142748)

Four tools. The first three send no exploitation traffic — the authoritative
answer about patch state comes from the host itself, not a remote probe. The
fourth, `nemesiis_verify.py`, sends the real exploit and is for lab or
explicitly authorised use only.

Reference: <https://www.slcyber.io/research/nemesiis-writeup>
Patched by Microsoft on 2026-12-08. Affected: ASP.NET on .NET Framework 3.5
and 4.6.2 to 4.8.1 under IIS; ASP.NET Core is not. The update is only active
after a restart (running `w3wp.exe` workers keep the old `System.Web.dll`
loaded). Windows Server 2012 / 2012 R2 have no fix listed. Blocking rules for
WAFs and IIS are in [Mitigation](#mitigation-waf-and-iis-rules).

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

## 4. Active verification -- `nemesiis_verify.py`

Sends the writeup's one-shot RCE as a single GET and reports `VULNERABLE`
when the response carries the `X-Marker` header with the token it generated.
Only for systems you own. `NOT_CONFIRMED` is not a clean bill of health: the
`WinSxS` component name differs between Windows builds (take it from
`WinSxSCandidates` in the host check and pass `--winsxs-component`), and a
WAF, a redirect or a patched host all look the same from outside. Each run
compiles a page on the target, so it leaves a file under `Temporary ASP.NET
Files` and a `LIKELY` line in the IIS log (user agent `nemesiis-verify/1.0`).

## Mitigation: WAF and IIS rules

Patch and restart first. Everything below is interim cover for hosts that
cannot be patched yet (and the only cover for Server 2012 / 2012 R2).

### Recommendations

1. Install the December 2026 .NET Framework update and **restart** the host.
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
2. Put the rules below on the WAF in log/count mode, check a day of traffic,
   then switch to block.
3. Make the WAF unavoidable: the origin must accept HTTP(S) only from the
   WAF/CDN (Cloudflare IP ranges or Authenticated Origin Pulls; the
   `AzureFrontDoor.Backend` service tag plus an `X-Azure-FDID` check; the
   CloudFront origin-facing prefix list or the ALB security group). A rule on
   the edge does nothing for a request sent straight to the origin IP.
4. Add the IIS Request Filtering rule on the host as a second layer; it also
   covers internal traffic that never crosses the WAF.
5. Where the application tolerates it, set `<httpRuntime targetFramework>` to
   4.6.2 or later (4.8 on a 4.8 host). That turns legacy path handling off,
   which the writeup's Gadget A needs. It changes other ASP.NET quirks
   behaviour, so test it; it is hardening, not a fix.
6. Run `nemesiis_logscan.py` over the logs from before the rules went in.

### What to match

All signatures apply to the URL **after percent-decoding** (once, including
IIS's `%uXXXX` form). A rule that looks at the raw bytes misses the encoded
variants. The path and the query are split at the first `?`, so the
backslash part of Gadget B is in the query string.

| | signature | where | covers | false positives |
|---|---|---|---|---|
| S1 | quote (`"`, U+201C, U+201D, U+FF02), comma, digits, `)`, then a line break (U+2028, U+2029, U+0085, CR, LF) | path | Gadget C, the code injection. This is Microsoft's own signature | none expected |
| S2 | a path segment made only of three or more dots: `(^\|[/\\])\.{3,}([/\\]\|$)` | path | Gadget A (auth bypass; also part of the RCE chain) | very rare |
| S3 | backslash followed by two dots: `\\\.\.` | query | Gadget B (source disclosure; also part of the RCE chain) | rare, and those hits are other traversal attempts |
| S4 | U+2028, U+2029 or U+0085 anywhere | path | Gadget C without the rest of S1 | none expected |
| S5 | `/windows/winsxs/`, case-insensitive | path | the public one-shot RCE | none |
| S6 | a cookieless segment, `/(X(` with any letter | path | precondition of Gadget B | breaks applications that really use cookieless sessions or forms auth; log only unless you know they do not |

S1 is what vendors ship. S2 and S3 are the additions worth having: the
auth bypass and the source disclosure do not contain a quote or a line break,
so S1 does not see them.

The rules below were checked against the request `nemesiis_verify.py` builds
and against the writeup's examples with a regex engine, not on a live WAF of
each vendor. Run them in log/count mode first.

### Azure (Front Door, Application Gateway)

Microsoft published custom rules named `CVE2026142748` for Front Door and for
Application Gateway (separate variants for CRS 3.2 / DRS 2.x and for CRS 3.1
or older). Deploy those first, copied from the post, not retyped:
<https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359>.
They implement S1 only. Add S2 and S3 as two more custom rules. Azure's
`UrlDecode` does not decode `%uXXXX`, so those forms are in the pattern.

Application Gateway WAF policy (`customRules`; the property really is spelled
`negationConditon`):

```json
[
  {
    "name": "NemesIISDotSegment",
    "priority": 10,
    "ruleType": "MatchRule",
    "action": "Block",
    "state": "Enabled",
    "matchConditions": [
      {
        "matchVariables": [ { "variableName": "RequestUri" } ],
        "operator": "Regex",
        "negationConditon": false,
        "transforms": [ "UrlDecode", "Lowercase" ],
        "matchValues": [ "(^|[/\\\\?]|%u00(2f|5c))(\\.|%u002e){3,}([/\\\\?]|%u00(2f|5c)|$)" ]
      }
    ]
  },
  {
    "name": "NemesIISBackslashDotDot",
    "priority": 11,
    "ruleType": "MatchRule",
    "action": "Block",
    "state": "Enabled",
    "matchConditions": [
      {
        "matchVariables": [ { "variableName": "QueryString" } ],
        "operator": "Regex",
        "negationConditon": false,
        "transforms": [ "UrlDecode", "Lowercase" ],
        "matchValues": [ "(\\\\|%u005c)(\\.|%u002e){2}" ]
      }
    ]
  }
]
```

Front Door uses the same two rules with its own property names:
`"matchVariable": "RequestUri"` (a string, not a list), `"operator": "RegEx"`,
`"negateCondition": false`, `"matchValue": [...]` and `"enabledState":
"Enabled"`. In the portal, paste the pattern with single backslashes (the
JSON above doubles them). Custom rules run before the managed rule set, and a
policy in Detection mode only logs.

### AWS WAF

No AWS managed rule for this CVE was listed in the managed rule group
changelog on 2026-12-09, so use a custom rule. One rule, four statements, for
the web ACL's JSON editor. `URL_DECODE_UNI` also decodes `%uXXXX`.

```json
{
  "Name": "nemesiis-block",
  "Priority": 0,
  "Action": { "Block": {} },
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "nemesiis-block"
  },
  "Statement": {
    "OrStatement": {
      "Statements": [
        {
          "RegexMatchStatement": {
            "RegexString": "(^|[/\\\\])\\.{3,}([/\\\\]|$)",
            "FieldToMatch": { "UriPath": {} },
            "TextTransformations": [ { "Priority": 0, "Type": "URL_DECODE_UNI" } ]
          }
        },
        {
          "RegexMatchStatement": {
            "RegexString": "\\\\\\.\\.",
            "FieldToMatch": { "QueryString": {} },
            "TextTransformations": [ { "Priority": 0, "Type": "URL_DECODE_UNI" } ]
          }
        },
        {
          "RegexMatchStatement": {
            "RegexString": "%e2%80%a[89]|%c2%85|%u(202[89]|0085)",
            "FieldToMatch": { "UriPath": {} },
            "TextTransformations": [ { "Priority": 0, "Type": "LOWERCASE" } ]
          }
        },
        {
          "RegexMatchStatement": {
            "RegexString": "/windows/winsxs/",
            "FieldToMatch": { "UriPath": {} },
            "TextTransformations": [
              { "Priority": 0, "Type": "URL_DECODE_UNI" },
              { "Priority": 1, "Type": "LOWERCASE" }
            ]
          }
        }
      ]
    }
  }
}
```

Set `"Action": { "Count": {} }` for the trial period. Do not add
`NORMALIZE_PATH` or `NORMALIZE_PATH_WIN`: they rewrite the very sequences
these patterns look for. The third statement (S4) matches the encoded forms
only; a client that sends the separator as raw UTF-8 bytes is caught by the
first statement (the known chains all need the dot segment), not by this one.

### Cloudflare

Secondary reporting says Cloudflare's managed and free rulesets carry a rule
for this CVE ("Code Injection - Anomalous URL Path"); it was not in the public
WAF changelog on 2026-12-09, so check the Managed Rules tab of the zone before
relying on it. Custom rule, action Block (Log on Enterprise for the trial).

Use the `raw.*` fields. By default Cloudflare normalises the URL that rules
see (dot segments removed) while the origin still receives the original, so
`http.request.uri.path` does not show what IIS gets.

Business and Enterprise (`matches` is available):

```
(url_decode(raw.http.request.uri.path, "ur") matches r"(^|[/\\])\.{3,}([/\\]|$)")
or (url_decode(raw.http.request.uri.query, "ur") contains "\\..")
or (url_decode(raw.http.request.uri.path, "ur") matches r"(?u)[\x{85}\x{2028}\x{2029}]")
or (url_decode(raw.http.request.uri.path, "ur") matches r"(?i)/windows/winsxs/")
```

Free and Pro (no regular expressions):

```
(url_decode(raw.http.request.uri.path, "ur") contains "/...")
or (url_decode(raw.http.request.uri.query, "ur") contains "\\..")
or (lower(raw.http.request.uri.path) contains "%e2%80%a8")
or (lower(raw.http.request.uri.path) contains "%e2%80%a9")
or (lower(raw.http.request.uri.path) contains "%u2028")
or (lower(raw.http.request.uri.path) contains "%u2029")
```

`contains "/..."` also matches a segment that merely starts with three dots
(`/...foo`), which is rare enough to block.

### IIS: Request Filtering

Built into IIS, no extra module. Server-wide, in `applicationHost.config`:

```bat
%windir%\system32\inetsrv\appcmd.exe add backup "pre-nemesiis"
%windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/security/requestFiltering /+"denyUrlSequences.[sequence='...']" /commit:apphost
%windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/security/requestFiltering /+"denyQueryStringSequences.[sequence='\..']" /commit:apphost
```

The same in a site's `web.config`:

```xml
<system.webServer>
  <security>
    <requestFiltering>
      <denyUrlSequences>
        <add sequence="..." />
      </denyUrlSequences>
      <denyQueryStringSequences>
        <add sequence="\.." />
      </denyQueryStringSequences>
    </requestFiltering>
  </security>
</system.webServer>
```

A denied request gets `404.5` (URL sequence) or `404.18` (query string
sequence), so blocked attempts show up in the W3C log as `sc-status 404`
with `sc-substatus 5` or `18`. `...` is denied anywhere in the path, not only
as a whole segment, so a file name containing three dots is blocked too. A
site whose own `web.config` has `<clear />` in these collections does not
inherit the server-wide entries. No restart is needed; IIS picks the change
up for new requests.

**This does not stop Gadget B.** On the lab host, neither
`denyQueryStringSequences` `\..` nor an added `denyUrlSequences` `\..` blocked
the stale-pointer backslash traversal — it stayed `404.0`, not blocked. By the
time Request Filtering inspects the request, `aspnet_filter.dll` has already
rewritten the cookieless URL and the stale query pointer has moved the `\..`
out of the field each sequence rule looks at (it lands in `cs-uri-stem` as a
literal `?\..\..`, which Request Filtering treats as neither a URL sequence it
re-scans nor a query-string sequence). So Request Filtering here covers only
Gadget A and the full RCE chain (both answer `404.5`). For **Gadget B** — the
source-disclosure primitive, and one leg of the chain — and for the worker
crash, Request Filtering is not enough: use WAF rules **S3** (`\..` in the
query) and **S6** (cookieless segment) from [What to match](#what-to-match),
where the backslash is still in the query at the edge, or patch and restart.
The [worked example](examples/lab-2026-12-09/README.md) section 7 has the
before/after status of each request on a live host.

## Runbook

0. Patch and restart; put the [WAF and IIS rules](#mitigation-waf-and-iis-rules)
   in place for anything that has to wait.
1. `python3 nemesiis_triage.py -f assets.txt --json triage.json`
2. For each `IN_SCOPE` / `IN_SCOPE_UNCONFIRMED` host, run
   `Get-NemesIISHostState.ps1` with one `-FixedSystemWebVersion` value per
   .NET branch from Microsoft's advisory, and apply the December 2026
   cumulative update where a file is `UNPATCHED`. Check `NON_IIS_BANNER` and
   `UNREACHABLE` targets against your inventory (an IIS origin may sit behind
   them); reboot hosts that report `PendingReboot`.
3. Pull the last 30 days of W3C logs (and HTTPERR logs) from each in-scope
   host and run `nemesiis_logscan.py` over them. Treat any `LIKELY` line on
   a host that was unpatched at the time as a serious incident candidate,
   whatever the status code: the injected code runs before the request
   fails, so a successful attempt can be logged as 500, and code that runs
   can set any status it likes. `404` with substatus 5 or 18 means Request
   Filtering stopped it. Then look for new files under the per-app
   `Temporary ASP.NET Files` tree, `w3wp.exe` starting `vbc.exe` or a shell,
   scheduled tasks, and outbound connections from the worker.

## Known gaps (code review, 2026-12-09)

Not fixed yet. Until they are, read the tools' output with these in mind.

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

`nemesiis_triage.py`

- `Server: Microsoft-HTTPAPI/2.0` (HTTP.sys answering for a site bound to
  another host name, usual when scanning by IP) ends up as
  `IN_SCOPE_UNCONFIRMED` with "no identifying headers" instead of pointing
  at the host name.
- The Framework is identified only from headers on `/`, which a static
  default document does not carry. One more benign `GET /<random>.aspx`
  would show `X-AspNet-Version` or the ASP.NET 404 page.
- A site whose `/` redirects (to a login page, say) always gets
  `cookieless_rewrite: unknown`.

`nemesiis_verify.py`

- `NOT_CONFIRMED` exits 0 also when the request never reached the
  application (3xx to HTTPS, 403 from a WAF, 400 from HTTP.sys), which reads
  as "clean" in a script.
- `--marker` is not validated; a value with `/`, a quote or more than about
  100 characters breaks the request.
