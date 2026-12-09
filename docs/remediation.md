# Remediation: patch, interim rules, confirm the fix

## Interim rules: WAF and IIS

Patch and restart first. Everything below is interim cover for hosts that
cannot be patched yet (and the only cover for Server 2012 / 2012 R2).

### Recommendations

1. Install the December 2026 .NET Framework update and **restart** the host. The fixed `System.Web.dll` builds for `-FixedSystemWebVersion` are in [Fixed versions](preparation.md#fixed-versions).
2. Put the rules below on the WAF in log/count mode, check a day of traffic,
   then switch to block.
3. Make the WAF unavoidable: the origin must accept HTTP(S) only from the
   WAF/CDN (Cloudflare IP ranges or Authenticated Origin Pulls; the
   `AzureFrontDoor.Backend` service tag plus an `X-Azure-FDID` check; the
   CloudFront origin-facing prefix list or the ALB security group). A rule on
   the edge does nothing for a request sent straight to the origin IP.
4. Add the IIS Request Filtering rule on the host as a second layer; it also
   covers internal traffic that never crosses the WAF. Where no application
   uses cookieless URLs, also remove the cookieless ISAPI filter (see
   [IIS: turn off the cookieless filter](#iis-turn-off-the-cookieless-filter-gadget-b)).
5. Where the application tolerates it, set `<httpRuntime targetFramework>` to
   4.6.2 or later (4.8 on a 4.8 host). That turns legacy path handling off,
   which the writeup's Gadget A needs. It changes other ASP.NET quirks
   behaviour, so test it; it is hardening, not a fix.
6. Run `nemesiis_logscan.py` over the logs from before the rules went in.

### IIS: Request Filtering

Built into IIS, no extra module. Server-wide, in `applicationHost.config`:

```bat
%windir%\system32\inetsrv\appcmd.exe add backup "pre-nemesiis"
%windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/security/requestFiltering /+"denyUrlSequences.[sequence='...']" /commit:apphost
```

The same in a site's `web.config`:

```xml
<system.webServer>
  <security>
    <requestFiltering>
      <denyUrlSequences>
        <add sequence="..." />
      </denyUrlSequences>
    </requestFiltering>
  </security>
</system.webServer>
```

A denied request gets `404.5`, so blocked attempts show up in the W3C log as
`sc-status 404` with `sc-substatus 5`. `...` is denied anywhere in the path, not only
as a whole segment, so a file name containing three dots is blocked too. A
site whose own `web.config` has `<clear />` in these collections does not
inherit the server-wide entries. No restart is needed; IIS picks the change
up for new requests.

### IIS: turn off the cookieless filter (Gadget B)

Lab-tested 2026-12-09 on Windows Server 2022. Results are HTTP `status.substatus`.

1. Why Request Filtering alone does not stop Gadget B: `aspnet_filter.dll`
   rewrites the URL before Request Filtering runs, so the filter only sees the
   query string after the rewrite, with the backslash groups no longer in it.
   Request Filtering also does not inspect the path info of a script-mapped
   request: a deny sequence `zzzmark` did not block `/x.aspx/zzzmark`, which is
   where the rewritten text ends up. Measured: with `denyQueryStringSequences`
   `\..` in place, the verification request still succeeded, while an ordinary
   `/iisstart.htm?a=\..` got `404.18`.
2. What works: remove the two `aspnet_filter.dll` ISAPI filter entries
   server-wide, then add the query-string rule (it works once the URL is no
   longer rewritten):

   ```bat
   %windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/isapiFilters /-"[name='ASP.Net_4.0_32bit']" /commit:apphost
   %windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/isapiFilters /-"[name='ASP.Net_4.0_64bit']" /commit:apphost
   %windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/security/requestFiltering /+"denyQueryStringSequences.[sequence='\..']" /commit:apphost
   ```

   Undo with `appcmd.exe restore backup "pre-nemesiis"`.
3. Results, one column per setup:

   | request | no rules | `...` rule only | filters removed | filters removed + `\..` query rule |
   |---|---|---|---|---|
   | full chain (`nemesiis_verify.py`) | 200 + marker | 404.5 | 400 | 404.18 |
   | Gadget A probe | 404.0 | 404.5 | 404.0 | 404.0 |
   | Gadget B probe | 404 from ASP.NET, URL rewritten | same | 404.0, URL not rewritten | 404.18 |
   | Gadget B, source-disclosure form | 404.0, URL rewritten | same | 404.0, URL not rewritten | 404.18 |
   | cookieless URL `/(S(abc))/iisstart.htm` | 200 | 200 | 404.0 | 404.0 |

4. The change took effect within seconds, without an app pool recycle.
   Putting the entries back restored the previous behaviour.
5. Cost: cookieless URLs stop working. Applications with `cookieless="UseUri"`
   or `AutoDetect` for session state, forms authentication or anonymous
   identification break. Search the `web.config` files for `cookieless=` first.
   A .NET Framework repair or `aspnet_regiis -i` can re-add the filter, so check
   again after servicing.
6. For a server that must keep cookieless URLs: `denyUrlSequences` `?` blocked
   the source-disclosure form with `404.5` while normal query strings kept
   working. The rewrite always leaves a literal `?` inside the path. It does not
   cover requests handled by ASP.NET; for those, the `...` rule, WAF rules S3
   and S6, and the patch remain.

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

## Confirm the fix

1. Re-run `Get-NemesIISHostState.ps1` with the fixed versions from [Fixed versions](preparation.md#fixed-versions). Expect `PATCHED` with no pending reboot.
2. Re-run `nemesiis_verify.py` (see [detection.md](detection.md)). Expect `NOT_CONFIRMED`. On the lab that was 404 with the `...` rule in place, and 400 with the cookieless filter removed. `VULNERABLE` means the rule or the patch is not active on that host.
3. Keep running `nemesiis_logscan.py` on new logs. A `404` with substatus 5 or 18 means Request Filtering stopped a request.
