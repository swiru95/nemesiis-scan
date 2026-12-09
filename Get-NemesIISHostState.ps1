<#
.SYNOPSIS
  Authoritative host-level check for NemesIIS exposure (CVE-2026-142748).

.DESCRIPTION
  The remote triage scanner can tell you a host is IIS (and maybe ASP.NET
  Framework). Whether it is still vulnerable, though, is a question only the
  host itself can answer: the fix is a .NET Framework / ASP.NET security
  update, and the banner (Server:, X-AspNet-Version:) does not change when the
  update lands.

  This script runs on the host (local or over -ComputerName via WinRM) and
  reports:

    * IIS version and whether ASP.NET 4.x is installed.
    * File version of System.Web.dll in each .NET Framework directory
      (Framework, Framework64) and in the GAC (GAC_32, GAC_64), compared
      per .NET branch against the fixed versions you supply.
    * Whether the targeted application runs ASP.NET Framework at all
      (not ASP.NET Core, which is not affected).
    * Known preconditions from the writeup:
        - Legacy path handling (Switch.System.IO.UseLegacyPathHandling), on
          when the app's target framework is below 4.6.2. For ASP.NET that is
          <httpRuntime targetFramework="..."/>, NOT <compilation
          targetFramework>. It is evaluated per application root (each site's
          and each application's physical path). An application root is
          flagged when its web.config is missing, has no httpRuntime
          targetFramework (unset -- defaults to legacy behaviour), has a value
          below 4.6.2, or sets AppContextSwitchOverrides
          Switch.System.IO.UseLegacyPathHandling=true. An explicit "=false"
          is not flagged and is listed separately. Nested web.config files
          (below an app root, including under virtual directories) are
          flagged only for an explicit httpRuntime targetFramework below 4.6.2.
        - WinSxS default.aspx under the exact component path the writeup
          exploits (the current single enumeration target)
        - maxUrlLength raised above the 260 default
          (widens the overall blast radius)
    * Recently installed .NET / IIS cumulative updates (KB list), so you can
      cross-check against the December 2026 advisory on the host itself.
    * Whether a reboot is pending (an installed update may not be active
      until the host restarts).

  No network traffic is sent. No exploit payload is used. Safe to run on
  production.

  Verdict (PatchVerdict): per System.Web.dll file, PATCHED / UNPATCHED /
  NO_FIXED_VERSION_FOR_BRANCH (or UNKNOWN_VERSION when no version could be
  read). Host: UNPATCHED if any file is UNPATCHED; PATCHED only if every file
  matched a supplied branch and is at or above it and every supplied version
  parsed; otherwise NEEDS_MANUAL_REVIEW, with a note naming the branches that
  had no fixed version supplied.

.PARAMETER ComputerName
  One or more remote hosts. If omitted, runs locally.

.PARAMETER FixedSystemWebVersion
  Optional. One fixed System.Web.dll file version per .NET branch present, as
  listed in Microsoft's advisory for CVE-2026-142748. A branch is
  Major.Minor plus the thousands digit of the build (for example 4.8.4xxx is
  .NET 4.8, 4.8.9xxx is .NET 4.8.1), and each installed System.Web.dll is
  compared only against the supplied version of its own branch. Without it
  the script reports the installed file versions and leaves the judgement to
  the operator.

.PARAMETER OutputJson
  Write the full result to this path, in addition to the console table.

.EXAMPLE
  .\Get-NemesIISHostState.ps1

.EXAMPLE
  .\Get-NemesIISHostState.ps1 -ComputerName web01,web02 `
      -FixedSystemWebVersion '<fixed 4.8.4xxx.x from advisory>','<fixed 4.8.9xxx.x from advisory>' `
      -OutputJson state.json

  The values above are placeholders. Take the real ones from the Microsoft
  advisory, one per .NET branch that is installed on the hosts.

.NOTES
  Reference: https://www.slcyber.io/research/nemesiis-writeup
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string[]]$FixedSystemWebVersion,
    [string]  $OutputJson
)

$ErrorActionPreference = 'Continue'

# The one WinSxS path the public writeup exploits. Not exhaustive -- Windows
# builds ship different component hashes. Treat a miss as "no evidence of
# that specific gadget target", not "no WinSxS default.aspx anywhere".
# Passed into Get-HostState as a parameter: script-scope variables do not
# exist inside Invoke-Command -ScriptBlock ${function:Get-HostState}.
$KnownWinSxSComponent =
    'x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b'

# The whole body of this function is what gets sent to remote hosts, so it
# must be self-contained: helpers are defined inside it and nothing refers to
# script-scope variables.
function Get-HostState {
    [CmdletBinding()]
    param(
        [string[]]$FixedVer,
        [string]  $WinSxSComponent
    )

    # ---------------- helpers (pure logic, unit-testable) ----------------

    # '4.8.4084.0', 'v4.5', '4.6.2' -> [Version]; $null when not parseable.
    function ConvertTo-FrameworkVersion {
        param([string]$Text)
        if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
        $clean = ($Text.Trim() -replace '^[vV]', '')
        $ver = $null
        if ([Version]::TryParse($clean, [ref]$ver)) { return $ver }
        return $null
    }

    # Branch key = Major.Minor + thousands digit of Build (Build div 1000).
    # 4.8.4084.0 -> '4.8.4xxx' (.NET 4.8); 4.8.9037.0 -> '4.8.9xxx' (.NET 4.8.1).
    function Get-BranchKey {
        param([Version]$V)
        $build = $V.Build
        if ($build -lt 0) { $build = 0 }
        $thousands = [int][math]::Floor([double]$build / 1000)
        return ('{0}.{1}.{2}xxx' -f $V.Major, $V.Minor, $thousands)
    }

    # VersionInfo.FileVersion can be '4.8.4084.0 built by: NET48REL1', which
    # [Version] cannot parse, so build the version from the numeric parts.
    function ConvertTo-FileVersionString {
        param($VersionInfo)
        return ('{0}.{1}.{2}.{3}' -f [int]$VersionInfo.FileMajorPart,
                                     [int]$VersionInfo.FileMinorPart,
                                     [int]$VersionInfo.FileBuildPart,
                                     [int]$VersionInfo.FilePrivatePart)
    }

    # Supplied fixed versions -> @{ Map = branchKey -> [Version]; Unparseable = string[] }.
    # A fixed version needs at least major.minor.build, otherwise the branch
    # cannot be derived. Two values for one branch: the higher one is kept.
    function Resolve-FixedVersionMap {
        param([string[]]$Raw)
        $map = @{}
        $bad = @()
        foreach ($r in @($Raw)) {
            if ([string]::IsNullOrWhiteSpace($r)) { continue }
            $v = ConvertTo-FrameworkVersion $r
            if ((-not $v) -or ($v.Build -lt 0)) { $bad += [string]$r; continue }
            if ($v.Revision -lt 0) { $v = New-Object Version ($v.Major, $v.Minor, $v.Build, 0) }
            $k = Get-BranchKey $v
            if ((-not $map.ContainsKey($k)) -or ($v -gt $map[$k])) { $map[$k] = $v }
        }
        return [pscustomobject]@{ Map = $map; Unparseable = @($bad) }
    }

    # One System.Web.dll: compare with the fixed version of its own branch only.
    function Get-SystemWebFileVerdict {
        param([string]$VersionString, $FixedMap)
        $v = ConvertTo-FrameworkVersion $VersionString
        if ((-not $v) -or ($v.Build -lt 0) -or ($v -eq (New-Object Version (0, 0, 0, 0)))) {
            return [pscustomobject]@{ Branch = $null; FixedVersion = $null; Verdict = 'UNKNOWN_VERSION' }
        }
        $k = Get-BranchKey $v
        if (-not $FixedMap.ContainsKey($k)) {
            return [pscustomobject]@{ Branch = $k; FixedVersion = $null; Verdict = 'NO_FIXED_VERSION_FOR_BRANCH' }
        }
        $fixed = $FixedMap[$k]
        $verdict = 'UNPATCHED'
        if ($v -ge $fixed) { $verdict = 'PATCHED' }
        return [pscustomobject]@{ Branch = $k; FixedVersion = $fixed.ToString(); Verdict = $verdict }
    }

    # Host verdict from per-file verdicts. Returns @{ Verdict; Notes }.
    function Get-HostPatchVerdict {
        param($Files, [bool]$AnySupplied, [string[]]$Unparseable)
        $notes = @()
        $files = @($Files)
        $bad = @($Unparseable | Where-Object { $_ })

        foreach ($b in $bad) {
            $notes += "Could not parse fixed version '$b' (need major.minor.build[.revision], e.g. copied from the advisory); it was ignored and the host cannot be reported PATCHED."
        }
        if ($files.Count -eq 0) {
            if ($AnySupplied) {
                $notes += 'A fixed version was supplied but no System.Web.dll was found (Framework, Framework64, GAC_32, GAC_64); nothing to compare.'
            } else {
                $notes += 'No System.Web.dll found and no fixed version supplied; compare the installed .NET Framework with the Microsoft advisory for CVE-2026-142748.'
            }
            return [pscustomobject]@{ Verdict = 'NEEDS_MANUAL_REVIEW'; Notes = $notes }
        }
        if (-not $AnySupplied) {
            $notes += 'No fixed version supplied; compare SystemWebFiles.Version with the Microsoft advisory for CVE-2026-142748.'
            return [pscustomobject]@{ Verdict = 'NEEDS_MANUAL_REVIEW'; Notes = $notes }
        }

        $unpatched = @($files | Where-Object { $_.Verdict -eq 'UNPATCHED' })
        $noBranch  = @($files | Where-Object { $_.Verdict -eq 'NO_FIXED_VERSION_FOR_BRANCH' })
        $unknown   = @($files | Where-Object { $_.Verdict -eq 'UNKNOWN_VERSION' })
        $patched   = @($files | Where-Object { $_.Verdict -eq 'PATCHED' })

        if ($noBranch.Count -gt 0) {
            $branches = @($noBranch | ForEach-Object { $_.Branch } | Select-Object -Unique) -join ', '
            $notes += "No fixed version supplied for branch(es): $branches. Pass one -FixedSystemWebVersion value per .NET branch present."
        }
        if ($unknown.Count -gt 0) {
            $notes += 'At least one System.Web.dll had no readable version; check it manually.'
        }

        if ($unpatched.Count -gt 0) {
            return [pscustomobject]@{ Verdict = 'UNPATCHED'; Notes = $notes }
        }
        if (($patched.Count -eq $files.Count) -and ($bad.Count -eq 0)) {
            return [pscustomobject]@{ Verdict = 'PATCHED'; Notes = $notes }
        }
        return [pscustomobject]@{ Verdict = 'NEEDS_MANUAL_REVIEW'; Notes = $notes }
    }

    # Parse web.config text (namespace-tolerant: some files declare an xmlns on
    # <configuration>). DTDs are refused. Returns facts, or Parsed=$false.
    function Get-WebConfigFacts {
        param([string]$XmlText)
        $facts = [pscustomobject]@{
            Parsed            = $false
            Error             = $null
            TargetFramework   = $null   # lowest explicit httpRuntime targetFramework (string)
            TargetFrameworkParsed = $null
            LegacySwitch      = $null   # 'true' / 'false' / $null
            MaxUrlLength      = $null   # largest explicit maxUrlLength (int)
        }
        try {
            $settings = New-Object System.Xml.XmlReaderSettings
            $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $sr = New-Object System.IO.StringReader ($XmlText)
            $reader = [System.Xml.XmlReader]::Create($sr, $settings)
            $xml = New-Object System.Xml.XmlDocument
            try { $xml.Load($reader) } finally { $reader.Close() }
        } catch {
            $facts.Error = $_.Exception.Message
            return $facts
        }
        $facts.Parsed = $true

        # httpRuntime targetFramework: the lowest explicit value wins (conservative
        # when <location> blocks repeat the element).
        $lowest = $null
        $lowestRaw = $null
        $unparsedRaw = $null
        foreach ($n in @($xml.SelectNodes("//*[local-name()='httpRuntime']/@*[local-name()='targetFramework']"))) {
            $raw = [string]$n.Value
            $pv = ConvertTo-FrameworkVersion $raw
            if ($pv) {
                if ((-not $lowest) -or ($pv -lt $lowest)) { $lowest = $pv; $lowestRaw = $raw }
            } else {
                $unparsedRaw = $raw
            }
        }
        if ($lowest) {
            $facts.TargetFramework = $lowestRaw
            $facts.TargetFrameworkParsed = $lowest
        } elseif ($null -ne $unparsedRaw) {
            $facts.TargetFramework = $unparsedRaw   # present but unparseable
        }

        # <runtime><AppContextSwitchOverrides value="Switch.A=true;Switch.B=false"/>
        foreach ($n in @($xml.SelectNodes("//*[local-name()='runtime']/*[local-name()='AppContextSwitchOverrides']/@*[local-name()='value']"))) {
            foreach ($pair in ([string]$n.Value -split ';')) {
                $kv = $pair.Split('=', 2)
                if ($kv.Count -eq 2 -and $kv[0].Trim() -ieq 'Switch.System.IO.UseLegacyPathHandling') {
                    $val = $kv[1].Trim().ToLowerInvariant()
                    if ($val -eq 'true' -or $val -eq 'false') { $facts.LegacySwitch = $val }
                }
            }
        }

        # maxUrlLength above the 260 default
        $maxLen = $null
        foreach ($n in @($xml.SelectNodes("//*[local-name()='httpRuntime']/@*[local-name()='maxUrlLength']"))) {
            $i = 0
            if ([int]::TryParse([string]$n.Value, [ref]$i)) {
                if (($null -eq $maxLen) -or ($i -gt $maxLen)) { $maxLen = $i }
            }
        }
        $facts.MaxUrlLength = $maxLen
        return $facts
    }

    # Decide whether a web.config marks its application as legacy-path-handling.
    #   -IsAppRoot : root config of a site/application (strict rules)
    #   $Facts $null : there is no web.config at the app root.
    # Returns @{ Flag; TargetFramework; Reason; ExplicitlyOff }.
    function Get-LegacyAssessment {
        param($Facts, [bool]$IsAppRoot)
        $threshold = [Version]'4.6.2'
        $res = [pscustomobject]@{ Flag = $false; TargetFramework = $null; Reason = $null; ExplicitlyOff = $false }

        if ($null -eq $Facts) {
            if ($IsAppRoot) {
                $res.Flag = $true
                $res.Reason = 'no web.config at the application root -- defaults to legacy behaviour'
            }
            return $res
        }
        if (-not $Facts.Parsed) {
            if ($IsAppRoot) {
                $res.Flag = $true
                $res.Reason = "web.config could not be parsed ($($Facts.Error)) -- check manually"
            }
            return $res
        }
        $res.TargetFramework = $Facts.TargetFramework

        if (-not $IsAppRoot) {
            # Nested config: only an explicit httpRuntime targetFramework below 4.6.2.
            if ($Facts.TargetFrameworkParsed -and ($Facts.TargetFrameworkParsed -lt $threshold)) {
                $res.Flag = $true
                $res.Reason = "nested httpRuntime targetFramework $($Facts.TargetFramework) is below 4.6.2"
            }
            return $res
        }

        if ($Facts.LegacySwitch -eq 'true') {
            $res.Flag = $true
            $res.Reason = 'AppContextSwitchOverrides sets Switch.System.IO.UseLegacyPathHandling=true'
            return $res
        }
        if ($Facts.LegacySwitch -eq 'false') {
            $res.ExplicitlyOff = $true
            $res.Reason = 'AppContextSwitchOverrides explicitly sets Switch.System.IO.UseLegacyPathHandling=false'
            return $res
        }
        if ($null -eq $Facts.TargetFramework) {
            $res.Flag = $true
            $res.Reason = 'unset -- defaults to legacy behaviour (no httpRuntime targetFramework)'
            return $res
        }
        if (-not $Facts.TargetFrameworkParsed) {
            $res.Flag = $true
            $res.Reason = "httpRuntime targetFramework '$($Facts.TargetFramework)' could not be parsed -- check manually"
            return $res
        }
        if ($Facts.TargetFrameworkParsed -lt $threshold) {
            $res.Flag = $true
            $res.Reason = "httpRuntime targetFramework $($Facts.TargetFramework) is below 4.6.2"
        }
        return $res
    }

    function Test-PendingReboot {
        foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
                       'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
            if (Test-Path $k) { return $true }
        }
        try {
            $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
                    -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations
            if (@($v | Where-Object { $_ }).Count -gt 0) { return $true }
        } catch { }
        return $false
    }

    # ---------------- state ----------------

    $state = [ordered]@{
        ComputerName         = $env:COMPUTERNAME
        Timestamp            = (Get-Date).ToUniversalTime().ToString('o')
        OS                   = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
        OSVersion            = [System.Environment]::OSVersion.Version.ToString()
        IISInstalled         = $false
        IISVersion           = $null
        AspNet4Installed     = $false
        AspNetCoreOnly       = $false
        PendingReboot        = $false
        SystemWebFiles       = @()
        LegacyTargetFrameworkApps = @()
        LegacyPathHandlingExplicitlyOff = @()
        MaxUrlLengthOverrides     = @()
        WinSxSExploitPagePresent  = $false
        WinSxSCandidates          = @()
        RecentDotNetKBs           = @()
        PatchVerdict              = 'UNKNOWN'
        Notes                     = @()
    }

    $state.PendingReboot = Test-PendingReboot
    if ($state.PendingReboot) {
        $state.Notes += 'A reboot is pending: an installed update may not be active until the host is restarted.'
    }

    # --- IIS ---
    try {
        $iis = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction Stop
        $state.IISInstalled = $true
        $state.IISVersion   = "$($iis.MajorVersion).$($iis.MinorVersion)"
    } catch {
        $state.Notes += 'IIS not installed (CVE-2026-142748 does not apply to this host).'
        $state.PatchVerdict = 'NOT_APPLICABLE'
        return [pscustomobject]$state
    }

    # --- ASP.NET 4 presence ---
    $fwRoots = @()
    foreach ($dir in 'Framework','Framework64') {
        $base = Join-Path $env:WINDIR "Microsoft.NET\$dir"
        if (Test-Path $base) {
            Get-ChildItem -Path $base -Directory -Filter 'v4.*' -ErrorAction SilentlyContinue |
                ForEach-Object { $fwRoots += $_.FullName }
        }
    }
    $state.AspNet4Installed = $fwRoots.Count -gt 0

    $swCandidates = @()
    foreach ($r in $fwRoots) { $swCandidates += (Join-Path $r 'System.Web.dll') }
    foreach ($gac in 'GAC_32','GAC_64') {
        $swCandidates += (Join-Path $env:WINDIR "Microsoft.NET\assembly\$gac\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll")
    }

    $fixed = Resolve-FixedVersionMap -Raw $FixedVer
    $anySupplied = (@($FixedVer | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0)

    foreach ($swDll in $swCandidates) {
        if (Test-Path -LiteralPath $swDll) {
            $vi = (Get-Item -LiteralPath $swDll).VersionInfo
            $verStr = ConvertTo-FileVersionString $vi
            $fv = Get-SystemWebFileVerdict -VersionString $verStr -FixedMap $fixed.Map
            $state.SystemWebFiles += [pscustomobject]@{
                Path            = $swDll
                FileVersion     = $vi.FileVersion       # raw string, may carry 'built by: ...'
                Version         = $verStr               # numeric, from the file parts
                ProductVersion  = $vi.ProductVersion
                Branch          = $fv.Branch
                FixedVersion    = $fv.FixedVersion
                Verdict         = $fv.Verdict
            }
        }
    }

    if (-not $state.AspNet4Installed) {
        # Could still be ASP.NET Core hosted via ANCM, which is not affected.
        $ancm = Test-Path (Join-Path $env:WINDIR 'System32\inetsrv\aspnetcorev2.dll')
        if ($ancm) {
            $state.AspNetCoreOnly = $true
            $state.Notes += 'Only ASP.NET Core module detected; writeup states Core is not affected.'
            $state.PatchVerdict = 'NOT_APPLICABLE'
            return [pscustomobject]$state
        }
        $state.Notes += 'IIS present but no ASP.NET 4.x runtime found.'
        $state.PatchVerdict = 'NOT_APPLICABLE'
        return [pscustomobject]$state
    }

    # --- application roots and web.config sweep ---
    # App roots: each site's physical path + each application's physical path.
    # Virtual directory paths are swept for nested web.config files only.
    $appRoots  = @{}   # case-insensitive: path -> $true
    $sweepRoots = @{}
    try {
        Import-Module WebAdministration -ErrorAction Stop
        foreach ($site in @(Get-Website)) {
            $p = [Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath)
            if ($p -and (Test-Path -LiteralPath $p)) { $appRoots[$p.TrimEnd('\')] = $true }
        }
        try {
            foreach ($app in @(Get-WebApplication)) {
                $p = [Environment]::ExpandEnvironmentVariables([string]$app.PhysicalPath)
                if ($p -and (Test-Path -LiteralPath $p)) { $appRoots[$p.TrimEnd('\')] = $true }
            }
        } catch {
            $state.Notes += "Get-WebApplication failed: $($_.Exception.Message)"
        }
        try {
            foreach ($vd in @(Get-WebVirtualDirectory)) {
                $p = [Environment]::ExpandEnvironmentVariables([string]$vd.PhysicalPath)
                if ($p -and (Test-Path -LiteralPath $p)) { $sweepRoots[$p.TrimEnd('\')] = $true }
            }
        } catch {
            $state.Notes += "Get-WebVirtualDirectory failed: $($_.Exception.Message)"
        }
    } catch {
        # Fall back to the default webroot.
        $default = Join-Path $env:SystemDrive 'inetpub\wwwroot'
        if (Test-Path -LiteralPath $default) { $appRoots[$default.TrimEnd('\')] = $true }
        $state.Notes += 'WebAdministration module not available; scanned inetpub\wwwroot only.'
    }
    foreach ($r in @($appRoots.Keys)) { $sweepRoots[$r] = $true }

    # Evaluate every application root's own web.config.
    $rootConfigs = @{}  # case-insensitive: full path of an app root web.config -> $true
    foreach ($root in @($appRoots.Keys | Sort-Object)) {
        $cfg = Join-Path $root 'web.config'
        $rootConfigs[$cfg] = $true
        $facts = $null
        if (Test-Path -LiteralPath $cfg) {
            $text = $null
            try { $text = Get-Content -Raw -LiteralPath $cfg -ErrorAction Stop } catch { }
            if ($null -ne $text) {
                $facts = Get-WebConfigFacts -XmlText $text
            } else {
                $facts = [pscustomobject]@{ Parsed = $false; Error = 'unreadable'; TargetFramework = $null
                                            TargetFrameworkParsed = $null; LegacySwitch = $null; MaxUrlLength = $null }
            }
        }
        $a = Get-LegacyAssessment -Facts $facts -IsAppRoot $true
        $where = $root
        if ($facts) { $where = $cfg }
        if ($a.Flag) {
            $state.LegacyTargetFrameworkApps += [pscustomobject]@{
                Config          = $where
                TargetFramework = $a.TargetFramework
                Reason          = $a.Reason
            }
        }
        if ($a.ExplicitlyOff) {
            $state.LegacyPathHandlingExplicitlyOff += [pscustomobject]@{
                Config          = $where
                TargetFramework = $a.TargetFramework
                Reason          = $a.Reason
            }
        }
        if ($facts -and $facts.Parsed -and $null -ne $facts.MaxUrlLength -and $facts.MaxUrlLength -gt 260) {
            $state.MaxUrlLengthOverrides += [pscustomobject]@{ Config = $cfg; MaxUrlLength = $facts.MaxUrlLength }
        }
    }

    # Nested web.config files under every app root and virtual directory.
    $seen = @{}
    foreach ($root in @($sweepRoots.Keys | Sort-Object)) {
        Get-ChildItem -LiteralPath $root -Filter web.config -Recurse -File -ErrorAction SilentlyContinue |
        ForEach-Object {
            $full = $_.FullName
            if ($rootConfigs.ContainsKey($full) -or $seen.ContainsKey($full)) { return }
            $seen[$full] = $true
            $text = $null
            try { $text = Get-Content -Raw -LiteralPath $full -ErrorAction Stop } catch { return }
            $facts = Get-WebConfigFacts -XmlText $text
            if (-not $facts.Parsed) { return }
            $a = Get-LegacyAssessment -Facts $facts -IsAppRoot $false
            if ($a.Flag) {
                $state.LegacyTargetFrameworkApps += [pscustomobject]@{
                    Config          = $full
                    TargetFramework = $a.TargetFramework
                    Reason          = $a.Reason
                }
            }
            if ($null -ne $facts.MaxUrlLength -and $facts.MaxUrlLength -gt 260) {
                $state.MaxUrlLengthOverrides += [pscustomobject]@{ Config = $full; MaxUrlLength = $facts.MaxUrlLength }
            }
        }
    }
    if ($state.LegacyTargetFrameworkApps.Count -gt 0) {
        $state.Notes += 'Legacy-path flags are conservative: an unset httpRuntime targetFramework may be inherited from a parent site/application web.config or machine-level config, which this script does not merge.'
    }

    # --- WinSxS gadget target ---
    $winSxS = Join-Path $env:WINDIR 'WinSxS'
    if (Test-Path $winSxS) {
        $known = Join-Path $winSxS "$WinSxSComponent\default.aspx"
        $state.WinSxSExploitPagePresent = Test-Path $known
        # Also enumerate any sibling aspnet_webadmin components in case the build differs.
        Get-ChildItem -Path $winSxS -Directory -Filter '*aspnet_webadmin*' -ErrorAction SilentlyContinue |
        ForEach-Object {
            $aspx = Join-Path $_.FullName 'default.aspx'
            if (Test-Path $aspx) {
                $state.WinSxSCandidates += $_.Name
            }
        }
    }

    # --- Recent .NET / IIS hotfixes ---
    try {
        $state.RecentDotNetKBs = Get-HotFix -ErrorAction Stop |
            Where-Object {
                $_.Description -match 'Security|Update' -and
                ($_.InstalledOn -gt (Get-Date).AddDays(-120))
            } |
            Sort-Object InstalledOn -Descending |
            Select-Object HotFixID, Description, InstalledOn, InstalledBy
    } catch {
        $state.Notes += "Get-HotFix failed: $($_.Exception.Message)"
    }

    # --- Verdict ---
    $hv = Get-HostPatchVerdict -Files $state.SystemWebFiles -AnySupplied $anySupplied `
              -Unparseable $fixed.Unparseable
    $state.PatchVerdict = $hv.Verdict
    foreach ($n in @($hv.Notes)) { $state.Notes += $n }

    [pscustomobject]$state
}

# ---- Execution ----

$results = @()
if ($ComputerName) {
    # -ArgumentList takes a list of arguments: $FixedSystemWebVersion (a string[])
    # stays ONE argument because it is followed by a second one. Do not wrap it
    # as (,$FixedSystemWebVersion) here -- that would nest it and the function
    # would receive a single joined string. With a lone array argument the
    # wrap WOULD be required, because a bare array is splatted into separate
    # positional arguments.
    $results = Invoke-Command -ComputerName $ComputerName `
        -ScriptBlock ${function:Get-HostState} `
        -ArgumentList $FixedSystemWebVersion, $KnownWinSxSComponent
} else {
    $results = Get-HostState -FixedVer $FixedSystemWebVersion -WinSxSComponent $KnownWinSxSComponent
}

# Console summary
foreach ($h in @($results)) {
    Write-Host ("=== {0} ===" -f $h.ComputerName) -ForegroundColor Cyan
    Write-Host ("OS                     : {0} ({1})" -f $h.OS, $h.OSVersion)
    $iisText = 'not installed'
    if ($h.IISInstalled) { $iisText = $h.IISVersion }
    Write-Host ("IIS                    : {0}" -f $iisText)
    Write-Host ("ASP.NET 4 installed    : {0}" -f $h.AspNet4Installed)
    $rebootColour = 'Gray'
    if ($h.PendingReboot) { $rebootColour = 'Yellow' }
    Write-Host ("Pending reboot         : {0}" -f $h.PendingReboot) -ForegroundColor $rebootColour
    Write-Host ("WinSxS exploit page    : {0}" -f $h.WinSxSExploitPagePresent)
    Write-Host ("WinSxS webadmin comps  : {0}" -f (@($h.WinSxSCandidates) -join ', '))
    Write-Host ("Legacy path handling   : {0} application/config(s) flagged (httpRuntime targetFramework < 4.6.2, unset, or switch on)" -f @($h.LegacyTargetFrameworkApps).Count)
    foreach ($app in @($h.LegacyTargetFrameworkApps)) {
        $tf = $app.TargetFramework
        if ($null -eq $tf) { $tf = '-' }
        Write-Host ("  {0}  [targetFramework: {1}]  {2}" -f $app.Config, $tf, $app.Reason)
    }
    if (@($h.LegacyPathHandlingExplicitlyOff).Count -gt 0) {
        Write-Host ("Legacy path explicit off: {0} application(s) set UseLegacyPathHandling=false (not flagged)" -f @($h.LegacyPathHandlingExplicitlyOff).Count)
    }
    Write-Host ("maxUrlLength > 260     : {0} override(s)" -f @($h.MaxUrlLengthOverrides).Count)
    Write-Host ("System.Web.dll:")
    foreach ($f in @($h.SystemWebFiles)) {
        $fixedText = ''
        if ($f.FixedVersion) { $fixedText = " (fixed: {0})" -f $f.FixedVersion }
        Write-Host ("  {0}  [{1}]  branch {2}{3}  -> {4}" -f $f.Path, $f.Version, $f.Branch, $fixedText, $f.Verdict)
    }
    $colour = switch ($h.PatchVerdict) {
        'PATCHED'              { 'Green'  }
        'UNPATCHED'            { 'Red'    }
        'NOT_APPLICABLE'       { 'DarkGray' }
        default                { 'Yellow' }
    }
    Write-Host ("Verdict                : {0}" -f $h.PatchVerdict) -ForegroundColor $colour
    foreach ($n in @($h.Notes)) { Write-Host "  note: $n" -ForegroundColor DarkYellow }
}

if ($OutputJson) {
    $results | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputJson -Encoding UTF8
    Write-Host "wrote $OutputJson" -ForegroundColor Green
}
