# NemesIIS defender kit (CVE-2026-142748)

Reference: <https://www.slcyber.io/research/nemesiis-writeup>
Patched by Microsoft on 2026-12-08. Affected: ASP.NET on .NET Framework 3.5
and 4.6.2 to 4.8.1 under IIS; ASP.NET Core is not. The update is only active
after a restart (running `w3wp.exe` workers keep the old `System.Web.dll`
loaded). Windows Server 2012 / 2012 R2 have no fix listed. Blocking rules for
WAFs and IIS are in [remediation](docs/remediation.md).

The kit follows three phases: Preparation, Detection and Remediation. Each phase has its own doc.

| Phase | Question | Tool | Doc |
|---|---|---|---|
| Preparation | What do I run, and is it patched? | `nemesiis_triage.py`, `Get-NemesIISHostState.ps1` | [preparation](docs/preparation.md) |
| Detection | Is it exploitable now? Was it already hit? | `nemesiis_verify.py`, `nemesiis_logscan.py` | [detection](docs/detection.md) |
| Remediation | Patch, interim rules, confirm the fix | IIS and WAF rules, then `nemesiis_verify.py` again | [remediation](docs/remediation.md) |

## Quick start

**1. Preparation**

```
python3 nemesiis_triage.py -f assets.txt --json triage.json
.\Get-NemesIISHostState.ps1 -FixedSystemWebVersion <one per .NET branch>
```

Run the host check on each `IN_SCOPE` or `IN_SCOPE_UNCONFIRMED` host. Use the fixed versions from [docs/preparation.md](docs/preparation.md#fixed-versions).

**2. Detection**

```
python3 nemesiis_verify.py https://host.example
python3 nemesiis_logscan.py <logs> --since YYYY-MM-DD
```

Pull the last 30 days of W3C and HTTPERR logs from each in-scope host. Any `LIKELY` line on a host that was unpatched at the time is a serious incident candidate. See [docs/detection.md](docs/detection.md).

**3. Remediation**

1. Patch and restart. Hosts that report `PendingReboot` need a reboot.
2. Put the interim rules from [docs/remediation.md](docs/remediation.md) in place for anything that has to wait.
3. Re-run the verification and the host check. See [Confirm the fix](docs/remediation.md#confirm-the-fix).

## Safety

Only `nemesiis_verify.py` sends the real exploit request. Use it on systems you own. The other three send no exploitation traffic. The injected code only sets a response header.

## Repository layout

- `nemesiis_triage.py`, `Get-NemesIISHostState.ps1`, `nemesiis_verify.py`, `nemesiis_logscan.py`: the four tools.
- `docs/`: the three phase docs.
- `lab/`: throwaway vulnerable Azure VM used for testing. See [lab/README.md](lab/README.md).
- `examples/`: raw output from the lab runs, with a step-by-step README.
- `tests/`: test files.

## Limitations

- `nemesiis_verify.py` answers `400` (`NOT_CONFIRMED`) on a patched host, which is not proof of a patch by itself. See [detection.md](docs/detection.md#limitations).
- Built-in component names cover only the writeup's example and Windows Server 2022. See [detection.md](docs/detection.md#limitations).
- `Get-NemesIISHostState.ps1` does not check .NET 3.5. See [preparation.md](docs/preparation.md#limitations).
