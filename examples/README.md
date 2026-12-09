# Lab run output -- 2026-12-09

Raw output of the four NemesIIS tools against the throwaway lab VM
([lab/README.md](../lab/README.md)): Windows Server 2022 Datacenter build
20348, IIS 10.0, default site, `System.Web.dll` 4.8.4805.0 (unpatched).
Addresses are redacted: the lab VM appears as `LAB-VM-IP`, the operator's
source address as `203.0.113.XX`, the VM's private address as `10.0.0.XX`.
The lab resource group was deleted after the run.

## How the run went

1. **Deploy** the lab per [lab/README.md](../lab/README.md) (bicep template,
   NSG allows TCP 80 from the operator address only).
2. **Triage** -- `python3 nemesiis_triage.py http://<lab-vm-ip>`
   -> `triage-output.json` (also `--json` output of the same run).
3. **Host check** -- `Get-NemesIISHostState.ps1` on the VM via
   `az vm run-command invoke`, once without `-FixedSystemWebVersion` and once
   with `4.8.4813.0` -> `hostcheck-output.txt`.
4. **Verify** -- `python3 nemesiis_verify.py http://<lab-vm-ip>` three
   times: unmitigated, then with the `...` Request Filtering rule in place,
   then with the cookieless filter removed -> `verify-output.txt`.
5. **Log scan** -- `python3 nemesiis_logscan.py` over the VM's IIS access log
   and HTTP.sys error log -> `logscan-output.txt`, with the raw inputs kept
   as `w3svc.log` and `httperr.log`.

## Files

| File | What it is |
|---|---|
| `triage-output.json` | `nemesiis_triage.py --json` output for the lab host. Verdict `IN_SCOPE`: IIS identified, cookieless rewrite active (probe 200, control 404). |
| `hostcheck-output.txt` | `Get-NemesIISHostState.ps1` on the VM. RUN 1 (no `-FixedSystemWebVersion`): `NEEDS_MANUAL_REVIEW`, no fixed version known for the 4.8.4xxx branch. RUN 2 (`-FixedSystemWebVersion 4.8.4813.0`): `UNPATCHED`, all four `System.Web.dll` copies at 4.8.4805.0. Also lists the host's WinSxS webadmin component names used by the verify runs. |
| `verify-output.txt` | `nemesiis_verify.py`, three runs. RUN 1 (unmitigated): the writeup's component name 404, the Server 2022 x86 name 200 with the marker, verdict `VULNERABLE` (exit 1). RUN 2 (`...` Request Filtering rule): every attempt 404, `NOT_CONFIRMED`. RUN 3 (cookieless filter removed): every attempt 400, `NOT_CONFIRMED`. |
| `logscan-output.txt` | `nemesiis_logscan.py` over both log files below. 32 matches (21 `LIKELY`, 11 `suspect`), top source IP `203.0.113.XX`. |
| `w3svc.log` | Raw W3C access log of the lab (the input to the log scan). Shows the triage probes, the verify bisect requests (user agent `nemesiis-verify/1.0`), and the exploitation-shaped requests with their status codes. |
| `httperr.log` | Raw HTTP.sys error log of the lab (the other input). Shows the requests that never reached the W3C log: `Connection_Abandoned_By_ReqQueue` rows for the cookieless + traversal attempts from 127.0.0.1. |

## Reading notes

- The `400` answers in RUN 3 and in the logs are the expected answer of a
  patched host, but also of a host with legacy path handling off or the
  cookieless filter removed -- see the limitations in
  [docs/detection.md](../docs/detection.md#limitations).
- `logscan-output.txt` mixes the lab's own verify traffic with synthetic
  attack-shaped lines (markers `local-0001-...`, `diag-0001`, random UUIDs)
  used to exercise the scanner's signals.
- Every run here was against the lab only. `nemesiis_verify.py` sends the real
  exploit; use it on systems you own.