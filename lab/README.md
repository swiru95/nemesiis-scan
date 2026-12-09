# NemesIIS lab

A throwaway Windows Server 2022 VM with IIS and ASP.NET 4.x, used to run the
NemesIIS tools (`nemesiis_triage.py`, `nemesiis_logscan.py`, `nemesiis_verify.py`,
`Get-NemesIISHostState.ps1`) against an unpatched host.

**Warning: this lab is deliberately vulnerable.** The image is pinned to a build
that does not have the December 2026 fix. Do not expose it to any network beyond the
single operator address, do not reuse the subscription for anything else, and
tear it down when the test is finished.

## Files

- `nemesiis-lab.bicep`: resource group scope template (VNet, NSG, public IP, NIC,
  VM, IIS install via run-command). There is no auto-shutdown.
- The `vmSize` default is Standard_D2s_v4. The size must be one the subscription has quota for in the region; check with the Compute usages and SKU APIs before deploying.
- The pinned `imageVersion` must be a version that the ARM image versions list for the region returns, and the image must not contain the fix. **The date part of the version does not prove that.** Tested 2026-12-09: Windows Server 2022 `20348.5773.261025` is unpatched (`System.Web.dll` 4.8.4805.0), but the images dated 2026-12-05 to 2026-12-07 for Windows Server 2016, 2019 and 2025 already had the .NET fix (`Get-NemesIISHostState.ps1` reports `PATCHED`, and `nemesiis_verify.py` answers 400 on every attempt). Deploy, run the host check with the fixed versions from [docs/preparation.md](../docs/preparation.md#fixed-versions), and only then treat the VM as vulnerable.
- To test another Windows release, pass `imageSku` and `imageVersion` (`az vm image list -l <region> --publisher MicrosoftWindowsServer --offer WindowsServer --sku <sku> --all`).

## Deploy

Replace the placeholders. Do not write real addresses or passwords into this file.

```sh
MYIP="<your-public-ipv4>"
PW="$(openssl rand -base64 18)Aa1!"

az group create -n rg-nemesiis-lab -l polandcentral --tags purpose=nemesiis-lab

az deployment group create -g rg-nemesiis-lab -n nemesiis-lab \
  --template-file lab/nemesiis-lab.bicep \
  --parameters allowedSourceIp="$MYIP" adminPassword="$PW"
```

The password lives only in the shell variable. Read the public IP from the
deployment outputs:

```sh
az deployment group show -g rg-nemesiis-lab -n nemesiis-lab --query properties.outputs.publicIp.value -o tsv
```

Only TCP 80 from `allowedSourceIp` is allowed inbound. There is no RDP, WinRM or
SSH. Manage the VM with `az vm run-command invoke` only.

## Run the tools

```sh
IP="<public-ip>"
python3 nemesiis_triage.py "http://$IP"
python3 nemesiis_verify.py "http://$IP" --dry-run
python3 nemesiis_verify.py "http://$IP"
```

With no arguments, `nemesiis_verify.py` tries its built-in component names; the expected result on this lab is `VULNERABLE` (exit code 1).

`Get-NemesIISHostState.ps1` runs on the VM via run-command:

```sh
az vm run-command invoke -g rg-nemesiis-lab -n nemesiis-lab \
  --command-id RunPowerShellScript --scripts @Get-NemesIISHostState.ps1
```

## Teardown

When the tests are finished, deallocate or delete the lab; nothing shuts it down automatically.

```sh
az group delete -n rg-nemesiis-lab --yes
```
