# Copilot instructions

Single-file project: `Invoke-SbcCapture.ps1` automates log rotation, packet capture and file download on Ribbon SBC 1000/2000 via REST. See `README.md` and `HANDOFF.md` (open problems that need a real SBC).

## Running / checking
- No build or test suite. Syntax check: `[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$errors)` and confirm `$errors` is empty.
- Must stay Windows PowerShell 5.1 compatible (no `-SkipCertificateCheck`, no `??`, no ternary).
- Run with `-Verbose` to see requests and raw list responses.

## Architecture
- Flow: `Connect-Sbc` → `Select-CaptureInterface` → rotate log → `startcapture` → wait for Enter → `stopcapture` → rotate → download pcaps/logs → logout (in `finally`). One shared test-call pause covers all SBCs; failures on one SBC don't stop the others.
- Settings resolve as command line → `$Config` block at the top of the script → prompt (`Resolve-Setting`).
- All REST calls go through `Invoke-SbcRest` (form-encoded POSTs, shared `WebSession` cookie). The SBC reports errors as HTTP 200 with `<http_code>` in the XML body, which `Assert-SbcXml` turns into exceptions.
- `Get-SbcItems` is a generic XML list parser (records = elements whose children are all plain values), so list handling doesn't hard-code Ribbon's schema.
- Capture interface names are SBC-specific (`Ethernet 1` works; `Ethernet 1 IP` gives error 12204).

## Conventions
- Output filenames: `$FileNameFormat` (`dd-MM HH-mm`) + ` - <SBCName>.pcap|.log`, with `_2`, `_3` suffixes (`New-OutputPath`).
- Never commit real credentials, hostnames or captured `.pcap`/`.log` files; the password may live in the `$Config` block, so keep it blank in commits.
- Script files may be blocked by execution policy on the dev machine; test by loading it as `[scriptblock]::Create((Get-Content -Raw file))`.
