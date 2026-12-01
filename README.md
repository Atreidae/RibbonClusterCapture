# RibbonClusterCapture

`Invoke-SbcCapture.ps1` is a single Windows PowerShell 5.1 script for Ribbon SBC 1000/2000 (SBC Edge) units, using the REST API. For each SBC it:

1. Logs in and rotates the local log
2. Starts a packet capture (signalling + media by default)
3. Waits while an engineer makes test calls (press Enter to stop)
4. Stops the capture, rotates the log again, then downloads the pcap(s) and the logs covering the capture window
5. Saves them in the current folder as `dd-MM HH-mm - <SBCName>.pcap|.log` (`_2`, `_3` added for extra files)

Each setting comes from the command line, then the `USER CONFIG` block at the top of the script, then a prompt. TLS/certificate errors are ignored.

```powershell
.\Invoke-SbcCapture.ps1                                   # prompts for anything missing
.\Invoke-SbcCapture.ps1 -SbcAddress sbc01,sbc02 -Username rest -CaptureInterface 'Ethernet 1' -Verbose
Get-Help .\Invoke-SbcCapture.ps1 -Full
```

> The `USER CONFIG` block can hold the REST password in plain text. Don't commit it filled in.

## Status

Tested end to end only against a local mock SBC. Against real SBCs, login, hostname, log rotate, `enablecapture` and `startcapture` work. Still to verify on a real unit, see [HANDOFF.md](HANDOFF.md).
