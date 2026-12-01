# Handoff: what is verified and what isn't

## Confirmed on real SBCs (sbc01–04, SBC 1000/2000)
- `POST /rest/login` (form body `Username=..&Password=..`, `PHPSESSID` cookie), `GET /rest/system` (`HostName`)
- `POST /rest/systemlog?action=rotate`, `GET /rest/pcapfiles`, `POST /rest/packetcapture?action=enablecapture`
- `POST /rest/packetcapture?action=startcapture` works when `CaptureInterface=Ethernet 1`. `Ethernet 1 IP` returned 500 `app_status_entry code="12204" params="Invalid packet capture options"`.
- Failures come back as HTTP 200 with `<http_code>500</http_code>` in the XML body, so check the body, not the HTTP status.

## Open problems (need a real SBC)
1. **Interface list was empty.** `GET /rest/logicalinterface` produced no names, so the picker fell back to a typed prompt. Capture the raw response (`-Verbose` prints the first 1500 chars of every list response) and fix `Get-SbcItems` / `Select-CaptureInterface`. The picker should list names the engineer recognises (`Ethernet 1`), not API ifNames.
2. **Pcaps not downloaded.** After stopping, the script reported no new pcap files although files were visible in the SBC WebUI. The "new file" logic (`Get-ItemSignature` diff of before/after, fallback to newest timestamp) is untested on real data. The WebUI download is a Java link, so the real download request is unknown. Check what `POST /rest/pcapfiles/{id}?action=download` actually returns and what `{id}` is.
3. **Log download** (`GET /rest/locallogfile`, `POST /rest/locallogfile/{id}?action=download`) is also untested on real data. The overlap filter compares SBC timestamps with the PC clock (`-AllLogs` bypasses it).
4. **Download payload:** `Save-SbcFile` handles raw bytes or base64 inside XML; confirm which one the SBC returns.

## Suggested first steps
Run `.\Invoke-SbcCapture.ps1 -Verbose` against one SBC, save the raw `logicalinterface`, `pcapfiles` and `locallogfile` responses, then fix the parsing against them. Don't commit real credentials or hostnames.

## Reference
Ribbon REST docs: https://publicdoc.rbbn.com/spaces/UXAPIDOC/overview (resources: `packetcapture`, `pcapfiles`, `locallogfile`, `systemlog`, `logicalinterface`). Responses are XML (`<root><status><http_code>..`).
