# Playbook: NemesIIS – IIS / ASP.NET Pre-Auth RCE (CVE-2026-142748)

**Platform:** Microsoft Defender XDR Advanced Hunting (Defender for Endpoint)
**Triggers:** w3wp.exe spawning cmd / PowerShell / whoami / certutil, web shell alerts on an IIS server, an *IIS worker process spawned suspicious process* style alert, a vulnerability report for CVE-2026-142748 / CVE-2026-145705, or the [NemesIIS detections](#related-detection-rules)
**MITRE ATT&CK:** T1190 Exploit Public-Facing Application · T1505.003 Web Shell · T1059.003 Windows Command Shell · T1059.001 PowerShell · T1552.001 Credentials In Files · T1105 Ingress Tool Transfer · T1053.005 Scheduled Task · T1136.001 Local Account · T1134 Access Token Manipulation · T1562.001 Impair Defenses

> **Only have the `DeviceTvm*` tables?** If `DeviceProcessEvents` or `DeviceInfo` return *"does not refer to any known table"*, use the [exposure & patching version](../nemesiis-tvm-only/README.md) instead.

---

## How the attack works

NemesIIS is a code injection flaw in the ASP.NET runtime compilation pipeline of .NET Framework, rated CVSS 9.8 and patched on 8 Dec 2026. One unauthenticated HTTP request with a crafted path reaches a page that ships with Windows (the `aspnet_webadmin\default.aspx` carrier under WinSxS). ASP.NET writes the attacker's VB.NET into the source it generates, compiles it with **vbc.exe**, and **w3wp.exe** runs it as the app pool identity. Default IIS + ASP.NET installs are vulnerable, including **Exchange** and **SharePoint**. A public PoC is available, mass exploitation started 9 Dec 2026, and CISA lists it in KEV.

After exploitation, attackers have been running recon (`whoami`, `set /a` canaries), writing output to `C:\Windows\TEMP\o_XXXXXX.txt`, stealing **ASP.NET machine keys**, connection strings and cloud metadata credentials, planting web shells, escalating to SYSTEM with GodPotato, adding a hidden `svc_iis*` admin, and dropping Cobalt Strike, a Nim RAT, TDGate, FleetAgent and crypto miners.

```
Crafted request -> w3wp reads WinSxS carrier -> w3wp spawns vbc.exe (often x2) -> w3wp loads App_Web_*.dll
               -> w3wp spawns cmd.exe /c whoami | set /a ... > C:\Windows\TEMP\o_ab12cd.txt
```

The related flaw **IIS2Bleed (CVE-2026-145705)** is a CVSS 7.5 memory leak in HTTP.sys that can leak `web.config` and machine keys, which an attacker can turn into code execution with forged ViewState. It's fixed by the Windows cumulative update, while NemesIIS is fixed by the .NET Framework update. **You need both.**

## Before you start

| Variable | Example |
|---|---|
| `targetDevices` | `dynamic(["web-srv01", "web-srv02"])`. Leave it as `dynamic([])` for all devices. Short name or FQDN both work |
| `lookback` | `14d`. Make sure it covers **1 Dec 2026** onwards (Advanced Hunting max is `30d`) |
| `targetDevice` / `alertTime` | Step 17 only: one device, plus the first suspicious hit in **UTC** |

Files with several queries are split into **PART A / B / …** blocks. Select one block and run it.

- Confirm which servers got the **December 2026 .NET Framework update and the Windows CU, and rebooted**. Running w3wp processes keep the old System.Web.dll until a recycle or reboot.
- **Server 2012 / 2012 R2 has no fix.** Treat it as vulnerable whatever its patch level.
- An inbound request from a scanner or a WAF hit means the server was **targeted**. HTTP 200 vs 500 says nothing about whether the exploit worked. Confirm on the host.

---

## Investigation steps

| # | Step | Query | What you're looking for |
|---|---|---|---|
| 1 | Scope IIS servers | [01-iis-servers-and-exposure.kql](queries/01-iis-servers-and-exposure.kql) | Every w3wp host with its app pools, internet exposure, Exchange/SharePoint role, Server 2012, and TVM status for both CVEs |
| 2 | Triage scoreboard | [02-triage-scoreboard.kql](queries/02-triage-scoreboard.kql) | Every device scored against all the signals below, with a verdict. Work top-down |
| 3 | w3wp spawning shells | [03-w3wp-spawning-shells.kql](queries/03-w3wp-spawning-shells.kql) | cmd, PowerShell, whoami, certutil or recon tools under w3wp. Sort by `HighConfidence` |
| 4 | Compile → shell sequence | [04-compile-then-shell.kql](queries/04-compile-then-shell.kql) | vbc/csc then a shell **from the same w3wp process within 2 min** (Part A). Compile bursts (Part B) |
| 5 | Exploit markers | [05-exploit-markers.kql](queries/05-exploit-markers.kql) | `NEMESIIS`, `__NEM_`, `hackedhacked`, `svc_iis`, the C2 IPs. **Any hit = confirmed** |
| 6 | Output staging files | [06-output-staging-files.kql](queries/06-output-staging-files.kql) | `C:\Windows\TEMP\o_XXXXXX.txt`, which means commands ran. Collect the file before deleting |
| 7 | Compilation artifacts | [07-aspnet-compilation-artifacts.kql](queries/07-aspnet-compilation-artifacts.kql) | `.vb` source / `App_Web_*.dll` in *Temporary ASP.NET Files* at the same time as steps 3–4, outside deployments |
| 8 | Second hop | [08-shell-second-hop.kql](queries/08-shell-second-hop.kql) | What the shell ran next: downloads, `net user /add`, payloads |
| 9 | Full command history | [09-w3wp-command-history.kql](queries/09-w3wp-command-history.kql) | Every command in the w3wp tree in order. Rebuild the attacker's session |
| 10 | Secret harvesting | [10-secret-harvesting.kql](queries/10-secret-harvesting.kql) | `machineKey`, `AutoGenKeys`, connection strings, `whoami /user`, 169.254.169.254. **Any hit = rotate everything** |
| 11 | Known hashes | [11-known-hashes.kql](queries/11-known-hashes.kql) | TDGate, FleetAgent and the WINMM.dll sideload |
| 12 | Dropped files | [12-dropped-files.kql](queries/12-dropped-files.kql) | `nw.exe`, `netsvc.exe`, GodPotato, `b.bat`, fake `svchost.exe` outside System32, EdgeUpdate drops |
| 13 | C2 infrastructure | [13-c2-infrastructure.kql](queries/13-c2-infrastructure.kql) | Connections and DNS to the payload/C2 IPs, `888317.xyz`, `*.workers.dev`, `nip.io` / `sslip.io` |
| 14 | Web shells | [14-web-shells.kql](queries/14-web-shells.kql) | `.aspx/.ashx` written by w3wp or a shell. `health.aspx`, `svc_XXXXXX.aspx`, `_vti_XXXXXX`, `aspnet_client` drops |
| 15 | Persistence / privesc | [15-persistence-privesc.kql](queries/15-persistence-privesc.kql) | A: tasks `WinUpdate*/WinComponent*/WinWatchdog` · B: Run keys · C: `svc_iis*` admin · D: Defender exclusions · E: GodPotato → SYSTEM · F: zoom.exe sideload, startup drops |
| 16 | Scanner inbound | [16-scanner-inbound.kql](queries/16-scanner-inbound.kql) | Connections from known exploitation-attempt IPs. Use their times as pivots for steps 3–7 |
| 17 | Device timeline | [17-device-timeline.kql](queries/17-device-timeline.kql) | Everything on the device around the first hit (`InW3wpTree` flag), plus the device's Defender alerts (Part B) |

**Then:** if w3wp spawned PowerShell, run the encoded/download checks in [Suspicious PowerShell](../suspicious-powershell/README.md). If new or app pool accounts logged on elsewhere, scope those devices (`DeviceLogonEvents`) and add them to `targetDevices`.

## Triage at a glance

The weights match step 2's scoreboard.

| What you see | Weight | What it means | Action |
|---|---|---|---|
| Exploit markers (step 5) | 10 | Confirmed exploitation | Contain now |
| Known hash or C2 contact (11, 13) | 10 | Confirmed compromise | Contain now |
| `o_XXXXXX.txt` (6) | 8 | Commands executed | Contain + investigate |
| Compile → shell within 2 min (4) | 8 | Strong exploit sequence | Contain + investigate |
| Web shell (14) | 8 | Persistence that survives patching | Contain, remove |
| Tasks / Run keys / `svc_iis*` / exclusions (15) | 8 | Post-exploitation persistence | Contain, eradicate |
| Machine key / secret / metadata access (10) | 8 | Secrets stolen | Rotate all secrets |
| w3wp → shell / recon only (3) | 6 | Likely execution | Investigate now |
| `.vb` compiled in Temporary ASP.NET Files (7) | 3 | Exploit may have fired, or a deploy | Check change records |
| Inbound from scanner IPs only (16) | 1 | Targeted | Verify patch + reboot, monitor |

## Field notes

- **HTTP status codes are useless here.** Huntress saw a mix of 200 and 500 responses for real exploit attempts.
- **Defender doesn't log file reads**, so you won't see w3wp reading the WinSxS carrier. Look for the effects instead: vbc.exe, then a shell or an `o_*.txt` file.
- **HTTP.sys rejects many probes with a 400 before IIS sees them.** They only appear in `C:\Windows\System32\LogFiles\HTTPERR`, not in the IIS logs. Pull both with Live Response when you need the entry request.
- vbc.exe often runs **twice in quick succession** for one exploit. A single compile shortly after an app pool recycle is usually benign.
- The attackers hide URLs from simple string searches, for example `'http:{0}{0}149.104.111.71{0}x' -f [char]47`. Search for fragments, not whole URLs.
- The scheduled tasks seen in the wild **re-download the implant every 5 minutes**. Removing the binary without removing the task doesn't evict the attacker.
- IOC IPs change quickly. Refresh the lists in steps 11, 13 and 16 from the vendor write-ups (Huntress, Blackpoint, Kaseya, Acronis).

## Common false positives

- **ASP.NET compiling pages legitimately**: vbc.exe / csc.exe under w3wp after deployments, app pool recycles or the first request to a page. Correlate with change windows.
- **Applications that shell out by design** (report exports, PDF generators, legacy CGI-style apps). They repeat the same command line every time, so compare with earlier weeks.
- **Monitoring or deployment agents** running `whoami` / `hostname` under the app pool (rare). Check whether the parent really is w3wp and whether it happens on every server.
- **Vulnerability scanners** (yours or a pentest) sending NemesIIS checks. They show up as inbound / IIS log hits with no host-side follow-up.

## Verdict

**Likely benign** if *all* of these are true:
- Only compile activity (step 7 / step 4 Part B) that lines up with a deployment or recycle
- No shell, recon or download child of w3wp, no `o_*.txt`, no markers, web shells or persistence
- The server was patched **and rebooted** before 9 Dec 2026, or it isn't reachable from the internet

**Likely malicious** if *any* of these are true:
- Any hit in steps 5, 6, 10, 11, 13, 14 or 15
- vbc.exe under w3wp followed within seconds by `cmd /c whoami`, `set /a`, PowerShell or certutil from the same process
- w3wp's children use `findstr` on config files or `reg query` on AutoGenKeys, or download from a raw IP

## Containment

1. [ ] **Collect an investigation package**, then **isolate the device**. Use selective isolation if it's a critical service and you still need Live Response.
2. [ ] **Collect evidence before cleaning** (Live Response `getfile`): the IIS and `HTTPERR` logs for the window, the `o_*.txt` files, suspected web shells, and the generated `.vb` / `.cmdline` files from *Temporary ASP.NET Files*.
3. [ ] **Stop and quarantine** malicious files. Add the hashes, IPs and domains as **Defender indicators** (IP/domain blocking needs Network Protection in block mode). Block them at the perimeter too.
4. [ ] **Remove persistence:** web shells, scheduled tasks, Run keys, startup items, the `svc_iis*` account and any rogue group memberships, and the attacker's Defender exclusions.
5. [ ] **Rotate secrets:** new **ASP.NET machine keys** (clear AutoGenKeys, recycle app pools), connection strings, API and cloud keys, certificates, and the app pool / service account passwords. Patching doesn't invalidate stolen machine keys.
6. [ ] **Rebuild** the server if the attacker reached SYSTEM (GodPotato, new admin, security tool tampering).
7. [ ] **Patch every IIS host:** the Dec 2026 .NET Framework update **and** Windows CU, then **reboot**. Take Server 2012/R2 off the internet.
8. [ ] **Hunt the IOCs across all devices** (steps 2, 11 and 13 with `targetDevices` empty) and check for lateral movement from the server.
9. [ ] Re-run step 2 daily for 14 days after cleanup.

## Related detection rules

- [NemesIIS: w3wp compile-then-shell or recon tools](../../detections/nemesiis-w3wp-compile-shell-recon.kql)
- [NemesIIS: exploit markers, o_XXXXXX.txt staging or web shell written](../../detections/nemesiis-markers-staging-webshell.kql)
- [Office, Outlook, HTA or server process spawning PowerShell or another script engine](../../detections/powershell-office-child-process.kql) (includes w3wp.exe)
- [PowerShell disabling AMSI/Defender, adding exclusions, or clearing event logs](../../detections/powershell-defender-tampering.kql)

## Templates

- Escalation: [escalation-compromise-email.md](../../templates/escalation-compromise-email.md)
- Closure: [closure-notes.md](../../templates/closure-notes.md)
- Incident report: [incident-report.md](../../templates/incident-report.md)

## Sources

Microsoft Security Update Guide (CVE-2026-142748, CVE-2026-145705) · Searchlight Cyber · Huntress · Blackpoint Cyber · Kaseya/Datto · Acronis TRU · Beazley Security Labs · CERT-EU · nemesiis.org (Dec 2026)
