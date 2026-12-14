# Playbook: NemesIIS – Exposure & Patching (Vulnerability Management tables only)

**Platform:** Microsoft Defender XDR Advanced Hunting with **Defender Vulnerability Management tables only** (`DeviceTvmSoftwareVulnerabilities`, `DeviceTvmSoftwareInventory`, `DeviceTvmSoftwareVulnerabilitiesKB`)
**Triggers:** CVE-2026-142748 (NemesIIS) / CVE-2026-145705 (IIS2Bleed) advisory, patch-compliance request, "which of our servers are exposed?"
**MITRE ATT&CK:** T1190 Exploit Public-Facing Application (exposure only)

> **Use this version when** your Advanced Hunting has no endpoint activity tables (`DeviceProcessEvents`, `DeviceFileEvents`, `DeviceInfo`… return *"does not refer to any known table"*). If you have those tables, use the full [NemesIIS playbook](../nemesiis-iis-rce/README.md) instead.

---

## How the attack works

NemesIIS is a CVSS 9.8 pre-auth RCE in ASP.NET on .NET Framework. One crafted HTTP request makes IIS compile and run attacker code as the app pool identity. It was patched on 8 Dec 2026 and has been mass-exploited since 9 Dec, after a public PoC was released. Attackers steal ASP.NET machine keys, plant web shells, escalate to SYSTEM and drop implants and miners. **IIS2Bleed** (CVE-2026-145705, CVSS 7.5, HTTP.sys) leaks memory such as machine keys from `web.config`. The fixes are the **.NET Framework update** (NemesIIS) and the **Windows cumulative update** (IIS2Bleed), and both need a **reboot**. Server 2012/2012 R2 has **no fix**.

## What these tables can and can't tell you

| ✅ Can answer | ❌ Can't answer |
|---|---|
| Which devices are still missing the fix for each CVE | Whether a server was **exploited** or is **compromised** |
| Which devices run IIS, Exchange or SharePoint | Whether a server is internet-facing |
| .NET Framework versions, end-of-support status | Process, file, network or registry activity (no EDR telemetry) |
| Patch progress over time (if you save daily results) | Whether a patched server has been **rebooted** |

**Vulnerable ≠ compromised.** A device missing from these results isn't proof it's safe either. It may not be onboarded, not assessed yet, or the CVE may not be mapped. Every exposed server still needs the [compromise check](#confirm-compromise-outside-these-tables).

## Before you start

| Variable | Example |
|---|---|
| `targetDevices` | `dynamic(["web-srv01", "web-srv02"])`. Leave it as `dynamic([])` for all devices. Short name or FQDN both work |

- Get your list of **internet-facing servers** from the firewall/NAT rules, load balancer, WAF or Defender EASM. These tables don't have it.
- Get your **server inventory / CMDB list**, so you can spot IIS servers that aren't in Defender at all.

---

## Investigation steps

| # | Step | Query | What you're looking for |
|---|---|---|---|
| 1 | CVE coverage check | [01-cve-coverage-check.kql](queries/01-cve-coverage-check.kql) | Two rows means both CVEs are mapped. If **CVE-2026-142748 is missing**, Defender can't flag NemesIIS yet, so confirm patch level on each host |
| 2 | Vulnerable devices | [02-vulnerable-devices.kql](queries/02-vulnerable-devices.kql) | Devices still missing the fix. `NeedsDotNetUpdate` = NemesIIS, `NeedsWindowsCU` = IIS2Bleed, `NoPatchAvailable` = Server 2012/R2 |
| 3 | Web server inventory | [03-iis-and-web-server-inventory.kql](queries/03-iis-and-web-server-inventory.kql) | Which devices actually run IIS / Exchange / SharePoint, with .NET versions. If IIS doesn't appear, run the *Discover names* block |
| 4 | Priority list | [04-priority-list.kql](queries/04-priority-list.kql) | Web servers ranked 1–4 with the action for each. Mark the internet-facing ones from your own list, as they go first |
| 5 | Patch status summary | [05-patch-status-summary.kql](queries/05-patch-status-summary.kql) | One-line count for reporting. Re-run daily until `NemesIIS_Open` = 0 |

**Then:** run the [compromise check](#confirm-compromise-outside-these-tables) on every priority 1–2 server, every internet-facing IIS server, and any server patched **after 9 Dec 2026**.

## Triage at a glance

| What you see | What it means | Action |
|---|---|---|
| Web server, `NemesIIS` open, internet-facing | Exposed to active mass exploitation | Patch + reboot **today**. Assume possible compromise and run the compromise check |
| `NoPatchAvailable` (2012/R2) with IIS | Can't be fixed | Remove internet exposure or isolate. Plan a migration. Run the compromise check |
| Exchange / SharePoint with `NemesIIS` open | High-value target | Patch + reboot first. Compromise check |
| `IIS2Bleed` open only | Machine keys may leak | Install the Windows CU + reboot. Rotate machine keys if internet-facing |
| Web server with neither CVE open | Patched or not yet assessed | Confirm the System.Web.dll build + reboot on the host. Compromise check if patched after 9 Dec |
| IIS server in your CMDB but not in step 3 | Not onboarded / not assessed | Treat as unpatched until checked by hand |
| Not a web server, CVE open | Not reachable by NemesIIS without IIS | Patch in the normal cycle |

## Field notes

- **Reboot matters.** Running w3wp.exe keeps the old System.Web.dll loaded, so a patched-but-not-rebooted server is still vulnerable, and TVM can't see that.
- **TVM data is a snapshot that refreshes a few times a day.** A just-patched server can still show as vulnerable for hours, and step 5 has no history unless you export it.
- **CVE mapping can lag after release.** Re-run step 1 if NemesIIS is missing.
- TVM product names vary (`internet_information_services`, `exchange_server`, `sharepoint_server`…). The *Discover names* block in step 3 shows what your tenant uses.

## Confirm compromise outside these tables

These tables can't show exploitation, so check the priority servers another way:

**If you have another EDR (e.g. SentinelOne):** run its NemesIIS hunt for w3wp.exe spawning cmd/PowerShell/whoami/certutil, vbc.exe followed by a shell, `C:\Windows\TEMP\o_XXXXXX.txt`, new `.aspx` files written by w3wp, `svc_iis*` accounts and `WinUpdate*/WinComponent*/WinWatchdog` tasks.

**On the server** (elevated PowerShell, read-only):

```powershell
# Patch level - must be >= 4.8.4813.0 (4.8) / 4.8.9366.0 (4.8.1) / 4.7.4152.0 (4.6.2-4.7.2), then reboot
(Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion
# Output staging files left by the exploit
Get-ChildItem C:\Windows\Temp -File | Where-Object Name -match '^o_[A-Za-z0-9]{6}\.txt$'
# Web scripts written in the last 21 days (possible web shells)
Get-ChildItem C:\inetpub -Recurse -Include *.aspx,*.ashx,*.asmx -File | Where-Object LastWriteTime -gt (Get-Date).AddDays(-21)
# Injected source in the ASP.NET compile cache
Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Recurse -Include *.vb,*.cs -File | Select-String -Pattern 'NEMESIIS|__NEM_|WScript.Shell|Process.Start' -List
# Rogue admin, persistence and Defender exclusions
Get-LocalUser | Where-Object Name -like 'svc_iis*'
Get-ScheduledTask | Where-Object TaskName -match '^(WinUpdate|WinComponent|WinWatchdog)'
(Get-MpPreference).ExclusionPath
```

**IIS logs:** search `C:\inetpub\logs\LogFiles` **and** `C:\Windows\System32\LogFiles\HTTPERR` for `aspnet_webadmin`, `WinSxS`, `Shared+Sub+New`, `WScript.Shell`, `NEMESIIS`, and very long URLs (about 250–300 characters) with no User-Agent.

Any hit → treat the server as compromised and follow containment in the [full playbook](../nemesiis-iis-rce/README.md#containment).

## Common false positives

- **Devices with .NET Framework but no IIS** show as vulnerable in step 2, but NemesIIS can't reach them. Step 3 / 4 filter to web servers.
- **Recently patched servers** still listed as vulnerable until TVM's next assessment.
- **Decommissioned devices** still in the TVM snapshot. Check last seen in the device inventory.

## Verdict

**Likely safe** if *all* of these are true:
- Step 2 doesn't list the server for either CVE **and** you confirmed the System.Web.dll build and a reboot on the host
- It was patched and rebooted **before 9 Dec 2026**, or it isn't reachable from the internet
- The compromise check found nothing

**At risk / possibly compromised** if *any* of these are true:
- It's a web server with NemesIIS still open, or on Server 2012/R2, and reachable from the internet
- It was patched after 9 Dec 2026 and the compromise check hasn't been done yet
- Any hit in the compromise check

## Containment

1. [ ] **Patch every web server:** the Dec 2026 **.NET Framework update + Windows CU**, then **reboot**. Start with priority 1 and internet-facing servers.
2. [ ] **Server 2012/R2:** remove internet exposure or isolate. No fix exists.
3. [ ] **If you can't patch today:** put a WAF rule on the exploit's request shape in front of the server, or take it off the internet. Test VulnCheck's interim setting `Switch.System.IO.UseLegacyPathHandling=false` in the app config first.
4. [ ] **Run the compromise check** on priority servers. On any hit, isolate the server, rotate **ASP.NET machine keys** and all secrets on the box, and remove web shells and persistence.
5. [ ] **Re-run step 5 daily** and save the result until `NemesIIS_Open` and `IIS2Bleed_Open` are 0.

## Related detection rules

Not available with these tables. Custom detection rules need event tables with `Timestamp` and `ReportId`. The [full playbook's rules](../../detections/nemesiis-w3wp-compile-shell-recon.kql) need Defender for Endpoint telemetry.

## Templates

- Escalation: [escalation-compromise-email.md](../../templates/escalation-compromise-email.md)
- Closure: [closure-notes.md](../../templates/closure-notes.md)
- Incident report: [incident-report.md](../../templates/incident-report.md)
