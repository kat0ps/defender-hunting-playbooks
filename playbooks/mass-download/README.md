# Playbook: Mass Download (SharePoint / OneDrive)

**Platform:** Microsoft Defender XDR Advanced Hunting
**Triggers:** *Mass download* / *Unusual file download (by user)* (Defender for Cloud Apps), a `MassDownload` record in `BehaviorInfo`, a DLP or insider risk alert, or a manager worried about a leaver
**MITRE ATT&CK:** T1530 Data from Cloud Storage · T1213.002 Data from Information Repositories: SharePoint · T1567.002 Exfiltration to Cloud Storage · T1052.001 Exfiltration over USB · T1078.004 Valid Accounts: Cloud

---

## How the attack works

Two different people cause this alert. An **outside attacker** with a stolen password, session or OAuth app pulls as many files as possible before being locked out. An **insider**, often someone about to leave, downloads files from their own device with their own account and then moves them to USB, personal email or personal cloud storage. The third and most common cause is harmless: the OneDrive client syncing a library to a new laptop.

So answer three questions in order: **was it the user, was it normal, and did the files go anywhere?**

**What it looks like in the logs:**
- A spike of `FileDownloaded` or `FileSyncDownloadedFull` in `CloudAppEvents`
- Attacker: new IP, unmanaged device, script user agent or unfamiliar app
- Insider: usual IP and device, clean sign-ins, but new sites, and sharing, USB or outbound email afterwards

## Before you start

| Variable | Example |
|---|---|
| `user` | `user@domain.com` |
| `alertTime` | `datetime(2026-12-22 08:00:00)` (UTC: time of the first download in step 1) |
| `ips` | `dynamic(["x.x.x.x"])` (suspicious IPs from step 5, used in step 9) |

- **Don't contact the user yet** if an insider is possible. Finish steps 1–8, then agree the approach with HR or legal.
- `CloudAppEvents` needs the Microsoft 365 connector in Defender for Cloud Apps. Step 8 needs Defender for Endpoint.

---

## Investigation steps

| # | Step | Query | What you're looking for |
|---|---|---|---|
| 1 | Alert scope | [01-alert-scope.kql](queries/01-alert-scope.kql) | User, IP, app and time, from the alert or the `MassDownload` behavior |
| 2 | Download summary | [02-download-summary.kql](queries/02-download-summary.kql) | Volume, client and IP. Sync client or browser? Known app or not? |
| 3 | File list | [03-file-list.kql](queries/03-file-list.kql) | What was taken and how sensitive it is. Export it for the data owner |
| 4 | Download baseline | [04-download-baseline.kql](queries/04-download-baseline.kql) | One-off spike, or a normal peak for this user? New sites that day? |
| 5 | Sign-in check | [05-signin-check.kql](queries/05-signin-check.kql) | `NewIP` or `NewDevice`, unmanaged device, single-factor auth, risk detections |
| 6 | Sharing and deletes | [06-cloud-exfil.kql](queries/06-cloud-exfil.kql) | Anonymous links, external invitations, or deletes after the download |
| 7 | Email out | [07-email-exfil.kql](queries/07-email-exfil.kql) | Attachments sent to personal or unknown external addresses |
| 8 | Endpoint | [08-endpoint-exfil.kql](queries/08-endpoint-exfil.kql) | USB copies, rclone or archive tools, personal cloud storage |
| 9 | Blast radius | [09-blast-radius.kql](queries/09-blast-radius.kql) | Other bulk downloaders, or other accounts on the suspicious IPs |

**Then:**
- Step 5 looks wrong → [User compromise](../user-compromise/README.md), all steps
- The session came straight after a phishing click → [AiTM / token theft](../aitm-token-theft/README.md)
- The download IP is a VPN or Tor → [Anonymous proxy](../anonymous-proxy/README.md)

## Triage at a glance

| What you see | What it means | Action |
|---|---|---|
| Nearly all `FileSyncDownloadedFull`, managed device, recently issued | First OneDrive sync | Confirm the new device with IT, close as benign |
| Same volume every month-end | Part of the job | Close as benign, note the pattern |
| New IP, unmanaged device or script user agent | Account likely stolen | Contain now, then run the user compromise playbook |
| Unfamiliar `ClientApp` or `OAuthAppId` | App or script pulling data | Check the app in Entra ID and who consented. Revoke it if unknown |
| Clean sign-ins, but sites outside the user's role | Possible insider | Don't alert the user. Check steps 6–8 and involve HR |
| Download, then USB, personal email or anonymous links | Data has probably left | Preserve evidence, escalate |
| Download, then mass delete | Leaver or sabotage pattern | Escalate, and run the [mass delete playbook](../mass-delete/README.md) |

## Field notes

- **A download is not exfiltration.** Steps 6–8 decide that. State clearly in the report which one you can prove.
- **Clean sign-ins don't clear the case.** They rule out an outside attacker and make an insider more likely, not less.
- **Unmanaged devices are a blind spot.** If the files went to a personal device, step 8 is empty and you can't see what happened next. Say so in the notes.
- **`FileAccessed` is not a download.** Opening a file in the browser logs it. It is left out of the counts, but bulk `FileAccessed` from a script or app is still worth a look.
- **File counts mislead.** One client database matters more than 2,000 photos. Let step 3 drive the severity.
- **An empty result can mean a missing user ID.** The queries look up `userId` from sign-ins in the last 30 days. If there are none, paste the object ID in by hand.

## Common false positives

- **New laptop, rebuilt profile or a newly synced library.** Step 2 shows the sync client on a managed device.
- **Backup, migration or eDiscovery tools.** Look for a service account or a known app in step 2.
- **Project handover or audit work.** Confirm with the manager, and check that the sites in step 3 match the story.

## Verdict

**Likely benign** if *all* of these are true:
- Known IP and managed device, with nothing unusual in step 5
- The volume is normal for the user, or a sync, migration or handover explains it
- The files fit the user's role
- Steps 6–8 show no sharing, email, USB or cloud upload that can't be explained

**Likely malicious: compromised account** if *any* of these are true:
- Downloads came from a new IP with an unmanaged device or script user agent
- An unknown OAuth app did the downloading
- The user denies the activity

**Likely malicious: insider** if *any* of these are true:
- Files went to personal email, USB, personal cloud storage or an anonymous link without approval
- The user is leaving and took files outside their role
- Bulk deletes followed the download

## Containment

**Compromised account**

1. [ ] **Revoke all sessions** and disable the account if downloads are still running.
2. [ ] **Reset the password** and confirm the user as compromised in Entra ID Protection.
3. [ ] **Remove unknown OAuth apps**, MFA methods and devices.
4. [ ] **Block the IPs** and investigate every other account from step 9.

**Insider**

1. [ ] **Agree every step with HR and legal first**, including when to cut access.
2. [ ] **Preserve evidence**: export steps 2–8, and ask for a Purview hold on the mailbox and OneDrive.
3. [ ] **Restrict access** at the agreed time, and isolate the device if copying is still in progress.

**Both**

1. [ ] **Remove anonymous links and external shares** created in step 6.
2. [ ] **Send the file list to the data owner** to rate sensitivity.
3. [ ] **Ask legal or privacy whether it must be reported** if personal or client data was taken.
4. [ ] **Hardening:** limit downloads on unmanaged devices (Conditional Access app control or SharePoint access control) and add DLP for the sensitive sites.
5. [ ] **Document the findings**: timeline, files taken, where they went, and what you could not see.

## Related detection rules

- None yet. A custom detection for this scenario is still to be written.

## Templates

- Closure: [closure-notes.md](../../templates/closure-notes.md)
- Escalation: [escalation-compromise-email.md](../../templates/escalation-compromise-email.md) (compromised account only, not insider cases)
- Report: [incident-report.md](../../templates/incident-report.md)
