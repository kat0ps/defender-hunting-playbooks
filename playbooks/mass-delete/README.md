# Playbook: Mass Delete (SharePoint / OneDrive)

**Platform:** Microsoft Defender XDR Advanced Hunting
**Triggers:** *Mass delete* / *Unusual file deletion activity (by user)* or *Ransomware activity* (Defender for Cloud Apps), a `MassDelete` record in `BehaviorInfo`, or a user reporting missing files
**MITRE ATT&CK:** T1485 Data Destruction · T1486 Data Encrypted for Impact · T1490 Inhibit System Recovery · T1078.004 Valid Accounts: Cloud

---

## How the attack works

Most mass deletes are harmless: a clean-up, a migration, or someone deleting a synced folder without realising it deletes for everyone. The ones that matter come from three places. **Ransomware** uploads or renames encrypted copies and removes the originals. An **attacker with a stolen account** destroys data, sometimes after copying it. An **insider**, often a leaver, deletes work out of anger or to hide something. People who mean harm often empty the recycle bin as well.

So answer three questions in order: **is it still happening, was it the user, and can the files be recovered?**

**What it looks like in the logs:**
- A spike of `FileRecycled` in `CloudAppEvents` (older guides only mention `FileDeleted`)
- Ransomware: uploads or renames alongside the deletes, with one unfamiliar extension
- Deliberate: `FileDeletedFirstStageRecycleBin` or `FileDeletedSecondStageRecycleBin` soon after the deletes

## Before you start

| Variable | Example |
|---|---|
| `user` | `user@domain.com` |
| `alertTime` | `datetime(2026-12-22 08:00:00)` (UTC: time of the first delete in step 1) |
| `ips` | `dynamic(["x.x.x.x"])` (suspicious IPs from step 5, used in step 8) |

- **If it looks like ransomware or deletes are still running, contain first.** Run steps 2, 6 and 8, then go to Containment.
- **Don't contact the user yet** if an insider is possible. Agree the approach with HR or legal.
- `CloudAppEvents` needs the Microsoft 365 connector in Defender for Cloud Apps. Step 7 needs Defender for Endpoint.

---

## Investigation steps

| # | Step | Query | What you're looking for |
|---|---|---|---|
| 1 | Alert scope | [01-alert-scope.kql](queries/01-alert-scope.kql) | User, IP, app and time, from the alert or the `MassDelete` behavior |
| 2 | Delete summary | [02-delete-summary.kql](queries/02-delete-summary.kql) | Volume, client and IP. Was the recycle bin emptied too? |
| 3 | File list | [03-file-list.kql](queries/03-file-list.kql) | What was deleted and where to recover it from. Export it for the data owner |
| 4 | Delete baseline | [04-delete-baseline.kql](queries/04-delete-baseline.kql) | One-off spike, or regular clean-ups? New sites that day? |
| 5 | Sign-in check | [05-signin-check.kql](queries/05-signin-check.kql) | `NewIP` or `NewDevice`, unmanaged device, single-factor auth, risk detections |
| 6 | Activity pattern | [06-activity-pattern.kql](queries/06-activity-pattern.kql) | Downloads first (theft), uploads or renames alongside (ransomware), or deletes only |
| 7 | Endpoint | [07-endpoint-check.kql](queries/07-endpoint-check.kql) | The process that deleted files, and shadow copy or backup tampering |
| 8 | Blast radius | [08-blast-radius.kql](queries/08-blast-radius.kql) | Other bulk deleters, or other accounts on the suspicious IPs |

**Then:**
- Step 5 looks wrong → [User compromise](../user-compromise/README.md), all steps
- Downloads came before the deletes → [Mass download](../mass-download/README.md), steps 6–8
- A script did the deleting → [Suspicious PowerShell](../suspicious-powershell/README.md)

## Triage at a glance

| What you see | What it means | Action |
|---|---|---|
| Known device, one folder or site, user or manager explains it | Clean-up or migration | Close as benign |
| Many deletes in seconds from the sync client, user unaware | Synced folder removed by accident | Restore the files, explain how sync works, close as benign |
| Uploads or renames with one odd extension, plus deletes | Ransomware | Contain now: disable the account, isolate the device |
| Shadow copies or backups deleted (step 7) | Ransomware on the device | Isolate the device and escalate |
| New IP, unmanaged device or script user agent | Account likely stolen | Contain, then run the user compromise playbook |
| Recycle bin emptied straight after | Deliberate removal | Escalate, and start recovery today |
| Downloads, then deletes | Theft and destruction, or a leaver | Preserve evidence and involve HR |
| Several users at once | Ransomware, compromised admin, or a planned IT job | Check change records now, escalate if there are none |

## Field notes

- **The recovery clock starts at the first delete.** Files stay 93 days in total across both recycle bin stages, not 93 days in each.
- **Being out of the recycle bin isn't always the end.** Check for a retention policy or hold (Preservation Hold library) and any third-party backup.
- **Clean sign-ins don't clear the case.** They rule out an outside attacker. Ransomware on the user's own device and insiders both use the normal IP.
- **Sync hides the cause.** A delete in Explorer, a script or ransomware all reach the cloud through the OneDrive client. Step 7 shows what really did it.
- **Retention policies and admin jobs** usually run under a system or service account, so they show in step 8 rather than under the user.
- **An empty result can mean a missing user ID.** The queries look up `userId` from sign-ins in the last 30 days. If there are none, paste the object ID in by hand.

## Common false positives

- **Clean-up, migration or project close-out.** Confirm with the manager or the change record.
- **Synced folder deleted or moved.** Moving files out of a synced library counts as a delete.
- **Apps that manage their own temporary files.** Step 3 shows app data, cache or temp files instead of documents.

## Verdict

**Likely benign** if *all* of these are true:
- Known IP and managed device, with nothing unusual in step 5
- The user, manager or a change record explains the deletes
- No odd extensions, recycle bin purge or backup tampering
- No other accounts affected without an explanation

**Likely malicious** if *any* of these are true:
- Uploads or renames with an unfamiliar extension alongside the deletes, or a ransom note
- Shadow copies or backups deleted
- Deletes came from a new IP with an unmanaged device, a script user agent or an unknown app
- The recycle bin was emptied and the user can't explain it, or the user denies the activity
- The user is leaving and deleted shared or client work without approval

## Containment

**Ransomware or compromised account**

1. [ ] **Disable the account and revoke all sessions** to stop the deletes.
2. [ ] **Isolate the device** if step 7 shows a suspicious process or backup tampering. Don't wipe it yet.
3. [ ] **Reset the password** and remove unknown OAuth apps, MFA methods and devices.
4. [ ] **Block the IPs** and investigate every other account from step 8.

**Insider**

1. [ ] **Agree every step with HR and legal first**, including when to cut access.
2. [ ] **Preserve evidence**: export steps 2–7, and ask for a Purview hold on the mailbox and OneDrive.

**Recover the files (after the deletes have stopped)**

1. [ ] **Tell site owners not to empty any recycle bin.**
2. [ ] **Restore from the recycle bin**, first stage then second stage, using the step 3 list.
3. [ ] **For large or encrypted sets**, use *Restore your OneDrive* or *Restore this library* to roll back to before the first bad event (last 30 days).
4. [ ] **If the files are in neither bin**, check retention, holds and backup, and contact Microsoft support quickly.
5. [ ] **Ask the data owner to confirm** the restore is complete, and document what could not be recovered.

**Close out**

1. [ ] **Ask legal or privacy whether it must be reported** if personal or client data was lost or taken.
2. [ ] **Document the findings**: timeline, cause, files lost and recovered, and what you could not see.

## Related detection rules

- None yet. A custom detection for this scenario is still to be written.

## Templates

- Closure: [closure-notes.md](../../templates/closure-notes.md)
- Escalation: [escalation-compromise-email.md](../../templates/escalation-compromise-email.md) (compromised account only, not insider cases)
- Report: [incident-report.md](../../templates/incident-report.md)
