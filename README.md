# Defender XDR Hunting Playbooks

Investigation playbooks and KQL queries for **Microsoft Defender XDR Advanced Hunting**.

Each playbook walks through an investigation from alert to verdict to containment, with ready-to-paste queries.

> **Table note:** Queries use `EntraIdSignInEvents`. If your tenant doesn't have it yet, swap in `AADSignInEventsBeta`, which has the same columns.
> **Retention:** Advanced Hunting keeps 30 days of data, so keep lookbacks at or under `30d`.

## Playbooks

| Playbook | Area | Use when | MITRE ATT&CK |
|---|---|---|---|
| [User compromise (account takeover)](playbooks/user-compromise/README.md) | Identity | A risky user, a suspicious sign-in, or a report of MFA prompts or emails the user didn't send, when you don't yet know how the account was taken | T1078.004, T1110, T1621, T1539, T1098.005, T1114.003, T1534, T1530 |
| [Impossible travel / account compromise](playbooks/impossible-travel/README.md) | Identity | An Atypical travel / Impossible travel alert fires, or you suspect a compromised Entra ID account | T1078.004, T1539, T1114.003 |
| [AiTM phishing / token theft](playbooks/aitm-token-theft/README.md) | Identity | A phishing click is followed by a sign-in from a new IP, or an AiTM / stolen-cookie alert fires | T1557, T1539, T1550.004 |
| [Activity from an anonymous proxy](playbooks/anonymous-proxy/README.md) | Identity | An *Activity from an anonymous proxy* or *Anonymous IP address* alert: VPN, Tor or proxy use on an account | T1090.002, T1090.003, T1078.004 |
| [Leaked credentials (single user)](playbooks/leaked-credentials/README.md) | Identity | A *Leaked credentials* risk detection, or a report that one user's password is in a dump or stealer log | T1078.004, T1589.001, T1555.003 |
| [Password spray / brute force](playbooks/password-spray/README.md) | Identity | Many failed sign-ins across users, lockout spikes, or a password spray alert | T1110.003, T1110.001 |
| [Mass download (SharePoint / OneDrive)](playbooks/mass-download/README.md) | Cloud data | A *Mass download* / *Unusual file download* alert or behavior, or a concern that a user or leaver is taking files | T1530, T1213.002, T1567.002, T1052.001, T1078.004 |
| [Mass delete (SharePoint / OneDrive)](playbooks/mass-delete/README.md) | Cloud data | A *Mass delete* / *Unusual file deletion activity* or *Ransomware activity* alert or behavior, or files that have gone missing | T1485, T1486, T1490, T1078.004 |
| [User-reported email](playbooks/user-reported-email/README.md) | Email | An *Email reported by user as malware or phish* alert, or a Report-button submission | T1566.001, T1566.002, T1656 |
| [Phishing email triage](playbooks/phishing-triage/README.md) | Email | A user-reported phish, malicious URL click, or post-delivery removal alert | T1566.001, T1566.002, T1204 |
| [Business email compromise](playbooks/business-email-compromise/README.md) | Email | A suspicious inbox rule or forwarding, a banking-details change request, payment fraud, or a payment email that arrived late or altered | T1114.003, T1564.008, T1534, T1656 |
| [Suspicious PowerShell](playbooks/suspicious-powershell/README.md) | Endpoint | An encoded or obfuscated PowerShell alert, an Office app spawning scripts, or ClickFix | T1059.001, T1027.010, T1105, T1204.004 |
| [NemesIIS IIS/ASP.NET RCE (CVE-2026-142748)](playbooks/nemesiis-iis-rce/README.md) | Endpoint | w3wp.exe spawning shells or recon tools, a web shell on an IIS server, or scoping exposure to NemesIIS / IIS2Bleed | T1190, T1505.003, T1059.003, T1552.001, T1053.005, T1136.001 |
| [NemesIIS exposure & patching (Vulnerability Management tables only)](playbooks/nemesiis-tvm-only/README.md) | Endpoint | Your tenant only has the `DeviceTvm*` tables (no `DeviceProcessEvents` / `DeviceInfo`) and you need to find exposed, unpatched IIS servers | T1190 |

### How the playbooks connect

```
User-reported email ──malicious──▶ Phishing triage
Phishing triage ──clicked link──▶ AiTM / token theft ──▶ Impossible travel (scope the account)
       │                                                        ▲
       └──ran attachment──▶ Suspicious PowerShell               │
Password spray ──successful sign-in────────────────────────────┤
Leaked credentials ──password used─────────────────────────────┘
Business email compromise ◀──inbox rules / fraud emails── any compromised account
User compromise ──routes to──▶ AiTM · Password spray · Leaked credentials · BEC (once the entry point is known)
Mass download ──new IP / device──▶ User compromise
Mass delete ──new IP / device──▶ User compromise
Mass delete ──downloads came first──▶ Mass download
NemesIIS (IIS RCE) ──w3wp spawned PowerShell──▶ Suspicious PowerShell
```

## Cloud detection engineering lab

A hands-on [lab](lab/README.md) that deploys Microsoft Sentinel on Azure with **Terraform**, converts these detections into Sentinel analytics rules **as code**, deploys them with **GitHub Actions**, and proves each one fires with recorded evidence. Start with the [learning guide](lab/docs/learning-guide.md).

## Detections

**16 rule-ready detections** (Timestamp, ReportId and entity columns included) that you can run as hunts or deploy as Defender custom detection rules. Each one links back to the playbook to follow when it fires.

See the **[detections index](detections/README.md)** for severity, frequency, MITRE techniques, deployment steps and test status.

| Area | Rules |
|---|---|
| Identity | Impossible travel · AiTM automation user agent · AiTM click then new-IP sign-in · AiTM session replay · Password spray compromise · Legacy auth success |
| Email | BEC high-risk inbox rule · BEC external forwarding · BEC VIP impersonation · Malicious URL click |
| Endpoint | Office spawning script engines · Encoded PowerShell download · ClickFix (Run dialog) · Defender/AMSI tampering · NemesIIS compile-then-shell / recon · NemesIIS markers, staging and web shells |

## Templates

| Template | Use it for |
|---|---|
| [incident-report.md](templates/incident-report.md) | A full write-up for true positives: summary, timeline, scope, IOCs, remediation, lessons learned |
| [closure-notes.md](templates/closure-notes.md) | Short notes to paste into the ticket: false positive, benign true positive, true positive |
| [escalation-compromise-email.md](templates/escalation-compromise-email.md) | An urgent client email when compromise is confirmed or suspected |
| [travel-confirmation-email.md](templates/travel-confirmation-email.md) | Asking the client to confirm user travel (impossible travel alerts) |
| [phishing-user-notification-email.md](templates/phishing-user-notification-email.md) | Telling recipients a phishing email was removed |
| [playbook-template.md](templates/playbook-template.md) | Starting a new playbook in the standard format |
| [detection-rule-template.kql](templates/detection-rule-template.kql) | Starting a new detection rule with the required columns and header |

## Repo layout

```
playbooks/<scenario>/README.md      # step-by-step investigation guide
playbooks/<scenario>/queries/*.kql  # one query per step, numbered in order
detections/*.kql                    # rule-ready hunts / custom detection rules (index in detections/README.md)
templates/                          # playbook, detection, report, closure and email templates
detections/sentinel/*.yaml          # Sentinel versions of the detections (deployed by the lab)
lab/                                # cloud detection engineering lab: Terraform, tests, evidence, learning guide
.github/workflows/                  # lab CI/CD pipelines
```

## How to use

1. Open the playbook for your alert type.
2. Fill in the `let` variables at the top of each query (user, alert time, IPs).
3. Run the queries in order and use the **Verdict** section to make a call.
4. If it's a true positive, follow the **Containment** checklist.
5. Close it out with the matching template: closure notes for every alert, plus an incident report and escalation email for true positives.

## Changelog

- **2026-12-22**: Added mass delete playbook (SharePoint / OneDrive): alert or behavior scope, delete summary, file list with recovery location, 30-day baseline, sign-in check, activity pattern (ransomware, theft or clean-up), endpoint and backup tampering, blast radius, recovery steps. Detection rule to follow.
- **2026-12-22**: Added mass download playbook (SharePoint / OneDrive): alert or behavior scope, download summary, file list, 30-day baseline, sign-in check, sharing and deletes, email out, endpoint exfiltration (USB, copy tools, personal cloud), blast radius. Covers compromised account and insider cases. Detection rule to follow.
- **2026-12-11**: Added NemesIIS exposure & patching playbook for tenants with only Defender Vulnerability Management tables: CVE coverage check, vulnerable devices, IIS/Exchange/SharePoint inventory, priority list, patch status summary, and an on-host compromise checklist.
- **2026-12-11**: Added NemesIIS playbook (CVE-2026-142748 IIS/ASP.NET pre-auth RCE, plus IIS2Bleed CVE-2026-145705): IIS server scoping and exposure, triage scoreboard, w3wp shell children, compile-then-shell sequence, exploit markers, o_XXXXXX.txt staging, compilation artifacts, command history, machine-key and secret theft, hashes, dropped files, C2, web shells, persistence and privesc, scanner inbound, device timeline. Added 2 detection rules (16 total) with Sentinel versions.
- **2026-11-27**: Added user compromise playbook (account takeover, any trigger): user profile and alerts, risky sign-ins, sign-in baseline, auth timeline, token replay, attacker IP timeline, persistence, mailbox rules and activity, outbound email, data access, initial access, blast radius by IP and by recipient.
- **2026-11-27**: Business email compromise playbook: added steps 7–10 for a delayed or altered payment email (outbound trace with send-to-mail-flow delay, attachment hash comparison, message tampering in the mailbox, lookalike domains in the thread), a header-checking table, and a triage table.
- **2026-11-27**: Added leaked credentials playbook (single user): alert scope, user profile, password age, sign-in baseline, correct-password error codes, risky successes, persistence, mailbox abuse, infostealer leak source, blast radius.
- **2026-11-23**: Phishing triage playbook: step 1 now splits out SPF/DKIM/DMARC/CompAuth and flags From vs MailFrom mismatches; step 2 adds `RiskFlags` for risky attachments and links; step 5 can check every attachment in an email by NetworkMessageId.
- **2026-11-16**: Added anonymous proxy playbook (*Activity from an anonymous proxy*): alert scope, flagged activities, IP enrichment, user proxy history, sign-in details, session link, post-access actions, blast radius. Detection rule to follow.
- **2026-11-10**: Added the cloud detection engineering lab (`lab/`): learning guide, build prompts, folder scaffold for Terraform, Sentinel rules, simulations, evidence and workflows.
- **2026-11-10**: Added 13 new detection rules (14 total) with a detections index; made impossible travel rule-ready. Added templates: incident report, closure notes, escalation email, phishing user notification, detection rule. Updated the playbook template. Linked rules and templates from every playbook.
- **2026-11-10**: Added user-reported email playbook (M365 suspicious user submission): one-row triage summary, all submissions, similar reports, sender reputation.
- **2026-11-10**: Added 5 playbooks: AiTM / token theft, password spray, phishing triage, business email compromise, suspicious PowerShell (including ClickFix). Added area and MITRE columns to the index.
- **2026-11-09**: Added travel confirmation email template and a field note on reading the alert activity log.
- **2026-11-09**: Impossible travel playbook: added 04d home device activity, plus field notes on out-of-office, travel routes and eSIMs.
- **2026-11-09**: Impossible travel playbook: added 04b session timeline, 04c IP enrichment, 05b identity change details, and field notes (broker tokens, CA notApplied, Update user bursts).
- **2026-11-09**: Initial release: impossible travel detection and account compromise playbook.
