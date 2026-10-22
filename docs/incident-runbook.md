# Incident runbook

Fill the contact lines during setup. This is an operations checklist, not a legal opinion.

Contacts: security lead, records officer, FERPA / ADHE contact, counsel. Arkansas PIPA notice, including the Attorney General if more than 1000 people are affected, and a GLBA notice to the FTC if 500 or more customers are affected, are decisions for those people.

## 1. Detect and triage

| Severity | Examples |
| --- | --- |
| Critical | Break-glass login, ransomware or a quarantined malware hit, audit chain break, data leaving the allowlist |
| High | Failed restore test, backup older than 36 hours, ClamAV signatures older than 48 hours, new critical advisory with a fix |
| Medium | Disk above 85 percent, service down, ten failed logins in five minutes, admin role grant |

## 2. Contain

`sudo localdesk lockdown` writes `/etc/localdesk/lockdown` and `/etc/localdesk/runtime/lockdown`. The chat gate refuses ordinary sign-in and ordinary sessions while the runtime flag is present. The break-glass account named in the installer can still sign in. Logs stay. The command does not change firewall or egress rules.

## 3. Preserve

`sudo localdesk evidence-pack` writes a zip and a SHA-256 sidecar: audit sample, chain check, config hashes, firewall and allowlist notes, and the control checklist. Do this before you rebuild.

## 4. Recover

Restore from the restic snapshot after `localdesk backup` has a good restore test. `localdesk rotate-secrets` replaces application secrets and does not print them. Revoke Microsoft 365 consent in Entra if tokens may have been copied. `localdesk user disable <upn>` records the offboarding actions.

## 5. Notify

Decide with the contacts above whether a notice is required. Record the decision, the time, and who was told. Do not put secret values in the notice.

## 6. Lessons

What failed, which control detected it, what will change in the allowlist, the groups, or the runbook, and the date of the next restore test.
