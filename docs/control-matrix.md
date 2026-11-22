# Control matrix

Reviewed for a small office that handles sensitive records and wants the shape of FERPA, NIST 800-53 moderate, CIS, and SOC 2 controls. This is an engineering checklist. It is not an attestation. The release-candidate list of what was asked for, and what is still limited, is `docs/requirements-matrix.md`.

Status is **existing** (already shipped before 0.2.6), **built** (glue added in 0.2.6), or **not feasible** (named limit). The test column is a unit test that runs on a developer machine. It is not a live LDAP, Graph, WebSocket, restic, LUKS, or OpenSCAP proof.

## People

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| Onboard through the directory | existing | Entra or LDAPS creates the chat user. Signup is off. | `tests/test_render_env.py` |
| Disable an account here | existing | `chat.disable` blocks sign-in on this server and does not write to Active Directory or Entra. | `tests/test_sessions.py` |
| Enable that account again | existing | `chat.enable` clears the local disable flag. A previous sign-out cutoff stays. | `tests/test_sessions.py` |
| Force sign-out of one person | existing | `chat.revoke` with a reason. The next request is refused. | `tests/test_sessions.py` |
| Force sign-out of everyone | existing | Typed phrase `sign out everyone` plus a reason. | `tests/test_sessions.py` |
| Session list | existing | Device, address, and last seen. The session token is stored only as a hash and is not listed. | `tests/test_sessions.py` |
| Lockout after failed sign-ins | built | Five refusals in 15 minutes, then HTTP 429. The sixth attempt is refused before the password is checked. A successful sign-in clears the counter. fail2ban still watches sshd only. | `tests/test_reuse.py`, `tests/test_sessions.py` |
| Password or MFA reset for a directory user | not feasible | Active Directory or Entra owns that secret. This console cannot set it. | — |
| Break-glass rotation | existing | `wingman rotate-secrets` replaces the local break-glass password and authenticator. | `tests/test_security_p0.py` |
| Admin, auditor, helpdesk | built | `Wingman-Admins` can run every command. `Wingman-Auditors` can run read commands, including `privacy.export`. `Wingman-Helpdesk` can also sign out, disable, enable, and erase. Open WebUI's own roles cannot express a deny, so this split is local to the console. | `tests/test_reuse.py` |
| Re-authentication for destructive commands | built | Commands in `REAUTH` need a current authenticator code in `totp`. The audit record redacts that field. | `tests/test_admin.py`, `tests/test_sessions.py` |
| Break-glass still requires MFA | existing | A directory assertion without an MFA claim is refused. Break-glass login still issues only the admins group. | `tests/test_admin.py` |

## Data

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| Per-group knowledge sources | existing | A missing policy, an unknown id, or a directory check older than 15 minutes is a deny. | `tests/test_retrieval_e2e.py`, `tests/test_sessions.py` |
| Export one person's Wingman record | built | `privacy.export` returns sessions, chat-index ids, and the disable flag. | `tests/test_reuse.py` |
| Erase that record | built | `privacy.erase` refuses a legal hold, then revokes and disables the account, drops chat-index rows, and deletes that person's Postgres chat rows when the agent is allowed to run SQL. | `tests/test_reuse.py`, `tests/test_rc2.py` |
| Delete message text in Postgres | built | `privacy.erase` runs the delete for that person even inside the retention window. `privacy.purge` deletes chats older than the saved window and deletes nothing when the window is `never`. Held people and held chats stay. With execution off, the SQL is returned and not run. | `tests/test_rc2.py` |
| Retention and legal hold | existing | Chat and audit retention settings, holds that block erasure. | `tests/test_admin.py` |
| Chat history retention | built | The retention value is saved into the env file. `privacy.purge` is the admin action that applies it to Postgres. | `tests/test_admin.py`, `tests/test_rc2.py` |
| DLP-style warning | built | SSN and Luhn-valid card patterns from the audit redactor. Header `X-Wingman-DLP`. The body is not rewritten. The matched text is not stored. | `tests/test_sessions.py` |
| Block external sharing | existing | Community sharing, public chat links, and Open WebUI user skill publishing stay off. | `tests/test_reuse.py` |
| Skill sharing with approval | built | Personal skills stay private. Group share needs an admin or a named team lead. Organization-wide skills, and any skill that uses tools, code, web search, a connector, or an outside URL, need an administrator. SkillSpector runs first. A skill does not add a retrieval grant. | `tests/test_skills.py` |

## Model and tools

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| Prompt-injection fence on retrieved chunks | built | Allowed chunks are wrapped with `[untrusted document]`. The other group's chunk is still dropped. The model's answer is not wrapped. | `tests/test_sessions.py` |
| Tool-use allowlist | existing | Direct tool servers are off. The code runner starts with an empty group grant. MCP is admin-configured. | `tests/test_render_env.py` |
| MCP address check | built | Only an HTTP URL on localhost, a single Docker label, `host.docker.internal`, or a private address. | `tests/test_reuse.py` |
| Code runner limits | existing | gVisor (`runsc`), NET_RAW, read-only root, no outbound domains, 2g memory, 128 pids, no published port, no Docker socket. The iptables wrapper is a regular file in the image. Open WebUI is not on the sandbox network. | `tests/test_hardening.py`; `tests/test_rc6.py`; `tests/test_rc7.py` |
| Analysis import list | built | `analysis_imports` flags anything outside the pinned set. The runner process does not call it. | `tests/test_reuse.py` |
| Web search per group | existing | Web search stays off until a group is granted. SearxNG is an optional profile. | `tests/test_render_env.py` |

## Network

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| TLS 1.2 and 1.3 | existing | Rendered when a domain or a company certificate is set. | `tests/test_security_p0.py` |
| HSTS | existing | `max-age=31536000; includeSubDomains` only when a domain is set. Plain HTTP on port 80 has no HSTS header. | `tests/test_supply.py` |
| Firewall default deny and egress allowlist | existing | Scripts are shipped. This developer machine does not apply them. | `tests/test_supply.py` |
| Rate limit | built | 120 requests a minute per client address inside the chat gate. `/health` and static chat assets are exempt, so loading the page does not loop on the limit. The counter resets when the process restarts. Caddy has no rate-limit module in the pinned image. | `tests/test_reuse.py`; `tests/test_rc7.py` |
| Admin IP allowlist | built | `WINGMAN_ADMIN_ALLOWLIST` points at a file of addresses and CIDRs. An empty or missing file allows every address. The console trusts the first `X-Forwarded-For` hop because Caddy is the TCP peer. The admin container publishes no host port. | `tests/test_reuse.py` |
| No outbound except the allowlist | existing | The allowlist file is rendered and shown on the security page. Applying iptables is an office step, not a test step. | `lib/admin/agent.py` `security_status` |

## Monitoring, audit, backup, updates

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| Alert labels | existing | Antivirus hit, failed logins, disk, service down, backup age, restore failure, and related labels. | `tests/test_security_p0.py` |
| Certificate expiry label | built | `cert-expiry` when the remaining days are under 30. | `tests/test_reuse.py` |
| Email delivery | built | The wizard and the Alerts page store the relay, port, from address, to address, and username. The password is a root-only file. Send a test alert writes the outbox and opens the relay when email is selected and this agent is allowed to. Virus hits, failed sign-ins, a full disk, a service down, certificate expiry, and backup failure are sent once per occurrence. | `tests/test_rc2.py`, `tests/test_branding.py` |
| Tamper-evident audit | existing | Hash-chained daily JSONL, mode 0700/0600. Concurrent writers can still break the chain. | `tests/test_admin.py` |
| Syslog export | existing | A snippet is written when syslog is selected. This machine does not ship a packet. | `tests/test_admin.py` covers the save path's refusal without a fresh code |
| Who accessed a document | existing | `audit.who` and CSV export. | `tests/test_admin.py` |
| Encrypted backup plan | existing | restic arguments and a password field. A backup is not run here. | `tests/test_security_p0.py` |
| Offsite option | existing | The wizard can name an SFTP repository. It is not contacted from this machine. | installer answers |
| Scheduled restore execution | not feasible here | `backups.restore` records the plan and, when execute is off, does not run `restic`. | agent returns the armed note |
| Admin-approved update and rollback | existing | `update_plan` stops without confirmation, and adds rollback when the health check fails. Per-component update and revert keep the last three pins. | `tests/test_security_p0.py`, `tests/test_components.py` |
| Secrets handling | existing | Root-only env, redaction of password, totp, token, and secret fields. Secrets are not printed by the agent. | `tests/test_admin.py` |

## Incident response

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| Runbook | existing | `docs/incident-runbook.md` | file is shipped |
| Lockdown honored by the gate | built | `sudo wingman lockdown` writes `/etc/wingman/lockdown` and `/etc/wingman/runtime/lockdown`. Ordinary sign-in and ordinary sessions receive HTTP 403. The break-glass account can still sign in. Firewall rules are not changed. | `tests/test_sessions.py` |
| One click in the admin UI | not feasible as a second switch | The command is the switch. The page does not add another flag the gate would ignore. | — |

## Field test 0.2.8

The 0.2.4 package was installed on Linux Mint 22.3 with an RTX 3080 (10 GB). These rows are what that run showed, and what 0.2.8 changes. The tests run on a developer machine. This machine did not run Ollama, egress, host setup, or a live database.

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| Database container starts | built | Postgres starts as root so the image can drop to the database user, then serves TLS (`sslmode=require`). | `tests/test_field.py` |
| Encrypted backups | built | Nightly and manual backups copy the dump into restic and delete the plaintext file. The weekly restore test reads a snapshot and does not replace the live database. | `tests/test_field.py` |
| Idle timeout | built | Loading a page does not count as activity. Sending a message does. | `tests/test_field.py` |
| Image scan | built | `wingman security` skips images that are not pulled and skips vLLM unless that engine is selected. Each scan has a short timeout. | `tests/test_field.py` |
| gVisor runtime | built | runsc is the code runner runtime. It is merged into Docker's config with platform systrap, other runtimes stay, and Docker restarts when the file changes. | `tests/test_field.py`; `tests/test_rc7.py` |
| Citation names | built | An empty citation name is filled from the ingest catalog. | `tests/test_field.py` |
| Installer end to end in CI | built | GitHub Actions runs the unit tests, builds the `.deb`, and runs the installer with the small E2E model. The workflow runs on pull requests and on pushes to `main` or `v*` tags, and it skips a change that only touches Markdown, `docs/`, or `LICENSE`. CI does not set `WINGMAN_E2E_HOLD_BEFORE_PURGE`. Setting it to `1` waits after a passing install so `sudo wingman status` can run, then continues when `/run/wingman-e2e-continue` appears. | `.github/workflows/ci.yml`, `tests/e2e_deb.sh` |
| Outside app connections | built | A person stores their own token for a catalog MCP server. The token is encrypted. The default is read only. A write needs the words ALLOW WRITE. The module does not open a socket and does not add the server to the chat tool list. | `tests/test_connections.py` |

## Copilot-style tools 0.2.10

Office files, meeting notes, mailbox help, and spreadsheet questions. No new container. The chat image does not gain a network client for these features. Microsoft 365 traffic stays on the existing connector and only with the signed-in person's token.

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| Office files | built | Word, Excel, PowerPoint, and PDF are written on the server, scanned, and downloaded by the owner. Library text is included only when that person may see the document. | `tests/test_copilot.py` |
| Company templates | built | An administrator can upload one template per group and file type. It is scanned. Saving needs a fresh authenticator code and the word SAVE. | `tests/test_copilot.py` |
| Meeting notes | built | Audio and video stay local. Transcription uses the installed faster-whisper model. A planning estimate covers GPU or CPU. WhisperX was reviewed and does not vet clean, so speaker labels stay off. | `tests/test_copilot.py` |
| Mailbox help | built | Summaries, drafts, and meeting times use the signed-in mailbox only. Send is refused. Drafts are local until the admin opts in, and even then this process does not call Graph and does not send. | `tests/test_copilot.py` |
| Spreadsheet questions | built | A fixed script uses the pinned analysis imports and no network. The code is returned when asked. The container is not started here. | `tests/test_copilot.py` |
| Group toggles | built | A fresh install turns office, meetings, and analysis on for each group chosen in the wizard. Mail stays off. An existing policy file is kept. The group name is case sensitive. Auditors can read the policy. Helpdesk cannot save it. | `tests/test_copilot.py`; `tests/test_rc9.py` |

## Institution branding 0.2.11

Wingman pages, alerts, and generated documents take the institution record. The Open WebUI chat name, logo, and favicon stay as shipped unless an administrator records one of the three LICENSE exceptions. This is not a legal opinion. See `docs/reuse-decisions.md`.

| Control | Status | What it does | Test |
| --- | --- | --- | --- |
| Branding record | built | Organization name, assistant name, colors, sign-in message, welcome, support contact, and footer. Skipped setup keeps a plain wordmark and a dark blue that passes contrast on white. | `tests/test_branding.py` |
| Logos and favicon | built | PNG or SVG, 120 KB limit, ClamAV, SVG script and outside addresses refused. Fail closed when the scanner is unavailable. | `tests/test_branding.py` |
| Contrast | built | Accent and primary must be at least 4.5 to 1 against white. | `tests/test_branding.py` |
| Open WebUI name | built | `WEBUI_NAME` is `Open WebUI` and `EXTERNAL_PWA_MANIFEST_URL` is unset unless `under_50`, `written_permission`, or `enterprise` is recorded. The image still appends ` (Open WebUI)` when the name changes. The favicon URL is not a setting. | `tests/test_branding.py` |
| Subordinate banner | built | One text banner, `Managed by {organization}`, with no logo. | `tests/test_branding.py` |
| Where it shows | built | Admin console, browser title, Wingman PWA manifest, `/wingman` pages, alert text, and default Word, PowerPoint, and PDF output. The chat gate shows its own sign-in form before Open WebUI. The institution logo is not placed on that form. | `tests/test_branding.py`; `tests/test_rc3.py` |
| Who can edit | built | Admins save with a fresh authenticator code and the word SAVE. Auditors can read. Helpdesk cannot save. Image bytes and the license reference are not written to the audit log. | `tests/test_branding.py` |

## Product name 0.2.12

The command, package, pages, paths, and environment variables are Wingman. An existing `/etc/localdesk` tree is moved, a symlink is left behind, and a file that already exists on both sides is kept with the old bytes saved beside it. `localdesk` still runs and prints a notice. `LOCALDESK_*` still reads and warns. `LocalDesk-Admins` and the other previous role groups still authorize. The clone address is `https://github.com/MontarxDev/wingman`; `https://github.com/MontarxDev/localdesk-ai` redirects there. The Compose project name and the Postgres role stay so volumes and database logins do not change. Test: `tests/test_migration.py`.

## SkillSpector 0.2.13

Submitted and edited skills, and each connector, are scanned with NVIDIA SkillSpector v2.13.0 before an approver can accept them. The scan is `skillspector scan --no-llm` with no network. The approval screen shows the score from 0 to 100, the findings, and the recommendation. High and malicious results are blocked. Medium results need an administrator. The older checks for tools, code, web search, connectors, and outside addresses still apply. A deeper review uses only the local model and cannot clear a static block. An administrator approves a scanner pin before shared skills and connectors are scanned again. Scan scores and finding ids are written to the audit log. The skill text and the connector token are not. Test: `tests/test_skillspector.py`.

## Components 0.2.14

The admin page Updates & Components and `wingman components` list every pinned image, model, connector, library, SkillSpector, faster-whisper, ClamAV, and Wingman itself. Each row shows the installed version, a newer version only when a digest is recorded locally, and the changelog and advisory links. Update and Update all take one restic backup and a database snapshot, pull that digest, verify it, then run health checks and the model self-test. A failed check restores the previous pin. Revert keeps the last three known-good pins and their snapshots. ClamAV signatures are the only automatic update. CI uploads the `.deb` and `SHA256SUMS` only on a push whose version contains `rc` or on a tag, and keeps that artifact for 1 day. Test: `tests/test_components.py`.

## Still true after 0.2.6

- LDAP, Microsoft Graph, a live WebSocket, restic, LUKS, and OpenSCAP are not executed on the machine that runs the unit tests.
- The gate cannot close a socket it does not hold. A chat connection that never returns to this process stays up until it dies on its own.
- A longer Open WebUI JWT applies after the container restarts.
- The speech model is Systran/faster-whisper-base, installed under /var/lib/wingman/hf.
- The code-runner image is not rebuilt here, so the pinned pip line is not installed on an already-built runner.
- `privacy.erase` deletes that person's Postgres chat rows when the agent is allowed to run SQL. A legal hold still refuses the erase. `privacy.purge` and the nightly retention job apply the retention window. `never` does not call the database.
- The auditor role is the admin console, not Open WebUI's chat role.
