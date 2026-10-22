# Requirements matrix for 1.0.0-rc1

Each row is something asked for across this installer. **Status** is Done, Partial, or Not done. **Where** is the code or page that implements it. **Test** is the check that proves that row. A unit test does not log into a live directory, call Microsoft Graph, run restic, or apply the firewall. The full installer proof is the CI job `e2e` (`sudo bash tests/e2e_deb.sh`). That job installs the `.deb`, finishes the wizard, and runs `tests/permissions.py`. It skips Docling, the code runner, Laya, vLLM, the firewall, the GPU, the capability self-test, ClamAV, Uptime Kuma, and supply downloads, and it pins `qwen2.5:0.5b`.

The engineering checklist behind the security rows is `docs/control-matrix.md`. This page is not an attestation.

| Requirement | Status | Where | Test |
| --- | --- | --- | --- |
| Installer one-liner and `.deb` wizard | Done | `install.sh`, `packaging/build-deb.sh`, `packaging/postinst`, wizard on `127.0.0.1:8790` | `tests/e2e_deb.sh` in CI; `tests/test_wizard_http.py`; `tests/test_cli_config.py` |
| Ubuntu derivatives (`ID_LIKE` contains `ubuntu`, codename `noble`) | Done | `scripts/host_setup.sh` | `tests/test_pc_fixes.py` |
| IP address step and a domain step that can be done later | Done | Wizard address step; `sudo wingman domain` | `tests/test_wizard_http.py`; `tests/test_cli_config.py` |
| Microsoft Entra ID and on-premises Active Directory (LDAPS) | Partial | `lib/render_env.py`, `lib/security/directory.py`. Live LDAP and Graph are not called from the unit tests or from CI. | `tests/test_render_env.py`; `tests/test_security_p0.py`; wizard Entra and LDAP screens in `tests/e2e_wizard.py` (the CI tenant is a fixture, not your tenant) |
| Group permissions on chat and knowledge | Done | `lib/access.py`, `lib/retrieval.py`, `compose/chat_gate.py`, `ingest/ingest.py` | `tests/test_retrieval_e2e.py`; `tests/test_access.py`; live check `tests/permissions.py` inside CI e2e |
| Drop folder per group | Done | `/srv/wingman/shared/<group>` watched by `ingest/ingest.py`. Indexing embeds through `compose/ollama_proxy.py`. That container mounts only the proxy file, so the proxy reads its own settings and does not import the product package. | `tests/test_pc_fixes.py` (citation name, plain-text retry, and proxy load without the package); `tests/permissions.py` in CI e2e |
| Knowledge sources, including remote shares | Partial | `lib/sources.py`, admin Knowledge sources page. SMB, NFS, SharePoint, OneDrive, WebDAV, S3, and Google Drive are implemented as sync jobs. CI does not mount a remote share or call Graph. | `tests/test_sources.py` |
| Per-user Outlook and SharePoint | Partial | `lib/render_env.py` Microsoft 365 tool server, `oauth_2.1_static`, empty shared token. Work or school accounts only. Personal Outlook.com is refused in the copy and is not implemented. | `tests/test_render_env.py`; `tests/permissions.py` asserts no shared token; `tests/test_copilot.py` for drafts |
| Laya optional | Done | `addons/laya/`, wizard add-on step. The image is built only when Laya is selected. CI e2e does not build it. | `tests/test_access.py`; `tests/test_supply.py` |
| Ollama / vLLM toggle and 4-bit weights | Done | `lib/models.py`, `lib/render_env.py`. Ollama uses GGUF 4-bit tags. vLLM uses AWQ or GPTQ. CPU servers are forced to Ollama. | `tests/test_models.py`; `tests/test_render_env.py` |
| Hardware-based model choice and a self-test | Partial | `lib/models.py` ranks catalog models from CPU, RAM, and GPU. The self-test flags an empty native tool call. CI e2e skips the capability self-test and pins `qwen2.5:0.5b`. | `tests/test_models.py`; `tests/test_stormview.py` |
| Plain-English help with pros and cons | Done | `lib/admin/helptext.py`, `lib/guide.py`, wizard and admin `data-help` | `tests/test_guide.py`; `tests/test_admin.py` |
| Vetted, pinned tools (no community sharing) | Done | `lib/reuse.py`, `VERSIONS`, `versions.lock`. User skills, tools, models, and community sharing stay off. | `tests/test_reuse.py`; `tests/test_hardening.py`; `tests/test_skills.py` |
| ClamAV with automatic signature updates | Partial | Ubuntu `clamav` packages, `lib/security/malware.py`, `lib/components.py` (`clamav-signatures` is the only automatic id). CI e2e does not install ClamAV or run freshclam. The container image pin stays disabled. | `tests/test_security_p0.py`; `tests/test_components.py` |
| Audit trail | Done | `lib/security/auditlog.py` hash-chained daily JSONL. Secrets in the recorded fields are redacted. Concurrent writers can still break a chain. | `tests/test_admin.py`; `tests/test_security_p0.py` |
| Security and compliance controls | Partial | `docs/control-matrix.md`, `lib/security/controls.py`, admin security page. This is an engineering checklist, not a FERPA, NIST, CIS, or SOC 2 attestation. Firewall and egress scripts are shipped and are not applied on the CI runner. | `tests/test_security_p0.py`; `tests/test_reuse.py`; `tests/test_hardening.py` |
| Admin panel, including force sign-out | Done | `share/admin/`, `lib/admin/agent.py`. Admins, auditors, and helpdesk have different commands. Destructive actions need a typed confirmation and, where listed, a fresh authenticator code. | `tests/test_admin.py`; `tests/test_sessions.py` |
| Workday sessions (not a sign-in every 15 minutes) | Done | `lib/sessions.py`. Default 8 hours, idle timeout, directory refresh in the background. The Open WebUI JWT length applies after that container restarts. The gate cannot close a socket it does not hold. | `tests/test_sessions.py` |
| Skills, approval, and SkillSpector | Done | `lib/skills.py`, `lib/skillspector.py`. High or critical results are blocked. Medium needs an administrator. A local model review cannot clear a static block. The scan is offline. | `tests/test_skills.py`; `tests/test_skillspector.py` |
| MCP connections | Done | `lib/connections.py`. URLs must stay on this server's network. New catalog servers are not written into `TOOL_SERVER_CONNECTIONS` by themselves. | `tests/test_connections.py`; `tests/test_reuse.py` |
| Office files | Done | `lib/copilot.py`. Allowed text is kept; another group's canary is left out. The CI unit job uses a virtualenv with the system packages and installs pinned `python-docx==1.2.0` so the template path runs. Without that library the product falls back to its own OOXML writer. | `tests/test_copilot.py` |
| Meeting notes | Partial | `lib/copilot.py`. Notes stay on the server. Speaker diarization is not available. Whisper weights are not in the package. The speed line is a planning estimate. | `tests/test_copilot.py` |
| Email help | Done | `lib/copilot.py`. Drafts only, never send, and only the signed-in mailbox. Work or school connector when Microsoft 365 drafts are opted in. | `tests/test_copilot.py` |
| Excel analysis | Done | `lib/copilot.py` and the pinned analysis imports in `lib/reuse.py`. The runner does not gain new libraries until its image is rebuilt. This package does not rebuild that image. | `tests/test_copilot.py`; `tests/test_reuse.py` |
| Institution branding | Done | `lib/branding.py`. `WEBUI_NAME` stays `Open WebUI` unless `under_50`, `written_permission`, or `enterprise` is recorded. The institution logo is not placed beside the Open WebUI logo. The exception is whatever the administrator records. It is not verified with the vendor. | `tests/test_branding.py` |
| CPU-only support | Done | `lib/models.py`. No GPU selects Ollama, 4-bit, the CPU Docling image, and a planning estimate. vLLM is not installed. | `tests/test_models.py` |
| Live install progress | Done | `lib/progress.py`, wizard progress page. Progress bars are kept out of `install.log`. | `tests/test_progress.py`; `tests/test_pc_fixes.py` |
| Update and revert | Done | `lib/components.py`, admin Updates & Components, `wingman components`. One restic backup and a database snapshot, then a digest pull. Failed health or self-test restores the previous pin. Revert keeps three known-good pins. | `tests/test_components.py` |
| Product name Wingman and repository URL | Done | Command, package, docs, Debian homepage. `https://github.com/MontarxDev/wingman`. `localdesk` remains a command alias. Compose project name and Postgres role stay `localdesk`. | `tests/test_migration.py` |
| StormView installer bugs A–T (derivative OS, GPU Docling image, citation filename, download plan, progress bars, `wingman status`, work-account copy, native tool calls) | Done | `lib/setup.py`, `lib/webui.py`, `lib/models.py`, `docs/ADMIN.md` | `tests/test_pc_fixes.py`; `tests/test_stormview.py` |

## Not done

These were asked about or are easy to assume, and they are not done.

| Item | Status | Why |
| --- | --- | --- |
| Reset a directory password or directory MFA | Not done | Active Directory or Entra owns that secret. The console can disable sign-in on this server only. |
| Delete chat text in Postgres from the privacy erase button | Not done | `privacy.erase` revokes and disables the account and drops the local chat index. The result says the Postgres text remains. |
| Send alert email | Not done | Alerts append to a local outbox. No SMTP connection is opened. |
| Speaker labels on meeting notes | Not done | Diarization reports "not available". Whisper weights are not downloaded by the package. |
| Personal Outlook.com | Not done | The connector and the docs refuse it. |
| A live proof of LDAP, Graph, restic restore, LUKS, or OpenSCAP on the build machine | Not done | Those paths are implemented or scripted and are not executed here. |
| CI coverage of Docling, vLLM, Laya, the GPU, ClamAV, and the firewall | Not done | The e2e job skips them on purpose so the runner can finish. A normal install leaves Docling on and does not skip the firewall unless you set `WINGMAN_SKIP_FIREWALL=1`. |
| Compliance sign-off | Not done | `docs/control-matrix.md` is an engineering checklist. |
