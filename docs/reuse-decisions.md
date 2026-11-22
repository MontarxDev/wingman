# Reuse decisions

Checked 2026-10-22. Each queued feature was compared with a project that already does the job. Custom code in this release is glue: a private-network check, a lockout counter, a request counter, role checks, a DLP warning header, and a fence around retrieved text. New containers were not added.

Internal business use is the license bar. MIT, BSD, and the Python Software Foundation license pass it. A project that can send mail, run a caller-supplied class, or phone home does not get adopted even when the license is fine.

## Adopted

| Project | Pin | Why it is in this appliance |
| --- | --- | --- |
| Open WebUI | `ghcr.io/open-webui/open-webui:v0.12.3@sha256:a537bbe1e6b428820f52ed4a029d7fff97062e24d5cf32c365fba36fd0542def` | Chat, tools, filters, and native Streamable HTTP MCP. Maintainer is the Open WebUI project. License is the project's open-source terms already accepted for this appliance. Telemetry is off: `DO_NOT_TRACK=true`, `SCARF_NO_ANALYTICS=true`, `ANONYMIZED_TELEMETRY=false`, `ENABLE_VERSION_UPDATE_CHECK=false`. |
| faster-whisper, bundled | Open WebUI's own audio stack. No second package. | Empty `AUDIO_STT_ENGINE` selects the local Whisper engine. `WHISPER_MODEL` and `WHISPER_MODEL_DIR` point at the installed `Systran/faster-whisper-base` folder under `/var/lib/wingman/hf`. `WHISPER_MODEL_AUTO_UPDATE=false`, `WHISPER_COMPUTE_TYPE=int8`, `WHISPER_VAD_FILTER=true`, `AUDIO_TTS_ENGINE` empty. The weights are OpenAI Whisper base (Apache-2.0). SYSTRAN published the CTranslate2 conversion (MIT). |
| Softeria ms-365-mcp-server | `ghcr.io/softeria/ms-365-mcp-server:0.170.2@sha256:0e063c40f809448c184d55597db2b7a879a14d279f11c9cde881e411fbe056ec` | Work-account mail, calendar, and files. The default scopes stay `Mail.Read Calendars.Read Files.Read User.Read` and the default command stays `--read-only`. An admin opt-in may switch to `Mail.ReadWrite` and a tool pattern that can save a draft and cannot send. |
| Docling | `quay.io/docling-project/docling-serve-cpu:v1.37.0@sha256:6eda9c524992147c1b0b06a1a9be4894bd68b1f43c86d92c32f996c4c60d18a3` (GPU image pinned separately) | Reads Office files into the knowledge index. Generation is not Docling's job. |
| pandas 3.0.6 | BSD-3. sdist sha256 `66b07ef7315a31bfe1089cd3d71a7de781c9dca986762d0b4fe7c0ef17465d10` | Spreadsheet analysis inside the existing code runner. |
| matplotlib 3.11.2 | sdist sha256 `cec596316640f2b394b8f0daa0ea61a8eae82d017b620b9f202befb972a59ea4` | Charts for that same runner. |
| openpyxl 3.1.5 | MIT. Last release 2024-06-28. No direct CVE on this release in the 2026-10-22 check. | Writes xlsx. Historical XXE reports are why `defusedxml` is installed beside it. |
| python-docx 1.2.0 | MIT. Last release 2025-06-16. No known CVE on this release in that check. | Writes docx. The project is quiet. It stays because it is the usual library and the pin does not float. |
| python-pptx 1.0.2 | MIT. Published 2024-08-07. No known advisory on this release in the 2026-10-22 check. | Writes pptx. The code runner pin includes it. This change does not rebuild that image. |
| defusedxml 0.7.1 | Python Software Foundation license. sdist sha256 `1bb3032db185915b62d7c6209c5a8792be6a32ab2fedacc84e01b52c51aa3e69` | Parses XML for openpyxl without the unsafe stdlib defaults. |
| Open Terminal | `ghcr.io/open-webui/open-terminal:0.14.2@sha256:b3a8f4bfb649824e686c3c7d60ab928553466023aba8ef46056d7deafc7a9392` | The code runner those libraries install into. gVisor (`runsc`) is the runtime. The container is not given `NET_ADMIN` or `NET_RAW`. No outbound network. The built image tag is the package version. Memory and pid limits stay as they were. |
| NVIDIA SkillSpector | tag `v2.13.0`, commit `091a509b3d6ba8ff5be528966e1f43c2e68cf214`, wheel sha256 `41e097b4127c0aa0732ad31cc909f8aee0b907d97816c866a55b8e782a6ca6dc` | Offline scan of a skill or connector before approval. Apache-2.0. NVIDIA maintains it. The pin does not float. |

`sandbox/Dockerfile` pins the Python packages, including `python-pptx==1.0.2`. This change does not build that image, so a runner that was built earlier still lacks the new pin until the office rebuilds it. `--require-hashes` is not set: the wheel hashes for every platform were not collected, and a partial hash list would fail the build. matplotlib 3.11.2 may need a newer Python than the Open Terminal base. If the office build fails on that pin, keep the image on the last build that succeeded and do not float the tag.

The chat image is the full Open WebUI image so the reranker and the local Whisper engine are installed in the container. Office files are built with python-docx, openpyxl, and python-pptx when the process has them, and with a small local Open XML writer when it does not. PDF is a text-only writer in this tree: no JavaScript and no external address. Neither path phones out.

`HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1` stay set. The speech weights are the installed folder on this server, mounted read-only at `/var/lib/wingman/hf`. Open WebUI reads that folder and does not download weights.

SkillSpector 2.13.0 can send file contents to a cloud model, and its dependency check can send package names to osv.dev. Wingman does not use those paths. The approval scan is `skillspector scan --no-llm` inside a network namespace, with proxy variables pointed at a closed local port, and the command is a local directory rather than a URL. A deeper review is off until an administrator turns it on. That review sets `SKILLSPECTOR_PROVIDER=ollama` and `OLLAMA_BASE_URL=http://127.0.0.1:11434/v1`, strips cloud credentials, and cannot lower a static block. The scanner does not run the skill. `scripts/install_skillspector.sh` installs only the pinned wheel after the sha256 matches. An administrator approves a later pin before shared skills are scanned again.

## Open WebUI branding

No white-label package was added. The pinned image is `ghcr.io/open-webui/open-webui:v0.12.3`. This is not a legal opinion. The binding text is the LICENSE file at tag v0.12.3. The project page at `https://docs.openwebui.com/license` explains the same clause and is not itself the license.

Clause 4 is a material condition. Licensees may not alter, remove, obscure, or replace any "Open WebUI" branding, including the name, logo, or any visual, textual, or symbolic identifiers that distinguish the software and its interfaces, except:

1. deployments where the total number of end users (individual natural persons with direct access) does not exceed 50 in any rolling 30-day period;
2. specific prior written permission from the copyright holder;
3. a duly executed enterprise license that expressly permits the modification.

The docs page says the clause applies from v0.6.6 (2025-04-19). v0.6.5 and earlier stay BSD-3-Clause. v0.12.3 is covered. The same page says co-branding is not permitted under any license tier except enterprise, and it says not to place another logo next to the Open WebUI logo. Wingman follows that stricter reading for every tier: the institution logo is never placed beside the Open WebUI logo.

What can change without an exception: use the image as shipped; add Wingman features while the Open WebUI name and logo stay; any internal user count while those marks stay; directory sign-in; one subordinate text banner such as "Managed by Example"; an extra legal or contact line on Wingman's own pages. What cannot change without an exception: removing the Open WebUI name or logo, recoloring Open WebUI, renaming the product, moving or hiding its logo, white-label, or leaving only a "Powered by Open WebUI" credit. BSD-3 clause 3 still forbids implying that the copyright holder endorses the deployment.

What this pin actually allows us to set, read from v0.12.3 `env.py` and `config.py`:

- `WEBUI_NAME` defaults to `Open WebUI`. If it is any other value, the process appends ` (Open WebUI)`. Wingman leaves it as `Open WebUI` unless an administrator records one of the three exceptions. It never strips the suffix and never rebuilds the image.
- `WEBUI_FAVICON_URL` is the constant `https://openwebui.com/favicon.png`. There is no environment variable for it. Startup also copies `favicon.png`, `splash.png`, and `loader.js` into the static directory. Those files are not overlaid.
- `EXTERNAL_PWA_MANIFEST_URL` replaces the Open WebUI install manifest. Wingman sets it only when an exception is recorded, and only to `/wingman/manifest.webmanifest`.
- `WEBUI_BANNERS` accepts a JSON list of banners (`id`, `type`, `content`, `dismissible`, `timestamp`). The banner Wingman writes is text only: `Managed by {organization}`. It has no logo and no image address.
- `ENABLE_PERSISTENT_CONFIG` stays `false`, so the Open WebUI admin screen cannot override these values.

Wingman's own wizard, admin console, `/wingman` pages, alert text, and default Word, PowerPoint, and PDF files use the institution name, colors, optional logos, favicon, welcome, support contact, and footer even when the chat product is unchanged. The Open WebUI sign-in page is not replaced. A sign-in message is shown on Wingman pages and, as plain text, in the subordinate banner.

## Rejected

| Candidate | Maintainer and pin that was reviewed | Why it was not added |
| --- | --- | --- |
| Open WebUI community sharing and user skills | Same v0.12.3 image | `ENABLE_COMMUNITY_SHARING=false` and `USER_PERMISSIONS_WORKSPACE_SKILLS_ACCESS=false` stay. Functions are arbitrary Python and remain admin-only. Persistent config stays off, so the admin UI cannot override those env values. The approval workflow in `lib/skills.py` is the gap: Open WebUI sharing is public and has no per-group approver, no rescan, and no revoke that keeps retrieval unchanged. |
| mcpo | open-webui, MIT, v0.0.20 (2026-02-27, commit `788ff92`) | Open WebUI 0.12 already speaks Streamable HTTP MCP. mcpo exists to wrap stdio servers, and a stdio server can run a host command. No trustworthy GHCR digest was published for the v0.0.20 tag. The `main` tag is floating. |
| WhisperX | Max Bain, BSD-2-Clause, release line 3.8.x | Depends on pyannote-audio. pyannote/pyannote-audio#2019 is an open remote-code-execution report: a hostile `config.yaml` can load a class. The diarization models are also gated on Hugging Face, which conflicts with the offline hub. |
| whisper.cpp container | ggml-org, MIT, v1.9.5 (2026-10-06) | A second speech container. The published GHCR tag used in the project's docs is floating `main` (digest `sha256:8372dcaff95ab83f8eb961e8274a132878b396b73adfa40297053f3a18500eda` for commit `0c7be696…`, not the release tag). Open WebUI already includes faster-whisper. |
| Microsoft Outlook Mail MCP (Frontier) | Microsoft, experimental cloud | It can send mail. It is not pinnable as a local image and it is not a production server. |
| Agent 365 Work IQ and the legacy Graph / Mail / Word MCP servers | Microsoft, cloud preview | Tenant-gated cloud. Microsoft describes the workload-specific servers as legacy and not for new production. They are not pinnable here. |
| `microsoft/mcp` Azure MCP and Fabric MCP | Microsoft, MIT | Those servers are for Azure and Fabric, not for Outlook or Excel on this appliance. |
| A new spreadsheet engine or Office-generation MCP | — | Docling already reads Office files. pandas, openpyxl, and python-docx already cover analysis and file generation inside the code runner. |
| Microsoft Presidio | Microsoft | A separate container plus a model download from Hugging Face. The audit log already has SSN, card, and Luhn checks. The glue reuses those patterns as a warning. |
| fail2ban for the chat app | Already installed for sshd | fail2ban watches sshd, not the application sign-in. The five-failure lockout is the gap, in `lib/security/lockout.py`. |
| A Caddy rate-limit module | Not in the pinned Caddy build | Stock Caddy in this image has no rate-limit handler. Adding a third-party module would be a new supply-chain pin. The chat gate counts requests instead. |

## Glue, and the gaps it does not close

- `accept_mcp_url` allows `http` or `https` only. The host must be `localhost`, `host.docker.internal`, a single Docker label, or a private, loopback, or link-local address. Userinfo and public hosts are refused. The Microsoft 365 URL is `http://ms365:3000/mcp`.
- `dlp_labels` warns. The response keeps its body and gains `X-Wingman-DLP`. The audit event `dlp.warning` stores the label, not the matched text.
- `fence_untrusted` wraps a retrieval chunk the caller is allowed to see. It does not wrap the model's whole answer. A canary string inside the chunk still matches.
- `analysis_imports` names imports outside `pandas`, `openpyxl`, `defusedxml`, `matplotlib`, and `docx`. The fixed spreadsheet script stays inside that set. The Open Terminal process does not call this function. Unit tests do not start the container.
- Meeting notes do not work until the Whisper weights are placed in the cache. This package does not download them. Speaker labels stay unavailable: WhisperX was reviewed and does not vet clean, so it was not adopted.
- Outlook drafts are an admin opt-in. The default scopes stay `Mail.Read Calendars.Read Files.Read User.Read` and the default command stays `--read-only`. The opt-in uses `Mail.ReadWrite` and a tool pattern that can save `create-draft-email` and cannot name `send-mail` or `send-draft-message`. This process does not call Microsoft Graph.
- An administrator can reset a local password and the Wingman authenticator. LDAP is changed only when the directory permits the operation. Entra passwords and Microsoft MFA are changed in the Entra admin center.
- `privacy.erase` removes Wingman session rows, chat-index ids, and, when this agent may run SQL, the Postgres chat rows for that person. `privacy.purge` deletes chats older than the retention window.
- The auditor role is this console. It does not change Open WebUI's own chat roles. Open WebUI permissions are additive: a grant cannot express a deny.

## Names kept on purpose

The product name is Wingman. The repository is [https://github.com/MontarxDev/wingman](https://github.com/MontarxDev/wingman). `https://github.com/MontarxDev/localdesk-ai` redirects there. The installer clones `https://github.com/MontarxDev/wingman.git` unless `WINGMAN_REPO` is set. These identifiers stay so an existing install does not lose data. This is not a missed rename.

- Compose project `name: localdesk` keeps Docker volumes such as `localdesk_pgdata` attached. The installer does not pass `--project-name`.
- Postgres role and database stay `localdesk`, so an existing database still authenticates.
- The external Docker network stays `localdesk_web`.
- restic snapshots stay tagged `localdesk`, so older backups remain in the same set.
- Saved connection tokens and source secrets keep the `localdesk-connection` and `localdesk-source` associated data, so ciphertext from an earlier install still opens.
- `wingman uninstall --purge` stops each unit before deleting the unit file and keeps a copy of the env file at `/var/lib/wingman-recovery/env` (root:root, directory 0700, file 0600). A later install reuses that database password when it is present. If it is missing, the installer offers three choices: restore the env file, type the previous database password and the previous admin password, or delete the named volumes and start empty. Deletion lists those volumes and waits until the operator types `delete`. The command-line flag is `--reset-volumes`.
