# Wingman v2 review

Reviewed the installer, the admin console, sign-in and permissions, model handling, and where data sits. The notes below are from reading the code and from tests that try the failures. Each section is one pass. The last section says what changed in this branch.

Screenshots of the arrow-key installer and the admin console are in `docs/images/`.

## Code review

The product is one setup program (`lib/setup.py`) with a browser wizard, a line-by-line prompt, and a `.deb`. Models are a fixed catalog in `lib/models.py`. The admin page talks to a host agent over a Unix socket. Chat goes through `lib/chatgate.py`, which is where group checks happen.

What was already in good shape:

- Destructive admin actions ask for a typed confirmation and, for the sensitive ones, a fresh authenticator code.
- The admin session cookie is HttpOnly. The login response does not include the session id.
- Backup restore paths stay inside the backup directory and skip symlinks.
- Component updates refuse a floating `latest` tag and roll back when the health check fails.
- Retrieved text is wrapped as an untrusted document before the model sees it.
- Ollama create, push, and delete are closed on the proxy. Weights are not pushed off the server.

What was weak:

- The admin allowlist trusted `X-Forwarded-For` from any client.
- The chat gate stamped "checked just now" on every request, so a stale directory membership still looked fresh to retrieval.
- Writes to knowledge bases and files were not checked on the gate. Reads were.
- Ingest and source copy followed a symlink out of the shared folder.
- WebDAV and S3 accepted a loopback or metadata address.
- Admin sessions were written without a file lock.
- Erase returned the SQL text to the browser.
- There was no terminal installer, no drain when the model changed, no per-person memory store, and the admin page looked like a generic sidebar template.

## Visual design

The admin console used the same navy accent as the wizard, a dark sidebar, white cards, and system UI type. Nested cards, a long scroll on Users and access, and raw JSON in `<pre>` blocks made it read as a generated internal tool.

The redesign keeps every control and the same commands. It uses a paper background, a serif title, a green-black rail with a copper rule, and grouped navigation (Home, People, Content, Assistant, Trust, Platform, Look). No web fonts and no CDN. Dangerous buttons sit in a danger zone on the retention page. The login page now says what the break-glass admin is.

## First-time admin

Questions a new admin would have had, and where they are answered now:

- **Break-glass.** The emergency local admin when the directory is down. The password is in a root-only file. The login page says that.
- **Engine versus model.** The engine is Ollama or vLLM. The model is the weights. The models page says which one is in use, and a swap line says when replies are still finishing.
- **Keep chats.** The value `never` means the retention job deletes nothing. The help text still says that. The page title is now "Retention and memory" so it is not only a radio group.
- **Memory.** It was not a product feature. Host "memory" on the overview is RAM. Personal notes are a separate switch under Retention and memory.
- **Pause.** Pause had no Resume button. Resume is next to it.
- **Erase.** Export and erase were agent commands with no button. They are on the retention page. Erase asks you to type the email.

## White-hat

Tried against the admin API, the chat gate, ingest, sources, and component rollback. Findings and the fix:

| Id | What an attacker could do | Fix |
| --- | --- | --- |
| Allowlist spoof | Send `X-Forwarded-For` with an allowlisted address from any IP | The header counts only when the TCP peer is exactly localhost or the resolved `caddy` address (`WINGMAN_TRUSTED_PROXY`). A Docker bridge range is not trusted. |
| Stale groups | A membership older than 15 minutes still passed retrieval, because the gate set `checked_at` to now | Retrieval uses the last successful directory time. A grace window still extends the last known groups on purpose. A recent failed attempt does not refresh that clock |
| Knowledge writes | POST/PUT/PATCH/DELETE to another group's knowledge id or file id was proxied | The same allow check as GET. Creating a knowledge base from chat is refused |
| Symlink | A file in the drop folder that points at `/etc/passwd` could be indexed | Regular files only, and the resolved path must stay inside the folder |
| SSRF | WebDAV or S3 could be aimed at `169.254.169.254` or localhost | https only, no embedded userinfo, loopback and link-local refused. A private office address such as `10.x` is still allowed |
| Admin session race | Two logins could overwrite `admin-sessions.json` | Updates take an exclusive file lock |
| SQL in the erase response | The browser received the `DELETE` text | The response is the outcome and a sentence. The statement stays on the server |
| Session limits without a fresh code | A stolen admin cookie could lengthen the workday | `chat.settings_save` asks for a fresh authenticator code |
| CSRF | A POST with no `Origin` was accepted | Origin or Referer must match the host |
| Sign-in spray | 120 requests a minute per IP, and lockout only per email | Sign-in is also limited to 10 attempts per 15 minutes per address |
| Setup URL mode | `setup-url` was world-readable | Mode `0600`, same idea as the setup code |
| Citation with no source | A chunk with no collection id was kept | It is dropped |
| Snapshot tamper | A hand-edited rollback pin could be restored | New pins are sealed with a hash of the version, reference, digest, and snapshot name. A changed file is refused |
| Prompt injection in a document | Instructions inside an indexed file | Still fenced as `[untrusted document]`. Personal memory uses the same fence. This does not make the model incapable of being persuaded; it stops the text from being treated as a new system order by our own prompt |

Checked and left as they were, because the control already held:

- Admin command allow-list and role split (admin, auditor, helpdesk).
- HMAC on the socket between the web page and the agent.
- Chat session tokens stored as a hash, with a revoke list.
- Ollama push/create/delete blocked. The proxy is on the private Docker network and is not published on the host.
- Component updates do not contact a registry and do not accept `latest`.

Open WebUI is not on the shared private network. The chat gate is the only client of a guard, and the guard drops a request that does not carry the gate secret. See `compose/webui_guard.py`.

Open, and not pretended otherwise:

- Entra MFA is read from the token payload the oauth2 proxy already accepted. Forging that cookie means the proxy or TLS is already broken.
- vLLM on an AMD GPU is not wired up. See the gap list.

## Gap scout

Licence bar for anything new: MIT, BSD, Apache-2.0, or the Python licence, and no phone-home. GPL tools that already run as separate packages (ClamAV) stay. Nothing paid.

| Project | Licence | Decision |
| --- | --- | --- |
| Docling | MIT | Already the office-document reader |
| ClamAV | GPL-2.0, separate package | Already in front of ingest |
| Open WebUI | Project licence already accepted for this appliance | Chat UI. Not replaced |
| Caddy | Apache-2.0 | Already the reverse proxy |
| fail2ban | GPL-2.0, separate package | Already on sshd |
| restic | BSD-2-Clause | Already the encrypted backup |
| pgvector | PostgreSQL licence | Already the vector store. Qdrant (Apache-2.0) would be a second database for the same job |
| Trivy | Apache-2.0 | Already the image-scan hook. The admin page shows the stored report |
| LiteLLM | MIT | Would unify Ollama and vLLM behind one URL. Not added: another pinned service, and the hot-swap we need is a drain, which LiteLLM does not do for a local engine change. The drain lives in `lib/engine_swap.py` |
| bitsandbytes | MIT | Not vendored. vLLM is told to use it only when an admin pins a full checkpoint from an allowed publisher and a 40-character commit |
| Textual / Rich | MIT | Not added. The installer uses the Python standard library so a blank machine does not need pip before the first screen |
| Borg | MIT for recent releases, GPL for older | Not added. restic is already the backup |
| ROCm / vLLM AMD images | Various | Not pinned. An AMD card is detected and chat stays on Ollama |

## What this branch changes

1. **Installer.** `sudo wingman install` asks one question per screen over SSH. The header is step N of M. Up and down move the choices. Left goes back. Right or Enter goes on. The highlighted choice shows if-on, if-off, pros, cons, and a Recommended for most mark. The last screen reviews the answers before anything is applied. Presets: finance (about 7 years, memory off, no web search), schools (1 year, memory off), small business (memory on, people can turn it off), email and contracts (6 years, memory off). Hardware tiers: small laptop, CPU only, AMD, small NVIDIA, larger NVIDIA. CPU, laptop, and AMD stay on Ollama. A larger NVIDIA GPU suggests vLLM and 4-bit AWQ. Re-run loads `answers.json`. `--classic` keeps the old line-by-line prompts. Ubuntu 22.04/24.04, Debian 12/13, and Ubuntu derivatives such as Mint are accepted by the host script. A system user `wingman` is created next to the existing group.

2. **Engines and models.** `wingman engine set` records a swap first. Replies already started stay on the old model. A new turn is held until those replies finish, then it is sent to the new model. The admin button "Set as the model for everyone" does the same. vLLM quantization is AWQ, GPTQ, or bitsandbytes. A catalog file published as AWQ is refused if you ask for GPTQ or bitsandbytes on that same file. An extra Hugging Face model is accepted only from the allowed publishers and only with a 40-character commit. The models page has filters for engine, quant, licence, and context length. Downloads stay on the server.

3. **Memory and history.** Each person has a private folder named by a hash of their email. They cannot open another person's chat by passing a path. Memory can be off, on, or fixed by an administrator. Notes are fenced before they are added to a chat. An optional absolute storage path (a local disk or a mounted NAS) uses the same rule and refuses a symlink. Chat copies are an explicit save on `/api/wingman/history`. Open WebUI's own database is unchanged.

4. **Admin console.** Same features, new layout, and the missing buttons (resume, export, erase, set default, library filters, memory policy, product version).

5. **Components.** The updates page shows the Wingman version and git commit. A snapshot taken before a pin change is sealed. Restore of a modified snapshot fails the test in `tests/test_v2.py`.

6. **Tests.** `tests/test_v2.py` covers the allowlist spoof, symlink skip, metadata URL, model drain, CPU and AMD defaults, quant refusal, library filters, memory isolation, presets, sealed rollback, and a citation with no source. The existing suite was run on this CPU-only machine. Tests that need Docker, a Python venv, or `python-docx` / `openpyxl` failed for those missing tools, not for an assertion in this change. The CPU path is the unit test: 8 GB, laptop chassis, no GPU, engine Ollama, not vLLM.

## Installed source

The `.deb` and the `/opt/wingman` tree contain the Python and shell source. A zipapp or `.pyc` tree would still be readable and can be decompiled, and the process has to load that code. The package therefore keeps the source and makes `/opt/wingman` mode `0750` for directories and `0640` for files, owned by root. Accounts other than root cannot read it. The repository stays private. This is a permission boundary on the office server, not a claim that the source is secret from the person who administers that server.

## Still open

- No live NVIDIA or AMD machine was available here, so vLLM was not started.
- Docker was not installed in this environment, so Compose was not brought up. The guard is covered by a socket test: a direct request is refused and is not forwarded.
- Personal chat history in Open WebUI's Postgres is still that application's store. The new history API is Wingman's own copy, isolated by account.
- A document in the prompt cannot call a tool on that turn. The fence still only marks the text as data. It is not a guarantee about model behaviour.
