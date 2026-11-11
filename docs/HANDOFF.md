# Wingman 1.0.1 handoff

This is the 1.0.1 package. It is 1.0.0 with the documentation cleanup in this release. Program behavior is unchanged. It is not a support contract or a compliance attestation. The requirement-by-requirement list is `docs/requirements-matrix.md`. Day-to-day operation is `docs/ADMIN.md`. Staff language is `docs/USER.md`. The one-page install is `docs/QUICKSTART.md`.

Package file: `wingman_1.0.1_amd64.deb`. Attach it to a GitHub Release. That is the download a colleague should use, because the repository is private and Actions artifact storage is exhausted. CI still uploads the file and `SHA256SUMS` only on a push whose version contains `rc`, or on a tag, and keeps the artifact for 1 day. Check the hash with `sha256sum -c SHA256SUMS`. The same source date produces the same package hash, including when the two builds use different umasks.

Install from the package. The repository is private, so downloading it requires a GitHub login that can read the repository:

```bash
sudo apt install ./wingman_1.0.1_amd64.deb
```

The supported install is the Release `.deb` above. A raw copy of `install.sh` is not a supported install. `https://raw.githubusercontent.com/MontarxDev/wingman/main/install.sh` is the script on `main` after this branch is merged.

The old repository URL `https://github.com/MontarxDev/localdesk-ai` redirects to `https://github.com/MontarxDev/wingman`.

## What is included

- Ubuntu 24.04 installer (Release `.deb` and wizard), including Ubuntu derivatives such as Linux Mint 22 (`noble`). A raw copy of `install.sh` is not the supported install.
- Address and domain steps. A hostname can be added later with `sudo wingman domain`.
- Microsoft Entra ID or on-premises Active Directory over LDAPS, plus group folders. Local break-glass remains for the day the directory is down.
- Drop folders and Knowledge sources (local folder, SMB, NFS, SharePoint, work or school OneDrive, WebDAV or Nextcloud, S3-compatible storage, optional Google Drive). Remote files are mirrored and scanned before indexing.
- Per-person Outlook, calendar, and SharePoint through the signed-in work or school account. Personal Outlook.com is not supported. Drafts are optional and are never sent by Wingman.
- Optional Laya. Ollama, vLLM, or both, with 4-bit weights (GGUF Q4 for Ollama, AWQ or GPTQ for vLLM).
- A model picked from the machine's CPU, RAM, and GPU, with a self-test that flags a model whose native tool call comes back empty.
- Plain-English help on each admin choice, including pros and cons.
- Pinned tools and images. Community sharing and user-published skills, tools, and models stay off.
- ClamAV from the Ubuntu packages. Signature updates are the only automatic component update.
- Hash-chained audit log, admin console (force sign-out, disable, workday sessions), skills with approval and SkillSpector, and MCP connections that stay on this server's network.
- Local office files, meeting notes, mailbox drafts, and spreadsheet analysis.
- Institution name and colors within the Open WebUI license. The institution logo is not placed beside the Open WebUI logo.
- CPU-only servers, live install progress, and per-component update and revert.

The Compose project name and the Postgres role stay `localdesk` so existing volumes and database logins do not change. The `localdesk` command still runs and prints a notice that the command is now `wingman`.

## Hardware

The wizard measures the machine and recommends a catalog model. These are planning figures, not a benchmark from your server.

- A few people at a time: Ollama with a 4-bit GGUF model. vLLM is the better chat engine when many people send messages at once and a NVIDIA GPU can hold the weights.
- No NVIDIA GPU: stay on Ollama. vLLM is not installed. Docling uses the CPU image, which is smaller than the CUDA image and slower on office documents.
- CPU speed is an estimate from the model size and the core count. A small model (about 1.5B) often answers a short question in several seconds. Around 3B, plan on about a minute. Around 7B to 8B, plan on one to three minutes. Larger than that, a short reply can take several minutes. A GPU is what makes a larger model feel conversational.
- Under about 12 GB of RAM and no GPU, embeddings use the small `all-minilm` model. Otherwise the installer uses `nomic-embed-text`.
- The automated installer test uses `qwen2.5:0.5b` on CPU so it can finish on a small runner. That model is not the office recommendation.

Leave a few tens of gigabytes free for images and model weights. The wizard shows a rounded download plan before the large pulls.

## What their Microsoft 365 or directory admin must do

Wingman cannot create these in the tenant for you.

- **Entra ID:** an app registration, the client secret, the tenant id, and the redirect URI `https://<your-domain>/oauth/microsoft/callback`. Group claims must be issued if you want Entra groups to become chat groups. Sign-in is kept only when the Microsoft token says MFA was used.
- **Active Directory:** LDAPS on port 636, a CA certificate if you want the certificate checked, a read-only bind account, the search base, and the group attribute (usually `memberOf`). The username people type is the `sAMAccountName`.
- **Microsoft 365 connector:** a work or school tenant, not personal Outlook.com. The default scopes are read (mail, calendar, files, user). Drafts are a separate opt-in (`Mail.ReadWrite`) and still do not send. Each person connects their own account. There is no shared mailbox token on the server.
- **SharePoint or OneDrive as a knowledge source:** a sync account that can already read the library. Wingman does not copy every SharePoint permission onto each chunk. It grants the directory groups you name.
- **Role groups** if you want more than the break-glass admin in the console: `Wingman-Admins`, `Wingman-Auditors`, `Wingman-Helpdesk`. Older `LocalDesk-*` names still match.

Wingman can reset a local password and the Wingman authenticator from the admin console. LDAP is changed only when that directory permits the operation. An Entra user's password and Microsoft MFA are changed in the Entra admin center. The console tells you that instead of claiming the directory was updated.

## Known limits

- Unit tests do not log into a live directory, call Microsoft Graph, open a real websocket, run restic, unlock LUKS, or run OpenSCAP.
- The CI installer run skips Docling, the code runner, Laya, vLLM, the firewall, the GPU, the capability self-test, ClamAV, Uptime Kuma, and supply downloads. It does install the package, finish the wizard, and check group isolation on a tiny CPU model.
- `privacy.erase` deletes that person's Postgres chats when the agent is allowed to run SQL, including chats still inside the retention window. A legal hold refuses the erase. `privacy.purge` deletes only chats older than the retention window, and deletes nothing when retention is `never`.
- The chat gate cannot close a socket it does not hold. The next request or websocket upgrade is refused.
- A longer workday token applies inside Open WebUI after that container restarts.
- Meeting-note speaker labels are not available. WhisperX was reviewed and does not vet clean (a hostile config can load a class, and the models are gated), so no diarizer was added. Whisper weights are not in the package. The speed line on that page is a planning estimate.
- The code-runner image is not rebuilt in this package, so a runner built earlier does not gain new Python libraries until that image is replaced.
- Alert email is sent when a relay is saved and this agent is allowed to open mail. Send a test alert writes a local copy either way. The messages are a virus hit, failed sign-ins, a full disk, a service down, a certificate close to expiry, and a backup failure. The password stays in a root-only file.
- Firewall and egress scripts are shipped. Applying them is an office step (`WINGMAN_SKIP_EGRESS=1` skips it).
- The branding license exception (`under_50`, `written_permission`, or `enterprise`) is recorded from what the administrator asserts. This document is not a legal opinion. The binding text is the Open WebUI license shipped with v0.12.3.
- ClamAV signatures are the only update that runs by itself. Everything else waits for an administrator.

## Known limits of 1.0.1

- Chat is down for about 15 seconds while a backup is restored. The site shows a maintenance page instead of a 502. Refresh when it asks you to.
- The first reply after the model has been idle takes about a minute while the model loads. One failed request during that wait is tried again.
- Component update and revert have not been exercised against a real newer version. The commands below are implemented and covered by tests that use a recorded digest.
- The repository is private. Downloading the `.deb` requires a GitHub login that can read it, or a token that can read release assets.

## Support, update, and rollback

Status and logs:

```bash
sudo wingman status
sudo wingman logs open-webui
```

Update one component, or every component that has a recorded digest. Each update takes one restic backup and a database snapshot first. Type the confirmation. `--yes` is the same confirmation on the command line.

```bash
sudo wingman components
sudo wingman components check
sudo wingman components update open-webui --yes
sudo wingman components update-all --yes
sudo wingman components revert open-webui --yes
```

The admin page is **Updates & Components**. Update asks you to type `UPDATE`. Update all asks for `UPDATE ALL`. Revert asks for `REVERT` and returns to the previous known-good pin (three pins are kept). If health checks or the model self-test fail, the pin you were leaving is restored. A failed backup does not pull a new image.

`sudo wingman update` remains the older whole-appliance update. It also wants a backup first.

Roll back the database from a snapshot you already trust:

```bash
sudo wingman restore /srv/wingman/backups/manual/postgres.sql
```

The restic repository is `/srv/wingman/restic`. Its password is `RESTIC_PASSWORD` in `/etc/wingman/env` and is not printed. Do not delete `localdesk_*` Docker volumes unless you mean to erase chats and models.

`sudo wingman uninstall --yes` stops services and keeps files and data. `sudo wingman uninstall --yes --purge` deletes Wingman's files and units, including `/etc/systemd/system/wingman-egress-proxy.service.d/path.conf`, and keeps Docker volumes. A standard install leaves `localdesk_caddy-config`, `localdesk_caddy-data`, `localdesk_ollama`, `localdesk_pgdata`, `localdesk_skillspector`, and `localdesk_webui`. `sudo apt purge wingman` removes the package and does that same cleanup. Whichever of those runs first copies `/etc/wingman/env` to `/var/lib/wingman-recovery/env` (directory root:root mode 0700, file root:root mode 0600) before `/etc/wingman` is removed, and writes the copy again after the other files are deleted. A later install that finds the saved password says the saved settings were found and the data is kept. If the volumes are still there and no saved password exists, install offers three choices: restore the env file from backup, type the previous database password and the previous admin password, or delete the named volumes and start empty. Deleting requires you to type `delete`, and the volumes that will be removed are listed first. On the command line the flag is `--reset-volumes`. An unreadable Docker volume list is a separate error with Retry.

## Automated checks

This named list is a spot check, not the full suite. It does not install packages and does not read `/etc/wingman`. Python 3 is required. The wizard walk needs Node.js on `PATH` (`tests/wizard_screens.mjs`) and fails if Node is missing. `python-docx` and `openpyxl` are optional for other tests; those tests skip when the importer is missing. `-t` is a `discover` option and is not used here.

```bash
python3 -u -m unittest -v \
  tests.test_components tests.test_design_review tests.test_egress_proxy.SpliceTests \
  tests.test_omarchy.TtyTests tests.test_rc5.IptablesAndHashTests
```

Full discovery is a different command. It also runs installers and container checks, and it needs the same Node.js prerequisite. These stay skipped until the machine provides them: `python-docx`, `openpyxl`, a running Docker daemon (including the Arch image smoke), `WINGMAN_TEST_DATABASE` for Postgres, `WINGMAN_BROWSER=1` for Chromium, and `WINGMAN_SANDBOX=1` for gVisor. Do not export `TF_LLM_API_KEY`, `DREAMCATCHER_GROK_API_KEY`, or `XAI` keys.

```bash
timeout 400 env -u TF_LLM_API_KEY -u DREAMCATCHER_GROK_API_KEY -u XAI -u XAI_API_KEY \
  python3 -u -m unittest discover -v -s tests -t . -p 'test_*.py'
```

A local scanner launch is not supported. That includes a root caller, a non-root caller, `unshare --net`, `unshare --map-root-user`, `WINGMAN_SKILLSPECTOR_ISOLATED`, and `llm=True`. Those paths return UNSCANNED with a null score and do not start the CLI. `--map-root-user` would make the scanner uid 0 inside the namespace, and the parent uid is not proof of the scanner uid, gid, groups, capabilities, or no-new-privs bit. The scan path is the non-root sidecar socket. The sidecar runs the CLI only after its own `main()` starts it; the isolated environment variable does not. The production-image directory verdict is `tests.test_rc8.SkillImageTests.test_the_image_scans_the_canonical_bad_directory_as_uid_65532`. It mounts `tests/fixtures/skillspector-bad` read-only, does not execute that fixture, and expects score at least 81, CRITICAL, DO_NOT_INSTALL, version 2.13.0, and no LLM from the sidecar after the entrypoint drop. A host launch of that fixture is refused. The image package check parses exactly one `skillspector-*.dist-info/METADATA` with the standard library and compares its Version field to the pin. It does not import or launch the scanner. The directory scan through the production entrypoint is the CLI proof. The pin is `supply/skillspector.pin` (`skillspector-2.13.0-py3-none-any.whl`, sha256 `41e097b4127c0aa0732ad31cc909f8aee0b907d97816c866a55b8e782a6ca6dc`).

Before the installer tests or the scanner image build, run `scripts/preflight_skillspector_wheelhouse.sh`. It checks the child directory and the Docker context `supply/wheels` against `supply/skillspector.lock.json`. A missing directory or a short set stops there: nothing is downloaded and the lock is not rewritten. The child installer reads `WINGMAN_SKILLSPECTOR_WHEELHOUSE` when that is set, and otherwise `supply/wheels`. It does not use `/tmp/wheelhouse`. The image copies `supply/wheels` even if the child variable points somewhere else. `scripts/prepare_skillspector_wheelhouse.sh` is the separate online staging step. It keeps a cached wheel only when the sha256 matches the lock, and fetches a missing file only at that exact name and version. A different hash is refused and the lock is not rewritten. The release `.deb` carries those locked wheels under `/opt/wingman/supply/wheels` after `packaging/build-deb.sh` checks them. Setup uses that copy and does not download wheels. It calls `stage_locked_wheelhouse()` only when that copy is missing. A copy that is present but does not match the lock stops the install and is not replaced. pip 24.0 is the venv bootstrap, not one of the 66 wheels. The kernel credential check needs `newuidmap` and `newgidmap`. Without them that test is skipped and its kernel assertions are not counted as passed. On GitHub Actions the missing tools fail the run. The host test of that name does not exec the CLI. The image socket test sends skill text to the baked entrypoint and does not mount the host tree.

The scanner code and venv are baked at `/opt/scanner` and `/opt/skillspector-venv`. The host install tree is not mounted into that container, so a root:root 0750 install does not hide the startup files. The entrypoint, while it still owns a fresh or root-owned socket directory, sets mode 0750 and only then chowns it to uid/gid 65532. It does not chmod after that handoff, and it does not follow or claim unexpected entries. It clears supplementary groups, then drops to 65532, which can correct the mode if the directory was already owned by that user. The chat gate keeps cap_drop ALL, so being root does not let it walk the directory. It is given supplementary group 65532, which matches the socket directory and the 0660 socket. A slow request cannot reset the 15 second receive deadline. The reply has its own write deadline after the scan returns. The container keeps `network_mode: none`, `no-new-privileges`, a read-only root, and the default seccomp profile. `CHOWN`, `SETUID`, and `SETGID` exist only so the entrypoint can drop; the scanner process does not keep them. There is no host static launch and no `llm=True` launch. Both stay UNSCANNED before subprocess, with no second attempt and no network fallback. The chat gate sends text to the non-root sidecar socket. `apt-get` in the image is an online ca-certificates bootstrap. The wheel hashes are the tester's observed file hashes. Guest glibc, SOABI, and supported tags were not captured, so the tags are not a certified platform match.
