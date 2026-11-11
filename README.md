# Wingman

Wingman turns an Ubuntu 24.04 server into a private chat assistant for a team of about 10 to 50 people. Models run on the machine you install it on. Staff sign in with Microsoft Entra ID or on-premises Active Directory. A shared folder for each directory group is searchable only by that group.

Two installers share one setup program (`lib/setup.py`):

- The supported path is the `.deb` attached to a GitHub Release. The repository is private, so a raw `install.sh` one-liner returns 404.
- `sudo wingman install --config answers.json` after that package is installed
- `sudo apt install ./wingman_<version>_amd64.deb`, then a browser wizard at `http://127.0.0.1:8790/setup` on the server (SSH tunnel from another computer). The wizard exits when install finishes. A failed install stays on that port and says it is still waiting.

## Quick start

Download `wingman_1.0.1_amd64.deb` and `SHA256SUMS` from the GitHub Release, check the hash, and install. The repository is private, so that download requires a GitHub login that can read it:

```bash
sha256sum -c SHA256SUMS
sudo apt install ./wingman_1.0.1_amd64.deb
```

A token that can read release assets can download the same file. See `docs/QUICKSTART.md`. The Release `.deb` is the supported install. `https://raw.githubusercontent.com/MontarxDev/wingman/main/install.sh` is the script on `main` after this branch is merged. That address returns 404 while the repository is private, and it is not the supported install. GitHub Releases attaches `wingman_<version>_amd64.deb` when a `v*` tag is pushed. You can also build that file with `bash packaging/build-deb.sh` and install `wingman_1.0.1_amd64.deb`. The build requires the 66 locked wheels already staged in `supply/wheels`. It checks them against `supply/skillspector.lock.json` and does not download them.

The package includes those locked SkillSpector wheels. The scanner image is built from that copy and does not download wheels. The install still downloads apt packages (Docker and the other host tools), container images, and the chat and embedding models. It is not a fully offline install.

The package prints a one-time setup code and this line:

```text
Open http://127.0.0.1:8790/setup
```

The wizard listens on localhost port 8790 and is not opened in the firewall. From another computer, forward that port with SSH. Set `WINGMAN_SETUP_PORT` before install (for example in `/etc/wingman/setup.env`) to choose another one. If the port is already taken, setup stops and names the port instead of continuing. ClamAV is installed from the Ubuntu packages. Only virus signatures and operating-system security patches update themselves.

The code is also written to `/etc/wingman/setup-code` (root can read it; other users cannot). The package does not open a desktop browser. Open the printed address on this server, or forward the port with SSH. The wizard asks for the organization, a break-glass admin, Entra ID or on-premises LDAP, group folders, optional Microsoft 365, and optional add-ons. When setup finishes, the wizard exits and port 8790 stops listening. If setup fails, the page stays open and says the setup wizard is still waiting on port 8790.

You can skip the prompts with a config file. Copy `examples/answers.example.json`, then:

```bash
sudo wingman install --config /root/answers.json
```

On Arch, EndeavourOS, Manjaro, and Omarchy the same tree installs with pacman from the official repositories. An AUR helper is not used. On the server itself, `sudo wingman install` asks one question per screen over SSH. It shows step N of M, arrow-key choices, and a review before it applies anything. It detects the CPU, memory, and any NVIDIA or AMD graphics, offers industry presets, and can be run again later to change settings. `--classic` keeps the old line-by-line questions.

When it finishes, open the printed `http://<server-ip>` address. The break-glass admin password is in `/etc/wingman/admin-credentials` and is not printed.

Administrators in the `Wingman-Admins` group open `https://<server>/admin`. The page asks for the authenticator code as well as the password. A small host agent runs the buttons. The web page itself has no shell and no Docker socket. Every button is written to the audit log, and a destructive button stays disabled until the confirmation word is typed.

To use a hostname and HTTPS later, point a DNS A record at the server and run:

```bash
sudo wingman domain assistant.example.edu
```

Caddy requests a certificate by itself. Leave ports 80 and 443 open.

## What you get

- Open WebUI, Ollama, and optional vLLM, with versions pinned in `VERSIONS`
- Postgres with pgvector
- Caddy for HTTP and, once a domain is set, automatic HTTPS
- Docling for office documents, and a code runner with no outbound network
- A drop folder per group at `/srv/wingman/shared/<group>`
- Optional SearXNG, n8n, Microsoft 365 (read-only, each person's own work or school sign-in; personal Outlook.com is not supported), and Laya
- ClamAV in front of document conversion, encrypted restic backups, and Uptime Kuma on localhost

n8n and Laya are off unless you enable them. n8n's license is for internal use, not for reselling or hosting it for others. Laya is experimental. It cannot attach a knowledge base outside the signed-in person's groups.

The installer reads the GPU count, VRAM, compute capability, CPU, memory, and free disk, then ranks models that fit. A server with no NVIDIA GPU stays on Ollama and a 4-bit model sized to the memory and the core count. vLLM is not recommended there, Docling stays on the CPU image, and the speed note is a planning estimate rather than a measured benchmark. A model is offered only when it can call tools, hold at least a 32k context for document search, and follow instructions well enough to draft a report. Ollama is the GGUF 4-bit default. vLLM (AWQ or GPTQ 4-bit) is the better engine when many people chat at once. Either engine, or both, can be selected in the wizard and changed later without reinstalling or deleting chats:

```bash
sudo wingman engine set ollama
sudo wingman engine set vllm
sudo wingman engine set both
sudo wingman engine status
sudo wingman models recommend
sudo wingman models install qwen2.5:7b
sudo wingman models test
```

`models test` warns if a native tool call, JSON reply, markdown report, or cited answer fails. An empty tool response is a failed check. It does not remove the model. The first run installs Docker and prints an approximate download size before the large pulls. The terminal and the wizard then show step X of N, an overall percent, a per-download line for image and model pulls (MB done and total, speed, and ETA), time remaining, and an elapsed heartbeat that keeps moving during quiet steps. `/etc/wingman/install.log` keeps ordinary lines and errors, not progress bars. A failed step names the step, the reason, and the retry command. `sudo wingman install --config answers.json --pull-only` downloads images and models, then stops so you can finish setup later. An NVIDIA driver is installed when a GPU is present and `nvidia-smi` does not work yet; reboot if it says so, then run setup again. A GPU also selects the larger CUDA Docling image.

Knowledge sources are added in the admin console: a local folder, SMB, NFS, SharePoint, work or school OneDrive, WebDAV, S3, or optional Google Drive. Credentials are encrypted, the audit log does not store them, and access is read-only. `sudo wingman sources sync` copies sources that are due. Removing a source purges its index entries after the name is typed.

Chat, search, citations, and the knowledge API go through a gate that drops any collection, upload, or model attachment the signed-in person's groups cannot read. Every 15 minutes the gate re-checks directory groups in the background. People stay signed in through the workday. A brief directory outage keeps the last known groups for a grace window and is written to the audit log. After that window, chat pauses and the person stays signed in. The session ends when the account is disabled or deleted, the refresh is rejected, an administrator signs them out, or the idle or workday limit is reached. Password sign-in, including LDAP and the emergency admin, needs an authenticator code (`sudo wingman mfa enroll user@school.edu` writes a root-only secret and shows it once). Entra sign-in is accepted only when Microsoft reports MFA. The authenticator is not asked again on a directory refresh. The authenticator secret for the emergency admin is `/etc/wingman/secrets/breakglass.totp` and is not printed.

An administrator can sign one person out, sign everyone out, or disable sign-in on this server without changing Active Directory or Entra. `sudo wingman sessions list` shows each active session's device, IP address, and last seen time. `sudo wingman sessions revoke person@school.edu --reason "Lost laptop"` and `sudo wingman sessions revoke-all --reason "End of term" --confirm "sign out everyone"` write the administrator and the reason to the audit log. The list does not print the session token. The gate refuses the next request and any new chat connection. It does not hold an already open socket, so it cannot tear that socket down itself.

Each setup choice has a short explanation in the wizard (What is this?, When to pick it, a tip, and Learn more) and on the command line:

```bash
wingman help
wingman help vllm
wingman help groups
```

## After setup

Changes go through the admin page or the `wingman` command, not the first-run wizard:

```bash
sudo wingman settings          # http://127.0.0.1:8790/settings
sudo wingman status            # containers, indexed files per knowledge base, security report
sudo wingman add-user person@example.edu "Ada Lovelace"
sudo wingman group Admissions
sudo wingman grant Admissions model
sudo wingman enable searxng
sudo wingman backup
sudo wingman security
sudo wingman logs open-webui
sudo wingman update
sudo wingman components
sudo wingman uninstall --yes
```

`sudo wingman uninstall --yes` stops services and keeps files and data. `sudo wingman uninstall --yes --purge` deletes Wingman's files and units, including the egress proxy `path.conf` drop-in, and keeps Docker volumes. Before it removes `/etc/wingman`, it copies `/etc/wingman/env` to `/var/lib/wingman-recovery/env` (directory root:root mode 0700, file root:root mode 0600) and writes that copy again after the other files are gone. A standard install leaves `localdesk_caddy-config`, `localdesk_caddy-data`, `localdesk_ollama`, `localdesk_pgdata`, `localdesk_skillspector`, and `localdesk_webui`. `sudo apt purge wingman` removes the package and does that same cleanup, including the recovery copy if it runs first. A later install that finds the saved password says the saved settings were found and the data is kept. If the volumes are still there and no saved password exists, install offers three choices: restore the env file from backup into `/etc/wingman/env` or `/var/lib/wingman-recovery/env`, type the previous database password and the previous admin password, or delete the named volumes and start empty. Deleting requires you to type `delete`. On the command line the flag is `--reset-volumes`. An unreadable Docker volume list is a separate error with Retry.

`wingman update` prints the pinned changelog, checks registry digests, asks you to type `yes`, and takes an encrypted backup before it pulls. `wingman components` lists every pinned component, the installed version, and any newer digest recorded on the server. An update still waits for `--yes`, takes a backup, and rolls back if the health check fails. ClamAV signatures are the only automatic update. `wingman help clamav` (and `restic`, `kuma`, `n8n`, `laya`) explains the optional pieces.

`sudo wingman sync-groups --map snapshot.json` replaces managed group membership from a JSON object of email to group names. An empty list removes that person from every managed group.

Everyday use is in [docs/USER.md](docs/USER.md). Directory setup, folders, Microsoft 365, and backups are in [docs/ADMIN.md](docs/ADMIN.md).

## Develop

```bash
python3 -m unittest discover -s tests -t . -p 'test_*.py'
shellcheck install.sh scripts/host_setup.sh scripts/egress.sh bin/wingman packaging/build-deb.sh packaging/postinst packaging/prerm
bash packaging/build-deb.sh
sudo bash tests/e2e_deb.sh
```

The end-to-end script installs the `.deb` on Ubuntu 24.04, completes the wizard with a headless browser, and checks that a user in one group cannot read another group's files.
