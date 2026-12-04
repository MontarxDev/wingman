# Wingman administration

This guide is for the person who runs the server after **1.0.2** is installed. The one-page install is `docs/QUICKSTART.md`. What to hand a colleague is `docs/HANDOFF.md`. What is still limited is `docs/requirements-matrix.md`. Staff language is `docs/USER.md`.

The installer package includes the 66 locked SkillSpector wheels, so the scanner image does not download them. Install still downloads apt packages, container images, and models. It is not fully offline.

## SkillSpector wheel updates

The wheels in the package are the offline baseline. The installer does not look for a newer set unless `WINGMAN_SKILLSPECTOR_MANIFEST_URL` is set. That address must be https. There is no public manifest yet, and Wingman does not publish one.

When the address is set and the network answers within a few seconds, install downloads the lock and its detached signature (the same address with `.asc` added). `gpgv` checks the signature against `/opt/wingman/supply/skillspector-update.pub`. The key's fingerprint must equal `WINGMAN_SKILLSPECTOR_UPDATE_FINGERPRINT`. Every wheel named by the signed lock is then checked by sha256, and the set has to be newer than the installed version. Only then does the installer replace the wheelhouse and build the scanner image the same way it already does. `sudo wingman components check skillspector` and `sudo wingman components update skillspector --yes` use the same check. The update keeps the previous wheelhouse so `sudo wingman components revert skillspector --yes` can put it back.

If the address is unset, the network is down, the check times out, the signature is missing or rejected, the key does not match, a wheel hash does not match, or the signed lock is not newer, the install keeps the wheelhouse it already verified and writes one line saying why. That does not stop install or scanning. A bundled copy that is present but does not match its own lock still stops the install and is not replaced by a download.

Before the first real update, Bryan has to create the signing key and keep the private key off this repository and off the servers, install the public key at `supply/skillspector-update.pub`, set the fingerprint and the https manifest URL (in the environment or `/etc/wingman/setup.env`), and host the signed lock plus the wheels it names. Until that exists, nothing is contacted.

Wingman is an appliance. Sign-in, groups, and add-ons are set at install time and changed with `sudo wingman settings` or the `wingman` command. The admin panel inside the chat app is not the place to change those settings: Wingman sets `ENABLE_PERSISTENT_CONFIG=false`, so a change made only in that panel is replaced from `/etc/wingman/env` on the next restart.

The break-glass admin password is created at install and stored in `/etc/wingman/admin-credentials` (mode 600). It is not printed. Everyday staff should use the directory. Local password signup is off. Keep the break-glass account for the day the directory is unreachable.

The admin console is `https://<server>/admin` (or `http://<server>/admin` before a certificate is in place). A script that signs in has to send the same host the browser would, and an `Origin` or `Referer` whose host matches that address. A POST with neither header is refused. Port 3310 is ClamAV and is not this page; an HTTP request there is not a sign-in.

```bash
curl -sS -D - -o /tmp/wingman-login.json \
  -H "Origin: https://127.0.0.1" \
  -H "Content-Type: application/json" \
  --data '{"upn":"person@example.edu","password":"the-password","totp":"123456"}' \
  "https://127.0.0.1/admin/api/login"
```

Use the server name in both the URL and the `Origin` header when you are not on the server itself. The JSON fields are `upn`, `password`, and `totp`. `upn` is the email address.

Chats are private to each person. The admin account is not given the product's "browse other people's chats" switch. Someone with root on the server can still read the database. Treat server root as a privileged operator.

## Knowledge sources

The admin console has a Knowledge sources page. A source is a place the assistant may read, not only a drop folder on this server. The choices are a local folder, an SMB/CIFS Windows share, an NFS export, a SharePoint library, a work or school OneDrive, WebDAV or Nextcloud, an S3-compatible bucket, and optional Google Drive.

Each source has a test button, a schedule, include and exclude patterns, file-type filters, and the directory groups that may ask about it. Those groups are applied when the file is added to the knowledge base. The sync account only reads files it is allowed to read. Wingman does not copy every NTFS or SharePoint permission onto each chunk, and it never writes or deletes the remote file.

Credentials are encrypted under `/etc/wingman/secrets/`. The audit log records the add, change, or removal and redacts passwords and keys. ClamAV scans each file before it is indexed. Removing a source asks for the source name and then deletes that source's index entries.

`sudo wingman sources sync` runs the sources that are due. A timer on the office server calls it about every 15 minutes.

## Retrieval and sign-in

Chat, search, citations, file reads, and knowledge reads pass through the chat gate before Open WebUI returns them. A collection, upload, or model attachment is included only when the person's current groups are allowed to read it. An unknown id is left out.

People stay signed in for a workday. The default is 8 hours, and an administrator can choose 8, 10, or 12. An idle browser is signed out after 60 minutes by default (30, 60, or 120). Multi-factor authentication is asked at sign-in, not on each directory refresh.

Every 15 minutes the chat gate re-checks the directory in the background. On-premises Active Directory is read with the LDAP service account over LDAPS. Microsoft 365 uses the application's Graph read. In online mode, Graph and Entra are a tenant data channel by design: group membership and sign-in leave this server for that tenant. During an open online window the hostname list is the only gate. github.com and huggingface.co accept uploads, so a window is not a read-only pipe. The person's groups update on the next chat request.

Air-gap adds a port 53 accept only when a DNS address is listed. With no address listed, there is no port 53 rule, and lookup of public names fails for every account, including root. That is intended: the server has no upstream resolver until you name one. When an address is listed, only root and systemd-resolve (if that account exists) may query it, on UDP and TCP port 53, so directory and file-source names still resolve for root. Other accounts stay blocked. The DNS server you name must not recurse to the wider internet. If it does, air-gapped DNS becomes a tunnel. The session ends only when the directory says the account is disabled, deleted, or the refresh was rejected, when an administrator disables them here, or when the idle or workday limit is reached.

If the directory cannot be reached, the last known groups stay in force for a grace window (5, 15, or 30 minutes, default 15). That delay is written to the audit log. After the grace window, chat is paused and the person stays signed in. When the directory answers, the same session continues.

Open WebUI's own sign-in token follows `JWT_EXPIRES_IN`. Saving a longer workday writes the new length to `/etc/wingman/env`. The running chat container uses that longer token after the next restart. The gate's idle, grace, and revoke rules apply on the next request without that restart.

Password sign-in needs the authenticator code as well as the password. That covers the emergency admin and LDAP. Entra sign-in is kept only when the Microsoft token says MFA was used. `sudo wingman mfa enroll person@school.edu` creates that person's secret, shows it once, and stores it under `/etc/wingman/secrets/totp/`. The emergency admin secret is `/etc/wingman/secrets/breakglass.totp`.

On the Users page, **Reset password and authenticator** asks for the person's email and a fresh authenticator code. A local account, including the emergency admin, gets a new password and a new Wingman authenticator, shown once. An LDAP account is changed only when the directory permits it. A refusal is shown as a refusal, and the Wingman authenticator is still rotated because that second factor is local. An Entra account is not changed here. The page tells you to use the Entra admin center and ends that person's chat sessions on this server. The new secret is not written to the audit log.

### Sign someone out

On the Users page, **Sign out now** ends every chat session for that person. The next request is refused, including a new websocket upgrade. This gate does not hold an already open socket, so it cannot tear one down by itself. Caddy sends chat traffic here, and the next request or upgrade is closed.

**Sign out everyone** asks you to type `sign out everyone`. **Disable user** blocks sign-in on this server until an administrator enables them. It does not change the account in Active Directory or Entra. Each of these asks for a reason and writes the administrator's identity to the audit log.

From the server:

```bash
sudo wingman sessions list
sudo wingman sessions revoke person@school.edu --reason "Lost laptop in the lobby"
sudo wingman sessions revoke-all --reason "End of term" --confirm "sign out everyone"
```

`sessions list` shows the email, device, IP address, and last seen time. It does not print the session token.

**Erase** on a person deletes that person's Postgres chats even when they are still inside the retention window, unless a legal hold covers them. **Delete expired chats** on the retention page deletes only chats older than the saved window, and deletes nothing when the window is "never". Both ask for a fresh authenticator code. The retention button also asks you to type `PURGE`.

The security step of the wizard, and the Alerts page, can email a relay. The fields are the relay, the port (587 by default), the from address, the to address, and an optional username and password. The password is stored in `/etc/wingman/secrets/smtp.password` and is not written into the saved answers. **Send a test alert** writes a local copy and, when email is selected, hands that copy to the relay. The messages that go out on their own are a virus hit, failed sign-ins, a full disk, a service that is down, a certificate close to expiry, and a backup that failed. A health check does not send the same message again while that condition is still true.

## Install progress

The browser wizard and `sudo wingman install` show the current step, an overall percent, download progress for images and models, time remaining, and a heartbeat. The file `/etc/wingman/install.log` does not contain the progress bars. A failure names the step, a plain-English reason, and the retry command, usually `sudo wingman install --config /etc/wingman/answers.json`.

## CPU-only servers

With no NVIDIA GPU, the suggestion is Ollama and a 4-bit model that fits the memory and the core count. vLLM is called out as a poor fit and is not selected. Docling stays on the CPU image. The speed sentence is a planning estimate, not a benchmark from this machine.

## Groups and folders

Each directory group you name gets a folder:

```text
/srv/wingman/shared/<group name>
```

Use the Entra group display name, or the Active Directory group's CN. A file dropped in that folder is indexed into a knowledge base of the same name. The knowledge base grants read access to that group only. There is no everyone access unless you put the group in `public_groups` and also set `allow_public` in the config file. Leave that unset.

Models start out available to the groups you listed. The code runner, web search, and Microsoft 365 start with no group grants, so only the break-glass admin can use them until you open Admin, Users and access, and use Grant this group. The same screen creates a group folder. The command line still accepts:

```bash
sudo wingman grant Admissions code
sudo wingman grant Admissions search
sudo wingman grant Admissions m365
```

A new folder is:

```bash
sudo wingman group "Financial Aid"
```

The name may contain letters, numbers, spaces, dots, underscores, and hyphens. It may not contain slashes.

### When someone leaves a group

Open WebUI updates group membership on the next sign-in when the directory still sends at least one group. If the account is removed from its last group, the login token's group list is empty and Open WebUI leaves the old membership in place. That is an upstream gap. Close it from Admin, Users and access, Apply a directory snapshot. Paste the same JSON and preview it before you apply. The command line still accepts:

```bash
sudo wingman sync-groups --map /root/groups.json
```

`groups.json` maps an email address to the groups that person should still have:

```json
{
  "ada@example.edu": ["Admissions"],
  "retired@example.edu": []
}
```

An empty list removes them from every group Wingman manages. Unrelated groups that Wingman did not create are left alone. Run this after your directory export, or after you remove someone by hand.

## Microsoft Entra ID

Use this when staff already sign in to Microsoft 365, or when on-premises Active Directory is synced with Entra Connect. Domain-joined Edge and Chrome can then offer the work account.

1. In the Entra admin center, create an app registration named Wingman. Limit it to accounts in this directory.
2. Add a Web redirect URI of `https://<your hostname>/oauth/microsoft/callback`. For a first test without a hostname, the wizard shows the `http://<server-ip>` form of that path. Replace it after you set a domain.
3. Create a client secret. Paste the tenant ID, client ID, and secret into the wizard or the config file. The secret is stored in `/etc/wingman/env`, which is root-only. It is not written to the answers file.
4. Add delegated Microsoft Graph permissions: `openid`, `profile`, `email`, `User.Read`, and `GroupMember.Read.All`. If you also connect Outlook and SharePoint, add `Mail.Read`, `Calendars.Read`, and `Files.Read`. Grant admin consent. Do not add write or send scopes.
5. So that Wingman receives group names rather than GUIDs, edit the app manifest. Set `groupMembershipClaims` to `ApplicationGroup`. Under optional claims for the ID token, include `groups` with the additional property `cloud_displayname`. Assign the same security groups on the Enterprise Application. A folder named `Admissions` matches a group whose display name is `Admissions`.
6. In the wizard, choose Microsoft Entra ID and use Test connection. That checks that Microsoft publishes a sign-in document for the tenant. The secret is checked when the first person signs in.

Local password signup stays off. The break-glass form remains so you can still get in.

## On-premises Active Directory

Choose LDAP in the wizard when accounts are not in Entra. The installer forces LDAPS: port 636 and TLS stay on. Plain LDAP on port 389 is not offered.

- Host is the domain controller. Put the directory CA in `/etc/wingman/ldap-ca.crt` if you want the certificate checked.
- Bind DN is a read-only service account that can read users and `memberOf`. The password is not passed on the command line; the test writes it to a root-only temporary file and deletes it.
- Search base is the OU that contains staff, for example `OU=Staff,DC=example,DC=edu`.
- The username attribute is `sAMAccountName`, mail is `mail`, and groups come from `memberOf`. Wingman uses the CN in that DN as the group name.

Test connection opens the port and binds. A closed port or a bad password is reported on the page and setup can still continue if you fix it first.

The same last-group gap as Entra applies. Use `wingman sync-groups` when someone is removed from every group.

## Microsoft 365

This add-on is optional. It runs the Softeria MCP server in read-only organization mode for work or school accounts. Personal Outlook.com is not supported, and there is no device-code or non-org sign-in. Scopes are `Mail.Read`, `Calendars.Read`, `Files.Read`, and `User.Read`. There is no shared mailbox token. Each request carries the signed-in person's own token, so SharePoint and Outlook apply that person's existing permissions. One person cannot reuse another's token.

Leave the allowed-groups box empty to install the connector without letting anyone use it. Grant a group later from Admin, Users and access, Grant this group, Microsoft 365. Turn the add-on on from Admin, Features.

Register the redirect against `https://<your hostname>/m365` as the public URL shown in the environment file (`MS365_PUBLIC_URL`). You can reuse the Entra app or create a second one. Do not put a Graph access token in the environment.

## Domain and HTTPS

1. Create a DNS A record from the hostname to the server's LAN or public IP.
2. Open Admin, Security, Domain and HTTPS, and set the hostname. The page says when ports 80 and 443 are needed and reminds you to update the Entra redirect.
3. Open ports 80 and 443 when you use a public certificate. The installer denies other inbound traffic with ufw. SSH is allowed only from private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). Port 80 stays open for the certificate challenge when the certificate source is public, then redirects to HTTPS. The setup wizard binds to localhost and is not allowed through the firewall. Open WebUI itself is not published on 5173, 8787, or 8790. Set `WINGMAN_SKIP_FIREWALL=1` to leave ufw alone. ClamAV is `clamav-daemon` and `clamav-freshclam` from Ubuntu. `freshclam` updates signatures about every two hours. Container images do not auto-update.
4. Caddy obtains a certificate. Update the Entra redirect URI to `https://assistant.example.edu/oauth/microsoft/callback`.

## Add-ons

- SearXNG is private web search and is off by default. Turn it on from Admin, Features. Queries still leave the building. The feature stays off for users until a group is granted search on Users and access. Extra hostnames are saved on the Network page.
- n8n is off by default. Turn it on from Admin, Features. Its Sustainable Use License allows internal business use and does not allow reselling n8n or hosting it for other organizations. The editor is on `127.0.0.1:5678` only, behind a password prompt. Code, Git, SSH, and shell nodes are disabled. Telemetry, version notifications, and the template gallery are off. It is not on the database or model network.
- ClamAV scans every dropped file before Docling or Open WebUI sees it. An infected or unscannable file is skipped. The automated test does not start ClamAV.
- Uptime Kuma watches the chat site from inside the machine. The page is on `127.0.0.1:3001` only, behind the same password prompt as n8n.
- The code runner uses gVisor (`runtime: runsc`), `NET_RAW`, a read-only root, and a temporary workspace. It has no outbound network, no published port, and no Docker socket. The iptables wrapper is a regular file in the image. It is not bind-mounted over `/usr/sbin/iptables`, because that path is a symlink and the mount would replace the nft binary and recurse. Open WebUI is not on the sandbox network. Chat reaches the runner through `terminal-bridge`. `wingman status` says the runner is unhealthy when `runsc` is missing, the wrapper is bind-mounted, or Open WebUI is on the sandbox network. A brand-new container for every calculation would need the Docker socket, so Wingman does not do that. Host setup loads `ip_tables`, `iptable_filter`, and `nf_tables` when the kernel has them.
- A reranker (`ibm-granite/granite-embedding-reranker-english-r2`) is pinned by file hash and is recorded only when the machine has room to keep it loaded.
## Model engine

Ollama and vLLM can both be installed. Ollama serves GGUF 4-bit weights (Q4_K_M and the library default). vLLM serves AWQ or GPTQ 4-bit weights through an OpenAI-compatible endpoint at `http://vllm:8000/v1` inside the Docker network. Open WebUI is pointed at whichever engines you enable. Ollama stays running for the embedding model even when chat uses only vLLM.

vLLM is the better choice when several people send messages at the same time. Switching engines later does not reinstall Wingman and does not delete the database, chats, or downloaded weights:

```bash
sudo wingman engine status
sudo wingman engine set vllm
sudo wingman engine set ollama
sudo wingman engine set both
```

`sudo wingman models recommend` detects the GPUs, CPU, memory, and free disk, checks the Ollama library and Hugging Face sizes when the network allows, and ranks models that fit the weights plus KV cache for the context and the number of simultaneous users. It rejects a model without tool calling or with under 32k of context. The wizard shows the same recommendation, the reason, and the alternatives. A scanned-document install asks for a vision model. An embedding model is always installed. A reranker (`ibm-granite/granite-embedding-reranker-english-r2`) is recorded when the machine has at least 24 GB of GPU memory or 32 GB of RAM; hybrid search is turned on only when there is room to keep it loaded. `wingman models list` shows the maker and headquarters country. `wingman models roles` shows the stable names. `wingman models set --role main llama3.1:8b` points a role at another catalog model without renaming the alias. That download uses the Hugging Face library unpacked to `/usr/lib/wingman/hf-lib` (directories 0755, files 0644, root-owned). If the library is missing, the command says a component is missing. If the download account cannot read that directory, the command says so. It does not call either one a file hash failure.

An old Hugging Face snapshot can still contain a whole-repo file such as `pytorch_model.bin`. Wingman moves those files into a quarantine folder next to the snapshot and leaves them there. In the hub cache the snapshot entry is a relative symlink, and only that symlink is moved. A quarantined hub symlink is relative and works again when moved back.

```bash
sudo wingman models recommend --users 4
sudo wingman models install qwen2.5:7b --engine vllm
sudo wingman models test
```

`models test` runs a tool call, a JSON reply, a short markdown report, and a cited answer. A failure is a warning. The model stays installed so you can switch to an alternative. The automated install pins `qwen2.5:0.5b` and skips this check.

`wingman models list` marks a non-commercial licence in the licence column. `qwen2.5:3b` is the Qwen Research License and is not the fallback when the profile has no model. The fallback is `qwen2.5:1.5b` (Apache-2.0). `llama3.2-vision:11b` carries the Llama 3.2 note that multimodal rights are not granted to an EU-domiciled individual or an EU-based company.

An upgrade, a new install, and `wingman uninstall --purge` remove the old optional router when it is still present. If `docker compose ls` lists the project `wingman-laya`, that project is stopped and its volumes are removed. The checkout at `/var/lib/wingman/src/laya` and the env keys `LAYA_API_KEY`, `LAYA_GIT`, `LAYA_REF`, and `LAYA_PYTHON_IMAGE` are removed when they exist. The upgrade removes only file copies of the Laya Router. A function an admin added by hand stays in the chat database. Delete that one in Admin > Functions. Each of those steps does nothing when the piece is already gone.

`wingman help` and `wingman help <topic>` print the same plain-language notes the wizard shows (for example `wingman help vllm`, `wingman help docling`, `wingman help entra`).

## Scanned documents and Granite Docling V2

Document reading uses Docling with OCR on. The reader is Tesseract, English, accurate tables. The Docling image (`docling-serve-cpu` v1.41.0) includes `tesseract` and the English language data.

Granite Docling V2 (`ibm-granite/granite-docling-v2-500m`, Apache-2.0) is wired and off. Turn it on from Admin, Features. The page warns that a GPU is recommended, that a CPU page can take 74 to 110 seconds, and that the document timeout is 600 seconds. Off downloads nothing. On downloads the weights into `/var/lib/wingman/hf` and, when `nvidia-smi` is present, uses the CUDA image. Only scanned PDFs (a PDF with no font) go to this model. Turning it off sends documents back to the standard reader and leaves the weights on disk. OCR status is on the same page. The command line still accepts `wingman docling-v2 enable` and `wingman docling-v2 disable`.

`enable` sets `WINGMAN_DOCLING_VLM=1`, downloads the weights once into `/var/lib/wingman/hf`, and starts the optional service. `disable` is the rollback: documents go back to the standard reader, the optional service stops, and the weights stay on disk so the next `enable` does not download them again.

## Images, updates, and backups

Container images in `VERSIONS` match `supply/images.lock.json` and are pinned as `tag@sha256:…`. Do not switch them to a floating tag. `sudo wingman update` prints the changelog and advisory links, checks that each tag still points at the locked digest (and runs `cosign verify` when a pin is marked signed), then asks you to type `yes`. It takes a restic backup before it pulls. `--yes` skips the prompt and still runs the backup. Nothing here uses Watchtower, and unattended-upgrades patches Ubuntu security updates only. Docker and NVIDIA packages are blacklisted from those automatic upgrades.

`wingman components` lists Open WebUI, Ollama, vLLM, Docling, ClamAV, SkillSpector, faster-whisper, the MCP connectors, Caddy, Postgres, Uptime Kuma, n8n, the model catalog, and Wingman. Check compares a digest recorded on this server. It does not contact a registry. `wingman components update <name> --yes` and the admin Update button take a restic backup and a database snapshot, pull that digest, and roll back if health checks or the model self-test fail. Revert restores one of the last three known-good pins. The admin page asks you to type `UPDATE`, `UPDATE ALL`, or `REVERT` before it runs. ClamAV signatures are the only automatic update. Update and revert have not been exercised against a real newer version than the pin recorded on this server. The 1.0.2 package is `wingman_1.0.2_amd64.deb`. The supported download is the public GitHub Release on MontarxDev/wingman-download, not an Actions artifact.

```bash
sudo wingman update
sudo wingman components
sudo wingman security
sudo wingman backup
sudo wingman restore /srv/wingman/backups/manual/postgres.sql
```

Restoring a backup stops chat for about 15 seconds. During that time the site shows a maintenance page instead of a 502. The first reply after the model has been idle takes about a minute while the model loads.

`wingman security` writes `/etc/wingman/security-report.json` (Trivy high and critical findings when Trivy is installed, plus recent GitHub advisories). A weekly timer runs the same scan. `wingman status` prints how many files are indexed in each knowledge base, then prints the report when it exists. The password for the encrypted restic repository is `RESTIC_PASSWORD` in `/etc/wingman/env` and is not printed. The repository is `/srv/wingman/restic`. The backup includes the Postgres dump, `/srv/wingman/shared`, and `/etc/wingman`.

The package build writes `SHA256SUMS` next to the `.deb`. When `syft` is installed it also writes an SPDX SBOM. When `WINGMAN_GPG_FINGERPRINT` is set, the build adds a detached signature. Host tools in `supply/binaries.lock` are installed only after a SHA-256 match.

Ollama is not published on the host. Chat reaches it through an internal proxy that blocks model create, push, and delete, and turns thinking off when a request includes tools so native tool calls are not swallowed. The installer still pulls models inside the Ollama container. vLLM stays on the internal network, requires an API key, loads safetensors only, and does not enable remote code. GPU devices are attached to Ollama, vLLM, and, when a GPU is present, Docling (the larger CUDA image).

The database and the code runner have no path off the machine. Other containers reach the internet only through the hostname allowlist (`supply/egress-allowlist.txt`, plus `/etc/wingman/egress-extra.txt`). A proxy on the host reads the name in the TLS handshake or the HTTP Host header when the connection opens, then dials that name. A CDN address that changed since the last refresh is still allowed. Registry and model hosts are included only while `/etc/wingman/egress-updates-open` exists. Applying that filter is skipped when `WINGMAN_SKIP_EGRESS=1` is set. The first document conversion may still download Docling's model from Hugging Face; page count and file size are limited, and the allowlist is the network control.

The Docker and NVIDIA apt keys are checked against known fingerprints before they are trusted. Ollama embedding models are pulled as `nomic-embed-text:v1.5` and `all-minilm:22m`. Usage telemetry is turned off for every service. Containers drop all capabilities, set `no-new-privileges`, and use a read-only root filesystem where the service can still run. Only Caddy is published on the office network (ports 80 and 443). n8n and Uptime Kuma stay on localhost.

Open WebUI logs `[Errno 30] Read-only file system` for paths under `/app/backend/open_webui/static/` while it starts. That service uses the shared read-only root, and its tmpfs mounts are only `/tmp`, `/run`, and `/root/.cache`, so those writes land on the image filesystem. The process still becomes healthy, and the same lines were present on an install that passed the chat checks. A tmpfs on the static directory would hide the files shipped in the image, so the messages are left as they are.

Admin, Security, Uninstall or remove Wingman offers Stop and keep data, or Remove data too. `wingman uninstall --yes` stops services and keeps files and data. It does not remove the package. `--purge` copies `/etc/wingman/env` to `/var/lib/wingman-recovery/env` (directory root:root mode 0700, file root:root mode 0600) before it stops units and removes files, and it writes that copy again after `/etc/wingman` is gone. It stops and disables each systemd unit before it deletes the unit file, so the admin agent does not keep running. It also removes `/etc/systemd/system/wingman-egress-proxy.service.d/path.conf` and that directory when it is empty, and it keeps Docker volumes. `sudo apt purge wingman` does the same copy if it runs while `/etc/wingman/env` still exists, then removes `/etc/wingman`, `/opt/wingman`, `/opt/localdesk`, `/srv/wingman`, `/usr/bin/wingman`, and the systemd unit files copied into `/etc/systemd/system`. It does not remove the recovery copy. A standard install leaves `localdesk_caddy-config`, `localdesk_caddy-data`, `localdesk_ollama`, `localdesk_pgdata`, `localdesk_skillspector`, and `localdesk_webui`. Other `localdesk_*` and `wingman_*` volumes, such as n8n or SearXNG when those add-ons were used, are kept too. The command lists them. Installing again while `localdesk_pgdata` still exists reuses the saved database password from `/etc/wingman/env` or `/var/lib/wingman-recovery/env`, and the wizard says the saved settings were found and the data is kept. If only an older copy at `/var/lib/wingman/recovery/env` is present, the installer copies it to `/var/lib/wingman-recovery/env` and then removes the older file. If the volumes are still there and no saved password exists, the installer stops before it generates a new password and offers three choices: restore the env file from backup, type the previous database password and the previous admin password, or delete the named volumes and start empty. The volumes that would be removed are listed, and deletion waits until you type `delete`. On the command line the flag is `--reset-volumes`. If Docker's volume list cannot be read, that is a separate error with a Retry button. The kept Open WebUI admin hash is then set to the password this install will use.

## Code and documents

Plain text and common office files dropped in a group folder are indexed by the ingest service. Docling is the extractor for office formats on a normal install. The automated test skips Docling and uses a tiny CPU model so the check can finish on a small machine. On a real server, leave Docling enabled.

Audit logs record request metadata, including chat request paths, and do not store message bodies. They go to the Open WebUI log and a file inside the Open WebUI volume.

## Network mode

The server has three network modes. Online allows outbound traffic only to the package mirrors, the catalog host, and ClamAV. The model hub is reached only by Wingman's downloader, not by the containers. Air-gap drops other outbound traffic in the DOCKER-USER chain, the WINGMAN-EGRESS chain, and the host rules. DNS, time, the directory, the log server, and backup stay available when their addresses are listed. A temporary online window lasts from 1 to 24 hours (the default is 2). A systemd timer closes it, and a reboot starts the server air-gapped.

Only a Wingman admin can change the mode. The permission is `network.mode`. Auditors and helpdesk can see the mode. A change needs a fresh authenticator code, the typed word ONLINE or AIRGAP, and a reason. An optional two-person rule asks a second admin to approve leaving air-gap. Every switch, window start, extension, and revert is written to the audit log with who, when, and why. The admin console shows an orange Online badge, a green Air-gapped badge, or an orange countdown with Close now. The Network page opens a window, switches standing Online or Air-gapped, closes the window, and saves extra hostnames. Each change asks for a word and a fresh authenticator code.

Finance and schools start air-gapped. Small business starts online with the allowlist. The setup wizard asks for this on its own screen.

`wingman network status` prints the mode. `wingman network online` and `wingman network airgap` switch it. `wingman network window --hours N` opens a window.

## Signed catalog

The catalog feed is `catalog.json`, a detached signature, and a SHA-256 manifest. A daily systemd timer fetches it while the server is online or inside a window. An admin can also press Refresh. The signature is checked with the pinned public key in `supply/catalog-pubkey.asc` and the fingerprint in `supply/catalog-fingerprint.txt`, using the same `gpgv` check as the wheel update. The owner creates the offline signing key later, on one machine, and installs only the public half. Do not generate that key in chat, in CI, or in this repository. A tampered, unsigned, or older catalog is refused. The revision number must go up. A catalog loader does not accept a document that has not passed signature verification, so an unsigned file cannot replace a SHA-256 pin. This build also refuses a signed catalog that has no `expires` date. The published catalog feed must be signed again with an `expires` date before this build is deployed.

New and changed rows wait in a pending queue. US-only mode and the license rules filter that queue first. Nothing new becomes selectable until an admin approves it and writes a reason in the audit log. The Models page shows the catalog revision and the refresh date.

Model update checks run while the server is online. A row can show Update available. The one-click update needs an admin. It downloads the pinned revision and hashes every file before the model is registered. A mismatch deletes the files and raises an alert. Role aliases keep their names across that update.
