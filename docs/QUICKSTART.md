# Wingman quick start

One page for the IT administrator installing **1.0.0** on the office server. Staff instructions are in `docs/USER.md`. Limits, hardware, and the directory work your Microsoft 365 or Active Directory admin must do are in `docs/HANDOFF.md`.

## What you need

An Ubuntu 24.04 server, or a derivative whose `ID_LIKE` contains `ubuntu` and whose Ubuntu codename is `noble` (Linux Mint 22 is the one we have run). You need root, a static IP or a DNS name you can point at that IP, and a way to reach the server over SSH. The chat page uses ports 80 and 443. The setup wizard uses localhost only.

## Install

Download `wingman_1.0.0_amd64.deb` and `SHA256SUMS` from the GitHub Release for 1.0.0. That package is the install. Release assets are the download. Actions artifacts are not, and that storage quota is already exhausted. A raw copy of install.sh is not a supported install. The repository is private, so the download requires a GitHub login that can read it, or a token that can read release assets.

On the Release page, while signed in to GitHub, save both files. Then:

```bash
sha256sum -c SHA256SUMS
sudo apt install ./wingman_1.0.0_amd64.deb
```

A fine-grained token that can read this repository's releases can download the same asset without a browser. Use the asset API URL from the Release (it looks like `https://api.github.com/repos/MontarxDev/wingman/releases/assets/<id>`):

```bash
curl -L \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/octet-stream" \
  -o wingman_1.0.0_amd64.deb \
  "https://api.github.com/repos/MontarxDev/wingman/releases/assets/ASSET_ID"
```

If you already have the `.deb` on disk, `sudo bash install.sh --deb ./wingman_1.0.0_amd64.deb` installs that file and does not clone the repository.

The package prints a setup code and `Open http://127.0.0.1:8790/setup`. From your laptop:

```bash
ssh -L 8790:127.0.0.1:8790 you@the-server
```

Then open `http://127.0.0.1:8790/setup` in the browser on your laptop and enter the code. The code is also in `/etc/wingman/setup-code` (root only). The wizard does not open that port in the firewall.

## What the wizard asks

1. The server's address, and a DNS name if you have one. You can add the name later with `sudo wingman domain assistant.example.edu`.
2. Microsoft Entra ID, on-premises Active Directory (LDAPS), or local break-glass only. "Decide later" keeps local sign-in until you are ready.
3. The directory groups that should each get a private folder under `/srv/wingman/shared/<group>`.
4. Optional Microsoft 365 (work or school accounts only), optional Laya, and the chat engine. A machine with no NVIDIA GPU stays on Ollama. vLLM is not installed on CPU.
5. Install. The page shows the current step and download progress. The log file does not contain the progress bars.

When install finishes, the wizard leaves port 8790. It does not keep listening. If install stops with an error, the page stays open and says the setup wizard is still waiting on port 8790. Chat is at `http://<server-ip>` (or `https://<your-domain>`). The sign-in page asks for email, password, and the 6-digit authenticator code.

If this machine already has `localdesk_*` or `wingman_*` Docker volumes from an earlier install, the review step lists them. Leave the reset box unchecked to reuse the saved database password. Check it only when you mean to delete those volumes and start empty. Purge keeps a copy of `/etc/wingman/env` at `/var/lib/wingman/recovery/env` so a later install can reuse that password. If both copies are gone, install stops with the full explanation. The page then offers two choices: delete those volumes, or type the previous database password and the previous admin password. The kept chat database is updated to the admin password this install will use.

The break-glass password is in `/etc/wingman/admin-credentials`. The break-glass authenticator secret is in `/etc/wingman/secrets/breakglass.totp`. Read either file on the server with `sudo` and do not paste it into chat, email, or a log. Everyday staff should use the directory.

Staff enroll an authenticator with `sudo wingman mfa enroll user@example.edu`. That command prints the secret once. An administrator reset writes a new secret to `/etc/wingman/secrets/totp/<email>`. The person types the 6-digit code into the authenticator field on the sign-in page.

The admin console is `http://<server>/admin` or `https://<your-domain>/admin`. It is not the Open WebUI settings panel. Changes made only in that panel are replaced from `/etc/wingman/env` on the next restart.

## Upgrade

Installing this package over 1.0.0-rc6 or LocalDesk 0.2.4 keeps Docker volumes, chats, and `/etc/wingman`. Setup does not fail when `/etc/systemd/system/localdesk-admin-agent.service` is missing. That unit is stopped and removed only when the file is present. The first chat after the assistant has been idle is tried again, so one 502 does not end the conversation. That first reply takes about a minute while the model loads. If a later install step fails after it has stopped the code runner, that service is started again. `wingman components update` and revert have not been exercised against a real newer version than the pin recorded on the server.

A fresh install turns office files, meeting notes, and spreadsheet analysis on for each group chosen in the wizard. Mail stays off until an administrator enables it. An upgrade keeps a copilot policy that is already saved. SkillSpector is installed with the product. There is no separate scanner step. The scanner virtualenv is built in a temporary directory and swapped into place, including when an older install left `python` as a symlink to `/usr/bin/python3`.

Restoring a backup replaces the database and stops chat for about 15 seconds. During that time the site shows a maintenance page instead of a 502. Refresh when the page asks you to.

## If install stops

Read the step name in the wizard, then:

```bash
sudo wingman install --config /etc/wingman/answers.json
```

`sudo wingman status` shows whether the services are up and how many files are indexed in each group folder.
