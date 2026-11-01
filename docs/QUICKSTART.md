# Wingman quick start

One page for the person installing **1.0.1** on the office server. Staff instructions are in `docs/USER.md`. Directory work for Microsoft 365 or Active Directory is in `docs/HANDOFF.md`. The review of this version is `docs/v2-review.md`.

## What you need

A mainstream Linux server you can SSH to as root: Ubuntu 22.04 or 24.04, Debian 12 or 13, or a derivative such as Linux Mint whose Ubuntu base is jammy or noble. A static IP or a DNS name. Ports 80 and 443 for chat. The installer itself stays on the SSH session.

## Install

Download `wingman_1.0.1_amd64.deb` and `SHA256SUMS` from the GitHub Release. A raw copy of install.sh is not a supported install.

```bash
sha256sum -c SHA256SUMS
sudo apt install ./wingman_1.0.1_amd64.deb
```

On the server, over SSH:

```bash
sudo wingman install
```

That installer asks one question per screen. The header shows step N of M. Up and down move the choices. Left goes back. Right or Enter goes on. The highlighted choice shows what you get if it is on, what you lose if it is off, a short list of pros and cons, and a **Recommended for most** mark when that is the usual choice. The last screen is a review. Nothing is installed until you confirm it. Industry presets are finance, schools, small business, and email and contract review. Run the same command later to change settings. `sudo wingman install --classic` is the old line-by-line prompt. `sudo wingman install --config answers.json` skips the questions.

The package can also open a browser wizard on `http://127.0.0.1:8790/setup`. Forward that port with SSH if you are not sitting at the server. The wizard listens on localhost only.

## After it finishes

Chat is at `http://<server-ip>` (or `https://<your-domain>` after `sudo wingman domain assistant.example.edu`). The break-glass password is in `/etc/wingman/admin-credentials`. The authenticator secret is in `/etc/wingman/secrets/breakglass.totp`. Read them with sudo and do not paste them into chat or email.

The admin console is `http://<server>/admin`. It asks for the email, the password, and the authenticator code.

Restoring a backup replaces the database and stops chat for about 15 seconds. The site shows a maintenance page. Refresh when it asks you to.

```bash
sudo wingman status
sudo wingman models recommend
sudo wingman components
```
