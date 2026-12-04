# Wingman quick start

One page for the person installing **1.0.2** on the office server. Staff instructions are in `docs/USER.md`. Directory work for Microsoft 365 or Active Directory is in `docs/HANDOFF.md`.

## What you need

A mainstream Linux server you can SSH to as root. Ubuntu 22.04 or 24.04, Debian 12 or 13, and Linux Mint (jammy or noble) use the `.deb`. Arch, EndeavourOS, Manjaro, and Omarchy use the same installer from a copy of this tree and official pacman packages. A static IP or a DNS name. Ports 80 and 443 for chat. The installer itself stays on the SSH session.

## Install on Ubuntu, Debian, or Mint

Download `wingman_1.1.2_amd64.deb` and `SHA256SUMS` from the [public GitHub Release](https://github.com/MontarxDev/wingman-download/releases). A raw copy of install.sh is not a supported install on these systems.

```bash
sha256sum -c SHA256SUMS
sudo apt install ./wingman_1.1.2_amd64.deb
```

The package includes the 66 locked SkillSpector wheels. The scanner image is built from those files and does not download them. The install still downloads apt packages, container images, and the chat and embedding models. It is not a fully offline install.

## Install on Arch, EndeavourOS, Manjaro, or Omarchy

Copy this tree onto the server. The packages come from the official repositories. An AUR helper is not required and is not used. Then, over SSH:

```bash
sudo pacman -Sy --needed --noconfirm git python
sudo bash install.sh
```

`install.sh` detects the Arch family, installs Docker, the Compose plugin, ClamAV, ufw, and the other host packages with pacman, creates the `wingman` service user, and enables the systemd units. An NVIDIA card without a working `nvidia-smi` is told to install `nvidia-open` from extra and reboot. An AMD card stays on Ollama. System updates stay a manual `pacman -Syu`.

On either family, over SSH:

```bash
sudo wingman install
```

That installer asks one question per screen. The header shows step N of M. Up and down move the choices. Left goes back. Right or Enter goes on. The highlighted choice shows what you get if it is on, what you lose if it is off, a short list of pros and cons, and a **Recommended for most** mark when that is the usual choice. The last screen is a review. Nothing is installed until you confirm it. Industry presets are finance, schools, small business, and email and contract review. Run the same command later to change settings. `sudo wingman install --classic` is the old line-by-line prompt. `sudo wingman install --config answers.json` skips the questions.

The package can also open a browser wizard on `http://127.0.0.1:8790/setup`. Forward that port with SSH if you are not sitting at the server. The wizard listens on localhost only. It opens on Welcome, then one setting per screen, then Review and Install. The step counter counts those settings only.

## After it finishes

Chat is at `http://<server-ip>` (or `https://<your-domain>` after you set the hostname in Admin, Security). Open Wingman Admin from the desktop menu, or add `/admin` to that address. The break-glass password is in `/etc/wingman/admin-credentials`. The authenticator secret is in `/etc/wingman/secrets/breakglass.totp`. Read them with sudo and do not paste them into chat or email.

The admin console is `http://<server>/admin`. It asks for the email, the password, and the authenticator code.

Restoring a backup replaces the database and stops chat for about 15 seconds. The site shows a maintenance page. Refresh when it asks you to.

```bash
sudo wingman status
sudo wingman models recommend
sudo wingman components
```
