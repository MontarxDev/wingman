# Wingman quick start

One page for the IT administrator installing release candidate **1.0.0-rc2** on the office server. Staff instructions are in `docs/USER.md`. Limits, hardware, and the directory work your Microsoft 365 or Active Directory admin must do are in `docs/HANDOFF.md`.

## What you need

An Ubuntu 24.04 server, or a derivative whose `ID_LIKE` contains `ubuntu` and whose Ubuntu codename is `noble` (Linux Mint 22 is the one we have run). You need root, a static IP or a DNS name you can point at that IP, and a way to reach the server over SSH. The chat page uses ports 80 and 443. The setup wizard uses localhost only.

## Install this candidate

Install the release-candidate package. It starts the wizard:

```bash
sudo apt install ./wingman_1.0.0-rc2_amd64.deb
```

The one-liner on `main` tracks that branch and learns `--version` only after this candidate is merged. Until then, install from this branch:

```bash
curl -fsSL https://raw.githubusercontent.com/MontarxDev/wingman/cursor/localdesk-installer-4185/install.sh | sudo bash -s -- --version cursor/localdesk-installer-4185
```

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

When it finishes, the wizard turns itself off. Chat is at `http://<server-ip>` (or `https://<your-domain>`). The break-glass admin password is in `/etc/wingman/admin-credentials` and is not printed. Everyday staff should use the directory.

The admin console is on the server at the address the wizard prints for it (localhost, through an SSH tunnel). It is separate from the Open WebUI settings panel. Changes made only in that panel are replaced from `/etc/wingman/env` on the next restart.

## If install stops

Read the step name in the wizard, then:

```bash
sudo wingman install --config /etc/wingman/answers.json
```

`sudo wingman status` shows whether the services are up and how many files are indexed in each group folder.
