# Wingman 1.0.2 handoff

This is the 1.0.2 package. It is not a support contract or a compliance attestation. Day-to-day operation is `docs/ADMIN.md`. Staff language is `docs/USER.md`. The one-page install is `docs/QUICKSTART.md`. What is still limited is `docs/requirements-matrix.md`.

The supported install is the Release `.deb` on the public [wingman-download](https://github.com/MontarxDev/wingman-download) repository. A raw copy of `install.sh` is not a supported install.

The wizard's speed line is a planning estimate, not a benchmark from the office server. Wingman cannot create the Entra app registration, the LDAPS bind, or the Graph admin consent. Those are done in the tenant. Personal Outlook.com is not supported. Drafts are never sent by Wingman.

Do not delete `localdesk_*` Docker volumes unless you mean to erase chats and models. The Compose project name and the Postgres role stay `localdesk` so existing volumes and database logins do not change.

ClamAV signatures are the only update that runs by itself. Firewall and egress scripts ship with the package. Applying them is an office step.
