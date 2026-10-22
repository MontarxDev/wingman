# LocalDesk administration

LocalDesk is an appliance. Sign-in, groups, and add-ons are set at install time and changed with `sudo localdesk settings` or the `localdesk` command. The admin panel inside the chat app is not the place to change those settings: LocalDesk sets `ENABLE_PERSISTENT_CONFIG=false`, so a change made only in that panel is replaced from `/etc/localdesk/env` on the next restart.

The break-glass admin password is created at install and stored in `/etc/localdesk/admin-credentials` (mode 600). It is not printed. Everyday staff should use the directory. Local password signup is off. Keep the break-glass account for the day the directory is unreachable.

Chats are private to each person. The admin account is not given the product's "browse other people's chats" switch. Someone with root on the server can still read the database. Treat server root as a privileged operator.

## Groups and folders

Each directory group you name gets a folder:

```text
/srv/localdesk/shared/<group name>
```

Use the Entra group display name, or the Active Directory group's CN. A file dropped in that folder is indexed into a knowledge base of the same name. The knowledge base grants read access to that group only. There is no everyone access unless you put the group in `public_groups` and also set `allow_public` in the config file. Leave that unset.

Models start out available to the groups you listed. The code runner, web search, and Microsoft 365 start with no group grants, so only the break-glass admin can use them until you run:

```bash
sudo localdesk grant Admissions code
sudo localdesk grant Admissions search
sudo localdesk grant Admissions m365
```

A new folder is:

```bash
sudo localdesk group "Financial Aid"
```

The name may contain letters, numbers, spaces, dots, underscores, and hyphens. It may not contain slashes.

### When someone leaves a group

Open WebUI updates group membership on the next sign-in when the directory still sends at least one group. If the account is removed from its last group, the login token's group list is empty and Open WebUI leaves the old membership in place. That is an upstream gap. Close it with a snapshot:

```bash
sudo localdesk sync-groups --map /root/groups.json
```

`groups.json` maps an email address to the groups that person should still have:

```json
{
  "ada@example.edu": ["Admissions"],
  "retired@example.edu": []
}
```

An empty list removes them from every group LocalDesk manages. Unrelated groups that LocalDesk did not create are left alone. Run this after your directory export, or after you remove someone by hand.

## Microsoft Entra ID

Use this when staff already sign in to Microsoft 365, or when on-premises Active Directory is synced with Entra Connect. Domain-joined Edge and Chrome can then offer the work account.

1. In the Entra admin center, create an app registration named LocalDesk. Limit it to accounts in this directory.
2. Add a Web redirect URI of `https://<your hostname>/oauth/microsoft/callback`. For a first test without a hostname, the wizard shows the `http://<server-ip>` form of that path. Replace it after you set a domain.
3. Create a client secret. Paste the tenant ID, client ID, and secret into the wizard or the config file. The secret is stored in `/etc/localdesk/env`, which is root-only. It is not written to the answers file.
4. Add delegated Microsoft Graph permissions: `openid`, `profile`, `email`, `User.Read`, and `GroupMember.Read.All`. If you also connect Outlook and SharePoint, add `Mail.Read`, `Calendars.Read`, and `Files.Read`. Grant admin consent. Do not add write or send scopes.
5. So that LocalDesk receives group names rather than GUIDs, edit the app manifest. Set `groupMembershipClaims` to `ApplicationGroup`. Under optional claims for the ID token, include `groups` with the additional property `cloud_displayname`. Assign the same security groups on the Enterprise Application. A folder named `Admissions` matches a group whose display name is `Admissions`.
6. In the wizard, choose Microsoft Entra ID and use Test connection. That checks that Microsoft publishes a sign-in document for the tenant. The secret is checked when the first person signs in.

Local password signup stays off. The break-glass form remains so you can still get in.

## On-premises Active Directory

Choose LDAP in the wizard when accounts are not in Entra.

- LDAPS: host is the domain controller, port 636, TLS checked. Put the directory CA in `/etc/localdesk/ldap-ca.crt` if you want the certificate checked.
- Plain LDAP: port 389, TLS unchecked. Prefer LDAPS on a network you do not fully trust.
- Bind DN is a service account that can read users and `memberOf`. The password is not passed on the command line; the test writes it to a root-only temporary file and deletes it.
- Search base is the OU that contains staff, for example `OU=Staff,DC=example,DC=edu`.
- The username attribute is `sAMAccountName`, mail is `mail`, and groups come from `memberOf`. LocalDesk uses the CN in that DN as the group name.

Test connection opens the port and binds. A closed port or a bad password is reported on the page and setup can still continue if you fix it first.

The same last-group gap as Entra applies. Use `localdesk sync-groups` when someone is removed from every group.

## Microsoft 365

This add-on is optional. It runs the Softeria MCP server in read-only organization mode. Scopes are `Mail.Read`, `Calendars.Read`, `Files.Read`, and `User.Read`. There is no shared mailbox token. Each request carries the signed-in person's own token, so SharePoint and Outlook apply that person's existing permissions. One person cannot reuse another's token.

Leave the allowed-groups box empty to install the connector without letting anyone use it. Grant a group later with `sudo localdesk grant <group> m365`.

Register the redirect against `https://<your hostname>/m365` as the public URL shown in the environment file (`MS365_PUBLIC_URL`). You can reuse the Entra app or create a second one. Do not put a Graph access token in the environment.

## Domain and HTTPS

1. Create a DNS A record from the hostname to the server's LAN or public IP.
2. Run `sudo localdesk domain assistant.example.edu`.
3. Open ports 80 and 443. The installer allows OpenSSH, 80, and 443 with ufw unless `LOCALDESK_SKIP_FIREWALL=1` is set. Port 8790 (or `LOCALDESK_SETUP_PORT`) is allowed only while the wizard is running, then removed. Open WebUI itself is not published on 5173, 8787, or 8790; Caddy is the only public HTTP listener, on 80 and 443.
4. Caddy obtains a certificate. Update the Entra redirect URI to `https://assistant.example.edu/oauth/microsoft/callback`.

## Add-ons

- SearXNG is private web search. The feature stays off for users until a group is granted `search`.
- n8n listens on `127.0.0.1:5678` only. Telemetry and the template gallery are off.
- Laya is a router, off by default. Enabling it clones a pinned commit and builds it. If Laya is unsure, or names a knowledge base the person's groups do not include, nothing is attached.
- The code runner is on the internal Docker network and the upstream image is started with an empty outbound allow-list. It has no published port and no Docker socket. It is not started in the automated CPU test, to keep that run small.
## Model engine

Ollama and vLLM can both be installed. Ollama serves GGUF 4-bit weights (Q4_K_M and the library default). vLLM serves AWQ or GPTQ 4-bit weights through an OpenAI-compatible endpoint at `http://vllm:8000/v1` inside the Docker network. Open WebUI is pointed at whichever engines you enable. Ollama stays running for the embedding model even when chat uses only vLLM.

vLLM is the better choice when several people send messages at the same time. Switching engines later does not reinstall LocalDesk and does not delete the database, chats, or downloaded weights:

```bash
sudo localdesk engine status
sudo localdesk engine set vllm
sudo localdesk engine set ollama
sudo localdesk engine set both
```

`sudo localdesk models recommend` detects the GPUs, CPU, memory, and free disk, checks the Ollama library and Hugging Face sizes when the network allows, and ranks models that fit the weights plus KV cache for the context and the number of simultaneous users. It rejects a model without tool calling or with under 32k of context. The wizard shows the same recommendation, the reason, and the alternatives. A scanned-document install asks for a vision model. An embedding model is always installed. A reranker (`BAAI/bge-reranker-v2-m3`) is recorded when the machine has at least 24 GB of GPU memory or 32 GB of RAM; hybrid search is turned on only when there is room to keep it loaded.

```bash
sudo localdesk models recommend --users 4
sudo localdesk models install qwen2.5:7b --engine vllm
sudo localdesk models test
```

`models test` runs a tool call, a JSON reply, a short markdown report, and a cited answer. A failure is a warning. The model stays installed so you can switch to an alternative. The automated install pins `qwen2.5:0.5b` and skips this check.

`localdesk help` and `localdesk help <topic>` print the same plain-language notes the wizard shows (for example `localdesk help vllm`, `localdesk help docling`, `localdesk help entra`).

## Images and downloads

Container images in `VERSIONS` are pinned as `tag@sha256:…`. Do not switch them to a floating tag. The Docker and NVIDIA apt keys are checked against known fingerprints before they are trusted. Ollama embedding models are pulled as `nomic-embed-text:v1.5` and `all-minilm:22m`. Usage telemetry is turned off for every service. Containers drop all capabilities, set `no-new-privileges`, and use a read-only root filesystem where the service can still run. Only Caddy is published on the office network (ports 80 and 443). n8n stays on `127.0.0.1:5678`. Everything else is reachable only inside the Docker network.

## Backups

```bash
sudo localdesk backup
sudo localdesk restore /srv/localdesk/backups/manual/postgres.sql
```

Also copy `/srv/localdesk/shared` and keep a root-only copy of `/etc/localdesk`. `localdesk uninstall --yes` stops the containers and leaves Docker volumes in place. `--purge` removes `/etc/localdesk` and still does not delete volumes; remove `localdesk_*` volumes yourself only when you mean to erase the data.

## Code and documents

Plain text and common office files dropped in a group folder are indexed by the ingest service. Docling is the extractor for office formats on a normal install. The automated test skips Docling and uses a tiny CPU model so the check can finish on a small machine. On a real server, leave Docling enabled.

Audit logs record request metadata, including chat request paths, and do not store message bodies. They go to the Open WebUI log and a file inside the Open WebUI volume.
