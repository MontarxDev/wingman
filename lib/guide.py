"""Plain-language explanations shared by the setup wizard and `wingman help`."""

from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Option:
    """One choice a person can make, with an honest tradeoff."""

    id: str
    title: str
    pros: tuple[str, ...]
    cons: tuple[str, ...]
    recommended: bool = False


@dataclass(frozen=True)
class Topic:
    id: str
    title: str
    what: str
    when: str
    tip: str
    more: str
    aliases: tuple[str, ...] = ()
    options: tuple[Option, ...] = ()


_TOPICS: tuple[Topic, ...] = (
    Topic(
        id="welcome",
        title="Welcome",
        what="Wingman is a private chat assistant that runs on this server. Staff files and chats stay on this machine.",
        when="Use it when the office needs a shared assistant and the documents cannot be sent to a public chatbot.",
        tip="You can change these choices later. The first-run page closes itself after setup.",
        more=(
            "Everyday people sign in with their work accounts. One emergency admin account is kept for the day the directory is down. "
            "Nothing in a chat is sent to a model company. Optional tools, such as web search or Microsoft 365, stay off until you turn them on."
        ),
    ),
    Topic(
        id="hardware",
        title="This computer",
        what="This step reads the memory, processor, free disk, and graphics card so the suggested model can actually run here.",
        when="Trust the suggestion when you are not sure. Pick a different listed model only when you know you need something smaller or larger.",
        tip="A model that does not fit will be slow or will fail to start. The list only shows ones that fit.",
        more=(
            "The check looks at how many graphics cards you have, how much memory is on them, and how new they are. "
            "It also looks at ordinary memory and free disk, because the model has to be downloaded and kept loaded. "
            "With no NVIDIA card, the suggestion is Ollama and a small 4-bit model sized to the processor. "
            "vLLM is not used, Docling stays on the CPU image, and a short reply can take about a minute. "
            "That speed is a planning estimate, not a measured benchmark."
        ),
    ),
    Topic(
        id="engine",
        title="Ollama or vLLM",
        what="The engine is the program that runs the chat model. Ollama is the simpler one. vLLM is the one that keeps up when many people type at the same time.",
        when="Pick Ollama for a few people at a time, or when this machine has no NVIDIA graphics card. Pick vLLM when several people will chat during the same minute. Pick both if you want to switch later without installing again.",
        tip="Switching engines later does not erase chats, folders, or downloaded models. Run: sudo wingman engine set ollama, vllm, or both.",
        more=(
            "Ollama is easier to run and is the right start for one person or a small office. "
            "vLLM is built for a queue of people. It needs an NVIDIA graphics card that is new enough for 4-bit AWQ or GPTQ models. "
            "With both installed, Open WebUI is connected to each one. The search index still uses Ollama even when chat uses vLLM. "
            "You can change the engine from the settings page or the wingman command. The database is not rebuilt."
        ),
        aliases=("ollama", "vllm", "both"),
    ),
    Topic(
        id="quantization",
        title="4-bit models",
        what="A 4-bit model is a compressed copy. It uses about a quarter of the memory of the full model, so a normal office server can run it.",
        when="Keep the 4-bit suggestion. Move up to a larger 4-bit model only when the computer has room and you want better writing.",
        tip="Ollama uses a 4-bit GGUF file (usually Q4_K_M). vLLM uses a 4-bit AWQ or GPTQ file. They are the same idea in two package formats.",
        more=(
            "Compression makes answers a little less exact than a full-size model. For office writing, search, and tool use, 4-bit is the practical choice. "
            "A smaller model is faster and fits more people. A larger model writes and follows instructions better, until it no longer fits in memory. "
            "The picker already turns away models that would not fit once several people are chatting."
        ),
        aliases=("4-bit", "gguf", "awq", "gptq"),
    ),
    Topic(
        id="users",
        title="People chatting at once",
        what="This is how many people you expect to be mid-conversation at the same time, not how many accounts exist.",
        when="Use 1 or 2 for a pilot. Use 4 when a department will share the assistant through the day. Raise it only if the computer is large.",
        tip="A higher number makes the suggestion more cautious, because each person needs extra memory.",
        more=(
            "Fifty staff do not all type at once. Count the busy moment, not the directory. "
            "If that number is high, vLLM is usually the better engine, as long as the graphics card can hold the model."
        ),
    ),
    Topic(
        id="vision",
        title="Scanned documents",
        what="A vision model can read pictures of pages, not only text files. Turn this on when people will drop scans or photos of paper.",
        when="Leave it off for ordinary Word, PDF text, and web pages. Turn it on for scanned packets, photos, and forms that are pictures of text.",
        tip="Vision models are larger. If this computer cannot hold one, the list will say so.",
        more=(
            "Docling can also try to read text inside a scan. A vision chat model is the extra piece that can look at the page while answering. "
            "You still only see documents your group is allowed to open."
        ),
        aliases=("scans", "ocr"),
    ),
    Topic(
        id="model-picker",
        title="Why this model",
        what="The suggestion is the strongest model that fits this computer, can use tools, and can read a long document.",
        when="Accept it unless you have a reason to pick another name in the list. Every name in the list passed the same checks.",
        tip="A model that is missing was too big, cannot call tools, or cannot hold a long document (at least 32,000 tokens).",
        more=(
            "The fit includes the model file plus working space for each person chatting, at a long context used for search. "
            "Tool calling matters because the assistant must be able to use the code runner and other office tools. "
            "A separate small model is installed for search, and a reranker is added only when the computer has room. "
            "After download, a short check asks for a tool call, a JSON reply, a markdown report, and an answer that cites a source. A failure is a warning, not a deleted model."
        ),
        aliases=("models", "recommend", "rejected"),
    ),
    Topic(
        id="organization",
        title="Organization name",
        what="This is the name of the office. It is used on Wingman pages, alerts, and generated documents.",
        when="Use the name people already use for the office. It does not have to be a legal name.",
        tip="You can change it later. It is a label, not a security setting.",
        more=(
            "The chat product name stays Open WebUI unless the branding step records a license exception. "
            "The organization name is stored with the settings and is not sent anywhere."
        ),
    ),
    Topic(
        id="branding",
        title="Branding",
        what="This step sets the organization name, assistant name, logo, colors, and the words on Wingman pages. Skipping it keeps a plain wordmark.",
        when="Fill it in when staff should see the office name on the admin console, alerts, and generated documents. Leave the chat product as Open WebUI unless a license exception applies.",
        tip="Logos are PNG or SVG, size limited, scanned, and an SVG is cleaned of scripts. Colors must stay readable on a white page.",
        more=(
            "Open WebUI's license forbids removing its name and logo except for 50 or fewer end users in any 30 days, prior written permission, or an enterprise license. "
            "Wingman does not check that claim with the copyright holder. The pinned chat program still adds (Open WebUI) to a changed name, and its favicon is not a setting. "
            "A short Managed by line is the banner on the chat page. The institution logo is not placed beside the Open WebUI logo. "
            "This explanation is not legal advice. The LICENSE file is the binding text."
        ),
    ),
    Topic(
        id="break-glass",
        title="Emergency admin",
        what="This emergency account can sign in when the directory is down. Its password is written to a root-only file and is not shown here.",
        when="Use a mailbox the operators already watch. Do not use it as a daily staff login.",
        tip="The password file is /etc/wingman/admin-credentials. Keep it for emergencies.",
        more=(
            "Local signup is turned off, so strangers cannot create accounts. "
            "The emergency admin is not given a screen that browses other people's chats. Someone with root on the server can still read the database."
        ),
        aliases=("admin",),
    ),
    Topic(
        id="sign-in",
        title="How people sign in",
        what="Staff should use the same work account they already have. Wingman can use Microsoft Entra ID or an on-premises Active Directory.",
        when="Pick Entra if work accounts live in Microsoft's cloud, including Active Directory synced with Entra Connect. Pick on-premises LDAP if the domain controllers are in your own building and Entra is not the front door. Pick 'not yet' to finish setup with only the emergency admin.",
        tip="You can connect the directory later. Chat still works for the emergency admin in the meantime.",
        more=(
            "Entra is the cloud directory. People see a Microsoft button. "
            "On-premises Active Directory is the older domain in your server room. People type the short Windows username and password, over a protected LDAP connection. "
            "Both can map directory groups to folders. Neither option turns on public signup."
        ),
        aliases=("auth", "directory", "sso"),
    ),
    Topic(
        id="entra",
        title="Microsoft Entra ID",
        what="Entra ID is Microsoft's cloud directory. Staff sign in with the work account they already use in the browser.",
        when="Pick this when the university or agency already uses Microsoft 365 or Entra, even if the old Active Directory is still in the building.",
        tip="You need the tenant ID, the application ID, and a client secret from the Entra app registration. The test button only checks that Entra publishes a sign-in page for that tenant.",
        more=(
            "The redirect address, after you add a hostname, looks like https://assistant.example.edu/oauth/microsoft/callback. "
            "Group names in the token should match the folder names you type in the next step. "
            "The client secret is stored root-only and is not printed."
        ),
        aliases=("microsoft", "azure"),
    ),
    Topic(
        id="ldap",
        title="On-premises Active Directory",
        what="This connects to the domain controllers in your building. People use their Windows username and password.",
        when="Pick this when staff do not sign in through Entra, or when the directory must stay on your own network.",
        tip="Directory connections use LDAPS on port 636. The bind account only needs to look up users and groups.",
        more=(
            "Plain LDAP on port 389 is not offered. The host is a domain controller. The search base is the folder in the directory where staff accounts live, such as OU=Staff. "
            "LDAP sign-in also asks for an authenticator code. Entra ID uses Microsoft multi-factor authentication instead, and that is the recommended directory. "
            "The test button checks that the server is reachable and, when ldapsearch is installed, that the bind account can see that folder. "
            "Use the group's common name (CN) as the folder name on the next step."
        ),
        aliases=("active-directory", "ad", "ldaps"),
    ),
    Topic(
        id="sessions",
        title="How long people stay signed in",
        what="People stay signed in for a workday. The directory is checked in the background every 15 minutes, and multi-factor authentication is asked only at sign-in.",
        when="Set this for every office. Change it when shifts are longer than eight hours or when shared desks should lock sooner.",
        tip="If the directory cannot be reached, the last known groups stay for the grace window and that delay is written to the audit log.",
        more=(
            "The session ends when the account is disabled or deleted, the refresh is rejected, an administrator signs them out, or the idle or workday limit is reached. "
            "After the grace window, chat pauses and the person stays signed in. "
            "The gate refuses the next request and any new chat connection. It does not hold an already open socket, so it cannot tear that socket down itself."
        ),
        aliases=("session", "idle", "workday"),
    ),
    Topic(
        id="groups",
        title="Groups and folders",
        what="Each directory group gets one folder. Files in that folder are searchable only by people in that group.",
        when="List the real groups that should have a shared folder, such as Admissions or Financial Aid. Start with one or two.",
        tip="Access is denied unless someone is in the group. There is no everyone folder unless you later opt in on purpose.",
        more=(
            "Folders live at /srv/wingman/shared/<group>. Drop files there and the indexer adds them to that group's library. "
            "Use the Entra display name or the Active Directory CN, with no slashes. "
            "If someone leaves their last group, run sudo wingman sync-groups so the old access is removed. "
            "A public folder requires both a public group and an explicit allow_public setting. Leave that off."
        ),
        aliases=("folders", "permissions"),
    ),
    Topic(
        id="m365",
        title="Microsoft 365",
        what="This lets a person ask about their own work or school Outlook mail, calendar, and SharePoint or OneDrive files. Personal Outlook.com is not supported. It is optional and read-only.",
        when="Turn it on only if staff should query their own mailbox and files from chat. Leave it off if those systems must stay out of the assistant.",
        tip="Each person connects their own account. One user cannot open another person's mail. Leave the group list blank to keep the tool off until you grant it.",
        more=(
            "The permissions asked for are Mail.Read, Calendars.Read, Files.Read, and User.Read. There is no send, delete, or edit scope. "
            "Wingman does not keep one shared Microsoft token. The connection uses the signed-in person's own approval. "
            "Work and school accounts only. There is no personal Outlook.com mode and no device-code sign-in. "
            "You can limit which groups are even offered the tool."
        ),
        aliases=("outlook", "sharepoint", "microsoft-365"),
    ),
    Topic(
        id="copilot",
        title="Office files, meetings, mail, and spreadsheets",
        what="People can ask for a Word, Excel, PowerPoint, or PDF file, a meeting transcript, help with their own mailbox, or an answer from a spreadsheet. The work stays on this server.",
        when="Turn a feature on for one directory group after you have read the tradeoff. Leave it off when that work should stay in the original application.",
        tip="Files are scanned before they are kept. Meeting audio is not sent away. Mail is never sent, and a draft is saved only when you opt in.",
        more=(
            "Office files use pinned python-docx, openpyxl, and python-pptx when those libraries are installed. A small local writer covers the slim chat image. "
            "Meeting notes use the bundled faster-whisper engine. The base weights are not in this package and are not downloaded. Speaker labels are not available. "
            "Mailbox help uses each person's own Microsoft 365 token. The default scopes stay read-only. Mail.ReadWrite is a separate opt-in and does not include send. "
            "Spreadsheet questions run from a fixed script in the sandboxed code runner, which has no network. The script is shown when someone asks to see it."
        ),
        aliases=("office", "meetings", "spreadsheet"),
    ),
    Topic(
        id="docling",
        title="Docling",
        what="Docling reads office files so they can be searched: Word, PowerPoint, Excel, PDF, and many scans.",
        when="Leave it on for a normal office. It is part of a full install. The automated test skips it only to stay small.",
        tip="Scans take longer because Docling has to recognize the letters in the picture. Plain text is faster.",
        more=(
            "Docling pulls the text, headings, and tables out of a file before the search index stores them. "
            "For a scanned page it runs optical character recognition, which is slower and uses more CPU. "
            "It does not publish a page on the network. Only the indexer on this server talks to it. "
            "When an NVIDIA graphics card is present, setup uses the larger CUDA image so scans can use the GPU. A machine without one keeps the smaller CPU image."
        ),
        aliases=("documents", "ocr"),
    ),
    Topic(
        id="code-runner",
        title="Code runner",
        what="The code runner lets the assistant run a small calculation or build a spreadsheet in a locked box. It cannot reach the internet or other people's files.",
        when="Keep it. Grant it to a group only when that group should run code: sudo wingman grant Admissions code.",
        tip="Until you grant a group, only the emergency admin can use it.",
        more=(
            "The box has no route to the outside world, no published port, and no access to the Docker control socket. "
            "It runs under gVisor, with a read-only disk, a memory cap, and a short time limit. "
            "It cannot read a group's folder unless the assistant was already allowed to use that folder. "
            "It is not a general server shell. Treat it as a calculator with a sandbox around it. "
            "A brand-new container for every single calculation would need the Docker control socket, which this server does not hand out."
        ),
        aliases=("code", "sandbox"),
    ),
    Topic(
        id="searxng",
        title="Web search",
        what="SearXNG is a private search box on this server. The assistant can use it to look at the public web. It is off by default.",
        when="Turn it on only if answers should include public web pages. Leave it off if questions must stay inside your documents.",
        tip="Even then, staff cannot use it until you grant a group: sudo wingman grant Admissions search.",
        more=(
            "SearXNG does not build an advertising profile, and Wingman does not send chat logs to a search vendor. "
            "A search still asks public search engines about the words in the question, so those words leave the building. "
            "Do not enable it for folders that hold private records if the questions would include those records. "
            "Metrics that would describe how the search box is used are turned off."
        ),
        aliases=("search", "web"),
    ),
    Topic(
        id="n8n",
        title="Workflows (n8n)",
        what="n8n is an optional place to build automations, such as a scheduled task. It is off unless you enable it. Its license allows internal business use. It does not allow reselling n8n or hosting it as a service for other organizations.",
        when="Enable it only when an administrator will build workflows on this server. Skip it if you only want chat. Open WebUI can cover many of the same office tasks without n8n.",
        tip="It listens only on this machine, at 127.0.0.1 port 5678, behind a password prompt, not on the office network. Product surveys and template calls are turned off. Code, Git, SSH, and shell nodes are disabled.",
        more=(
            "n8n uses the Sustainable Use License, which is not a standard open-source license. Internal use at your organization is allowed. Reselling it or offering it as a hosted product is not. "
            "Workflows can move data, and n8n has had serious security bugs, so only an administrator who can sign in on the server itself should open it. "
            "It sits on its own network, away from the database and the models, and it is not exposed through the public chat address. "
            "You can enable it later with sudo wingman enable n8n."
        ),
        aliases=("workflows",),
    ),
    Topic(
        id="domain",
        title="A hostname and HTTPS",
        what="At first, people open the server by its address. A hostname plus HTTPS gives them a normal lock icon and a name they can remember.",
        when="Add a name when the network team can point assistant.example.edu at this server. You can do that after setup.",
        tip="Run: sudo wingman domain assistant.example.edu. Leave ports 80 and 443 open so the certificate can be issued.",
        more=(
            "Caddy requests the certificate by itself once the name points here. "
            "Update the Entra redirect to https://assistant.example.edu/oauth/microsoft/callback. "
            "Until then, the plain address still works on the local network. Do not put the setup page on the public internet longer than you need; it closes after install."
        ),
        aliases=("https", "certificate", "dns"),
    ),
    Topic(
        id="review",
        title="Review",
        what="This is the last look before install. It lists the organization, sign-in method, engine, model, groups, and optional tools.",
        when="Go back if a group name or the sign-in method is wrong. Those are the choices that decide who sees which files.",
        tip="Install can take a while the first time because it downloads the model.",
        more=(
            "The same installer runs if you use the wizard, the prompts, or a config file. "
            "Secrets are written into root-only files and are not printed on this page."
        ),
    ),
    Topic(
        id="clamav",
        title="Virus scan",
        what="Every file dropped in a shared folder is scanned for malware before it is read for search. Infected files are not indexed.",
        when="This is always on. You do not pick it. Leave the drop folder for office documents, not for programs.",
        tip="A blocked file is moved to /srv/wingman/quarantine and an admin alert is recorded. It is not sent to Docling.",
        more=(
            "ClamAV comes from the Ubuntu packages clamav-daemon and clamav-freshclam, not from a container. "
            "freshclam checks the signature mirror about every two hours. Only those signatures and Ubuntu security patches update themselves. "
            "The scan happens before Docling reads the file. Files over 100 MB, nested zip files, and macro documents are refused. "
            "The scanner does not send the file anywhere except to the local scan service."
        ),
        aliases=("antivirus", "malware"),
    ),
    Topic(
        id="restic",
        title="Backups",
        what="Backups are encrypted copies of the database and the shared folders. They are stored on this server unless you point them somewhere else.",
        when="Run a backup before an update, and on a schedule you trust. The update command refuses to continue until a backup has been made.",
        tip="sudo wingman backup writes a new snapshot. The password is in the root-only environment file and is not printed.",
        more=(
            "restic keeps older snapshots, so a bad day can be rolled back. The backup includes the database dump and /srv/wingman/shared. "
            "Copy the restic folder off the server as well if this disk is the only copy. "
            "An update shows what changed and asks you to type yes. It does not pull a floating latest image."
        ),
        aliases=("backup", "restore"),
    ),
    Topic(
        id="kuma",
        title="Uptime Kuma",
        what="Uptime Kuma is a simple status page for the services on this server. It is not part of the staff chat.",
        when="Use it when an administrator wants to see whether the assistant, the database, or search is up.",
        tip="It is only on this machine, at 127.0.0.1 port 3001, and it asks for the admin password. It is not published to the office network.",
        more=(
            "Staff do not get an account there. An administrator opens it from the server itself, or through an SSH tunnel. "
            "It does not receive a copy of the chats. It only checks health."
        ),
        aliases=("monitoring", "uptime"),
    ),
    Topic(
        id="reranker",
        title="Reranker",
        what="A reranker is a second, smaller model that re-reads the search hits and puts the best passage first.",
        when="Leave the suggestion. It is added only when this computer has room to keep it loaded next to the chat model.",
        tip="The default is an IBM Granite reranker, pinned by file hash. A smaller machine does not download it. Other rerankers stay in the catalog and can be chosen when US-only is off.",
        more=(
            "Search still works without it. With it, answers are more likely to use the right paragraph from a long folder. "
            "It does not see folders the person is not allowed to open."
        ),
        aliases=("bge", "rerank"),
    ),
    Topic(
        id="updates",
        title="Updates and scans",
        what="Container images are pinned by a digest in a lockfile. An update does not float to whatever was published today.",
        when="Run sudo wingman update when you mean to move to the versions in a new package. It shows the notes, takes a backup, and waits for you to type yes.",
        tip="sudo wingman security shows the latest image scan and advisory check. A weekly timer runs the same check.",
        more=(
            "Where the publisher signs an image, the update checks that signature. Otherwise the digest must match the lockfile, and a vulnerability scan is recorded. "
            "Downloaded tools are checked against a SHA-256 sum. The Debian package is published with SHA256SUMS and a software bill of materials, and it is GPG-signed when a release key is configured. "
            "Operating-system security patches can install themselves. Container images never do. Watchtower is not installed. "
            "Hugging Face models are pinned to a revision and loaded as safetensors, without remote code."
        ),
        aliases=("trivy", "cosign", "update", "lockfile"),
    ),
    Topic(
        id="luks",
        title="Disk encryption unlock",
        what="The document, database, and log folders should sit on an encrypted disk. This choice is how that disk unlocks after a reboot.",
        when="Use the TPM choice when the server should come back by itself after a power cut. Use a passphrase when someone can type it at the console.",
        tip="The installer prints a recovery key once. Store it offline. It is not written into the chat logs.",
        more=(
            "If the data directory is not already on an encrypted disk, the installer plans a LUKS2 volume for /srv/wingman. "
            "It does not encrypt the disk it is running from during a test. On the office server, confirm the health check says the data directory is on dm-crypt. "
            "TPM unlock is convenient and is the usual office choice. A passphrase is stronger against someone who has the machine and the TPM, and it needs a person on site."
        ),
        aliases=("encryption", "disk"),
    ),
    Topic(
        id="offbox",
        title="Logs and backups leaving the server",
        what="Audit logs and encrypted backups can stay on this machine, or you can also send them to a syslog server or an SFTP folder you name.",
        when="Leave them local until the security office names a SIEM or a backup share. Nothing is sent off the box before that.",
        tip="A second copy is worth it once you have a place you trust. The local copy remains either way.",
        more=(
            "Local is the default because a wrong hostname would leak audit records. "
            "Syslog uses TLS once you provide the host. SFTP is for the restic repository, and the repository password is separate from the disk key. "
            "Nightly backups keep 7 days, 4 weeks, and 12 months. A weekly restore test checks that a snapshot can be listed."
        ),
        aliases=("syslog", "siem", "sftp"),
    ),
    Topic(
        id="content-log",
        title="Saving prompt text",
        what="The audit log records who asked and which document was used. It does not keep the prompt or the answer unless you turn that on.",
        when="Leave it off. FERPA disclosure records need who and which record, not the wording of the chat.",
        tip="Social security numbers, dates of birth, and card numbers are stripped from the log even if some text is stored.",
        more=(
            "Turning content logging on for a group stores more sensitive text on this server. "
            "That can help an investigation and it also creates a larger disclosure record. "
            "The default is off for every group."
        ),
        aliases=("prompts", "content"),
    ),
    Topic(
        id="retention",
        title="How long chats and audit logs are kept",
        what="Chats are deleted on a schedule you pick. Audit logs are kept for years, because disclosure records have to outlast the chat.",
        when="Keep chats for 365 days and audit logs for 6 years unless your records officer names a different schedule. Audit logs cannot be kept for less than 1 year.",
        tip="A legal hold stops deletion for the person, group, or library you flag. Releasing a hold requires a reason.",
        more=(
            "Choices for chats are 30, 90, or 365 days, or never. Never means the nightly job skips those chats. "
            "People can delete their own chats. A deleted chat is removed for good after 30 days unless it is on hold. "
            "The purge log stores counts, not the text that was deleted."
        ),
        aliases=("retention-policy", "legal-hold"),
    ),
    Topic(
        id="alerts",
        title="Where alerts show up",
        what="Security alerts cover a virus hit, failed sign-ins, a full disk, a service that is down, a certificate close to expiry, and a backup that failed.",
        when="Start with the dashboard banner. Add email when you have a relay, and use Send a test alert before you rely on it.",
        tip="The banner stays on this server, so it still works when mail is down. Mail is useful when nobody is watching the page.",
        more=(
            "The wizard asks for the relay, the port, the from address, and the to address when you choose email. "
            "A password stays in a root-only file and is not written into the saved answers. "
            "Send a test alert writes a local copy and, when mail is selected on a live server, hands that copy to the relay."
        ),
        aliases=("email", "smtp", "banner"),
    ),
    Topic(
        id="reboot",
        title="Reboot after a kernel patch",
        what="Ubuntu can install security patches on its own. A kernel patch does nothing until the machine reboots.",
        when="Leave automatic reboot off. The dashboard says when a reboot is required, and you pick the time. Choose Sunday at 3:00 only if an unattended reboot is acceptable.",
        tip="Container images do not reboot themselves and do not update themselves. Only operating-system security patches and ClamAV signatures do.",
        more=(
            "The default is off so a lab or a shared server is not restarted while people are using it. "
            "Sunday at 3:00 is the window if you opt in. Other days are not used. "
            "If a reboot is waiting and the window is off, the alert stays until someone restarts the machine."
        ),
        aliases=("reboot-window",),
    ),
    Topic(
        id="tls-source",
        title="HTTPS certificate",
        what="The lock icon comes from a certificate. It can be a public Let's Encrypt certificate, a certificate from your company CA, or one this server signs for itself.",
        when="Use the public certificate when the hostname is on the internet and ports 80 and 443 can answer the challenge. Use the company CA when a private hostname must be trusted by office computers.",
        tip="TLS is limited to versions 1.2 and 1.3. The setup wizard itself stays on localhost and is not the staff certificate.",
        more=(
            "A public certificate renews by itself while port 80 is reachable. "
            "A company certificate is a file you place at /etc/wingman/tls. An internal certificate is trusted only by browsers you configure. "
            "Staff chat is the service on 443. The wizard port is not published to the office network."
        ),
        aliases=("certificate-source", "acme"),
    ),
)


def _opt(id_: str, title: str, pros: tuple[str, ...], cons: tuple[str, ...], recommended: bool = False) -> Option:
    if not 2 <= len(pros) <= 4 or not 2 <= len(cons) <= 4:
        raise ValueError(f"{id_} needs 2 to 4 pros and 2 to 4 cons")
    for line in pros + cons:
        if len(line.split()) < 4:
            raise ValueError(f"{id_} has a tradeoff that is too short: {line}")
    return Option(id=id_, title=title, pros=pros, cons=cons, recommended=recommended)


OPTIONS: dict[str, tuple[Option, ...]] = {
    "welcome": (
        _opt(
            "private-server",
            "Keep the assistant on this server",
            (
                "Chats and staff files stay on this machine instead of a public chatbot.",
                "There is no per-person fee to a model company.",
                "You choose who can sign in, and optional tools stay off until you enable them.",
            ),
            (
                "You patch the server, the disks, and any graphics card.",
                "Answer quality depends on the hardware you bought, not on a vendor's largest model.",
                "Power, backups, and disk space are your ongoing cost.",
            ),
            recommended=True,
        ),
        _opt(
            "public-chatbot",
            "Use a public chatbot instead",
            (
                "No server to host, and someone else pays the power bill.",
                "The model is often stronger than a small office graphics card.",
                "It is faster to try on a laptop.",
            ),
            (
                "Prompts and files leave the building.",
                "A vendor outage or policy change takes the tool away.",
                "Per-person fees add up, and private records do not belong there.",
            ),
        ),
    ),
    "hardware": (
        _opt(
            "trust-suggestion",
            "Accept the model that fits",
            (
                "The list only includes models that fit memory, disk, and the number of people.",
                "A model that does not fit is slow or will not start.",
                "The same check is available from the command line later.",
            ),
            (
                "The guess about how many people chat at once changes the result.",
                "Unusual hardware can be misread, so glance at the memory and graphics lines.",
                "You still need a backup. A good fit does not protect the disk.",
            ),
            recommended=True,
        ),
        _opt(
            "pick-another",
            "Pick another model in the list",
            (
                "Every name in the list passed the same fit, tool, and document-length checks.",
                "Choose smaller when you need speed, or larger when the writing must be stronger.",
                "Switching later does not erase chats.",
            ),
            (
                "A larger model leaves less room for people chatting at the same time.",
                "A smaller model is weaker on long reports and tool use.",
                "Names that were turned away were turned away for a reason. Do not force them.",
            ),
        ),
    ),
    "engine": (
        _opt(
            "ollama",
            "Ollama",
            (
                "Simpler to run, and the right start when only a few people chat at once.",
                "Uses less disk than keeping a second engine, and it also builds the search index.",
                "The model API is not published on the office network, and create, push, and delete are blocked.",
            ),
            (
                "Replies queue when several people send messages in the same minute.",
                "You maintain the GGUF downloads. A pinned digest avoids a floating tag, but a large file still takes time.",
                "It is not the fast path for a busy department.",
            ),
            recommended=True,
        ),
        _opt(
            "vllm",
            "vLLM",
            (
                "Keeps up better when many people chat at the same time.",
                "Weights are pinned to a known publisher and a revision, remote code is off, and an API key stays inside the network.",
                "No per-message fee. The cost is the graphics card you already have.",
            ),
            (
                "Needs a recent NVIDIA card. A CPU-only machine cannot use it.",
                "Uses more graphics memory, so a larger model leaves less room for extra people.",
                "More to update and scan than Ollama alone.",
            ),
        ),
        _opt(
            "both",
            "Both Ollama and vLLM",
            (
                "You can switch the chat engine later without reinstalling or deleting chats.",
                "Ollama stays available for the search index even when chat uses vLLM.",
                "A failed vLLM start does not remove the Ollama copy.",
            ),
            (
                "Downloads two copies of the weights, so the first setup costs more disk and time.",
                "Two engines mean two things to patch, scan, and back up.",
                "The graphics card is shared, so running both at once can make each one slower.",
            ),
        ),
    ),
    "quantization": (
        _opt(
            "q4-gguf",
            "4-bit GGUF (Q4_K_M)",
            (
                "About a quarter of the memory of the full model, so a normal server can run it.",
                "This is the Ollama format, and it is fast enough for office writing.",
                "The file stays on this machine. You are not paying a per-token fee.",
            ),
            (
                "Answers are a little less exact than a full-size model.",
                "A very small 4-bit model is cheap and weak at long reports.",
                "You still download and store the file, and a larger one needs more disk.",
            ),
            recommended=True,
        ),
        _opt(
            "awq",
            "4-bit AWQ",
            (
                "The 4-bit format vLLM is set up to serve, with good speed for several users.",
                "Loaded as safetensors from a pinned revision. Remote code stays off.",
                "Fits a serious graphics card that cannot hold the full model.",
            ),
            (
                "Needs vLLM and an NVIDIA card. Ollama does not use this file.",
                "Still less exact than an uncompressed model, especially on fiddly facts.",
                "The download is another supply-chain item you keep pinned and scan.",
            ),
        ),
        _opt(
            "gptq",
            "4-bit GPTQ",
            (
                "Another 4-bit package some publishers ship when an AWQ file is missing.",
                "Similar memory savings, so the same card can hold it.",
                "Still local, with no token bill.",
            ),
            (
                "This installer prefers AWQ. A GPTQ-only repository is not in the default list.",
                "Quality and speed vary more between publishers than Q4_K_M does.",
                "Keeping both GGUF and GPTQ means two large files to store and verify.",
            ),
        ),
        _opt(
            "full-weights",
            "8-bit or full weights",
            (
                "The most exact copy, with no 4-bit rounding.",
                "Better when a wrong word would be costly and the graphics card is huge.",
                "No quantizer-specific bugs to track.",
            ),
            (
                "Often about four times the memory and disk, so most office servers cannot hold it.",
                "Slower to download and more power to keep loaded.",
                "Wingman does not offer this size. The catalog stays on 4-bit so the server can actually run.",
            ),
        ),
    ),
    "users": (
        _opt(
            "pilot",
            "A pilot, one or two people",
            (
                "Less memory is reserved per person, so a larger model may fit.",
                "A mistake affects fewer staff, and power use stays low.",
                "A good way to learn the tool before a department depends on it.",
            ),
            (
                "This number is not a security limit. Extra people can still sign in and wait.",
                "The model that fit for one person may be tight when you raise the number later.",
                "It understates an office that already shares the assistant through the day.",
            ),
        ),
        _opt(
            "department",
            "A department, about four people at once",
            (
                "Matches a normal office, where a handful of people type at once, not all fifty accounts.",
                "Leaves a practical model size on one graphics card.",
                "The picker reserves room for that many long documents.",
            ),
            (
                "If the real rush is bigger, replies slow down or the model fails to load.",
                "You maintain the guess. The software does not count live users and resize itself.",
                "Raising it later can push you onto a smaller, weaker model.",
            ),
            recommended=True,
        ),
        _opt(
            "busy",
            "A busy hour, eight or more",
            (
                "Honest if a whole team chats together. Models that cannot hold them are turned away.",
                "Pushes the suggestion toward vLLM, which is built for a queue.",
                "Avoids a surprise failure on the first busy morning.",
            ),
            (
                "The suggested model gets smaller, or you need a bigger graphics card.",
                "More reserved memory means more hardware cost and power for the same writing quality.",
                "A high number on a small machine can leave no model that fits.",
            ),
        ),
    ),
    "vision": (
        _opt(
            "vision-off",
            "Text documents only",
            (
                "The chat model stays smaller and faster.",
                "Ordinary Word files and text PDFs do not need a picture model.",
                "Fewer weights to download, store, and scan.",
            ),
            (
                "Photos of paper and scanned packets are not read by the chat model.",
                "Someone may paste an image and get a weak answer.",
                "You turn it on later if the office lives on scans, and that is a larger download.",
            ),
            recommended=True,
        ),
        _opt(
            "vision-on",
            "Scans and photos of pages",
            (
                "The assistant can look at a picture of a page while answering.",
                "Pairs with Docling, which recognizes letters in a scan.",
                "The image stays on this server. It is not sent to a cloud vision service.",
            ),
            (
                "Vision models are larger, slower, and use more graphics memory.",
                "A machine that cannot hold one will say so, and you may lose the text model you wanted.",
                "Pictures of private records sit in memory while they are processed.",
            ),
        ),
    ),
    "organization": (
        _opt(
            "office-name",
            "Use the name staff already say",
            (
                "People see a label they recognize on Wingman pages and documents.",
                "Changing it later does not move files or permissions.",
                "It is not sent to a model vendor.",
            ),
            (
                "A joke name becomes the product name people see every day.",
                "The name does not grant or deny access. Groups do that.",
                "Do not put a secret in it. It is a label, and it is stored with the settings.",
            ),
            recommended=True,
        ),
    ),
    "branding": (
        _opt(
            "brand-plain",
            "Keep the plain wordmark",
            (
                "Nothing is uploaded, and the pages still name the office.",
                "The chat product keeps the Open WebUI name and logo.",
                "You can add a logo later from the admin console.",
            ),
            (
                "Staff see Wingman until you set the office name.",
                "There is no custom icon in the browser tab yet.",
                "Generated documents use the plain name and a dark blue.",
            ),
            recommended=True,
        ),
        _opt(
            "brand-custom",
            "Add the office logo and colors",
            (
                "The admin console, alerts, and documents use the office name.",
                "Light and dark logos are checked, size limited, and scanned.",
                "Colors that are too light on white are refused.",
            ),
            (
                "An SVG with a script or an outside address is refused.",
                "The chat page still shows Open WebUI unless an exception is recorded.",
                "A large image is refused before it is stored.",
            ),
        ),
        _opt(
            "brand-exception",
            "Record a license exception",
            (
                "A deployment of 50 or fewer end users may change the chat name.",
                "Written permission or an enterprise license is the other path.",
                "Wingman stores the reference you type and does not send it.",
            ),
            (
                "The pinned chat program still appends (Open WebUI) to the name.",
                "The chat favicon and logo files in that image are not replaced.",
                "The institution logo is not placed beside the Open WebUI logo.",
            ),
        ),
    ),
    "break-glass": (
        _opt(
            "keep-admin",
            "Keep one emergency admin",
            (
                "You can still sign in when the directory is down.",
                "The password is stored root-only and is not shown on this page.",
                "Local signup stays off, so strangers cannot create accounts.",
            ),
            (
                "Anyone with that password is an administrator. Do not use it as a daily login.",
                "Root on the server can still read the database. The account does not hide the disk.",
                "Losing the password file is a recovery chore. Keep a sealed copy with your other secrets.",
            ),
            recommended=True,
        ),
    ),
    "sign-in": (
        _opt(
            "entra",
            "Microsoft Entra ID",
            (
                "Staff use the Microsoft button they already know, including accounts synced from on-premises AD.",
                "This server does not store their passwords.",
                "Group names in the sign-in token can match folder names.",
            ),
            (
                "Sign-in stops when Microsoft cannot be reached.",
                "The client secret on this server must stay root-only, and you rotate it when staff leave the app.",
                "A wrong group claim maps people to the wrong folder. Test the names before go-live.",
            ),
            recommended=True,
        ),
        _opt(
            "ldap",
            "On-premises Active Directory (LDAPS)",
            (
                "Passwords stay on your domain controllers.",
                "Works when Entra is not the front door.",
                "LDAPS on port 636 encrypts the lookup, and the bind account only needs to read users and groups.",
            ),
            (
                "You run and patch the domain controllers yourselves.",
                "The bind account is a standing key. Keep it read-only and rotate the password.",
                "Plain LDAP on port 389 is not offered, so a controller without TLS cannot be used.",
                "Password sign-in also needs an authenticator code. Entra checks Microsoft MFA instead.",
            ),
        ),
        _opt(
            "later",
            "Not yet, emergency admin only",
            (
                "Finish setup before the directory ticket is done.",
                "Only the emergency admin can sign in, which is a small door.",
                "You can attach Entra or LDAPS later without reinstalling.",
            ),
            (
                "Staff cannot use their work accounts yet.",
                "Sharing the emergency password would undo the point of it.",
                "Folders exist, but nobody is in the groups until the directory is connected.",
            ),
        ),
    ),
    "groups": (
        _opt(
            "per-group",
            "One folder per real directory group",
            (
                "A file is searchable only by people in that group.",
                "Matches how the office already grants access.",
                "Deny is the default. There is no everyone folder unless you opt in later.",
            ),
            (
                "The folder name must match the Entra display name or the Active Directory CN.",
                "Someone who leaves their last group can keep old access until you run sync-groups.",
                "More folders to watch than one shared pile, which is the point and also the maintenance.",
            ),
            recommended=True,
        ),
        _opt(
            "everyone",
            "One folder the whole office can read",
            (
                "Simple if every staff member may truly see every file.",
                "One drop location to explain.",
                "Less group setup on the first day.",
            ),
            (
                "Wingman does not create that folder unless you set allow_public on purpose.",
                "One over-broad group leaks every file dropped there later.",
                "It fights deny-by-default. Use it only when the whole office is one audience.",
            ),
        ),
    ),
    "m365": (
        _opt(
            "m365-off",
            "Leave Microsoft 365 disconnected",
            (
                "Mail and files stay in Microsoft until you mean to connect them.",
                "No Graph secret to store on day one, and one less app to patch.",
                "A smaller path from the assistant into people's inboxes.",
            ),
            (
                "People cannot ask about their own inbox from chat.",
                "Some will paste mail into the chat instead, which is easy to do too broadly.",
                "Adding it later is another change window.",
            ),
            recommended=True,
        ),
        _opt(
            "m365-on",
            "Let people read their own mail and files",
            (
                "A person can ask about their own Outlook, calendar, and SharePoint or OneDrive files.",
                "Scopes are read-only. There is no send, delete, or edit.",
                "Each person approves their own account. One user does not get another's token.",
            ),
            (
                "Mailbox text can land in the local chat log. Treat that log as sensitive.",
                "The app registration is another secret to rotate.",
                "Leave the group list blank or the tool is offered before you have decided who should have it.",
                "Work and school accounts only. Personal Outlook.com is not supported.",
            ),
        ),
        _opt(
            "m365-drafts",
            "Also save Outlook drafts",
            (
                "A reply can be saved as a draft in the signed-in person's own mailbox.",
                "Mail.ReadWrite is requested only for that draft opt-in.",
                "The draft is saved. Wingman never sends the message.",
            ),
            (
                "The extra scope can create and edit drafts, so turn it on only for groups that asked.",
                "A draft still sits in Outlook until the person sends it themselves.",
                "Personal Outlook.com is not supported. This stays a work or school account.",
            ),
        ),
    ),
    "copilot": (
        _opt(
            "copilot-off",
            "Leave office files, meetings, and spreadsheets off",
            (
                "Chat stays a conversation until you decide people should create files.",
                "No meeting audio is stored until a group is allowed to upload it.",
                "Mailbox text is not copied into a generated document by this feature.",
            ),
            (
                "People will make the same files by hand in Word, Excel, or PowerPoint.",
                "Meeting notes stay in whatever tool the office already uses.",
                "A spreadsheet question means leaving the assistant and opening the file.",
            ),
            recommended=True,
        ),
        _opt(
            "copilot-office",
            "Let a group create office files",
            (
                "A person can download a Word, Excel, PowerPoint, or PDF file from chat.",
                "Text taken from the library is limited to documents that person's groups may see.",
                "The file is virus-scanned and kept with that person's own files.",
            ),
            (
                "A generated file can still contain sensitive text the person chose to include.",
                "Company templates are optional and have to be uploaded by an administrator.",
                "The slim chat image uses a small local writer until the pinned libraries are installed there.",
            ),
        ),
        _opt(
            "copilot-meetings",
            "Let a group upload meeting recordings",
            (
                "Audio and video stay on this server and follow the chat retention window.",
                "Speech to text is the local faster-whisper engine, with a GPU when one is present.",
                "The page says the CPU is slower, and that figure is a planning estimate.",
            ),
            (
                "The base model weights are not in the package and are not downloaded for you.",
                "Speaker names are not labeled, because no trusted local diarization option is enabled.",
                "A long recording on CPU can take several times the length of the meeting.",
            ),
        ),
        _opt(
            "copilot-mail",
            "Let a group ask about their own mail",
            (
                "Inbox summaries and meeting times use the signed-in person's own mailbox.",
                "One person cannot open another person's mail with this feature.",
                "Nothing is sent. A draft stays a draft unless that person sends it in Outlook.",
            ),
            (
                "Mailbox text can be copied into the local chat, so treat that log as sensitive.",
                "Outlook drafts need a separate Mail.ReadWrite opt-in and still never send.",
                "This process does not call Microsoft. The existing connector does, with that person's token.",
            ),
        ),
        _opt(
            "copilot-analysis",
            "Let a group ask questions about a spreadsheet",
            (
                "A CSV or Excel file can be scanned, charted, and downloaded as a result.",
                "The fixed script is what the sandboxed runner would run, and it has no network.",
                "The person can ask to see the code before trusting the answer.",
            ),
            (
                "This page answers from the file directly and does not start the container in a test.",
                "Charts on this page are a simple local picture. The runner script draws the full chart.",
                "A spreadsheet can hold private numbers, and the result file is kept for that person.",
            ),
        ),
    ),
    "docling": (
        _opt(
            "docling-on",
            "Read office files with Docling",
            (
                "Word, PowerPoint, Excel, PDF, and many scans become searchable, including headings and tables.",
                "Conversion stays on this server. The file is not sent to a conversion website.",
                "This is the normal office install.",
            ),
            (
                "Scans are slow because optical character recognition reads letters out of pictures.",
                "It uses CPU and several gigabytes of memory, and the first document may download a model.",
                "Files over 20 MB or 100 pages are refused, so huge packets need to be split.",
            ),
            recommended=True,
        ),
        _opt(
            "docling-off",
            "Skip Docling and index plain text only",
            (
                "A smaller, faster install with less CPU reserved.",
                "Fine for a tiny test that only has plain text.",
                "One less container to patch, and fewer outbound downloads.",
            ),
            (
                "Office files are poorly searched or skipped, and tables and scans are lost.",
                "Staff will think the shared folder is broken.",
                "This is how the automated test stays small, not how an office should run.",
            ),
        ),
    ),
    "code-runner": (
        _opt(
            "code-on",
            "Keep the locked code runner",
            (
                "Small calculations and spreadsheets run in a box with no internet.",
                "gVisor, a read-only disk, and a memory cap limit the blast radius.",
                "It stays admin-only until you grant a group, so the default is closed.",
            ),
            (
                "Code can still be wrong and mislead a report. The sandbox does not make the math true.",
                "It is another container to update.",
                "A brand-new container for every run would need the Docker socket, which this server does not hand out.",
            ),
            recommended=True,
        ),
        _opt(
            "code-off",
            "Do not run code on the server",
            (
                "No code executes here at all.",
                "Less CPU reserved, and one less sandbox to explain.",
                "A smaller install for a test machine.",
            ),
            (
                "The assistant cannot check arithmetic or build a table in a locked box.",
                "People paste numbers into chat and hope.",
                "Turning the runner off does not stop the model from writing code. It only stops that code from running.",
            ),
        ),
    ),
    "searxng": (
        _opt(
            "search-off",
            "Leave web search off",
            (
                "Questions stay inside your documents. Search words do not leave the building.",
                "Nothing extra to allow through the firewall.",
                "Less for staff to misuse on a private folder.",
            ),
            (
                "The assistant cannot look up a public fact.",
                "People will use a personal browser instead, outside this server.",
                "Some answers will be stale until you enable search on purpose.",
            ),
            recommended=True,
        ),
        _opt(
            "search-on",
            "Enable SearXNG",
            (
                "Public web pages can support an answer.",
                "The search box itself stays on this server and does not build an advertising profile.",
                "You can limit it to one group after install.",
            ),
            (
                "The words in the question are sent to public search engines.",
                "Do not enable it beside private records if the question would include those records.",
                "Search hosts are not on the default allowlist, and the feature stays off for users until you grant a group.",
            ),
        ),
    ),
    "n8n": (
        _opt(
            "n8n-off",
            "Leave n8n off",
            (
                "No automation engine with a history of serious security bugs.",
                "No extra license question for a tool you are not using.",
                "Chat and folders cover the usual office tasks with less to back up.",
            ),
            (
                "Scheduled jobs and multi-step workflows stay manual.",
                "An admin who later wants n8n has another change to plan.",
                "Some integrations will be missing until then.",
            ),
            recommended=True,
        ),
        _opt(
            "n8n-on",
            "Enable n8n for internal workflows",
            (
                "An administrator can build scheduled tasks on this server.",
                "It is not on the public chat address. Code, Git, SSH, and shell nodes are disabled.",
                "Internal business use fits the license.",
            ),
            (
                "The Sustainable Use License is not standard open source. You cannot resell n8n or host it for other organizations.",
                "Workflows move data, and n8n needs prompt patching when advisories appear.",
                "Only an admin who can sign in on the server should open it. It listens on 127.0.0.1 port 5678.",
            ),
        ),
    ),
    "domain": (
        _opt(
            "ip-only",
            "Open the server by its address",
            (
                "Works the moment setup finishes. No DNS ticket.",
                "Fine for a short pilot on a trusted local network.",
                "There is no certificate to renew while you stay on the raw address.",
            ),
            (
                "No lock icon. The address is easy to mistype and hard to remember.",
                "Browsers warn once you care about HTTPS, and the Entra redirect should not stay on a raw address.",
                "A poor long-term name to put on a poster or in a bookmark.",
            ),
        ),
        _opt(
            "https",
            "Add a hostname and HTTPS",
            (
                "Staff get a name they remember and a normal lock icon.",
                "Caddy requests the certificate once DNS points here.",
                "The Entra redirect can be the real hostname.",
            ),
            (
                "Needs a DNS record, and ports 80 and 443 must stay open. Port 80 is only for the certificate challenge and the redirect.",
                "You update the Microsoft redirect when the name changes.",
                "A wrong DNS record means a failed certificate, not a silent success.",
            ),
            recommended=True,
        ),
    ),
    "review": (
        _opt(
            "install-now",
            "Install when the review matches the office",
            (
                "The settings on this page are the ones that will be written.",
                "Secrets are not printed. The same installer covers the wizard and a config file.",
                "You can change the engine later without deleting chats.",
            ),
            (
                "The first model download is slow and uses a lot of disk.",
                "A wrong group name decides who sees which files. Fix that before you install.",
                "Undoing a bad install is a restore from backup, not an undo button.",
            ),
            recommended=True,
        ),
        _opt(
            "go-back",
            "Go back and fix a choice",
            (
                "Group names and the sign-in method are cheaper to fix now than after people use the folders.",
                "Nothing is downloaded until you install.",
                "You keep the emergency admin and the model suggestion while you correct the rest.",
            ),
            (
                "Setup is not finished, so staff cannot sign in yet.",
                "Waiting does not patch the server. The machine stays as it is.",
                "If the only issue is a hostname, you can add HTTPS after install instead of blocking on it.",
            ),
        ),
    ),
    "clamav": (
        _opt(
            "clamav-on",
            "Scan every dropped file first",
            (
                "A file is scanned before Docling or the search index reads it.",
                "Infected files are skipped and are not sent to an outside scanner.",
                "This is the control a shared drop folder needs.",
            ),
            (
                "Signature updates need a path to the ClamAV mirrors, which is one of the few allowed outbound connections.",
                "Scans add delay and CPU, and a brand-new virus can pass until signatures update.",
                "If the scanner is required and it is down, ingest stops. That is the safe failure, and the folder goes quiet.",
            ),
            recommended=True,
        ),
        _opt(
            "clamav-off",
            "Skip the virus scan",
            (
                "Ingest would be faster and use less CPU.",
                "No signature download to allow.",
                "One less container to run.",
            ),
            (
                "Malware in a drop folder would be parsed by the document tools.",
                "That is a direct path from a shared folder into the indexer.",
                "Wingman does not offer this switch. The speed is not worth the file.",
            ),
        ),
    ),
    "restic": (
        _opt(
            "backup-on",
            "Encrypted restic backups",
            (
                "The database and shared folders are encrypted in the backup.",
                "An update refuses to continue until a backup has been made.",
                "Older snapshots can roll back a bad day, and the password is not printed.",
            ),
            (
                "The default repository is on this same server. Copy it off the machine or a dead disk takes the backup too.",
                "A restore needs the password you stored in the root-only environment file.",
                "Backups use disk space and a short database dump. Schedule them. They are not instant.",
            ),
            recommended=True,
        ),
        _opt(
            "backup-off",
            "No backup",
            (
                "No backup password to manage.",
                "The disk is not spent on snapshot copies.",
                "Updates would be shorter if the prompt were ignored.",
            ),
            (
                "A bad update or a dead disk deletes chats and files.",
                "wingman update stops until a backup runs. There is no skip.",
                "There is no second copy. This path is described so the cost is clear, and it is not offered.",
            ),
        ),
    ),
    "kuma": (
        _opt(
            "kuma-on",
            "Watch services with Uptime Kuma",
            (
                "An admin can see whether chat, the database, or search is down.",
                "It does not receive the chats. It only checks health.",
                "It listens on 127.0.0.1 port 3001 and asks for the admin password.",
            ),
            (
                "Another service to patch, even though staff never see it.",
                "It is not a security monitor and will not catch a bad prompt or a leaked file.",
                "You open it from the server or an SSH tunnel. It is not on the office network.",
            ),
            recommended=True,
        ),
        _opt(
            "kuma-off",
            "No status page",
            (
                "One less web app, even on localhost.",
                "Less memory, and one less password prompt.",
                "Fine for a short automated test.",
            ),
            (
                "Outages show up as staff complaints instead of a status line.",
                "A quiet database failure takes longer to notice.",
                "A normal install starts Kuma for that reason. Skipping it is for the test, not the office.",
            ),
        ),
    ),
    "reranker": (
        _opt(
            "rerank-on",
            "Re-rank search hits when the computer has room",
            (
                "A second small model puts the best paragraph first, which helps long folders.",
                "The weights are pinned to one Hugging Face revision.",
                "It does not open folders the person is not allowed to see.",
            ),
            (
                "Extra memory next to the chat model. Small machines skip it on purpose.",
                "Another download to verify and another model to keep patched.",
                "Little gain when every folder is already short.",
            ),
            recommended=True,
        ),
        _opt(
            "rerank-off",
            "Skip the reranker",
            (
                "More memory left for the chat model.",
                "A faster, smaller install.",
                "Fine when the computer is tight or the folders are short.",
            ),
            (
                "The first search hits are more often the wrong paragraph.",
                "Answers then cite a weaker passage from a long policy.",
                "You notice the gap only after people rely on the folder.",
            ),
        ),
    ),
    "updates": (
        _opt(
            "pinned-update",
            "Pinned update, backup, then yes",
            (
                "You see the changelog and advisory links before anything moves.",
                "A backup runs first, and you type yes. Digests are refused if a tag has moved.",
                "Ubuntu security patches can still install themselves. Container images never do.",
            ),
            (
                "You have to schedule the update. A new image does not arrive on its own.",
                "The digest check needs the registry to be reachable.",
                "A missed month leaves known bugs in place until you run wingman update.",
            ),
            recommended=True,
        ),
        _opt(
            "floating-update",
            "Automatic container updates",
            (
                "Sounds easier, because containers would track whatever was published today.",
                "No digest to read and no prompt to answer.",
                "No one has to remember a monthly command.",
            ),
            (
                "A bad or compromised publish becomes the running image.",
                "Watchtower is not installed, on purpose. It would skip the backup and the advisory list.",
                "Wingman refuses this path. Operating-system patches stay on. Container tags do not float.",
            ),
        ),
    ),
    "luks": (
        _opt(
            "luks-tpm2",
            "Unlock with the TPM at boot",
            (
                "The server comes back after a power cut without someone at the console.",
                "The disk is still encrypted at rest, which is the safe-harbor control.",
                "A recovery key is printed once, so a dead TPM does not throw the data away.",
            ),
            (
                "Someone with the machine and a working TPM can boot it without a typed secret.",
                "TPM setup fails on a virtual machine that does not expose one.",
                "You still have to store the recovery key offline and not in the chat log.",
            ),
            recommended=True,
        ),
        _opt(
            "luks-passphrase",
            "Type a passphrase at boot",
            (
                "The disk stays locked until a person who knows the phrase is present.",
                "A stolen server does not unlock just because the TPM chip is still inside.",
                "The same recovery key exists, printed once, for a forgotten phrase.",
            ),
            (
                "A reboot waits until someone is on site or on the console.",
                "A shared passphrase is easy to leak if it is stored in a ticket.",
                "Night patches that need a reboot will sit until that person arrives.",
            ),
        ),
    ),
    "offbox": (
        _opt(
            "offbox-local",
            "Keep logs and backups on this server",
            (
                "Nothing leaves until you name a SIEM or a backup share.",
                "There is no hostname to get wrong on the first day.",
                "The encrypted backup and the audit chain are still here for the evidence pack.",
            ),
            (
                "A dead disk takes the only copy of the backup with it.",
                "A security office cannot see alerts until they open this machine.",
                "You should add a second copy once a destination exists.",
            ),
            recommended=True,
        ),
        _opt(
            "offbox-syslog",
            "Also forward audit logs to syslog",
            (
                "A SIEM can keep a copy you do not control on this disk.",
                "Tampering with the local file does not erase the remote copy.",
                "The forward uses TLS on port 6514 once you set the host.",
            ),
            (
                "A wrong host, or a host you do not run, receives staff audit records.",
                "You have to name the server. Wingman does not guess one.",
                "The local chain still has to verify. Syslog is a copy, not a replacement.",
            ),
        ),
        _opt(
            "offbox-sftp",
            "Also store backups on SFTP",
            (
                "The encrypted repository can live on a NAS you already have.",
                "The repository password is separate from the disk encryption key.",
                "A weekly restore test can read that copy.",
            ),
            (
                "The SFTP account is another secret to store and rotate.",
                "A wide-open share would put the backup where more people can read it.",
                "The host is not guessed. Until you name it, backups stay local.",
            ),
        ),
    ),
    "content-log": (
        _opt(
            "content-off",
            "Do not store prompts and answers",
            (
                "The log shows who accessed which record, which is what a disclosure record needs.",
                "Chat wording is not copied into a second archive.",
                "Less sensitive text sits on disk if the log is exported.",
            ),
            (
                "You cannot replay the exact words later during an investigation.",
                "A complaint about an answer needs the person and the document, not a transcript.",
                "Turning it on later does not recover chats that were never stored.",
            ),
            recommended=True,
        ),
        _opt(
            "content-on",
            "Store prompts for some groups",
            (
                "Investigators can read what was asked, not only which file was opened.",
                "It can be limited to groups you name, rather than the whole office.",
                "Redaction still strips social security numbers, dates of birth, and card numbers.",
            ),
            (
                "The log becomes a second copy of student or staff writing.",
                "Exports and backups now carry that text, so hold them more tightly.",
                "It is more than FERPA asks for, and it is easy to leave on too wide.",
            ),
        ),
    ),
    "retention": (
        _opt(
            "chats-365",
            "Keep chats for 365 days",
            (
                "A year covers a school year and the questions people still look up.",
                "The nightly job deletes older chats and records the count, not the text.",
                "Legal hold can stop that deletion for a person or a library.",
            ),
            (
                "A year of chats is a year of sensitive text if content logging is also on.",
                "Your records officer may require a shorter or longer schedule.",
                "Disk use grows until the first purge catches up.",
            ),
            recommended=True,
        ),
        _opt(
            "chats-90",
            "Keep chats for 90 days",
            (
                "A shorter window reduces how much chat text you hold.",
                "People still have a season of history.",
                "The same legal hold can freeze a chat that must stay.",
            ),
            (
                "Staff lose older answers they expected to find.",
                "It may be shorter than the records schedule you have to follow.",
                "You will be asked to explain the choice to the records officer.",
            ),
        ),
        _opt(
            "chats-30",
            "Keep chats for 30 days",
            (
                "The smallest practical history for a pilot.",
                "Less text to include in a disclosure or a backup.",
                "A hold still overrides the clock.",
            ),
            (
                "People lose a conversation they needed a month later.",
                "It is often shorter than an education-records schedule.",
                "Support questions become harder because the chat is already gone.",
            ),
        ),
        _opt(
            "chats-never",
            "Do not delete chats on a schedule",
            (
                "Nothing is purged by the nightly job.",
                "A long project can keep its thread.",
                "You can still delete one chat by hand, or place a hold.",
            ),
            (
                "Disk and backup size grow without a cap.",
                "You keep data you may have been required to delete.",
                "A records request gets larger every month.",
            ),
        ),
        _opt(
            "audit-6",
            "Keep audit logs for 6 years",
            (
                "Six years covers a HIPAA-style log schedule and a long disclosure record.",
                "The hash chain is what an auditor samples.",
                "Logs compress after 30 days so the disk stays smaller.",
            ),
            (
                "You are storing security logs for a long time, and they must stay access-controlled.",
                "A shorter state schedule has to be a deliberate change, not an accident.",
                "The floor is one year. Six is the default, not a legal opinion.",
            ),
            recommended=True,
        ),
        _opt(
            "audit-1",
            "Keep audit logs for 1 year",
            (
                "The shortest retention the installer will accept.",
                "Less log disk than the six-year default.",
                "The chain and the daily seal work the same way.",
            ),
            (
                "A disclosure record may need to last as long as the education record.",
                "You will likely be asked to justify the short window.",
                "Extending it later does not restore logs you already purged.",
            ),
        ),
    ),
    "alerts": (
        _opt(
            "alerts-dashboard",
            "Show alerts on the admin dashboard",
            (
                "Alerts stay on this server and need no mail account.",
                "A virus hit, a stale signature, and a break-glass login show up in one place.",
                "It still works when the mail relay is down.",
            ),
            (
                "Nobody sees it unless an admin opens the page.",
                "An overnight failure can wait until morning.",
                "Add mail later if the security office wants a push.",
            ),
            recommended=True,
        ),
        _opt(
            "alerts-smtp",
            "Also email an SMTP relay",
            (
                "The security office gets the same alerts without signing in.",
                "A full disk or a failed restore is harder to miss.",
                "The dashboard banner remains, so mail is an extra channel.",
            ),
            (
                "You must provide a relay you control. Wingman does not pick one.",
                "Alert text can mention a file name, so the mailbox is sensitive.",
                "A broken relay looks like a quiet system unless the banner is checked.",
            ),
        ),
    ),
    "reboot": (
        _opt(
            "reboot-off",
            "Do not reboot by itself",
            (
                "A kernel patch cannot restart the office in the middle of the day.",
                "The dashboard says when a reboot is waiting.",
                "You choose a maintenance window that fits the building.",
            ),
            (
                "A patched kernel is not running until someone restarts the server.",
                "The alert can be ignored, and the old kernel stays exposed.",
                "You need a person who is allowed to reboot.",
            ),
            recommended=True,
        ),
        _opt(
            "reboot-sun",
            "Reboot on Sunday at 3:00 if a patch needs it",
            (
                "Kernel security patches actually start running.",
                "Sunday at 3:00 is a quiet hour for many offices.",
                "The reboot happens only when the system says one is required.",
            ),
            (
                "Anyone working at that hour loses the assistant until it boots.",
                "A disk passphrase, if you picked one, will wait at the console.",
                "A failed boot is an after-hours problem.",
            ),
        ),
    ),
    "tls-source": (
        _opt(
            "tls-acme",
            "Public certificate from Let's Encrypt",
            (
                "Browsers trust it without extra setup on each computer.",
                "Caddy renews it while port 80 can answer the challenge.",
                "TLS is limited to versions 1.2 and 1.3.",
            ),
            (
                "The hostname must be reachable on the internet for the challenge.",
                "Port 80 stays open for that renewal, then redirects to HTTPS.",
                "A private-only name cannot get this certificate.",
            ),
            recommended=True,
        ),
        _opt(
            "tls-company",
            "Certificate from the company CA",
            (
                "Office computers that already trust the company CA get a lock icon.",
                "The name does not have to be on the public internet.",
                "You control issuance and revocation.",
            ),
            (
                "Someone has to renew the file before it expires.",
                "A computer that does not trust the CA shows a warning.",
                "The certificate and key are files you must place and protect.",
            ),
        ),
        _opt(
            "tls-internal",
            "Certificate signed by this server",
            (
                "Works before a company CA or a public name exists.",
                "No account with a certificate vendor.",
                "Still limits TLS to versions 1.2 and 1.3.",
            ),
            (
                "Every browser warns until you install the CA, which people skip.",
                "It is a poor fit once staff use the assistant from many computers.",
                "Replacing it later means another change window.",
            ),
        ),
    ),
    "sessions": (
        _opt(
            "session-8",
            "Stay signed in for 8 hours",
            (
                "Covers a normal workday without a new sign-in at lunch.",
                "Multi-factor authentication is asked once, at sign-in.",
                "A shorter day limits a laptop that was left unlocked.",
            ),
            (
                "An evening shift that runs past eight hours must sign in again.",
                "The directory is still checked every 15 minutes in the background.",
                "A stolen laptop stays usable until idle time or this limit.",
            ),
            recommended=True,
        ),
        _opt(
            "session-10",
            "Stay signed in for 10 hours",
            (
                "Covers a long office day without another authenticator prompt.",
                "The background directory check still updates groups during the day.",
                "People are not sent back to the sign-in page every 15 minutes.",
            ),
            (
                "A lost laptop stays signed in longer than the eight hour default.",
                "Open WebUI must be restarted before a longer token is issued.",
                "Idle timeout still signs out a browser that sits unused.",
            ),
        ),
        _opt(
            "session-12",
            "Stay signed in for 12 hours",
            (
                "Covers a twelve hour shift with one sign-in.",
                "Groups still refresh in the background while the session lasts.",
                "The authenticator is not requested on each refresh.",
            ),
            (
                "A stolen session lasts longer if the idle timeout is also long.",
                "The chat container must restart before new tokens last twelve hours.",
                "It is a poor fit for a shared computer that many people use.",
            ),
        ),
        _opt(
            "idle-30",
            "Sign out after 30 idle minutes",
            (
                "A shared desk is locked sooner after someone walks away.",
                "The workday limit still applies even if they keep moving the mouse.",
                "The choice is stored with the other session settings.",
            ),
            (
                "Someone reading a long document can be signed out mid thought.",
                "They must pass multi-factor authentication again after the idle time.",
                "It does not sign out a session that is still sending requests.",
            ),
        ),
        _opt(
            "idle-60",
            "Sign out after 60 idle minutes",
            (
                "An hour away from the keyboard ends the session.",
                "A normal meeting does not force a new sign-in.",
                "The workday limit still ends the session later the same day.",
            ),
            (
                "A meeting that runs past an hour asks for the authenticator again.",
                "It does not lock the operating system. It only ends this chat session.",
                "A person who keeps a tab open and active is not treated as idle.",
            ),
            recommended=True,
        ),
        _opt(
            "idle-120",
            "Sign out after 120 idle minutes",
            (
                "A long workshop does not interrupt the chat session.",
                "The workday limit still ends the day even if the tab stays active.",
                "Fewer authenticator prompts for people who step away and come back.",
            ),
            (
                "An unattended browser stays usable for two hours.",
                "It is a poor fit for a front desk computer.",
                "A lost laptop has a longer window before idle sign-out.",
            ),
        ),
        _opt(
            "grace-5",
            "Keep last groups for 5 minutes",
            (
                "A removed person loses chat access sooner when the directory is down.",
                "The outage is still written to the audit log.",
                "Last known groups are used only for that short window.",
            ),
            (
                "A brief network blip can pause chat after five minutes.",
                "People stay signed in, but new answers wait until the directory answers.",
                "Five minutes is tight for a domain controller reboot.",
            ),
        ),
        _opt(
            "grace-15",
            "Keep last groups for 15 minutes",
            (
                "A short directory outage does not pause chat during a normal restart.",
                "Last known groups stay in force and the delay is written to the audit log.",
                "After the window, chat pauses and the person stays signed in.",
            ),
            (
                "A person removed from a group can keep the old groups for 15 minutes.",
                "The pause message appears only after the grace window runs out.",
                "It does not end the session. Only a real rejection or a limit does that.",
            ),
            recommended=True,
        ),
        _opt(
            "grace-30",
            "Keep last groups for 30 minutes",
            (
                "A longer directory outage still lets people finish the chat they started.",
                "The audit log records that last known groups were kept.",
                "They are not sent to the sign-in page because the directory is quiet.",
            ),
            (
                "Old groups can remain in force for half an hour.",
                "A disabled account that cannot be confirmed stays usable during that window.",
                "After thirty minutes, chat pauses until the directory answers.",
            ),
        ),
    ),
}


MODEL_OPTIONS: tuple[Option, ...] = (
    _opt(
        "qwen2.5:0.5b",
        "Qwen 2.5 0.5B",
        (
            "Runs on a small CPU, with fast replies and very little disk.",
            "Cheap in power. Useful as a setup test.",
            "Stays on this machine, like every model in the list.",
        ),
        (
            "Weak writing and fragile tool use.",
            "A poor fit for long documents and office reports.",
            "Not enough assistant for a department. Treat it as a test, not the daily model.",
        ),
    ),
    _opt(
        "qwen2.5:1.5b",
        "Qwen 2.5 1.5B",
        (
            "Still small and quick, and a bit clearer than the 0.5B test model.",
            "Low power and disk. Can run without a graphics card if memory is decent.",
            "There is no per-message fee to a model company.",
        ),
        (
            "Still poor at long reports and citations.",
            "Tool calls are less reliable than the 7B.",
            "You will outgrow it, and it is not the model a department should share.",
        ),
    ),
    _opt(
        "qwen2.5:7b",
        "Qwen 2.5 7B",
        (
            "The best balance for most offices: useful writing and tool use without a giant graphics card.",
            "One modest NVIDIA card, or a large CPU box, can hold the 4-bit file.",
            "Well-known weights, pinned in this installer, with no per-message fee.",
        ),
        (
            "Several gigabytes of disk and memory, and slower than the tiny models.",
            "A busy minute needs vLLM, or people wait in a queue.",
            "Not as careful as the 14B and larger models when the writing is hard.",
        ),
        recommended=True,
    ),
    _opt(
        "qwen3:8b",
        "Qwen 3 8B",
        (
            "A stronger writer than Qwen 2.5 7B, and the 4-bit file is about 5.6 GB.",
            "Fits a 10 GB graphics card when one person is answering, which is how Ollama runs.",
            "Tool calling and a long document still work, with no per-message fee.",
        ),
        (
            "The context is shortened on a 10 GB card so the file and the reply both fit.",
            "Several people at full length at once need a larger card or vLLM.",
            "Newer weights, so a department should try a real question before switching everyone.",
        ),
    ),
    _opt(
        "qwen2.5:14b",
        "Qwen 2.5 14B",
        (
            "Clearer writing and better instruction following than the 7B.",
            "Still one graphics card for many offices that have the memory.",
            "Same local setup, with no token bill.",
        ),
        (
            "Roughly twice the disk and memory of the 7B.",
            "Fewer people can chat at once on the same card.",
            "A longer download to verify, and slower replies when the 7B would have been enough.",
        ),
    ),
    _opt(
        "qwen2.5:32b",
        "Qwen 2.5 32B",
        (
            "Much stronger drafts than the mid-size models.",
            "Worth it when the writing has to be right and the graphics card is large.",
            "Still on your machine, so a long private prompt is not billed.",
        ),
        (
            "Needs a big graphics card or it will not load.",
            "Power and hardware cost jump, and fewer people fit in memory at once.",
            "Updates are large files to pull and scan. Maintenance is heavier than the 7B.",
        ),
    ),
    _opt(
        "qwen2.5:72b",
        "Qwen 2.5 72B",
        (
            "The strongest Qwen in this list for hard writing and long instructions.",
            "Best when quality matters more than speed and the graphics cards are already bought.",
            "One local deployment, with no per-seat model fee.",
        ),
        (
            "Very expensive hardware, power, and download time.",
            "Slow to start and slow per reply. A tight disk makes rollback painful.",
            "A large prompt sits in graphics memory while it runs. Protect that machine like a file server.",
        ),
    ),
    _opt(
        "llama3.1:8b",
        "Llama 3.1 8B",
        (
            "A similar size to Qwen 7B, with solid general writing.",
            "A useful alternative if your office already knows Llama.",
            "Local and 4-bit, so the cost is hardware, not tokens.",
        ),
        (
            "Not a clear gain over Qwen 7B, which is the default in this installer.",
            "A second model family means another file to trust, pin, and update.",
            "The license is not the same as Qwen. Read it before you standardize on Llama.",
        ),
    ),
    _opt(
        "llama3.1:70b",
        "Llama 3.1 70B",
        (
            "A very strong general model if you already run Llama and have the cards.",
            "Local, so large private prompts are not sent out to be billed.",
            "High quality on long instructions when the hardware is there.",
        ),
        (
            "Huge download, power, and graphics cost. Fewer people chat at once.",
            "A different license to track, and a heavier update than the 8B.",
            "Many offices will not feel the gain over a 14B or 32B Qwen that actually fits.",
        ),
    ),
    _opt(
        "qwen2.5vl:7b",
        "Qwen 2.5 VL 7B",
        (
            "Reads pictures of pages, not only text files.",
            "A practical size when one graphics card must also do vision.",
            "The image stays here. It is not sent to a cloud vision API.",
        ),
        (
            "Larger and slower than the text-only 7B.",
            "Turn it on only when people drop scans. Otherwise it is wasted memory.",
            "Pictures of private records are processed in graphics memory. The card is a sensitive place.",
        ),
    ),
    _opt(
        "gemma2:2b",
        "Gemma 2 2B",
        (
            "A small Google model for titles, follow-ups, and quick replies.",
            "The maker is a US company, so it stays available when US-only is on.",
            "The weights stay on this server.",
        ),
        (
            "Short context, so it is a poor main model for long documents.",
            "A larger chat model still does the hard answers.",
            "It is not a substitute for a person checking a contract or a grade.",
        ),
    ),
    _opt(
        "granite3.1-moe:1b",
        "Granite 3.1 MoE 1B",
        (
            "An IBM chat model small enough for a 2-core CPU.",
            "Apache-2.0 weights, and the company is based in the United States.",
            "It can be the main model when a larger file would be too slow.",
        ),
        (
            "Weaker writing than an 8B model.",
            "The library tag is the Q8_0 weights, about 1.3 GB.",
            "A machine with more cores can hold a larger model.",
        ),
    ),
    _opt(
        "granite3.3:2b",
        "Granite 3.3 2B",
        (
            "A small IBM model for task work and short replies.",
            "Apache-2.0 weights from a US company.",
            "Light enough to sit beside a larger chat model.",
        ),
        (
            "Weaker writing than an 8B chat model.",
            "It is not the model that should draft a long report.",
            "Tool use on a 2B model is less reliable.",
        ),
    ),
    _opt(
        "granite3.3:8b",
        "Granite 3.3 8B",
        (
            "An IBM 8B chat model with a long context.",
            "Apache-2.0 weights, and the company is based in the United States.",
            "A practical main model when a US maker is required.",
        ),
        (
            "Needs several gigabytes of memory plus room for the reply.",
            "It will not match a 70B model on hard reasoning.",
            "Still needs a person to check anything that matters.",
        ),
    ),
    _opt(
        "granite-code:3b",
        "Granite Code 3B",
        (
            "An IBM model aimed at code, not general chat.",
            "Small enough to keep loaded for the code role.",
            "Apache-2.0 weights from a US company.",
        ),
        (
            "A 3B code model misses more bugs than a larger one.",
            "It is not a general writing model.",
            "Generated code still has to be read before it runs.",
        ),
    ),
    _opt(
        "phi3.5:3.8b",
        "Phi 3.5 mini",
        (
            "A small Microsoft model for help text and quick replies.",
            "MIT weights, and the maker is a US company.",
            "Useful when the main model should stay free for chat.",
        ),
        (
            "Too small to be the only model for long office documents.",
            "It can sound confident and still be wrong.",
            "A four-core CPU is a tight fit for this size.",
        ),
    ),
    _opt(
        "gpt-oss:20b",
        "gpt-oss 20B",
        (
            "An OpenAI open-weight model in the 20B class.",
            "Apache-2.0 weights from a US company.",
            "Stronger than an 8B model when the card has room.",
        ),
        (
            "About 13 GB before the reply cache, so a small card cannot hold it.",
            "It does not have an AWQ build in this catalog, so vLLM will not serve it.",
            "A person still has to check the answer.",
        ),
    ),
    _opt(
        "llama3.2:1b",
        "Llama 3.2 1B",
        (
            "A Meta model small enough for a 2-core CPU.",
            "The maker is a US company.",
            "Lighter than the 3B Llama build.",
        ),
        (
            "The Llama community license is not Apache-2.0.",
            "Writing quality is below the 3B and 8B builds.",
            "The library tag is the Q8_0 weights, not a 4-bit file.",
        ),
    ),
    _opt(
        "llama3.2:3b",
        "Llama 3.2 3B",
        (
            "A small Meta model for fast replies.",
            "The maker is a US company.",
            "Lighter than the 8B Llama build.",
        ),
        (
            "The Llama community license is not Apache-2.0.",
            "Writing quality is below the 8B and 70B builds.",
            "It is a poor fit for a long legal memo.",
        ),
    ),
    _opt(
        "deepseek-r1:7b",
        "DeepSeek R1 7B",
        (
            "A reasoning-style 7B model that stays optional.",
            "Shown with its maker and country on the models screen.",
            "Available only when US-only is off.",
        ),
        (
            "The maker is not a US company, so US-only refuses it.",
            "Reasoning models can be slow and still be wrong.",
            "Do not treat it as the default for a finance desk.",
        ),
    ),
    _opt(
        "mistral:7b",
        "Mistral 7B",
        (
            "A 7B model from Mistral AI with Apache-2.0 weights.",
            "Optional, and labeled with the maker and France as the headquarters.",
            "A useful alternative when US-only is off.",
        ),
        (
            "US-only refuses it because the company is not based in the United States.",
            "No AWQ build is pinned here, so chat stays on Ollama.",
            "It is not a vision model.",
        ),
    ),
    _opt(
        "qwen2.5:3b",
        "Qwen 2.5 3B",
        (
            "A small file that can run on CPU when a larger model does not fit.",
            "Instruction following is a step up from the 1.5B file.",
            "It stays on this server, the same as every other model here.",
        ),
        (
            "The weights use the Qwen Research License, which is non-commercial.",
            "It is not a suggested default. llama3.2:3b and qwen2.5:1.5b are the permissive small choices.",
            "Behind the 7B on tools, tables, and careful writing.",
        ),
    ),
)


def _checked(options: tuple[Option, ...]) -> tuple[Option, ...]:
    seen: set[str] = set()
    for option in options:
        if option.id in seen:
            raise ValueError(f"Duplicate option {option.id}")
        seen.add(option.id)
    return options


def _options_for(topic_id: str) -> tuple[Option, ...]:
    if topic_id == "entra":
        return tuple(option for option in OPTIONS["sign-in"] if option.id == "entra")
    if topic_id == "ldap":
        return tuple(option for option in OPTIONS["sign-in"] if option.id == "ldap")
    return OPTIONS.get(topic_id, ())


TOPICS: tuple[Topic, ...] = tuple(
    replace(topic, options=_checked(_options_for(topic.id))) for topic in _TOPICS
)
MODEL_OPTIONS = _checked(MODEL_OPTIONS)


def all_options() -> tuple[Option, ...]:
    rows: list[Option] = []
    seen: set[str] = set()
    for topic in TOPICS:
        for option in topic.options:
            if option.id in seen:
                continue
            seen.add(option.id)
            rows.append(option)
    for option in MODEL_OPTIONS:
        if option.id in seen:
            continue
        seen.add(option.id)
        rows.append(option)
    return tuple(rows)


def find_option(name: str) -> Option | None:
    key = (name or "").strip().lower()
    for option in all_options():
        if option.id.lower() == key:
            return option
    return None


def _index() -> dict[str, Topic]:
    found: dict[str, Topic] = {}
    for topic in TOPICS:
        found[topic.id] = topic
        for alias in topic.aliases:
            found[alias] = topic
    return found


_BY_NAME = _index()


def find_topic(name: str) -> Topic | None:
    key = (name or "").strip().lower().replace(" ", "-")
    return _BY_NAME.get(key)


def option_dict(option: Option) -> dict[str, object]:
    return {
        "id": option.id,
        "title": option.title,
        "pros": list(option.pros),
        "cons": list(option.cons),
        "recommended": option.recommended,
    }


def as_dicts() -> list[dict[str, object]]:
    rows = []
    for topic in TOPICS:
        rows.append(
            {
                "id": topic.id,
                "title": topic.title,
                "what": topic.what,
                "when": topic.when,
                "tip": topic.tip,
                "more": topic.more,
                "options": [option_dict(option) for option in topic.options],
            }
        )
    return rows


def render_index() -> str:
    lines = [
        "Explanations for setup choices.",
        "Try: wingman help <topic>",
        "",
    ]
    for topic in TOPICS:
        extra = f" ({', '.join(topic.aliases)})" if topic.aliases else ""
        lines.append(f"  {topic.id}{extra}")
        lines.append(f"    {topic.title}")
    return "\n".join(lines) + "\n"


def _format_option(option: Option) -> str:
    lines = [option.title]
    if option.recommended:
        lines.append("Recommended for most")
    lines.append("Pros")
    lines.extend(f"- {item}" for item in option.pros)
    lines.append("Cons")
    lines.extend(f"- {item}" for item in option.cons)
    return "\n".join(lines)


def render_topic(name: str) -> str | None:
    topic = find_topic(name)
    if topic is not None:
        parts = [
            topic.title,
            "",
            "What is this?",
            topic.what,
            "",
            "When to pick it",
            topic.when,
            "",
            "Tip",
            topic.tip,
            "",
            "Learn more",
            topic.more,
        ]
        options = list(topic.options)
        if topic.id == "model-picker":
            options.extend(MODEL_OPTIONS)
        if options:
            parts.extend(["", "Choices"])
            for option in options:
                parts.extend(["", _format_option(option)])
        return "\n".join(parts) + "\n"
    option = find_option(name)
    if option is None:
        return None
    return _format_option(option) + "\n"
