"""Plain-language explanations shared by the setup wizard and `localdesk help`."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Topic:
    id: str
    title: str
    what: str
    when: str
    tip: str
    more: str
    aliases: tuple[str, ...] = ()


TOPICS: tuple[Topic, ...] = (
    Topic(
        id="welcome",
        title="Welcome",
        what="LocalDesk is a private chat assistant that runs on this server. Staff files and chats stay on this machine.",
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
            "It also looks at ordinary memory and free disk, because the model has to be downloaded and kept loaded."
        ),
    ),
    Topic(
        id="engine",
        title="Ollama or vLLM",
        what="The engine is the program that runs the chat model. Ollama is the simpler one. vLLM is the one that keeps up when many people type at the same time.",
        when="Pick Ollama for a few people at a time, or when this machine has no NVIDIA graphics card. Pick vLLM when several people will chat during the same minute. Pick both if you want to switch later without installing again.",
        tip="Switching engines later does not erase chats, folders, or downloaded models. Run: sudo localdesk engine set ollama, vllm, or both.",
        more=(
            "Ollama is easier to run and is the right start for one person or a small office. "
            "vLLM is built for a queue of people. It needs an NVIDIA graphics card that is new enough for 4-bit AWQ or GPTQ models. "
            "With both installed, Open WebUI is connected to each one. The search index still uses Ollama even when chat uses vLLM. "
            "You can change the engine from the settings page or the localdesk command. The database is not rebuilt."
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
        what="This is the name staff see on the chat page, such as the university or department.",
        when="Use the name people already use for the office. It does not have to be a legal name.",
        tip="You can change it later. It is a label, not a security setting.",
        more="The name is stored with the rest of the settings. It is not sent anywhere.",
    ),
    Topic(
        id="break-glass",
        title="Emergency admin",
        what="This emergency account can sign in when the directory is down. Its password is written to a root-only file and is not shown here.",
        when="Use a mailbox the operators already watch. Do not use it as a daily staff login.",
        tip="The password file is /etc/localdesk/admin-credentials. Keep it for emergencies.",
        more=(
            "Local signup is turned off, so strangers cannot create accounts. "
            "The emergency admin is not given a screen that browses other people's chats. Someone with root on the server can still read the database."
        ),
        aliases=("admin",),
    ),
    Topic(
        id="sign-in",
        title="How people sign in",
        what="Staff should use the same work account they already have. LocalDesk can use Microsoft Entra ID or an on-premises Active Directory.",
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
            "The test button checks that the server is reachable and, when ldapsearch is installed, that the bind account can see that folder. "
            "Use the group's common name (CN) as the folder name on the next step."
        ),
        aliases=("active-directory", "ad", "ldaps"),
    ),
    Topic(
        id="groups",
        title="Groups and folders",
        what="Each directory group gets one folder. Files in that folder are searchable only by people in that group.",
        when="List the real groups that should have a shared folder, such as Admissions or Financial Aid. Start with one or two.",
        tip="Access is denied unless someone is in the group. There is no everyone folder unless you later opt in on purpose.",
        more=(
            "Folders live at /srv/localdesk/shared/<group>. Drop files there and the indexer adds them to that group's library. "
            "Use the Entra display name or the Active Directory CN, with no slashes. "
            "If someone leaves their last group, run sudo localdesk sync-groups so the old access is removed. "
            "A public folder requires both a public group and an explicit allow_public setting. Leave that off."
        ),
        aliases=("folders", "permissions"),
    ),
    Topic(
        id="m365",
        title="Microsoft 365",
        what="This lets a person ask about their own Outlook mail, calendar, and SharePoint or OneDrive files. It is optional and read-only.",
        when="Turn it on only if staff should query their own mailbox and files from chat. Leave it off if those systems must stay out of the assistant.",
        tip="Each person connects their own account. One user cannot open another person's mail. Leave the group list blank to keep the tool off until you grant it.",
        more=(
            "The permissions asked for are Mail.Read, Calendars.Read, Files.Read, and User.Read. There is no send, delete, or edit scope. "
            "LocalDesk does not keep one shared Microsoft token. The connection uses the signed-in person's own approval. "
            "You can limit which groups are even offered the tool."
        ),
        aliases=("outlook", "sharepoint", "microsoft-365"),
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
            "It does not publish a page on the network. Only the indexer on this server talks to it."
        ),
        aliases=("documents", "ocr"),
    ),
    Topic(
        id="code-runner",
        title="Code runner",
        what="The code runner lets the assistant run a small calculation or build a spreadsheet in a locked box. It cannot reach the internet or other people's files.",
        when="Keep it. Grant it to a group only when that group should run code: sudo localdesk grant Admissions code.",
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
        id="laya",
        title="Laya",
        what="Laya is an experimental, optional helper that tries to pick which shared folder a question is about. It is off unless you enable it.",
        when="Enable it only if people search across several folders and you want help choosing among the folders they already belong to.",
        tip="If Laya is unsure, or names a folder outside the person's groups, nothing is attached. That is the safe outcome.",
        more=(
            "The benefit is fewer wrong folders in an answer. The cost is another service to run, a pinned download, and more memory. "
            "It does not grant new access. It can only choose a library the person's groups already allow. "
            "Leave it off until the basic chat and folders are working."
        ),
    ),
    Topic(
        id="searxng",
        title="Web search",
        what="SearXNG is a private search box on this server. The assistant can use it to look at the public web. It is off by default.",
        when="Turn it on only if answers should include public web pages. Leave it off if questions must stay inside your documents.",
        tip="Even then, staff cannot use it until you grant a group: sudo localdesk grant Admissions search.",
        more=(
            "SearXNG does not build an advertising profile, and LocalDesk does not send chat logs to a search vendor. "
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
            "You can enable it later with sudo localdesk enable n8n."
        ),
        aliases=("workflows",),
    ),
    Topic(
        id="domain",
        title="A hostname and HTTPS",
        what="At first, people open the server by its address. A hostname plus HTTPS gives them a normal lock icon and a name they can remember.",
        when="Add a name when the network team can point assistant.example.edu at this server. You can do that after setup.",
        tip="Run: sudo localdesk domain assistant.example.edu. Leave ports 80 and 443 open so the certificate can be issued.",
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
        tip="A file that fails the scan stays where it was and is listed in the security report. Delete it from the server if you do not recognize it.",
        more=(
            "ClamAV is the scanner. It needs to download signature updates from the ClamAV mirror, and that is one of the few outbound connections this server allows. "
            "The scan happens before Docling reads the file. A file over 20 MB, or a document over 100 pages, is refused. "
            "The scanner does not send the file anywhere except to the local scan service."
        ),
        aliases=("antivirus", "malware"),
    ),
    Topic(
        id="restic",
        title="Backups",
        what="Backups are encrypted copies of the database and the shared folders. They are stored on this server unless you point them somewhere else.",
        when="Run a backup before an update, and on a schedule you trust. The update command refuses to continue until a backup has been made.",
        tip="sudo localdesk backup writes a new snapshot. The password is in the root-only environment file and is not printed.",
        more=(
            "restic keeps older snapshots, so a bad day can be rolled back. The backup includes the database dump and /srv/localdesk/shared. "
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
        tip="The model is BAAI/bge-reranker-v2-m3, pinned to one Hugging Face revision. It is not downloaded on a small test machine.",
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
        when="Run sudo localdesk update when you mean to move to the versions in a new package. It shows the notes, takes a backup, and waits for you to type yes.",
        tip="sudo localdesk security shows the latest image scan and advisory check. A weekly timer runs the same check.",
        more=(
            "Where the publisher signs an image, the update checks that signature. Otherwise the digest must match the lockfile, and a vulnerability scan is recorded. "
            "Downloaded tools are checked against a SHA-256 sum. The Debian package is published with SHA256SUMS and a software bill of materials, and it is GPG-signed when a release key is configured. "
            "Operating-system security patches can install themselves. Container images never do. Watchtower is not installed. "
            "Hugging Face models are pinned to a revision and loaded as safetensors, without remote code."
        ),
        aliases=("trivy", "cosign", "update", "lockfile"),
    ),
)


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


def as_dicts() -> list[dict[str, str]]:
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
            }
        )
    return rows


def render_index() -> str:
    lines = [
        "Explanations for setup choices.",
        "Try: localdesk help <topic>",
        "",
    ]
    for topic in TOPICS:
        extra = f" ({', '.join(topic.aliases)})" if topic.aliases else ""
        lines.append(f"  {topic.id}{extra}")
        lines.append(f"    {topic.title}")
    return "\n".join(lines) + "\n"


def render_topic(name: str) -> str | None:
    topic = find_topic(name)
    if topic is None:
        return None
    return (
        f"{topic.title}\n\n"
        f"What is this?\n{topic.what}\n\n"
        f"When to pick it\n{topic.when}\n\n"
        f"Tip\n{topic.tip}\n\n"
        f"Learn more\n{topic.more}\n"
    )
