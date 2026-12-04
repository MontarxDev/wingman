"""Plain-language help for every admin-console control."""

from __future__ import annotations

from dataclasses import dataclass

from lib.guide import OPTIONS


@dataclass(frozen=True)
class Help:
    id: str
    title: str
    what: str
    pros: tuple[str, ...]
    cons: tuple[str, ...]
    recommended: bool = False


def _help(id_: str, title: str, what: str, pros: tuple[str, ...], cons: tuple[str, ...], recommended: bool = False) -> Help:
    if not 2 <= len(pros) <= 4 or not 2 <= len(cons) <= 4:
        raise ValueError(f"{id_} needs 2 to 4 pros and 2 to 4 cons")
    for line in pros + cons:
        if len(line.split()) < 4:
            raise ValueError(f"{id_} has a line that is too short: {line}")
    return Help(id=id_, title=title, what=what, pros=pros, cons=cons, recommended=recommended)


ADMIN_HELP: tuple[Help, ...] = (
    _help(
        "overview",
        "Health overview",
        "A plain view of whether the pieces of Wingman are running, how busy the computer is, and which alerts need a person.",
        (
            "One page shows a service that is down before people report it.",
            "CPU, memory, disk, and the graphics card are read from this server.",
            "Alerts stay next to the health line, so a full disk is hard to miss.",
        ),
        (
            "A green mark means the check succeeded, not that every answer is correct.",
            "A service that has never been started shows as not running.",
            "The numbers are a snapshot. They are not a week of history.",
        ),
        recommended=True,
    ),
    _help(
        "av-update",
        "Update virus signatures now",
        "Asks the Ubuntu freshclam tool to download signatures. It does not update the chat application.",
        (
            "A new signature file starts protecting the drop folder within minutes.",
            "Only the signature mirror is contacted. Documents are not uploaded.",
            "The usual schedule still runs every two hours if you never press this.",
        ),
        (
            "The download fails when the signature mirror cannot be reached.",
            "A large signature set uses CPU while it is loaded.",
            "This does not patch Ubuntu or the chat containers.",
        ),
        recommended=True,
    ),
    _help(
        "av-eicar",
        "EICAR self-test",
        "Places the harmless EICAR test string on disk and expects the scanner to quarantine it.",
        (
            "Proves the scanner and the quarantine folder work, without a real virus.",
            "Writes an audit event you can find in the log viewer.",
            "The test file is not a document and is not indexed.",
        ),
        (
            "A failed test means new files should not be trusted until the scanner is fixed.",
            "The button needs the ClamAV tools installed on this server.",
            "It does not scan the whole disk. The nightly scan still does that.",
        ),
    ),
    _help(
        "av-restore",
        "Restore a quarantined file",
        "Moves one blocked file back to a restored folder. It does not skip the next scan.",
        (
            "A false positive can be returned to the admin who knows the file.",
            "The move is written to the audit log with your name.",
            "The original drop folder is not overwritten silently.",
        ),
        (
            "A real infected file becomes reachable again if you restore it.",
            "You must type the file name, so a mis-click does not restore it.",
            "Restoring does not mark the file as safe forever.",
        ),
    ),
    _help(
        "av-delete",
        "Delete a quarantined file",
        "Removes one file from quarantine. This cannot be undone from the console.",
        (
            "A known-bad file leaves the server instead of sitting in quarantine.",
            "The audit log keeps the name and who deleted it.",
            "The delete asks you to type the file name first.",
        ),
        (
            "A false positive is gone and cannot be restored after this.",
            "Deleting the file does not remove the audit event.",
            "Someone with admin access can delete evidence you still needed.",
        ),
    ),
    _help(
        "audit-search",
        "Search the audit log",
        "Filters the hash-chained log by person, document, action, and date. It does not search chat wording when content logging is off.",
        (
            "You can answer who opened a record without reading every line.",
            "The filter runs on this server. The log is not sent away.",
            "Dates use the UTC clock stored on each event.",
        ),
        (
            "A wide filter returns a long list. Narrow it before you export.",
            "Prompt text is absent unless that setting was turned on.",
            "A broken chain is a separate check from a search.",
        ),
        recommended=True,
    ),
    _help(
        "audit-who",
        "Who accessed a record",
        "Lists the audit events that name one document or record id.",
        (
            "This is the disclosure question: who saw this record.",
            "The result is the same log the export uses, already filtered.",
            "You can hand the list to a records officer without the whole log.",
        ),
        (
            "It only finds events that stored the document id.",
            "A person who copied a file outside Wingman is not in this list.",
            "The search is exact enough that a typo hides the record.",
        ),
    ),
    _help(
        "audit-csv",
        "Export the audit view",
        "Downloads the current filter as a CSV file. The export itself is audited.",
        (
            "A spreadsheet is easier to share with an auditor than a JSON line.",
            "The file contains the rows you filtered, not every secret on the server.",
            "The export is recorded, so the disclosure has its own log line.",
        ),
        (
            "The CSV can still contain names and document ids. Treat it as sensitive.",
            "A huge filter makes a huge file.",
            "Opening it on another computer copies the log off this server.",
        ),
    ),
    _help(
        "audit-verify",
        "Check the audit chain",
        "Recomputes each hash. The first changed line is reported and later lines are not trusted.",
        (
            "You learn whether the log still matches the hash chain.",
            "A break names the line, which speeds an investigation.",
            "The check does not rewrite or repair the file.",
        ),
        (
            "A break means you should preserve the file before you continue working.",
            "The check covers the files on this disk, not a copy you have not loaded.",
            "A seal from yesterday does not prove today if the chain already broke.",
        ),
        recommended=True,
    ),
    _help(
        "access-save",
        "Save group access",
        "Writes which directory groups may open each collection. A collection with no line is closed.",
        (
            "Access follows the directory groups people already understand.",
            "A deny group beats an allow group.",
            "The change is audited with the before and after names.",
        ),
        (
            "A typo in a group name locks the real group out.",
            "You must type SAVE, because a bad map hides or reveals files.",
            "The directory sync can remove a person even if the map stays.",
        ),
        recommended=True,
    ),
    _help(
        "access-check",
        "What this person can see",
        "Combines their groups with the map and lists the collections they may open.",
        (
            "You can answer a person before you change the map.",
            "A deny group shows up as closed even if another group would allow it.",
            "The check does not change any permission.",
        ),
        (
            "It uses the last directory snapshot, which can be up to 15 minutes old.",
            "A collection with no map line is closed, which can surprise a new folder.",
            "It does not show files that were shared outside Wingman.",
        ),
    ),
    _help(
        "access-sync",
        "Sync directory groups now",
        "Reads the latest directory snapshot and records who should lose access.",
        (
            "You do not have to wait for the 15 minute timer after someone leaves.",
            "The diff is written to the audit log.",
            "People removed from Wingman-Users are listed for deprovisioning.",
        ),
        (
            "The snapshot has to be on this server. The button does not guess a directory.",
            "A stale snapshot repeats the old membership.",
            "Chat history is kept. The sync does not delete conversations.",
        ),
    ),
    _help(
        "access-disable",
        "Disable a person",
        "Records the offboarding steps for one account: sign-in stops, sessions end, and tokens are revoked.",
        (
            "A person who left can be cut off without waiting for the timer.",
            "Their chats stay under the retention rule or a legal hold.",
            "You must type their account name, so the neighbor is not disabled.",
        ),
        (
            "This does not change the account in Active Directory or Entra.",
            "Sign-in stays off until an administrator enables them here.",
            "A mistyped confirmation is rejected, which is slower on purpose.",
        ),
    ),
    _help(
        "session-revoke",
        "Revoke an admin session",
        "Ends one console sign-in. The person must pass MFA again.",
        (
            "A lost laptop session can be closed from here.",
            "The revoke is audited.",
            "Other people stay signed in.",
        ),
        (
            "You must type the session id, which is fiddly and deliberate.",
            "It does not sign them out of Microsoft itself.",
            "A new sign-in works again if they still know the password and the code.",
        ),
    ),
    _help(
        "chat-signout",
        "Sign out now",
        "Ends every chat session for this person. The next request, including a new chat connection, is refused within seconds.",
        (
            "A lost browser is closed without waiting for the workday limit.",
            "Every device signed in as this person is signed out together.",
            "The administrator and the reason are written to the audit log.",
        ),
        (
            "They can sign in again if the account is still enabled.",
            "This does not disable the account in Active Directory or Entra.",
            "A websocket this gate does not hold cannot be torn down from here.",
        ),
    ),
    _help(
        "chat-signout-all",
        "Sign out everyone",
        "Ends every chat session on this server after you type sign out everyone.",
        (
            "One action closes every open chat at the end of a term.",
            "The typed phrase keeps a stray click from signing everyone out.",
            "The administrator and the reason are written to the audit log.",
        ),
        (
            "Everyone has to sign in again, including people who were working.",
            "This does not change anyone's password or directory account.",
            "You still type a reason, which is extra work in a hurry.",
        ),
    ),
    _help(
        "chat-disable",
        "Disable user",
        "Blocks sign-in on this server until an administrator enables the person. It does not change Active Directory or Entra.",
        (
            "A person can be kept out even when the directory still says they are active.",
            "Their current sessions end at the same time as the disable.",
            "Enabling them later does not require a directory change.",
        ),
        (
            "You type their email, so a neighbor is not disabled by a click.",
            "This does not disable the account in Active Directory or Entra.",
            "They stay out until someone enables them on this page.",
        ),
    ),
    _help(
        "chat-enable",
        "Enable user",
        "Allows a new sign-in. Sessions that were already signed out stay closed.",
        (
            "The person can sign in again without a directory change.",
            "Multi-factor authentication is still required on the new sign-in.",
            "The reason and the administrator are written to the audit log.",
        ),
        (
            "An old browser does not resume. They start a new session.",
            "The directory can still end the new session if the account is disabled there.",
            "You record why they are allowed back, which is an extra line.",
        ),
    ),
    _help(
        "session-save",
        "Save session limits",
        "Stores how long a sign-in lasts, how long an idle browser may sit, and how long the last groups are kept when the directory is down.",
        (
            "The gate uses the new limits on the next chat request.",
            "A workday can be 8, 10, or 12 hours without asking for a code each hour.",
            "A short directory outage keeps the last groups and is written to the audit log.",
        ),
        (
            "A longer Open WebUI token applies after the next restart of chat.",
            "A short idle timeout surprises someone who steps away from a draft.",
            "Grace is a delay. It is not all-day access for a removed person.",
        ),
    ),
    _help(
        "model-install",
        "Install a listed model",
        "Downloads one model from the Wingman catalog. The name cannot be a free-form command.",
        (
            "The catalog models were checked for tool use and a long context.",
            "The download is audited and uses a fixed command, not a shell line.",
            "You type the model name before it starts.",
        ),
        (
            "A large model takes a long time and a lot of disk.",
            "The graphics card may still be too small after the download.",
            "Removing it later does not free space until the files are deleted.",
        ),
    ),
    _help(
        "model-remove",
        "Remove a listed model",
        "Asks the engine to delete one catalog model. Chats stay. The weights can be downloaded again.",
        (
            "Disk returns after a model you no longer use is removed.",
            "The name has to match the catalog, so an odd string is refused.",
            "You type the model name before the delete runs.",
        ),
        (
            "People using that model lose it until you install it again.",
            "The download time comes back if you change your mind.",
            "A model that is not in the catalog cannot be removed from this screen.",
        ),
    ),
    _help(
        "model-test",
        "Test the current model",
        "Runs the short capability check: a tool call, a JSON reply, a markdown report, and a cited answer.",
        (
            "A failure is a warning you can read before staff rely on the model.",
            "The model is not deleted when the check warns.",
            "The result is stored for the evidence pack.",
        ),
        (
            "The check takes a few minutes and uses the graphics card or the CPU.",
            "A pass does not mean every office question will be right.",
            "The check needs the engine to be running.",
        ),
        recommended=True,
    ),
    _help(
        "model-recommend",
        "Recommend a model for this computer",
        "Reads the hardware and lists models that fit, with the ones that were turned away.",
        (
            "The suggestion respects memory, disk, and how many people chat at once.",
            "You see why a bigger model was refused.",
            "Nothing is downloaded until you install a name.",
        ),
        (
            "The fit is an estimate. A busy hour can still feel slow.",
            "A graphics card the tool cannot see is treated as absent.",
            "The list is the catalog, not every model on the internet.",
        ),
        recommended=True,
    ),
    _help(
        "docs-reindex",
        "Reindex one document",
        "Forgets the saved checksum for one file so the next ingest pass reads it again.",
        (
            "A file that failed, or was replaced, can be tried again.",
            "Only that relative path is cleared. The folder stays.",
            "You type the path, so a whole library is not cleared by a click.",
        ),
        (
            "The file is scanned again, which takes time and CPU.",
            "A file that still fails will fail again for the same reason.",
            "Reindex does not restore a file you deleted from quarantine.",
        ),
    ),
    _help(
        "components-check",
        "Check for updates",
        "Compares each installed pin with a newer digest an administrator has recorded on this server.",
        (
            "You see the installed version and the recorded newer version before anything changes.",
            "The check does not contact a registry and does not pull an image.",
            "A floating latest tag is refused.",
        ),
        (
            "A newer version appears only after its digest is recorded here.",
            "The check does not install anything.",
            "ClamAV signatures are the only update that can run on a schedule.",
        ),
    ),
    _help(
        "components-update",
        "Update one component",
        "Backs up with restic, snapshots the database, pulls the recorded digest, and rolls back if health or the model self-test fails.",
        (
            "You type UPDATE after reading the changelog and the advisory link.",
            "The previous pin and its snapshot stay so revert can put them back.",
            "A failed health check restores the previous version.",
        ),
        (
            "The assistant can restart while the new pin is checked.",
            "The backup has to succeed or the pull does not start.",
            "This does not float to a latest tag.",
        ),
    ),
    _help(
        "components-revert",
        "Revert one component",
        "Restores one of the last three known-good pins and the snapshot saved with it.",
        (
            "Revert is one confirmation and does not invent a version.",
            "The current pin is backed up first, so a bad revert can be undone.",
            "Config for that pin is restored with the digest.",
        ),
        (
            "You can go back only as far as the saved pins, which stops at three.",
            "A failed health check after revert returns to the pin you just left.",
            "Connectors and bundled libraries are not packages and have nothing to revert.",
        ),
    ),
    _help(
        "components-update-all",
        "Update every recorded component",
        "Uses one backup and one database snapshot, then applies each recorded digest. Any failed check restores the whole set.",
        (
            "One confirmation covers every component that has a newer recorded digest.",
            "A failure on a later component rolls the earlier ones back too.",
            "ClamAV signatures stay on their own schedule and are not part of this pass.",
        ),
        (
            "The assistant is unavailable while the checks run.",
            "A component with no recorded digest is left as it is.",
            "You still type UPDATE ALL. A click is not enough.",
        ),
    ),
    _help(
        "updates-apply",
        "Apply the pinned update",
        "Runs the same update as the command line: notes, a backup, then the pinned images, and a rollback if health fails.",
        (
            "You see the changelog and the advisory links before anything moves.",
            "A backup is part of the update path.",
            "You must type APPLY. A click is not enough.",
        ),
        (
            "The assistant restarts and is briefly unavailable.",
            "The backup has to succeed or the update stops.",
            "This does not float to a latest image. It installs the pinned set only.",
        ),
    ),
    _help(
        "backups-run",
        "Back up now",
        "Takes an encrypted restic snapshot of the database dump and the shared folders.",
        (
            "You can capture the disk before a risky change.",
            "The password is not printed.",
            "The result is recorded for the dashboard.",
        ),
        (
            "A backup on this same disk dies with the disk. Copy it off the server when you have a destination.",
            "The job needs restic and a password already stored.",
            "A large folder takes a while and uses disk for the snapshot.",
        ),
        recommended=True,
    ),
    _help(
        "backups-restore",
        "Restore a backup",
        "Stops the assistant, replaces the database and files from a snapshot, and starts the assistant again. This is destructive.",
        (
            "A bad day can be rolled back to a snapshot that passed the restore test.",
            "You must type RESTORE, and the audit log records who did it.",
            "The weekly restore test is the dress rehearsal for this button.",
        ),
        (
            "Chats and files newer than the snapshot are lost.",
            "People should stop using the assistant while it runs.",
            "A snapshot that never passed a restore test is a gamble.",
        ),
    ),
    _help(
        "alerts-save",
        "Save where alerts go",
        "Keeps the dashboard banner, and optionally adds an SMTP relay or a syslog host you name.",
        (
            "The banner still works when mail is down.",
            "A named relay or syslog host gets the same alerts.",
            "The host is checked as a hostname. A sentence cannot be stored there.",
        ),
        (
            "A wrong host sends alert text, including file names, to the wrong place.",
            "You must type SAVE.",
            "Mail delivery is only as reliable as the relay you named.",
        ),
        recommended=True,
    ),
    _help(
        "alerts-test",
        "Send a test alert",
        "Writes a test alert to the audit log and the local outbox, and to mail or syslog when those are configured.",
        (
            "You learn whether the path works before a real incident.",
            "The test is labeled so it is not mistaken for a virus hit.",
            "Nothing about a document is included in the test text.",
        ),
        (
            "A success in the outbox does not prove the relay accepted mail.",
            "A saved relay is contacted when this server is allowed to open mail.",
            "Repeating it fills the log with test lines.",
        ),
    ),
    _help(
        "account-reset",
        "Reset a password and authenticator",
        "Sets a new local password and Wingman authenticator, or asks LDAP when the directory allows it. Entra accounts are sent to the Entra admin center.",
        (
            "A lost authenticator can be replaced without handing out the emergency admin password.",
            "The one-time secret is shown on this page and redacted in the audit log.",
            "Chat sessions for that person end as part of the reset.",
        ),
        (
            "An Entra password is not changed from this server.",
            "LDAP can refuse the change, and the screen says so instead of claiming success.",
            "You must type the person's email and a fresh authenticator code.",
        ),
    ),
    _help(
        "privacy-purge",
        "Delete expired chats",
        "Deletes Postgres chats older than the retention window. Held people and held chats stay. Never deletes nothing.",
        (
            "The same window chosen at install is the one this button uses.",
            "A legal hold still protects the person or chat you flagged.",
            "You must type PURGE and a fresh authenticator code.",
        ),
        (
            "Chats inside the window are not removed by this button.",
            "A deletion request for one person is the separate erase action.",
            "The database is changed only when this server is allowed to run SQL.",
        ),
    ),
    _help(
        "retention-save",
        "Save retention",
        "Sets how long chats and audit logs are kept. Audit logs cannot be kept for less than one year.",
        (
            "The nightly job uses the number you save.",
            "The six-year audit default matches a long disclosure record.",
            "A legal hold still stops deletion for the people you flag.",
        ),
        (
            "A shorter chat window deletes history people still expect.",
            "You must type SAVE.",
            "Extending the window later does not bring back chats already purged.",
        ),
        recommended=True,
    ),
    _help(
        "hold-place",
        "Place a legal hold",
        "Stops scheduled deletion and user deletion for one person, group, or collection. A reason is required.",
        (
            "A matter can freeze records without turning off retention for everyone.",
            "The reason is stored with the hold.",
            "The nightly purge skips held items.",
        ),
        (
            "Disk use grows while the hold is in place.",
            "A vague reason is still stored, so write one a later reader can understand.",
            "The hold does not collect files from other systems.",
        ),
    ),
    _help(
        "hold-release",
        "Release a legal hold",
        "Allows deletion to resume. You type the hold name and a reason.",
        (
            "Retention works again for that person or collection.",
            "The release reason is kept in the audit log.",
            "Other holds stay in place.",
        ),
        (
            "The next nightly job may delete chats that the hold was protecting.",
            "You cannot release a hold with an empty reason.",
            "Releasing does not export the records first. Do that before you release.",
        ),
    ),
    _help(
        "evidence-build",
        "Build the evidence pack",
        "Writes a zip of policies, versions, and the control checklist, plus a SHA-256 sidecar.",
        (
            "An auditor can take one file instead of a tour of the server.",
            "The checksum is stored next to the zip.",
            "Building the pack is itself written to the audit log.",
        ),
        (
            "The pack describes controls. It is not a lawyer's sign-off.",
            "A missing scan is listed as manual, not invented as a pass.",
            "The zip can contain group names. Store it with the other admin files.",
        ),
        recommended=True,
    ),
    _help(
        "logs-tail",
        "Read a service log",
        "Shows the last lines from one named service. The service list is fixed.",
        (
            "You can see why a service is down without a shell account.",
            "Only the named services can be opened.",
            "The read is audited.",
        ),
        (
            "The tail is the end of the log, not a full archive.",
            "A chatty service can hide the line you need.",
            "Logs can contain addresses and errors. Do not paste them into a ticket whole.",
        ),
    ),
    _help(
        "security-posture",
        "Firewall, certificates, and egress",
        "Shows the allowlists, ban status, certificate date, and the CIS notes that are actually on disk.",
        (
            "You can see which outbound names are allowed without reading a script.",
            "Certificate expiry is a date, not a guess.",
            "A missing OpenSCAP report stays missing instead of being marked passed.",
        ),
        (
            "The page does not change the firewall.",
            "A ban list is empty when fail2ban is not installed.",
            "The CIS script on this page does not rewrite SSH.",
        ),
        recommended=True,
    ),
    _help(
        "sources",
        "Knowledge sources",
        "A source is a place Wingman is allowed to read so the assistant can answer from those files.",
        (
            "One list covers a server folder, a Windows share, NFS, SharePoint, OneDrive, WebDAV, S3, and Google Drive.",
            "Each source can be tested, paused, and indexed again without a shell command.",
            "Removing a source also removes its indexed chunks after you type the name.",
        ),
        (
            "The sync account sees only the files that account can read.",
            "A cloud source needs an application login created by the tenant admin.",
            "The first copy can take a long time on a large share.",
        ),
        recommended=True,
    ),
    _help(
        "source-local",
        "Folder on this server",
        "Reads a folder that already lives on this machine, such as an upload directory. Files are copied into the index mirror and the originals stay put.",
        (
            "No network share and no extra password.",
            "Permissions are the Unix permissions of the folder.",
            "The fastest choice when the files are already on this server.",
        ),
        (
            "A folder on another computer is not visible until you share it.",
            "Everyone who can read that folder on disk can see the same files the sync sees.",
        ),
        recommended=True,
    ),
    _help(
        "source-smb",
        "Windows share (SMB)",
        "Reads a Windows file share with an Active Directory service account. The mount is read-only, and the password is stored encrypted, not in the command.",
        (
            "Uses the file server the office already has.",
            "The service account only sees files that account is allowed to open.",
            "Staff groups you name are the people who can ask about the copy.",
        ),
        (
            "The service account must be allowed to read the share.",
            "Wingman does not copy every NTFS permission onto each answer.",
            "A password change means editing the source and saving it again.",
        ),
    ),
    _help(
        "source-nfs",
        "NFS export",
        "Reads a Unix NFS export with a read-only mount. There is no write option in the mount command.",
        (
            "Fits a file server that already exports NFS.",
            "No password is stored when the export uses the server address.",
            "The mount options are read-only, nosuid, and nodev.",
        ),
        (
            "NFS permissions follow the server, which is easy to get wrong.",
            "A world-readable export becomes a world-readable source.",
        ),
    ),
    _help(
        "source-sharepoint",
        "SharePoint library",
        "Reads one SharePoint document library with Microsoft Graph for a work or school tenant. The app registration must be read-only. Personal Outlook.com is not supported.",
        (
            "Uses the document library people already work in.",
            "Graph is called with GET after a read-only organization login.",
            "Files the app cannot read are skipped.",
        ),
        (
            "Someone has to create the app registration in the tenant.",
            "Sites.Read.All is broad, so give it only to this service.",
            "Wingman does not mirror every SharePoint sharing link.",
        ),
    ),
    _help(
        "source-onedrive",
        "OneDrive for work or school",
        "Reads one work or school OneDrive with Microsoft Graph. Personal Microsoft accounts are not supported, and the login is read-only.",
        (
            "Covers a shared mailbox or a department account.",
            "The same read-only Graph login as SharePoint.",
            "You name the work account whose drive is read.",
        ),
        (
            "A personal OneDrive.com account will not connect.",
            "The app can read other drives if the tenant grants that.",
            "Sharing links inside OneDrive are not copied one by one.",
        ),
    ),
    _help(
        "source-webdav",
        "WebDAV or Nextcloud",
        "Reads a WebDAV or Nextcloud folder over HTTPS. Wingman sends PROPFIND and GET only. It does not upload or delete.",
        (
            "Works with Nextcloud and other WebDAV servers.",
            "The address has to be https, so the password is not sent in the clear.",
            "Include and exclude patterns still apply.",
        ),
        (
            "A server that allows only HTTP is refused.",
            "The account you type can read everything that account can read.",
        ),
    ),
    _help(
        "source-s3",
        "S3-compatible bucket",
        "Reads an S3-compatible bucket with GET. List and download are allowed. Upload and delete are not implemented.",
        (
            "Fits MinIO and other S3-compatible stores on your network.",
            "The secret key is encrypted on this server.",
            "A prefix limits the copy to one folder in the bucket.",
        ),
        (
            "The key must be allowed to list and read that bucket.",
            "A key that is also allowed to write is still used only to read.",
            "Bucket policies are not copied onto each chunk.",
        ),
    ),
    _help(
        "source-gdrive",
        "Google Drive (optional)",
        "Reads a Google Drive folder with a service account whose only scope is drive.readonly. This is optional and is off until you add it.",
        (
            "Useful when a team already keeps files in a shared Drive folder.",
            "The private key stays encrypted and is not written to the audit log.",
            "The scope cannot be changed to a write scope from this form.",
        ),
        (
            "A Google Workspace admin has to create the service account.",
            "The folder must be shared with that service account.",
            "Personal Gmail drives are a poor fit for an office tenant.",
        ),
    ),
    _help(
        "alerts-syslog",
        "Send alerts to a syslog host",
        "Copies the same alerts to a syslog server you name. The dashboard banner stays.",
        (
            "A security office that already watches syslog sees Wingman there.",
            "The host name is one you type. It is not guessed from the network.",
            "The dashboard still shows the alert when syslog is quiet.",
        ),
        (
            "Alert lines can include a file name, so the syslog host is sensitive.",
            "A wrong host name looks like a quiet system until someone opens this page.",
            "This does not replace the audit log. The audit log stays on this server.",
        ),
    ),
    _help(
        "skills-pending",
        "Skills waiting for approval",
        "Shows instructions people asked to share. You see the proposed text beside the copy that is already shared, plus any risk notes.",
        (
            "A team lead can approve a plain writing workflow for their own group.",
            "A skill that calls a tool or an outside address waits for an administrator.",
            "The shared copy stays in place until you approve a later edit.",
        ),
        (
            "A long instruction still needs a person to read it before approval.",
            "The risk notes are pattern checks, not a guarantee that the text is safe.",
            "Rejecting the first submission keeps the skill private to its author.",
        ),
        recommended=True,
    ),
    _help(
        "skills-library",
        "Shared skill library",
        "Lists skills that are currently shared, with the owner, the group, the version, and how often people have used them.",
        (
            "You can see which group a skill belongs to without opening the chat.",
            "The use count shows whether anyone is still relying on it.",
            "An unshare takes the skill away from the group immediately.",
        ),
        (
            "The library does not include private skills that were never submitted.",
            "An old version stays visible until an edit is approved or you unshare it.",
            "Usage counts how many times someone opened the skill, not whether the answer was good.",
        ),
    ),
    _help(
        "skills-notices",
        "Approval notices",
        "Lists the people told about a submission or a decision. The notice is stored on this server.",
        (
            "A team lead can see that they were named when a group skill was submitted.",
            "The notice names the skill id and does not copy the instruction text.",
            "The same line is available if you export the audit later.",
        ),
        (
            "This page does not send mail by itself. Mail still depends on the alert channel you configured.",
            "A team lead who was removed still has an old notice in the list.",
            "The list is the latest notices, not a full history of every year.",
        ),
    ),
    _help(
        "skills-approvers",
        "Skill approvers for a group",
        "Names the team leads who may approve a plain skill for one group. An administrator can still approve, and can take that permission away.",
        (
            "A department lead can approve writing workflows without a central administrator.",
            "The lead is limited to the group you type here.",
            "You can clear the list by saving the group with no email addresses.",
        ),
        (
            "A team lead cannot approve an organization-wide skill.",
            "A team lead cannot approve a skill that uses tools, search, code, or an outside address.",
            "Saving the list needs the authenticator code and the group name typed again.",
        ),
        recommended=True,
    ),
    _help(
        "skills-approvers-save",
        "Save skill approvers",
        "Replaces the team-lead list for the group you named. Type that group name to confirm, and enter a current authenticator code.",
        (
            "The new list takes effect the next time that person opens the Skills page.",
            "People who are not on the list lose the approval action.",
            "Administrators keep approval even when this list is empty.",
        ),
        (
            "A typo in the email means that person cannot approve until you correct it.",
            "The group name has to match the directory group exactly.",
            "This does not create an account. The person still signs in with the directory.",
        ),
    ),
    _help(
        "connections-catalog",
        "Approved outside apps",
        "Lists the remote apps Wingman is willing to call. Each address is the vendor's own server. This page does not contact them.",
        (
            "Only the published Monday, Atlassian, Slack, HubSpot, Salesforce, and Google Workspace servers are offered.",
            "A pasted token is encrypted for that person and is not written to the audit log.",
            "Answers from those apps are marked as untrusted text before the model reads them.",
        ),
        (
            "Google Workspace servers are a developer preview and can change.",
            "Slack's sign-in name and the server host are not always the same.",
            "An app that is not on this list cannot be added by typing its address.",
        ),
    ),
    _help(
        "connections-save",
        "Save one person's connection",
        "Stores an access token for the signed-in admin, encrypted on this server. The default is read only.",
        (
            "Each person has their own token. Another person's token is not shown here.",
            "Read only is the default, so a chat cannot change the outside app.",
            "Saving needs a current authenticator code and the word SAVE.",
        ),
        (
            "The token is a secret. Anyone who can read this server's secret files could use it.",
            "Wingman does not complete the vendor sign-in page for you.",
            "A wrong token fails later, when a chat actually asks that app.",
        ),
    ),
    _help(
        "connections-write",
        "Allow a connection to change data",
        "Turns off read only for that one app. You must type ALLOW WRITE, and each later change asks for the same words.",
        (
            "Writes stay off until you opt in for that app.",
            "A read-only connection still refuses a change even if the words are typed.",
            "The allowed host is only the vendor host stored with the connection.",
        ),
        (
            "A write can create or edit records in that outside app.",
            "The vendor's own permissions still apply to the token you pasted.",
            "This does not add the app to the chat tool list by itself.",
        ),
    ),
    _help(
        "connections-disconnect",
        "Disconnect an app",
        "Deletes the stored token and the connection row. Type DISCONNECT and enter a current authenticator code.",
        (
            "The token file is removed, so later calls have nothing to send.",
            "An administrator can disconnect someone else's connection.",
            "The catalog entry stays. Only this person's link is removed.",
        ),
        (
            "The person has to connect again before chat can use that app.",
            "Disconnect does not revoke the token at the vendor. Do that in the vendor's settings too.",
            "An auditor can see that a connection existed but cannot remove it.",
        ),
    ),
    _help(
        "copilot-office",
        "Office files for one group",
        "Lets that group create a Word, Excel, PowerPoint, or PDF file from chat. The file is scanned and kept for that person.",
        (
            "The file is built on this server and downloaded from chat.",
            "Text from the library is included only when that person may already see it.",
            "A company template can be used when you have uploaded one for the group.",
        ),
        (
            "A generated file can still contain private text the person typed.",
            "The slim chat image uses a small local writer until the pinned libraries are installed.",
            "Leave this off for groups that should not create files.",
        ),
    ),
    _help(
        "copilot-meetings",
        "Meeting notes for one group",
        "Lets that group upload audio or video. Transcription uses the local faster-whisper engine and stays on this server.",
        (
            "The recording follows the same retention window as chat.",
            "A GPU is used when the server has one. CPU is the fallback.",
            "The speed line is a planning estimate, not a measured benchmark.",
        ),
        (
            "Transcription uses the speech model installed on this server.",
            "Speaker labels are not added. No trusted local diarization option is enabled.",
            "A long recording on CPU can take several times the meeting length.",
        ),
    ),
    _help(
        "copilot-mail",
        "Mailbox help for one group",
        "Lets that group summarize mail they already have, find meeting times, and prepare a reply. Each person uses their own mailbox.",
        (
            "One person cannot open another person's mailbox.",
            "Summaries and times are calculated here from data already supplied.",
            "This page does not send mail and does not call Microsoft by itself.",
        ),
        (
            "Mailbox text can land in the local chat log.",
            "The real mailbox read still depends on the Microsoft 365 connector and that person's token.",
            "Leave this off when inboxes must stay out of the assistant.",
        ),
    ),
    _help(
        "copilot-drafts",
        "Outlook drafts",
        "Opts the server into Mail.ReadWrite so a reply can be saved as an Outlook draft. Mail is never sent.",
        (
            "The draft is saved. Wingman does not send, reply-send, or forward.",
            "Mail.ReadWrite is explained as the draft opt-in and is not the default.",
            "The container allow-list can include create-draft-email and excludes send.",
        ),
        (
            "The scope can create and edit drafts, so turn it on only when a group asked.",
            "The scope change applies the next time the Microsoft 365 container starts.",
            "Personal Outlook.com is not supported. This stays a work or school account.",
        ),
    ),
    _help(
        "copilot-analysis",
        "Spreadsheet questions for one group",
        "Lets that group upload a CSV or Excel file, ask a question, and download a result and a chart.",
        (
            "The fixed script has no network and uses the pinned analysis libraries.",
            "The code is shown when the person asks to see it.",
            "The upload is virus-scanned before the answer is kept.",
        ),
        (
            "This console does not start the code-runner container.",
            "The chart on the page is a simple local picture of the numbers.",
            "A spreadsheet can hold private numbers, so keep the group list small.",
        ),
    ),
    _help(
        "copilot-save",
        "Save the group choice",
        "Stores which features that directory group may use. You type SAVE and enter a current authenticator code.",
        (
            "Features stay off until you enable them for a named group.",
            "The group name is matched exactly, including capital letters.",
            "An auditor can read the choice and cannot change it.",
        ),
        (
            "Helpdesk cannot turn these features on.",
            "A wrong group name enables nobody, because matching is case sensitive.",
            "You must type SAVE.",
        ),
        recommended=True,
    ),
    _help(
        "copilot-template",
        "Upload a company template",
        "Stores a Word, Excel, or PowerPoint template for one group. It is scanned before it is kept.",
        (
            "Generated files of that type can start from the company layout.",
            "The template is kept for that group only.",
            "The virus scan runs before the file is accepted.",
        ),
        (
            "A template can contain company text, so upload only a file you trust.",
            "Opening a template needs the pinned office library in the chat process.",
            "You must type SAVE and enter a current authenticator code.",
        ),
    ),
    _help(
        "branding-save",
        "Save institution branding",
        "Stores the office name, assistant name, colors, and the words used on Wingman pages. You type SAVE and enter a current authenticator code.",
        (
            "The same record is used by the admin console, alerts, and generated documents.",
            "Skipping the fields keeps a plain wordmark and a dark blue.",
            "An auditor can read the record and cannot change it.",
        ),
        (
            "Helpdesk cannot save branding.",
            "You must type SAVE.",
            "A color that is too light on white is refused.",
        ),
        recommended=True,
    ),
    _help(
        "branding-logo",
        "Logo and favicon",
        "Accepts a PNG or SVG for the light logo, the dark logo, and the favicon. Each file is size limited, scanned, and an SVG is cleaned.",
        (
            "A script, an event handler, or an outside address is removed or refused.",
            "The virus scan runs before the file is kept.",
            "Wingman pages can show the logo. The chat product does not.",
        ),
        (
            "ClamAV must accept the file or it is not kept.",
            "A file over the size limit is refused.",
            "The Open WebUI favicon in the chat image is not replaced.",
        ),
    ),
    _help(
        "branding-colors",
        "Accent and primary colors",
        "Both colors must stay readable as text on a white page. The check uses the usual contrast ratio of 4.5 to 1.",
        (
            "Buttons and links stay readable for people who need contrast.",
            "The default blue already passes the check.",
            "Generated documents can use the primary color for the title.",
        ),
        (
            "A pale color is refused even if it matches a printed brand book.",
            "The dark theme keeps its own light text color so it stays readable.",
            "The chat product theme is not recolored.",
        ),
    ),
    _help(
        "branding-message",
        "Sign-in message and welcome",
        "Optional words on the admin sign-in page and on Wingman pages. The chat sign-in page keeps the Open WebUI name and logo.",
        (
            "Staff can see a short office message before they use the console.",
            "The welcome text can greet people on Wingman pages.",
            "Empty fields stay blank, so a skipped setup still looks clean.",
        ),
        (
            "This does not replace the Open WebUI sign-in screen.",
            "A long message is cut off.",
            "Markup in that message is refused.",
        ),
    ),
    _help(
        "branding-footer",
        "Footer and support contact",
        "Optional legal text and a support contact. They appear on Wingman pages, alerts, and generated documents.",
        (
            "A legal line can travel with a Word or PowerPoint file.",
            "Alerts can name who to contact.",
            "Leaving both empty keeps the pages quiet.",
        ),
        (
            "Do not put a secret in the footer. It is shown to signed-in people.",
            "The chat page does not gain this footer. It keeps Open WebUI.",
            "The text cannot contain markup.",
        ),
    ),
    _help(
        "skillspector-policy",
        "SkillSpector block level",
        "Chooses which offline scan results are blocked before anyone can approve them. High and malicious is the default.",
        (
            "A high result never reaches an approver.",
            "A medium result stays in the queue for an administrator.",
            "A low result can still use the existing group approver.",
        ),
        (
            "The scanner does not replace the checks for tools, code, search, or outside addresses.",
            "Lowering the block level does not approve a skill by itself.",
            "Saving this needs the authenticator code and the word SAVE.",
        ),
    ),
    _help(
        "skillspector-update",
        "Approve a SkillSpector update",
        "Records the pinned scanner release and scans shared skills and connectors again. The pin is a version, a commit, and a hash.",
        (
            "Shared skills are checked with the scanner you just approved.",
            "A result that is now high is blocked and stops being shared.",
            "A connector that is now high is turned off.",
        ),
        (
            "The update does not download an unpinned release.",
            "People cannot use a shared skill that the new scan blocks.",
            "This needs the authenticator code and the word UPDATE.",
        ),
    ),
    _help(
        "skillspector-review",
        "Local model review",
        "Asks the model on this server to look at one skill after the static scan. The review cannot call a cloud model.",
        (
            "A deeper review can add findings the static scan missed.",
            "The text stays on this server.",
            "A static block remains even if the model sounds calm.",
        ),
        (
            "The review is off until you save that choice.",
            "It needs the authenticator code and the word REVIEW.",
            "The model can be wrong, so the static score still counts.",
        ),
    ),
    _help(
        "connections-approve",
        "Approve a scanned connector",
        "Shows the offline risk score before a connector can be used. High results stay blocked. Medium results need an administrator.",
        (
            "You see the score, the findings, and the recommendation first.",
            "A low result can be stored after the scan.",
            "A blocked connector does not keep the access token.",
        ),
        (
            "Approving a medium result needs the authenticator code and the word APPROVE.",
            "The catalog check still refuses servers that are not on the list.",
            "The scan does not call the outside app.",
        ),
    ),
    _help(
        "branding-exception",
        "Open WebUI license exception",
        "Records one of the three exceptions in the Open WebUI license before the chat name is changed. Wingman does not verify it.",
        (
            "Fifty or fewer end users in any 30 days is one exception.",
            "Prior written permission is the second exception.",
            "An enterprise license that allows the change is the third.",
        ),
        (
            "Without an exception the chat name stays Open WebUI.",
            "The pinned program still appends (Open WebUI) when the name changes.",
            "The institution logo is not placed beside the Open WebUI logo.",
        ),
    ),
)


def _speech_model_installed() -> bool:
    """The snapshot is on disk. Help does not re-hash the pins on every request."""
    try:
        from lib.models import FASTER_WHISPER, installed_model_dir

        folder = installed_model_dir(FASTER_WHISPER)
        return (folder / "config.json").is_file() or (folder / "model.bin").is_file()
    except OSError:
        return False


def help_catalog() -> list[dict]:
    speech_ready = _speech_model_installed()
    rows = []
    for item in ADMIN_HELP:
        cons = list(item.cons)
        if item.id == "copilot-meetings" and not speech_ready:
            cons = [line for line in cons if "speech model installed" not in line]
        rows.append(
            {
                "id": item.id,
                "title": item.title,
                "what": item.what,
                "pros": list(item.pros),
                "cons": cons,
                "recommended": item.recommended,
            }
        )
    for key in ("engine", "retention", "alerts", "content-log", "sessions"):
        for option in OPTIONS[key]:
            rows.append(
                {
                    "id": option.id,
                    "title": option.title,
                    "what": "",
                    "pros": list(option.pros),
                    "cons": list(option.cons),
                    "recommended": option.recommended,
                }
            )
    return rows
