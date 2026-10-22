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
        "A plain view of whether the pieces of LocalDesk are running, how busy the computer is, and which alerts need a person.",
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
            "A person who copied a file outside LocalDesk is not in this list.",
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
            "It does not show files that were shared outside LocalDesk.",
        ),
    ),
    _help(
        "access-sync",
        "Sync directory groups now",
        "Reads the latest directory snapshot and records who should lose access.",
        (
            "You do not have to wait for the 15 minute timer after someone leaves.",
            "The diff is written to the audit log.",
            "People removed from LocalDesk-Users are listed for deprovisioning.",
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
            "This does not delete the account in Entra. Do that in the directory too.",
            "A mistyped confirmation is rejected, which is slower on purpose.",
            "If the directory later re-enables them, the next sync can add them again.",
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
        "model-install",
        "Install a listed model",
        "Downloads one model from the LocalDesk catalog. The name cannot be a free-form command.",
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
        "Replaces the current database from a snapshot. This is destructive.",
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
            "A syslog test contacts the host you saved.",
            "Repeating it fills the log with test lines.",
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
        "alerts-syslog",
        "Send alerts to a syslog host",
        "Copies the same alerts to a syslog server you name. The dashboard banner stays.",
        (
            "A security office that already watches syslog sees LocalDesk there.",
            "The host name is one you type. It is not guessed from the network.",
            "The dashboard still shows the alert when syslog is quiet.",
        ),
        (
            "Alert lines can include a file name, so the syslog host is sensitive.",
            "A wrong host name looks like a quiet system until someone opens this page.",
            "This does not replace the audit log. The audit log stays on this server.",
        ),
    ),
)


def help_catalog() -> list[dict]:
    rows = [
        {
            "id": item.id,
            "title": item.title,
            "what": item.what,
            "pros": list(item.pros),
            "cons": list(item.cons),
            "recommended": item.recommended,
        }
        for item in ADMIN_HELP
    ]
    for key in ("engine", "retention", "alerts", "content-log"):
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
