# Using Wingman

Open the address your administrator gave you, for example `https://assistant.example.edu`. The sign-in page asks for your email, your password, and the 6-digit code from your authenticator app.

If your organization uses Microsoft Entra ID, choose the Microsoft button when it is shown. On a domain-joined or Entra-joined computer, Edge or Chrome may already know that account. If your organization uses on-premises Active Directory, sign in with the short username you use for Windows, your Windows password, and the authenticator code. A local account uses the password and the code an administrator gave you once. Ask the administrator to enroll you with `sudo wingman mfa enroll you@example.edu` if you do not have an authenticator yet. That command shows the secret one time. You type later codes on the sign-in page. Do not send the secret in chat.

You stay signed in for a workday (usually 8 hours). An idle browser is signed out after about an hour. The first answer after the assistant has been idle can take about a minute while the model loads. When you are done on a shared computer, sign out yourself.

## What you can see

You only see the assistants, files, and tools your groups are allowed to use. A folder the department shares is searchable by that department and not by the rest of the organization. Ask about a document the way you would ask a colleague who had read that folder. If a document is missing, it is either still being indexed or it belongs to a group you are not in.

Your chats stay in your account. Administrators do not have a screen that lists them. Dropping a file into a shared folder is an administrator or file-share task. You do not upload another group's files through chat.

## Microsoft 365

If your administrator turned on Microsoft 365, connect your own work or school account when the chat asks. Wingman can then read mail, calendar, and files you could already open in Outlook or SharePoint. It uses your sign-in, not a shared password. Personal Outlook.com accounts are not supported.

Mail help writes a draft in your mailbox or shows you a draft on this server. It does not send the message. You send it from Outlook when you are ready.

## Documents, meetings, and spreadsheets

You can ask for a Word, Excel, PowerPoint, or PDF file built from documents your group is allowed to read. The file is created on this server. Text from a group you are not in is left out.

Meeting notes take a recording you upload, or a transcript you type when you do not have a recording. Speaker names are not detected. The local diarization tool that was reviewed did not pass a safety check, so names are not added. Treat the timing line on that page as a planning estimate. The recording is not sent to a cloud transcription service by Wingman.

Spreadsheet help runs on this server against a workbook you are allowed to use. It does not upload the workbook to a public website.

## Skills and connections

A skill is a saved way of asking. You can keep one for yourself. Sharing it with a group, or with the whole organization, waits for an approver. A skill that uses tools, code, web search, or an outside connection needs an administrator. The server scans the skill before anyone can approve it. A high-risk result is blocked.

A connection is a link to an application on this network, such as Microsoft 365. You only get a connection an administrator has approved for your group. You connect it as yourself.

## If something looks wrong

Sign out and sign in again if you were just added to a group and the new folder is still missing. If a shared document never appears, ask the administrator who drops files into `/srv/wingman/shared`. They can see the indexed count with `sudo wingman status`.
