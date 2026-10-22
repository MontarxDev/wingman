# Access control

Staff sign in with Entra ID. Multi-factor authentication and Conditional Access are enforced in Entra: require MFA, and block legacy authentication. Admin rights in the assistant come only from the LocalDesk-Admins group.

On-premises LDAPS is the alternative. It uses port 636 only. Password sign-in also requires an authenticator code. Entra sign-in requires Microsoft MFA.

Each knowledge base lists the groups that may read it. No entry means no access. A deny group wins over an allow group. The check runs when a chat, search, citation, or API call asks for the text, not only in the page that lists libraries. Membership is refreshed in the background every 15 minutes. A brief directory outage keeps the last known groups for a grace window and is written to the audit log. After that window, chat pauses and the person stays signed in. The session ends when the directory reports the account disabled, deleted, or rejected, when a local administrator disables them, or when the idle or workday limit is reached. A caller that presents a directory check older than 15 minutes without that refresh is still denied.

The emergency admin is `ld-breakglass`. The password form is reachable only from this server. Rotate it after use with `localdesk breakglass rotate`.
