# Access control

Staff sign in with Entra ID. Multi-factor authentication and Conditional Access are enforced in Entra: require MFA, and block legacy authentication. Admin rights in the assistant come only from the LocalDesk-Admins group.

On-premises LDAPS is the alternative. It uses port 636 only. Password sign-in also requires an authenticator code. Entra sign-in requires Microsoft MFA.

Each knowledge base lists the groups that may read it. No entry means no access. A deny group wins over an allow group. The check runs when a chat, search, citation, or API call asks for the text, not only in the page that lists libraries. Membership is refreshed every 15 minutes. A retrieval older than 15 minutes is denied until the directory is checked again.

The emergency admin is `ld-breakglass`. The password form is reachable only from this server. Rotate it after use with `localdesk breakglass rotate`.
