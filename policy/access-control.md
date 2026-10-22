# Access control

Staff sign in with Entra ID. Multi-factor authentication and Conditional Access are enforced in Entra: require MFA, and block legacy authentication. Admin rights in the assistant come only from the LocalDesk-Admins group.

On-premises LDAPS is the alternative. It uses port 636 only. It does not add multi-factor authentication. Treat that mode as a gap until Entra or another MFA front end is in place.

Each knowledge base lists the groups that may read it. No entry means no access. A deny group wins over an allow group. Membership is refreshed every 15 minutes. A retrieval older than 15 minutes is denied until the directory is checked again.

The emergency admin is `ld-breakglass`. The password form is reachable only from this server. Rotate it after use with `localdesk breakglass rotate`.
