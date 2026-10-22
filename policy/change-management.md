# Change management

Container images are pinned by digest in `versions.lock` and `supply/images.lock.json`. `localdesk update` shows the notes, requires the word yes, and takes an encrypted backup first. It rolls back when the health check fails.

Operating-system security patches and ClamAV signatures may update themselves. Application containers, models, and this package do not.

A kernel patch does not reboot the server unless Sunday at 03:00 was selected. Otherwise the dashboard reports that a reboot is required.

Record the change in the audit log. The evidence pack includes the lockfile and the last scan.
