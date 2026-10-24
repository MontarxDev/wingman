## Wingman 1.0.0

This is the 1.0.0 package. The program is the rc9 build, commit `9abbdc5f8af834c60004a4d0b8ff7707c33f234e`, with the version string set to 1.0.0. No other behavior changed. The rc9 package hash was `414ca92ad27c515e60c3d5733d22e09d7aaa2bd269c2c2198d909262f40a9865`. This release's hash is in `SHA256SUMS` next to `wingman_1.0.0_amd64.deb`.

### What rc9 verified

The rc9 candidate was tested before this tag.

- An upgrade from an rc7 SkillSpector virtualenv, whose Python is a symlink to `/usr/bin/python3`, replaces that virtualenv. Building it in place fails with "are the same file". The installer builds a new virtualenv in a temporary directory and swaps it into place.
- If an install step fails after it has stopped the code runner, that service is started again.
- Spreadsheet questions that compare groups use totals. "Which office beat the other?" is North 480 vs South 460. The month question uses month totals. A question that asks for an average uses the mean.
- A fresh install turns office files, meeting notes, and spreadsheet analysis on for each group chosen in the wizard. Mail stays off. A policy that is already saved is kept.
- Restoring a backup shows a maintenance page instead of a 502.
- CI for that rc9 commit passed shellcheck, unit tests, purge and reinstall, browser sign-in, and the sandbox code runner. The local suite was 277 tests, with 4 skipped. A browser sign-in through Caddy received a model reply.

### Known caveats

- Chat is down for about 15 seconds while a backup is restored. The site shows a maintenance page during that time. Refresh when it asks you to.
- The first reply after the model has been idle takes about a minute while the model loads. One failed request during that wait is tried again.
- Component update and revert have not been exercised against a real newer version. The commands and the admin buttons are implemented and covered by tests that use a recorded digest.
- The repository is private. Downloading the `.deb` requires a GitHub login that can read this repository, or a token that can read release assets.

Actions artifacts are not the download. Use the files on this Release.
