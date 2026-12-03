# Reuse decisions

Checked 2026-10-22. Custom code in this release is glue. New containers were not added.

Internal business use is the license bar. MIT, BSD, Apache-2.0, and the Python Software Foundation license pass it. A project that can send mail, run a caller-supplied class, or phone home does not get adopted even when the license is fine. GPL tools that already run as separate packages stay. Nothing paid.

Pins live in `lib/reuse.py`, `VERSIONS`, `versions.lock`, and `supply/skillspector.pin`. Do not float a tag. `--require-hashes` is unset on the code runner because a partial hash list would fail the build.

## Not adopted

- Open WebUI community sharing and user-published skills. Functions are arbitrary Python and stay admin-only. Sharing there has no per-group approver.
- mcpo. A stdio server can run a host command, and Open WebUI 0.12 already speaks Streamable HTTP MCP.
- WhisperX. A hostile config can load a class, and the diarization models are gated, which conflicts with the offline hub. No speaker labels were added.
- A second speech container. Open WebUI already includes faster-whisper. Whisper weights are not in this package and are not downloaded.
- Microsoft mail servers that can send, and cloud Agent 365, Graph, Azure, and Fabric MCP servers. They are not pinnable local images.
- Another spreadsheet or Office engine. Docling reads files. pandas, openpyxl, and python-docx already generate and analyze them inside the code runner.
- Presidio. It is a separate container and a model download. The audit log already warns on SSN and card patterns.
- A Caddy rate-limit module. The pinned image has none, and a third-party module would be a new supply-chain pin. The chat gate counts requests.
- LiteLLM, Textual, Borg, and an AMD vLLM image. The engine drain is local (`lib/engine_swap.py`). The installer stays on the standard library. restic is already the backup. An AMD card stays on Ollama.

SkillSpector can send file contents to a cloud model and package names to osv.dev. The approval scan does not use those paths. A deeper review, if an administrator turns it on, uses the local model and cannot clear a static block.

## Open WebUI branding

This is not a legal opinion. The binding text is the LICENSE file in the pinned Open WebUI image. The institution logo is never placed beside the Open WebUI logo, including when an administrator records `under_50`, `written_permission`, or `enterprise`. `WEBUI_NAME` stays `Open WebUI` unless one of those three is recorded. Wingman does not strip the suffix the image appends, and it does not rebuild the image.

## Names kept on purpose

The product name is Wingman. These identifiers stay so an existing install does not lose data:

- Compose project `localdesk`, Postgres role and database `localdesk`, Docker network `localdesk_web`, restic tag `localdesk`.
- Saved connection and source secrets keep the `localdesk-connection` and `localdesk-source` associated data.
- Do not delete `localdesk_*` Docker volumes unless you mean to erase chats and models. Deleting them requires typing `delete` after the volumes are listed.
