# Changelog

## 1.1.2

- `wingman admin` prints and opens the address for a normal user before the root check. The desktop shortcut uses that command.
- A successful OCR change says "Document OCR is updated. Document reading is ready." A pin written as `repo:tag@sha256:…` counts as loaded when that digest is already on disk. Turning Granite Docling V2 off no longer says the image is missing when it is present.
- Import update file reads `/var/lib/wingman/imports`. The admin service cannot see `/var/tmp`. An image tar that loads without a tag is tagged to the pinned name when the digest matches, and a mismatch is reported.
- Invite treats the chat service as up when the compose service `open-webui` is healthy. The container name is `localdesk-open-webui-1`.
- Log follow returns a cursor after the last line. The next call does not repeat that line.

## 1.1.1

- Turning document reading on, off, or upgrading it no longer points the settings at an image that is not already on the computer. The current image stays, and the message names Admin → Updates → Import update file. A switch recreates the document reader and waits until it is ready. If it is not ready, a text PDF is read with the basic reader and other files are refused in well under a minute instead of waiting.
- A refused Granite Docling V2 switch leaves the console showing Off. OCR and V2 Save apply the change and show progress. Log follow keeps new lines after the first screen. `wingman admin` works for a normal user from a readable address file, or a desktop prompt when that file is missing. The arrow-key installer asks for Entra, LDAP, mail, the Microsoft 365 secret, retention, session timeout, US-only publishers, and the certificate.

## 1.1.0

- Every install choice is on the arrow-key installer, including people chatting at once, scanned documents, Granite Docling V2, branding, groups, Microsoft 365, n8n, and where alerts go. The browser wizard has the same Docling V2 choice and an Open the admin console button.
- Admin has a Features page (OCR, Granite Docling V2, transcription, web search, workflows, Microsoft 365) and a Network page (air-gap, online, a timed window, extra hostnames). Users and access can invite a person, create a group folder, grant a right, and apply a directory snapshot. Security can lock down, rotate the break-glass account, rotate service secrets, set a domain, and uninstall. Logs can follow, search, and download.
- High contrast and larger text are on the admin console and the setup wizard. A desktop menu entry, Open Wingman Admin, opens the console.

## 1.0.10

- Document reading uses Docling Serve CPU v1.41.0, pinned by digest. That image installs Tesseract and the English language data. OCR is on by default (`pipeline` standard, `do_ocr` true, `ocr_engine` tesseract, `ocr_lang` eng, `table_mode` accurate).
- Granite Docling V2 (`ibm-granite/granite-docling-v2-500m`, Apache-2.0) is wired and off. `sudo wingman docling-v2 enable` downloads the weights, and when `nvidia-smi` is present uses the CUDA image. Only scanned PDFs use the VLM pipeline. `sudo wingman docling-v2 disable` sends every document back to the standard reader and leaves the weights on disk. On a CPU the model takes about 74 to 110 seconds a page, against the 600 second document timeout. A GPU is the reason to turn it on.
- The sign-in rate limit applies to `/api` paths even when the path ends in a static suffix such as `.js`.
- A busy transcription is matched with the shared `BUSY_MARKER`. Speech help counts the model installed only when `model.bin` is present.
