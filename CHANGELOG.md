# Changelog

## 1.0.10

- Document reading uses Docling Serve CPU v1.41.0, pinned by digest. That image installs Tesseract and the English language data. OCR is on by default (`pipeline` standard, `do_ocr` true, `ocr_engine` tesseract, `ocr_lang` eng, `table_mode` accurate).
- Granite Docling V2 (`ibm-granite/granite-docling-v2-500m`, Apache-2.0) is wired and off. `sudo wingman docling-v2 enable` downloads the weights, and when `nvidia-smi` is present uses the CUDA image. Only scanned PDFs use the VLM pipeline. `sudo wingman docling-v2 disable` sends every document back to the standard reader and leaves the weights on disk. On a CPU the model takes about 74 to 110 seconds a page, against the 600 second document timeout. A GPU is the reason to turn it on.
- The sign-in rate limit applies to `/api` paths even when the path ends in a static suffix such as `.js`.
- A busy transcription is matched with the shared `BUSY_MARKER`. Speech help counts the model installed only when `model.bin` is present.
