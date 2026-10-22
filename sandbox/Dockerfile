ARG OPEN_TERMINAL_IMAGE=ghcr.io/open-webui/open-terminal:0.14.2@sha256:b3a8f4bfb649824e686c3c7d60ab928553466023aba8ef46056d7deafc7a9392
FROM ${OPEN_TERMINAL_IMAGE}
USER root
RUN if command -v pip3 >/dev/null 2>&1; then \
      pip3 install --no-cache-dir pandas matplotlib openpyxl python-docx; \
    else \
      pip install --no-cache-dir pandas matplotlib openpyxl python-docx; \
    fi
