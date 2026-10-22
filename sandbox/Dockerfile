ARG OPEN_TERMINAL_IMAGE=ghcr.io/open-webui/open-terminal:0.14.2@sha256:b3a8f4bfb649824e686c3c7d60ab928553466023aba8ef46056d7deafc7a9392
FROM ${OPEN_TERMINAL_IMAGE}
USER root
RUN if command -v pip3 >/dev/null 2>&1; then \
      pip3 install --no-cache-dir pandas==3.0.6 matplotlib==3.11.2 openpyxl==3.1.5 python-docx==1.2.0 python-pptx==1.0.2 defusedxml==0.7.1; \
    else \
      pip install --no-cache-dir pandas==3.0.6 matplotlib==3.11.2 openpyxl==3.1.5 python-docx==1.2.0 python-pptx==1.0.2 defusedxml==0.7.1; \
    fi
