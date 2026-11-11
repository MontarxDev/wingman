ARG OPEN_TERMINAL_IMAGE=ghcr.io/open-webui/open-terminal:0.14.2@sha256:b3a8f4bfb649824e686c3c7d60ab928553466023aba8ef46056d7deafc7a9392
FROM ${OPEN_TERMINAL_IMAGE}
USER root
COPY wheels/ /tmp/runner-wheels/
# Wheels copied from the host mean this step does not use the network.
# Without them, a builder that still has a route falls back to the index.
RUN set -eu; \
    if command -v pip3 >/dev/null 2>&1; then pip_bin=pip3; else pip_bin=pip; fi; \
    if find /tmp/runner-wheels -name '*.whl' -print -quit | grep -q .; then \
      "$pip_bin" install --no-cache-dir --no-index --find-links /tmp/runner-wheels \
        pandas==3.0.6 matplotlib==3.11.2 openpyxl==3.1.5 python-docx==1.2.0 python-pptx==1.0.2 defusedxml==0.7.1; \
    else \
      "$pip_bin" install --no-cache-dir \
        pandas==3.0.6 matplotlib==3.11.2 openpyxl==3.1.5 python-docx==1.2.0 python-pptx==1.0.2 defusedxml==0.7.1; \
    fi
# /usr/sbin/iptables is a symlink to the nft multi-call binary. Copy the real
# files aside, then install the wrapper as a regular file. A runtime bind
# mount follows the symlink and the wrapper replaces the nft binary and
# recurses until the pid limit.
RUN set -eu; \
    mkdir -p /usr/lib/wingman; \
    if [ -e /usr/sbin/iptables-nft ]; then cp -L /usr/sbin/iptables-nft /usr/lib/wingman/iptables-nft; chmod 755 /usr/lib/wingman/iptables-nft; fi; \
    if [ -e /usr/sbin/iptables-legacy ]; then cp -L /usr/sbin/iptables-legacy /usr/lib/wingman/iptables-legacy; chmod 755 /usr/lib/wingman/iptables-legacy; fi; \
    rm -f /usr/sbin/iptables
COPY iptables-legacy /usr/sbin/iptables
COPY entrypoint.sh /usr/local/bin/wingman-entrypoint.sh
RUN chmod 755 /usr/sbin/iptables /usr/local/bin/wingman-entrypoint.sh
ENV WINGMAN_IPTABLES_NFT=/usr/lib/wingman/iptables-nft \
    WINGMAN_IPTABLES_LEGACY=/usr/lib/wingman/iptables-legacy
ARG WINGMAN_BUILD_COMMIT=unknown
LABEL org.opencontainers.image.revision="${WINGMAN_BUILD_COMMIT}"
# Do not use the image entrypoint. It runs iptables under set -e and exits
# when the filter table cannot be changed, and it keeps a capability this
# container is not given.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/wingman-entrypoint.sh"]
CMD ["run"]
