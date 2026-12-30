# syntax=docker/dockerfile:1
#
# Runtime image (nothing is compiled in the image): installs the common tooling and drops in a
# **prebuilt single Linux binary**.
# The binary is cross-compiled by CI's binaries job (pure Go, no QEMU) and placed in the build
# context at dist/<TARGETARCH>/imtrex. That way a multi-arch build only has to emulate the apt layer
# on arm64 instead of the Next/Go build, which is far faster.
#
# To build the image by hand locally, prepare the binary yourself first:
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/imtrex ./cmd/imtrex
#   docker build -t imtrex:local .
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ARG TARGETARCH
ENV NEXT_TELEMETRY_DISABLED=1 \
    WORDLISTS_DIR=/opt/wordlists \
    FFUF_WORDLISTS_DIR=/opt/wordlists
# Common tooling: ripgrep / curl / vim, plus a set of recon staples (adjust as needed).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && rm -rf /var/lib/apt/lists/*
# Pinned Python packages used by recon helpers and scanner post-processing.
RUN python3 -m pip install --no-cache-dir --root-user-action=ignore \
      requests==2.32.3 \
      beautifulsoup4==4.12.3 \
      lxml==5.3.0 \
      urllib3==2.2.3 \
      pyyaml==6.0.2 \
      jinja2==3.1.6 \
      colorama==0.4.6 \
      tqdm==4.67.1
# Checksum-verified recon toolbox for linux/amd64 and linux/arm64. Each release
# asset is pinned by version and SHA-256; downloads retry five times on transient
# failures and a checksum mismatch fails the build closed. bbot runs in an
# isolated virtualenv and sqlmap is pinned to a single upstream commit.
ARG NUCLEI_VERSION=3.11.1
ARG HTTPX_VERSION=1.13.1
ARG SUBFINDER_VERSION=2.17.0
ARG KATANA_VERSION=1.9.0
ARG FFUF_VERSION=2.3.0
ARG DALFOX_VERSION=3.3.0
ARG SQLMAP_COMMIT=38e26e94b577d36ac9d8517311355d7d8cc9632c
ARG BBOT_VERSION=3.1.1
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) \
        nuclei_sha=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6; \
        httpx_sha=04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866; \
        subfinder_sha=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37; \
        katana_sha=143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f; \
        ffuf_sha=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb; \
        dalfox_arch=x86_64; \
        dalfox_sha=7b6deb400cda5a100b7a8978e46ef974133df61e9ad1df5ed014c37093037a1c ;; \
      arm64) \
        nuclei_sha=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07; \
        httpx_sha=b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91; \
        subfinder_sha=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190; \
        katana_sha=363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db; \
        ffuf_sha=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8; \
        dalfox_arch=aarch64; \
        dalfox_sha=2af849a6fbeb28326d6e52d0f3e3684e5afd0b789302d84717aa64fe50d752e5 ;; \
      *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    fetch_verified() { \
      url="$1"; dest="$2"; sum="$3"; \
      ok=0; i=0; \
      while [ "$i" -lt 5 ]; do \
        if curl -fsSL "$url" -o "$dest"; then ok=1; break; fi; \
        rm -f "$dest"; \
        i=$((i + 1)); \
        if [ "$i" -lt 5 ]; then sleep 2; fi; \
      done; \
      [ "$ok" -eq 1 ] || { echo "download failed after retries: $url" >&2; exit 1; }; \
      echo "${sum}  ${dest}" | sha256sum -c -; \
    }; \
    fetch_verified "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip" /tmp/nuclei.zip "$nuclei_sha"; \
    unzip -qo /tmp/nuclei.zip -d /tmp/nuclei-extract; \
    install -m 0755 /tmp/nuclei-extract/nuclei /usr/local/bin/nuclei; \
    rm -rf /tmp/nuclei.zip /tmp/nuclei-extract; \
    fetch_verified "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_${TARGETARCH}.zip" /tmp/httpx.zip "$httpx_sha"; \
    unzip -qo /tmp/httpx.zip -d /tmp/httpx-extract; \
    install -m 0755 /tmp/httpx-extract/httpx /usr/local/bin/httpx; \
    rm -rf /tmp/httpx.zip /tmp/httpx-extract; \
    fetch_verified "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${TARGETARCH}.zip" /tmp/subfinder.zip "$subfinder_sha"; \
    unzip -qo /tmp/subfinder.zip -d /tmp/subfinder-extract; \
    install -m 0755 /tmp/subfinder-extract/subfinder /usr/local/bin/subfinder; \
    rm -rf /tmp/subfinder.zip /tmp/subfinder-extract; \
    fetch_verified "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana_${KATANA_VERSION}_linux_${TARGETARCH}.zip" /tmp/katana.zip "$katana_sha"; \
    unzip -qo /tmp/katana.zip -d /tmp/katana-extract; \
    install -m 0755 /tmp/katana-extract/katana /usr/local/bin/katana; \
    rm -rf /tmp/katana.zip /tmp/katana-extract; \
    fetch_verified "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${TARGETARCH}.tar.gz" /tmp/ffuf.tar.gz "$ffuf_sha"; \
    mkdir -p /tmp/ffuf-extract; \
    tar -xzf /tmp/ffuf.tar.gz -C /tmp/ffuf-extract; \
    install -m 0755 /tmp/ffuf-extract/ffuf /usr/local/bin/ffuf; \
    rm -rf /tmp/ffuf.tar.gz /tmp/ffuf-extract; \
    fetch_verified "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox-v${DALFOX_VERSION}-linux-${dalfox_arch}.tar.gz" /tmp/dalfox.tar.gz "$dalfox_sha"; \
    mkdir -p /tmp/dalfox-extract; \
    tar -xzf /tmp/dalfox.tar.gz -C /tmp/dalfox-extract; \
    install -m 0755 /tmp/dalfox-extract/dalfox /usr/local/bin/dalfox; \
    rm -rf /tmp/dalfox.tar.gz /tmp/dalfox-extract; \
    fetch_verified "https://github.com/sqlmapproject/sqlmap/archive/${SQLMAP_COMMIT}.tar.gz" /tmp/sqlmap.tar.gz 46cc663941230eacac0b999459e1e8c27120d6052ad4da6f65924ed9ab401e32; \
    mkdir -p /opt/sqlmap; \
    tar -xzf /tmp/sqlmap.tar.gz -C /opt/sqlmap --strip-components=1; \
    chmod 0755 /opt/sqlmap/sqlmap.py; \
    ln -sf /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    rm -f /tmp/sqlmap.tar.gz; \
    fetch_verified "https://files.pythonhosted.org/packages/42/52/7a2df2bc01fe30145a1f6943a3b9d7960ecb32bb134be9576dbe4e04c581/bbot-${BBOT_VERSION}-py3-none-any.whl" /tmp/bbot.whl 4889f3679cb0e9150dd52e641d55fe52aa611e8cfc14185413ecc8b91c55392c; \
    python3 -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir --prefer-binary /tmp/bbot.whl; \
    ln -sf /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    rm -f /tmp/bbot.whl; \
    command -v nuclei httpx subfinder katana ffuf dalfox bbot sqlmap
# Node 20 from the official tarball (the apt nodejs in bookworm is 18, and Playwright needs >=20),
# pinned by SHA-256 per architecture. The download retries five times on transient failures; a
# checksum mismatch fails the build closed.
ARG NODE_VERSION=20.20.2
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) node_arch=x64;   node_sha=19e56f0825510207dd904f087fe52faa0a4eb6b2aab5f0ea7a33830d04888b8b ;; \
      arm64) node_arch=arm64; node_sha=47ef73d543ecf6eb19435f6c03a0ac4809b3bf0dd6b26c7c571efc2a6572a74d ;; \
      *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    url="https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.gz"; \
    ok=0; i=0; \
    while [ "$i" -lt 5 ]; do \
      if curl -fsSL "$url" -o /tmp/node.tar.gz; then ok=1; break; fi; \
      rm -f /tmp/node.tar.gz; \
      i=$((i + 1)); \
      if [ "$i" -lt 5 ]; then sleep 2; fi; \
    done; \
    [ "$ok" -eq 1 ] || { echo "node download failed after retries" >&2; exit 1; }; \
    echo "${node_sha}  /tmp/node.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/node.tar.gz -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f /tmp/node.tar.gz; \
    node --version; npm --version
# Preinstall Playwright MCP and the CLI globally so nothing is downloaded over the network at runtime.
# @playwright/mcp: the browser MCP runs straight from `npx @playwright/mcp` (already installed globally).
# @playwright/cli: provides playwright-cli; --help is run afterwards to verify it is executable.
# --ignore-scripts avoids package lifecycle scripts; the browser is installed explicitly below.
RUN --mount=type=cache,target=/root/.npm \
    npm install -g --ignore-scripts \
      @playwright/mcp@0.0.88 @playwright/cli@0.1.27 playwright@1.66.1 \
    && playwright-cli --help
# Install playwright itself (for browser management) with --with-deps to preinstall chromium and its
# system dependencies, so MCP/CLI work on first start without downloading a browser. Retry five times.
RUN set -eu; \
    ok=0; i=0; \
    while [ "$i" -lt 5 ]; do \
      if playwright install --with-deps chromium; then ok=1; break; fi; \
      i=$((i + 1)); \
      if [ "$i" -lt 5 ]; then sleep 5; fi; \
    done; \
    [ "$ok" -eq 1 ] || { echo "playwright install failed after retries" >&2; exit 1; }; \
    rm -rf /var/lib/apt/lists/*
WORKDIR /app
# Prebuilt binary for the matching architecture (dist/amd64/imtrex or dist/arm64/imtrex)
COPY dist/${TARGETARCH}/imtrex /app/imtrex
# Supervisor start script: when the process exits, the exit code decides whether it is restarted;
# the one-click update in the UI relies on it to swap the binary. It is also responsible for
# forwarding SIGTERM to imtrex -- docker stop only signals PID 1, and without forwarding, imtrex
# never receives it, cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/imtrex /app/start.sh
COPY skills/ /app/skills/
COPY wordlists/ /opt/wordlists/
# Persistence point for data/ (SQLite + jwt.key)
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
# Version/revision labels live at the end so bumping them does not invalidate the apt/npm/browser layers.
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="IMTREX" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
