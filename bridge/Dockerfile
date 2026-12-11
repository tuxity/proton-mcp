# Proton Mail Bridge, built from Proton's official source (no third-party image).
# Proton ships no official ARM build; this compiles natively on the Pi 5 (arm64).

FROM golang:1.26-bookworm AS build
ARG BRIDGE_VERSION=v3.27.2
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential git pkg-config libsecret-1-dev libfido2-dev libcbor-dev \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch "${BRIDGE_VERSION}" https://github.com/ProtonMail/proton-bridge.git /src
WORKDIR /src
RUN make build-nogui

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates pass gnupg libsecret-1-0 libfido2-1 socat procps \
 && rm -rf /var/lib/apt/lists/*

# Unprivileged user; its home is the persistent volume (vault, keychain, cache).
RUN groupadd -g 10002 bridge \
 && useradd -u 10002 -g bridge -m -d /home/bridge -s /bin/bash bridge \
 && mkdir -p /cert && chown bridge:bridge /cert

COPY --from=build /src/bridge /opt/proton/bridge
COPY gpgparams entrypoint.sh /opt/proton/
RUN chmod 0755 /opt/proton/entrypoint.sh /opt/proton/bridge

USER bridge
ENV HOME=/home/bridge
WORKDIR /home/bridge

# IMAP only (2143 -> Bridge 127.0.0.1:1143). SMTP is never exposed.
EXPOSE 2143
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
  CMD bash -c 'echo > /dev/tcp/127.0.0.1/1143' || exit 1

ENTRYPOINT ["/opt/proton/entrypoint.sh"]
CMD ["run"]
