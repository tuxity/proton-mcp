# Proton Mail Bridge, built from Proton's official source (no third-party image).
# Headless (no GUI), IMAP only. Multi-arch: built natively per platform in CI.

FROM golang:1.27-alpine3.25 AS build
ARG BRIDGE_VERSION=v3.27.2
RUN apk add --no-cache build-base git bash libsecret-dev libfido2-dev libcbor-dev
RUN git clone --depth 1 --branch "${BRIDGE_VERSION}" https://github.com/ProtonMail/proton-bridge.git /src
WORKDIR /src
# Proton's Makefile sets no -trimpath/-s -w: strip debug info afterwards (panics keep symbols).
RUN make build-nogui && strip --strip-debug bridge && ./bridge --version

FROM alpine:3.25
# bash: entrypoint + pass; gnupg/pass: Bridge keychain; socat: IMAP forwarder;
# openssl: reads Bridge's cert for pinning.
RUN apk add --no-cache bash ca-certificates gnupg gpg-agent pass libsecret libfido2 socat openssl \
 && addgroup -g 10002 bridge \
 && adduser -u 10002 -G bridge -h /home/bridge -s /bin/bash -D bridge \
 && install -d -o bridge -g bridge /cert

COPY --from=build /src/bridge /opt/proton/bridge
COPY --chmod=0644 gpgparams /opt/proton/
COPY --chmod=0755 entrypoint.sh /opt/proton/

USER bridge
ENV HOME=/home/bridge
WORKDIR /home/bridge

# IMAP only (2143 -> Bridge 127.0.0.1:1143). SMTP is never exposed.
EXPOSE 2143
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
  CMD bash -c 'echo > /dev/tcp/127.0.0.1/1143' || exit 1

ENTRYPOINT ["/opt/proton/entrypoint.sh"]
CMD ["run"]
