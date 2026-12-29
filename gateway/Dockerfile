# syntax=docker/dockerfile:1
#
# gateway-supervisor: the Claude apps gateway binary (GPG-verified, pinned) under the
# control-plane supervisor (gateway/supervisor.py).

# ⚠️ Claims that name a version were tested with that version. When you change this, test again
# (grep the tree for the OLD number):
#   * the gateway.yaml that you serve must boot UNMODIFIED, because a newer
#     binary may tighten boot validation;
#   * which desktop: keys the gateway accepts -- boot a config carrying every key you serve;
#   * which models it serves without a row in `models`: BUILTIN_MODELS in
#     app/control_plane/validate_gateway_config.py, where BUILTIN_MODELS_OF names the version;
#   * the boot and SIGTERM facts in gateway/README.md;
#   * the gateway's own database migrations, which it runs at boot, apart from the console's. On
#     one database, boot the old version, then the new one beside it, then the old one again.
#     Being ready proves nothing: 2.1.355 was ready without its spend tables, and only logged a
#     warning. So compare the rows of `_migrations`. If the new version adds one, also send a
#     message through the old version and read the spend at each step. The release notes must
#     name what breaks.
# Every one of those needs a LIVE Postgres: the binary validates the managed block AFTER the
# store connect, so a dead-Postgres throwaway silently passes a block it would refuse.
ARG CLAUDE_VERSION=2.1.358

# ---------------------------------------------------------------------------
# Stage 1 — fetch + verify. Kept separate so no GPG keyring, no curl, and no
# downloaded signature material survives into the runtime layer.
# ---------------------------------------------------------------------------
FROM debian:13-slim AS fetch
ARG CLAUDE_VERSION
# TARGETARCH is supplied automatically by buildx and follows the image being
# built. Deriving the artefact from it — rather than hardcoding linux-x64 —
# keeps the binary's architecture in lockstep with the base layer. Hardcoding
# it builds cleanly on an arm64 host and then fails only at RUN time with
# "Dynamic loader not found", which reads like a base-image problem rather than
# a build-arg one.
ARG TARGETARCH

# The EXPECTED signing-key fingerprint, from Anthropic's published setup guide.
# Pinning it here is the whole point of the verification: without this check we
# would trust whatever key the key URL happens to serve at build time, which is
# no better than an unauthenticated download.
ARG CLAUDE_GPG_FINGERPRINT=31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE

# python3 is here to PARSE the manifest, not for convenience: extracting a
# security-critical checksum with grep/sed regex is the fragile-instrument
# failure mode (a near-miss returns a plausible wrong string rather than an
# error). This whole stage is discarded, so it costs nothing at runtime.
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates curl gnupg python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /out
# `set -o pipefail` is a bashism and this image's /bin/sh is dash, so the shell
# is switched explicitly — a plain `sh -c` would exit 2 on the `set` line before
# any of the verification below ever ran. `-e` is what makes a failed download
# or `gpg --verify` stop the build: the steps below join with `;`, so without it
# the checksum would be compared with a manifest that failed its signature check.
# `gpg --verify` accepts any key in the served file, so the VALIDSIG line, whose
# last field is the primary key, must also name the pinned one.
# An expired key is accepted, because it signed old releases before it expired.
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN REPO=https://downloads.claude.ai/claude-code-releases; \
    GNUPGHOME="$(mktemp -d)"; export GNUPGHOME; \
    \
    case "${TARGETARCH}" in \
      amd64) CLAUDE_PLATFORM=linux-x64  ;; \
      arm64) CLAUDE_PLATFORM=linux-arm64 ;; \
      *) echo "FATAL: unsupported TARGETARCH '${TARGETARCH}'"; exit 1 ;; \
    esac; \
    echo "==> TARGETARCH=${TARGETARCH} -> platform ${CLAUDE_PLATFORM}"; \
    \
    echo "==> importing release signing key"; \
    curl -fsSL https://downloads.claude.ai/keys/claude-code.asc | gpg --batch --import; \
    \
    echo "==> asserting key fingerprint"; \
    gpg --batch --with-colons --fingerprint security@anthropic.com \
      | awk -F: '$1=="fpr"{print $10}' > /tmp/fprs; \
    grep -qx "${CLAUDE_GPG_FINGERPRINT}" /tmp/fprs || { \
        echo "FATAL: expected signing-key fingerprint ${CLAUDE_GPG_FINGERPRINT} not found."; \
        echo "Served key fingerprints were:"; cat /tmp/fprs; \
        exit 1; }; \
    \
    echo "==> downloading manifest + detached signature"; \
    curl -fsSLO "${REPO}/${CLAUDE_VERSION}/manifest.json"; \
    curl -fsSLO "${REPO}/${CLAUDE_VERSION}/manifest.json.sig"; \
    \
    echo "==> verifying manifest signature"; \
    gpg --batch --status-fd 3 --verify manifest.json.sig manifest.json 3> /tmp/status; \
    awk '$2=="VALIDSIG"{print $NF}' /tmp/status | grep -qx "${CLAUDE_GPG_FINGERPRINT}" || { \
        echo "FATAL: the pinned key did not sign the manifest."; exit 1; }; \
    awk '$2=="REVKEYSIG" || $2=="KEYREVOKED"{exit 1}' /tmp/status || { \
        echo "FATAL: the signing key is revoked."; exit 1; }; \
    \
    echo "==> downloading ${CLAUDE_PLATFORM} binary"; \
    curl -fsSL -o claude "${REPO}/${CLAUDE_VERSION}/${CLAUDE_PLATFORM}/claude"; \
    \
    echo "==> checking binary against the VERIFIED manifest"; \
    want="$(python3 -c 'import json,sys; print(json.load(open("manifest.json"))["platforms"][sys.argv[1]]["checksum"])' "$CLAUDE_PLATFORM")"; \
    got="$(sha256sum claude | cut -d' ' -f1)"; \
    [ -n "$want" ] || { echo "FATAL: no checksum for platform ${CLAUDE_PLATFORM} in manifest"; exit 1; }; \
    [ "$want" = "$got" ] || { echo "FATAL: checksum mismatch"; echo "  manifest: $want"; echo "  binary:   $got"; exit 1; }; \
    echo "==> OK: signature verified and checksum matches ($got)"; \
    \
    chmod 0755 claude; \
    rm -f manifest.json.sig; \
    gpgconf --kill all || true; \
    rm -rf "$GNUPGHOME"

# ---------------------------------------------------------------------------
# Stage 2 — runtime. glibc base (the binary's only dynamic deps are glibc);
# python3 for the supervisor only (stdlib, no pip). No CMD: the supervisor is
# the entrypoint and takes everything from env (see gateway/README.md). No
# Docker HEALTHCHECK: Kubernetes probes /healthz and /readyz on the binary
# directly, and dev/README.md checks /readyz with curl.
# ---------------------------------------------------------------------------
FROM debian:13-slim

ARG CLAUDE_VERSION
LABEL org.opencontainers.image.title="gateway-supervisor" \
      org.opencontainers.image.description="Claude apps gateway under the gateway control-plane supervisor" \
      org.opencontainers.image.source="https://github.com/jrmatherly/Lockkeep" \
      org.opencontainers.image.version="${CLAUDE_VERSION}"

# ca-certificates: outbound TLS to the IdP, the upstream and the OTLP collector.
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /usr/sbin/nologin gateway

COPY --from=fetch --chown=root:root /out/claude /usr/local/bin/claude
COPY --from=fetch --chown=root:root /out/manifest.json /usr/local/share/claude/manifest.json
# With a mode, because a clone made under a strict umask has files that only their owner can read.
COPY --chown=root:root --chmod=0644 supervisor.py /usr/local/bin/supervisor.py

# Writable state dir under the pod's /tmp emptyDir (readOnlyRootFilesystem);
# no __pycache__ attempts against the read-only /usr/local/bin.
ENV CLAUDE_CONFIG_DIR=/tmp/.claude \
    GATEWAY_CONFIG_PATH=/tmp/gateway.yaml \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 1000:1000
EXPOSE 8080

ENTRYPOINT ["python3", "/usr/local/bin/supervisor.py"]
