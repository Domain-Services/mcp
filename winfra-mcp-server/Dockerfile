# winfra-mcp-server image. Built for the Helm chart's assumptions:
#   - linux/amd64 OpenShift, restricted-v2 SCC (arbitrary non-root UID, group 0)
#   - readOnlyRootFilesystem: the app writes only to mounted /data/audit and /tmp
#   - auth=kerberos by default, so the Kerberos/GSSAPI extra must be present
#
#   docker buildx build --platform linux/amd64 -t winfra-mcp-server:1.1.1 .
#
# --- builder: compile the wheels that need a C toolchain (krb5/gssapi) ---------
FROM python:3.12-slim-bookworm AS builder

# libkrb5-dev + gcc are needed ONLY to build pypsrp[kerberos] (gssapi, krb5).
# Kept out of the runtime image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc python3-dev libkrb5-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY pyproject.toml README.md ./
COPY app ./app

# Build wheels for the project and the kerberos extra into /wheels so the runtime
# stage installs from them with no compiler present.
RUN pip install --no-cache-dir build \
    && pip wheel --no-cache-dir --wheel-dir /wheels ".[kerberos]"

# Fail the build if the Kerberos stack did not actually compile — otherwise the
# image silently falls back to NTLM-only and auth=kerberos breaks at runtime.
RUN pip install --no-cache-dir --no-index --find-links /wheels "winfra-mcp-server[kerberos]" \
    && python -c "import gssapi, krb5, spnego; print('kerberos stack OK')"

# --- runtime: slim, non-root, no build tools ----------------------------------
FROM python:3.12-slim-bookworm AS runtime

# libkrb5-3 + libgssapi-krb5-2 are the RUNTIME shared libs the wheels link against
# (the -dev headers and gcc stay in the builder).
RUN apt-get update \
    && apt-get install -y --no-install-recommends libkrb5-3 libgssapi-krb5-2 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels "winfra-mcp-server[kerberos]" \
    && rm -rf /wheels

# OpenShift assigns an arbitrary non-root UID in group 0. Own the app dir by group
# 0 with group-write so that UID can run it; do NOT hardcode a USER uid that the
# SCC would override. The app writes only to mounted volumes (/data/audit, /tmp),
# so the image root stays compatible with readOnlyRootFilesystem: true.
RUN useradd -r -u 1001 -g 0 -m -s /usr/sbin/nologin app || true
USER 1001

ENV MCP_TRANSPORT=streamable-http \
    MCP_HTTP_HOST=0.0.0.0 \
    MCP_HTTP_PORT=8000 \
    MCP_HTTP_PATH=/mcp \
    LOG_FORMAT=text \
    LOG_LEVEL=INFO \
    PYTHONUNBUFFERED=1

EXPOSE 8000

# The chart uses a tcpSocket probe; expose the same port. Entry point is the
# console script declared in pyproject ([project.scripts]).
ENTRYPOINT ["winfra-mcp-server"]
