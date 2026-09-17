# nginx-mcp-server — read-only NGINX troubleshooting over SSH.
#
# Build (with your internal base + index):
#   docker build -t <registry>/nginx-mcp-server:0.1.0 \
#     --build-arg BASE_IMAGE=<registry>/python:3.12-slim \
#     --build-arg PIP_INDEX_URL=https://<artifactory>/api/pypi/pypi/simple .
#
# The image contains no credentials and no inventory. Both are mounted:
#   /etc/nginx-mcp/inventory.yaml   the targets and policy   (read-only)
#   /etc/nginx-mcp/known_hosts      host keys for strict verification (read-only)
#   /etc/nginx-mcp/keys/            SSH private keys, mode 0400 (read-only secret)
#   /data/audit/                    audit JSONL (the only writable path)
#
# With a read-only root filesystem (recommended, and what the Helm chart sets),
# /data/audit MUST be a mounted volume or the audit trail is silently lost — the
# server reports that once at ERROR and keeps serving. /tmp likewise needs a
# tmpfs. See the VOLUME declaration below.
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}

WORKDIR /app

# openssh-client is NOT installed: paramiko speaks SSH itself, and an ssh binary
# in the image is one more way for a compromised process to reach a host.
# ca-certificates is present only for pip during the build.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

ARG PIP_INDEX_URL=""
ENV PIP_INDEX_URL=${PIP_INDEX_URL} \
    PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY pyproject.toml README.md ./
COPY app/ ./app/
RUN pip install --no-cache-dir . && \
    # Fail the build, not the first tool call, if the SSH stack is unusable.
    python -c "import paramiko, yaml, fastmcp; print('deps ok', paramiko.__version__)"

ENV LOG_FORMAT=json \
    LOG_LEVEL=INFO \
    MCP_TRANSPORT=streamable-http \
    MCP_HTTP_HOST=0.0.0.0 \
    MCP_HTTP_PORT=8000 \
    MCP_HTTP_PATH=/mcp \
    NGINX_MCP_INVENTORY=/etc/nginx-mcp/inventory.yaml \
    NGINX_MCP_KNOWN_HOSTS=/etc/nginx-mcp/known_hosts \
    NGINX_MCP_AUDIT_LOG_PATH=/data/audit/nginx-mcp-audit.jsonl \
    NGINX_MCP_ENVIRONMENT=production

# Non-root; OpenShift restricted-v2 assigns an arbitrary UID in the root group.
RUN useradd -r -u 1001 -g 0 mcp && \
    mkdir -p /data/audit /etc/nginx-mcp && \
    chgrp -R 0 /app /data /etc/nginx-mcp && chmod -R g=u /app /data /etc/nginx-mcp
USER 1001

# Declared so `docker run` gives /data a writable anonymous volume by default,
# and so the requirement is visible in `docker inspect`. Kubernetes ignores this
# and uses the chart's explicit mounts.
VOLUME ["/data"]

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD python -c "import http.client,sys; c=http.client.HTTPConnection('127.0.0.1',8000,timeout=5); c.request('GET','/mcp'); sys.exit(0 if c.getresponse().status<500 else 1)" || exit 1

CMD ["nginx-mcp-server"]
