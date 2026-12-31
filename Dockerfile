# Standalone, zero-API-key MCP server image for local Docker use and Glama Firecracker inspection.
# Default transport is stdio (JSON-RPC 2.0 on stdin/stdout); pass
# `--transport streamable-http --host 0.0.0.0 --port 8000` for Streamable HTTP mode.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Create an unprivileged runtime user
RUN groupadd --system mcpuser && useradd --system --gid mcpuser --home-dir /app mcpuser

# Copy package metadata and source code only
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

# Install the MCP server and its pure-Python dependencies
RUN pip install --no-cache-dir .

USER mcpuser

# Standard stdio transport by default (stdout reserved exclusively for MCP JSON-RPC frames)
ENTRYPOINT ["b2b-data-mcp"]
