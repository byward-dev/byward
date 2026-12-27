# Wrap a Node.js stdio MCP server with byward (ADR-0019 image contract).
# Both images are pinned by digest, as they should be in production; Dependabot keeps them current.
# The image smoke test builds this file on its snapshot image (--build-arg BYWARD_IMAGE=...).
ARG BYWARD_IMAGE=ghcr.io/byward-dev/byward:v0.4.0@sha256:fdfd798cbb024be38d8013bcbccfd3a523511c729e679ecf42148a11efc83cf9
FROM ${BYWARD_IMAGE} AS byward

FROM node:26-slim@sha256:5adad64f9a1fca2d51972caa65983634c8a774eb300d72b20f7f2a0f60368072
# Installed in the image and run directly: under isolation, npx -y fails installing at each start,
# as the seccomp filter refuses the file metadata changes an install makes (#1183).
RUN npm install -g @modelcontextprotocol/server-everything@2.5.1
COPY --from=byward /usr/local/bin/byward /usr/local/bin/byward
COPY --from=byward --chown=node:node /var/lib/byward /var/lib/byward
USER node
ENTRYPOINT ["/usr/local/bin/byward", "--", "mcp-server-everything"]
