FROM node:22-alpine

WORKDIR /app
COPY package.json ./
COPY src/ ./src/
COPY scripts/ ./scripts/

RUN mkdir -p /srv/workspace && chown -R node:node /app /srv/workspace
USER node

ENV MCP_HOST=0.0.0.0 \
    MCP_ALLOW_NON_LOOPBACK=1 \
    MCP_PORT=8765 \
    MCP_ALLOWED_ROOTS=/srv/workspace

EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:8765/health || exit 1

CMD ["node", "src/server.mjs"]
