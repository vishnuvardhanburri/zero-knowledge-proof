# syntax=docker/dockerfile:1.7

FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json turbo.json tsconfig.base.json ./
COPY packages/proof-format/package.json packages/proof-format/tsconfig*.json packages/proof-format/
COPY packages/circuit-lib/package.json packages/circuit-lib/tsconfig*.json packages/circuit-lib/
COPY packages/keys/package.json packages/keys/tsconfig*.json packages/keys/
COPY packages/engine/package.json packages/engine/tsconfig*.json packages/engine/
COPY packages/api/package.json packages/api/tsconfig*.json packages/api/
COPY packages/cli/package.json packages/cli/tsconfig*.json packages/cli/
COPY packages/dashboard/package.json packages/dashboard/tsconfig*.json packages/dashboard/

RUN npm ci

COPY packages ./packages
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production
ENV ZK_HOST=0.0.0.0
ENV ZK_PORT=3000
ENV ZK_MULTI_INSTANCE=true

RUN addgroup -S zkpe && adduser -S -G zkpe zkpe

COPY --from=builder --chown=zkpe:zkpe /app/package.json ./package.json
COPY --from=builder --chown=zkpe:zkpe /app/node_modules ./node_modules
COPY --from=builder --chown=zkpe:zkpe /app/packages/proof-format/package.json ./packages/proof-format/package.json
COPY --from=builder --chown=zkpe:zkpe /app/packages/proof-format/dist ./packages/proof-format/dist
COPY --from=builder --chown=zkpe:zkpe /app/packages/circuit-lib/package.json ./packages/circuit-lib/package.json
COPY --from=builder --chown=zkpe:zkpe /app/packages/circuit-lib/dist ./packages/circuit-lib/dist
COPY --from=builder --chown=zkpe:zkpe /app/packages/circuit-lib/build ./packages/circuit-lib/build
COPY --from=builder --chown=zkpe:zkpe /app/packages/keys/package.json ./packages/keys/package.json
COPY --from=builder --chown=zkpe:zkpe /app/packages/keys/dist ./packages/keys/dist
COPY --from=builder --chown=zkpe:zkpe /app/packages/engine/package.json ./packages/engine/package.json
COPY --from=builder --chown=zkpe:zkpe /app/packages/engine/dist ./packages/engine/dist
COPY --from=builder --chown=zkpe:zkpe /app/packages/api/package.json ./packages/api/package.json
COPY --from=builder --chown=zkpe:zkpe /app/packages/api/dist ./packages/api/dist

USER zkpe
EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.ZK_PORT || 3000) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "packages/api/dist/index.js"]
