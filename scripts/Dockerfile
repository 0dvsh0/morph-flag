FROM node:22-alpine

WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json tsconfig.scripts.json ./
COPY packages/morphflag-sdk/package.json ./packages/morphflag-sdk/package.json
COPY apps/defense-core/package.json ./apps/defense-core/package.json
COPY apps/swarm-sim/package.json ./apps/swarm-sim/package.json
COPY apps/war-room/package.json ./apps/war-room/package.json

RUN npm ci --no-audit --no-fund

COPY packages/morphflag-sdk ./packages/morphflag-sdk
COPY scripts ./scripts

RUN mkdir -p /run/morphflag && chown -R node:node /app /run/morphflag

USER node

CMD ["npx", "tsx", "scripts/bootstrap-flagsmith.ts"]
