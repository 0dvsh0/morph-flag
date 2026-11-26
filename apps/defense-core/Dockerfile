FROM node:22-alpine

WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/morphflag-sdk/package.json ./packages/morphflag-sdk/package.json
COPY apps/defense-core/package.json ./apps/defense-core/package.json
COPY apps/swarm-sim/package.json ./apps/swarm-sim/package.json
COPY apps/war-room/package.json ./apps/war-room/package.json

RUN npm ci --no-audit --no-fund

COPY packages/morphflag-sdk ./packages/morphflag-sdk
COPY apps/swarm-sim ./apps/swarm-sim
COPY apps/defense-core ./apps/defense-core

RUN mkdir -p /run/morphflag && chown -R node:node /app /run/morphflag

USER node

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8080

EXPOSE 8080

CMD ["./node_modules/.bin/tsx", "apps/defense-core/src/index.ts"]
