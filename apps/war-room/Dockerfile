FROM node:22-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/morphflag-sdk/package.json ./packages/morphflag-sdk/package.json
COPY apps/defense-core/package.json ./apps/defense-core/package.json
COPY apps/swarm-sim/package.json ./apps/swarm-sim/package.json
COPY apps/war-room/package.json ./apps/war-room/package.json

RUN npm ci --no-audit --no-fund

COPY packages/morphflag-sdk ./packages/morphflag-sdk
COPY apps/war-room ./apps/war-room

ARG NEXT_PUBLIC_DEFENSE_CORE_URL=http://localhost:8080
ENV NEXT_PUBLIC_DEFENSE_CORE_URL=${NEXT_PUBLIC_DEFENSE_CORE_URL}
ENV NEXT_TELEMETRY_DISABLED=1

RUN mkdir -p /app/apps/war-room/public \
  && npm run build --workspace @morphflag/war-room

FROM node:22-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV HOSTNAME=0.0.0.0
ENV PORT=3000

COPY --from=builder --chown=node:node /app/apps/war-room/.next/standalone ./
COPY --from=builder --chown=node:node /app/apps/war-room/.next/static ./apps/war-room/.next/static
COPY --from=builder --chown=node:node /app/apps/war-room/public ./apps/war-room/public

USER node

EXPOSE 3000

CMD ["node", "apps/war-room/server.js"]
