# syntax=docker/dockerfile:1
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-alpine AS builder
WORKDIR /app
# The browser talks to the dashboard's same-origin server proxy at /proxy; there are no
# build-time NEXT_PUBLIC_* API settings to bake in. Runtime configuration lives on the
# runner stage (AGENTSHIELD_API_URL + AGENTSHIELD_API_KEY).
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    AGENTSHIELD_API_URL=http://api:8000
# Override at runtime (docker compose sets these on the web service):
#   AGENTSHIELD_API_URL   where the dashboard server reaches the AgentShield API
#   AGENTSHIELD_API_KEY   key sent as X-API-Key by the server-side proxy (never sent to browsers)
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/package-lock.json ./package-lock.json
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/next.config.ts ./next.config.ts
EXPOSE 3000
# Run Next directly instead of through npm: npm can stall as PID 1 in slim containers,
# and node as PID 1 forwards SIGTERM cleanly.
CMD ["node", "node_modules/next/dist/bin/next", "start", "-H", "0.0.0.0", "-p", "3000"]
