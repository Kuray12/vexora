# syntax=docker/dockerfile:1
FROM node:24-alpine AS deps
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

FROM node:24-alpine AS build
WORKDIR /app
RUN corepack enable
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN pnpm build

FROM node:24-alpine AS runtime
ARG VEXORA_VERSION=source
LABEL org.opencontainers.image.title="vexora-web"       org.opencontainers.image.vendor="Clarus-IT"       org.opencontainers.image.version="${VEXORA_VERSION}"
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
RUN addgroup -S -g 10001 vexora && adduser -S -u 10001 -G vexora vexora
COPY --from=build --chown=vexora:vexora /app/.next/standalone ./
COPY --from=build --chown=vexora:vexora /app/.next/static ./.next/static
COPY --from=build --chown=vexora:vexora /app/public ./public
USER vexora
EXPOSE 3000
CMD ["node", "server.js"]
