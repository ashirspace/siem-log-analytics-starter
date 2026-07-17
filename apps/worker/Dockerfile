# Build context is the repo root (docker-compose.yml build.context: .) because this app
# depends on @siem/* workspace packages that live outside apps/worker.
FROM node:22-alpine AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY apps/dashboard/package.json apps/dashboard/package.json
COPY packages/config/package.json packages/config/package.json
COPY packages/logger/package.json packages/logger/package.json
COPY packages/auth/package.json packages/auth/package.json
COPY packages/broker/package.json packages/broker/package.json
COPY packages/database/package.json packages/database/package.json
RUN npm ci

COPY packages packages
COPY apps/worker apps/worker
RUN npm run build:packages && npm run build -w apps/worker

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/packages ./packages
COPY --from=build /app/apps/worker/package.json ./apps/worker/package.json
COPY --from=build /app/apps/worker/dist ./apps/worker/dist
RUN mkdir -p /app/archive
EXPOSE 9100
CMD ["node", "apps/worker/dist/index.js"]
