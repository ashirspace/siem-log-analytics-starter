# Build context is the repo root (docker-compose.yml build.context: .) because this app
# depends on @siem/* workspace packages that live outside apps/worker.
FROM node:22-alpine AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY apps/dashboard/package.json apps/dashboard/package.json
COPY apps/retention/package.json apps/retention/package.json
# Full packages/ (not just each package.json) must be present before `npm ci` — with npm
# workspaces, `npm ci` only installs a workspace's dependencies if that workspace's package.json
# is actually on disk; a workspace missing at this point (as newly-added packages briefly were)
# silently ends up with no dependencies installed at all, surfacing later as a confusing
# "Cannot find module" from tsc instead of an npm error.
COPY packages packages
RUN npm ci

COPY apps/worker apps/worker
RUN npm run build:packages && npm run build -w apps/worker && npm prune --omit=dev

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
