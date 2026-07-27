# Build context is the repo root (compose.production.yml build.context: .) because this app
# depends on @siem/* workspace packages that live outside backend/api.
FROM node:22.22.0-alpine3.22 AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY backend backend
COPY database database
COPY frontend/package.json frontend/package.json
RUN npm ci

RUN npm run build:shared && npm run build -w backend/api && npm prune --omit=dev

FROM node:22.22.0-alpine3.22
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/backend/packages ./backend/packages
COPY --from=build /app/database ./database
COPY --from=build /app/backend/api/package.json ./backend/api/package.json
COPY --from=build /app/backend/api/dist ./backend/api/dist
RUN mkdir -p /app/data
EXPOSE 4000
CMD ["node", "backend/api/dist/index.js"]
