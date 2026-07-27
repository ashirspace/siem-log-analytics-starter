FROM node:22.22.0-alpine3.22 AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY backend backend
COPY database database
COPY frontend/package.json frontend/package.json
RUN npm ci

RUN npm run build:shared && npm run build -w backend/connector-runner && npm prune --omit=dev

FROM node:22.22.0-alpine3.22
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/backend/packages ./backend/packages
COPY --from=build /app/database ./database
COPY --from=build /app/backend/connector-runner/package.json ./backend/connector-runner/package.json
COPY --from=build /app/backend/connector-runner/dist ./backend/connector-runner/dist
EXPOSE 9300
CMD ["node", "backend/connector-runner/dist/index.js"]
