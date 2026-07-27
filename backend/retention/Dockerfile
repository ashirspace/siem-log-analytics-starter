FROM node:22.22.0-alpine3.22 AS build
WORKDIR /app
COPY package*.json ./
COPY backend backend
COPY database database
COPY frontend/package.json frontend/package.json
RUN npm ci
COPY tsconfig.base.json ./
RUN npm run build -w backend/packages/config \
 && npm run build -w backend/packages/logger \
 && npm run build -w backend/packages/auth \
 && npm run build -w database \
 && npm run build -w backend/retention

FROM node:22.22.0-alpine3.22
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/backend/retention/dist ./backend/retention/dist
COPY --from=build /app/backend/packages ./backend/packages
COPY --from=build /app/database ./database
CMD ["node", "backend/retention/dist/index.js"]
