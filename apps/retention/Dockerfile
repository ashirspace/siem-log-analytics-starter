FROM node:22.17.0-alpine3.21 AS build
WORKDIR /app
COPY package*.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY apps/dashboard/package.json apps/dashboard/package.json
COPY apps/retention/package.json apps/retention/package.json
COPY packages packages
RUN npm ci
COPY tsconfig.base.json ./
COPY apps/retention apps/retention
RUN npm run build -w packages/config \
 && npm run build -w packages/logger \
 && npm run build -w packages/auth \
 && npm run build -w packages/database \
 && npm run build -w apps/retention

FROM node:22.17.0-alpine3.21
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/apps/retention/dist ./apps/retention/dist
COPY --from=build /app/packages ./packages
CMD ["node", "apps/retention/dist/index.js"]
