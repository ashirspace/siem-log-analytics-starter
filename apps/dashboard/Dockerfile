# Build context is the repo root (docker-compose.yml build.context: .) because this is now an
# npm workspace member sharing the root lockfile, even though it has no @siem/* dependency yet.
FROM node:22.22.0-alpine3.22 AS build
WORKDIR /app

COPY package.json package-lock.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY apps/dashboard/package.json apps/dashboard/package.json
COPY apps/retention/package.json apps/retention/package.json
COPY packages/config/package.json packages/config/package.json
COPY packages/logger/package.json packages/logger/package.json
COPY packages/auth/package.json packages/auth/package.json
COPY packages/broker/package.json packages/broker/package.json
COPY packages/database/package.json packages/database/package.json
RUN npm ci

COPY apps/dashboard apps/dashboard
ARG VITE_API_URL=http://localhost:4000
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build -w apps/dashboard

FROM nginx:1.27-alpine
COPY apps/dashboard/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/apps/dashboard/dist /usr/share/nginx/html
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
