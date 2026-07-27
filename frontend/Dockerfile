# Build context is the repo root (compose.production.yml build.context: .) because this is an
# npm workspace member sharing the root lockfile, even though it has no @siem/* dependency yet.
FROM node:22.22.0-alpine3.22 AS build
WORKDIR /app

COPY package.json package-lock.json ./
COPY backend backend
COPY database database
COPY frontend/package.json frontend/package.json
RUN npm ci

COPY frontend frontend
ARG VITE_API_URL=http://localhost:4000
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build -w frontend

FROM nginx:1.27-alpine
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/frontend/dist /usr/share/nginx/html
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
