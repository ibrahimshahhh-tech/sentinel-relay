FROM node:24-slim

WORKDIR /app/backend

COPY backend/package.json backend/package-lock.json ./
RUN npm ci --omit=dev

COPY backend/src ./src

ENV SENTINEL_PUBLIC_HTTP=1
ENV SENTINEL_OPEN_SIGNUP=1
ENV SENTINEL_DISABLE_ADMIN=1
ENV SENTINEL_DATA=/data

RUN mkdir -p /data
EXPOSE 8443

CMD ["node", "src/server.ts"]
