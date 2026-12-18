# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
COPY web ./web

ENV CGO_ENABLED=0 GOOS=linux
RUN go build -trimpath -ldflags="-s -w" -o /out/kaneo ./cmd/kaneo

FROM alpine:3.22

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S kaneo \
    && adduser -u 10001 -S -G kaneo -h /data kaneo \
    && mkdir -p /data/uploads \
    && chown -R 10001:10001 /data

WORKDIR /data
COPY --from=build /out/kaneo /app/kaneo

ENV PORT=1337 \
    DATABASE_PATH=/data/kaneo.db \
    UPLOAD_DIR=/data/uploads \
    KANEO_API_URL=http://localhost:1337 \
    KANEO_CLIENT_URL=http://localhost:1337

USER 10001:10001
EXPOSE 1337
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=5 \
  CMD wget -q -O- "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/app/kaneo"]
