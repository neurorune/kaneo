# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS build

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
    && addgroup -S kaneo \
    && adduser -S -G kaneo -h /app kaneo

WORKDIR /app
COPY --from=build /out/kaneo /app/kaneo
RUN mkdir -p /app/data/uploads && chown -R kaneo:kaneo /app

ENV PORT=1337 \
    UPLOAD_DIR=/app/data/uploads \
    KANEO_API_URL=http://localhost:1337 \
    KANEO_CLIENT_URL=http://localhost:1337

USER kaneo
EXPOSE 1337

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=5 \
  CMD wget -q -O- "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/app/kaneo"]
