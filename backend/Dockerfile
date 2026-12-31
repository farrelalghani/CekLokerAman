# Stage 1: Build static Go binary
FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server

# Stage 2: Minimal non-root runtime
FROM alpine:3.21 AS runtime
RUN addgroup -S appgroup && adduser -S appuser -G appgroup && apk --no-cache add ca-certificates wget
WORKDIR /app
COPY --from=builder /out/server /app/server
USER appuser
ENV PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- "http://127.0.0.1:${PORT}/api/v1/health" || exit 1

CMD ["/app/server"]
