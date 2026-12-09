# Stage 1: Build embedded React 19 NOC console
FROM oven/bun:1.2-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/bun.lock* ./
RUN bun install --frozen-lockfile || bun install
COPY web/ ./
RUN bun run typecheck && bun run build

# Stage 2: Build static Go 1.27 binary
FROM golang:1.27-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mw-isp ./cmd/mw-isp

# Stage 3: Minimal non-root read-only-ready runtime
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10001 mwisp
WORKDIR /app
COPY --from=go-builder /out/mw-isp /usr/local/bin/mw-isp
RUN mkdir -p /data && chown -R mwisp:mwisp /data
USER 10001:10001
ENV MW_ISP_HTTP_ADDR=:1816 \
    MW_ISP_RADIUS_AUTH_ADDR=:1812 \
    MW_ISP_RADIUS_ACCT_ADDR=:1813 \
    MW_ISP_DB_DSN=file:/data/mw-isp.db
EXPOSE 1812/udp 1813/udp 1816/tcp
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD wget -qO- http://127.0.0.1:1816/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/mw-isp", "serve"]
