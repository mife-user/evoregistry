# EvoRegistry v4.0 — 纯 Go 零第三方依赖多阶段静态镜像构建
FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
COPY web ./web
COPY configs ./configs

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/evoregistry ./cmd/evoregistry

FROM alpine:3.21
RUN apk add --no-cache ca-certificates python3 nodejs && adduser -D -u 10001 evoregistry \
    && mkdir -p /data/embedded && chown -R evoregistry:evoregistry /data
WORKDIR /app
COPY --from=builder /out/evoregistry /usr/local/bin/evoregistry
COPY configs /app/configs

USER evoregistry
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/evoregistry"]
CMD ["server", "--dev", "--addr", "0.0.0.0:8080"]
