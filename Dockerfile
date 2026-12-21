# EvoRegistry v4.0 — 纯 Go 零第三方依赖三阶段加固镜像构建
# 1. builder: 原生平台交叉静态编译并注入 VERSION（避免 buildx QEMU 模拟降速）
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

ARG VERSION=1.0.0
ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
COPY web ./web
COPY configs/config.prod.yaml ./configs/config.prod.yaml
COPY configs/registry-policy.example.yaml ./configs/registry-policy.example.yaml

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X github.com/evoregistry/evoregistry/internal/app.Version=${VERSION}" -o /out/evoregistry ./cmd/evoregistry \
    && mkdir -p /out-data/embedded \
    && chown -R 65532:65532 /out-data

# 2. control-plane: 最小零解释器 Distroless 镜像（适用于 core / telemetry / worker）
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS control-plane

WORKDIR /app
COPY --from=builder /out/evoregistry /usr/local/bin/evoregistry
COPY --from=builder --chown=65532:65532 /out-data /data
COPY --from=builder /src/configs /app/configs

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/evoregistry"]
CMD ["core", "--addr", "0.0.0.0:8080", "--storage", "postgres"]

# 3. runtime: 默认最终目标，包含 python3 与 nodejs（适用于 gateway / runtime / sandbox / All-in-One）
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime

RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates python3 nodejs \
    && addgroup -g 65532 -S evoregistry \
    && adduser -D -S -u 65532 -G evoregistry evoregistry \
    && mkdir -p /data/embedded \
    && chown -R 65532:65532 /data

WORKDIR /app
COPY --from=builder /out/evoregistry /usr/local/bin/evoregistry
COPY --from=builder /src/configs /app/configs

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/evoregistry"]
CMD ["server", "--addr", "0.0.0.0:8080", "--executor", "subprocess"]
