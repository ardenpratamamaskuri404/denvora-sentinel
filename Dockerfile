# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26-alpine3.21 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=1.0.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags "-s -w -X github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version.Version=${VERSION} -X github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version.Commit=${COMMIT} -X github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/dvs ./cmd/dvs

FROM alpine:3.21

LABEL org.opencontainers.image.title="Denvora Sentinel"
LABEL org.opencontainers.image.description="Cross-platform defensive security CLI/TUI toolkit (Secrets, Config, Deps, Domain/URL, Code, Git History, SARIF/HTML)"
LABEL org.opencontainers.image.source="https://github.com/ardenpratamamaskuri404/denvora-sentinel"
LABEL org.opencontainers.image.licenses="Apache-2.0"

RUN apk add --no-cache ca-certificates git \
    && addgroup -g 65532 -S sentinel \
    && adduser -u 65532 -S -G sentinel sentinel

COPY --from=builder /out/dvs /usr/local/bin/dvs
COPY LICENSE NOTICE /usr/share/doc/denvora-sentinel/

USER sentinel
WORKDIR /workspace

ENTRYPOINT ["dvs"]
CMD ["--help"]
