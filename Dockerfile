# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=1.5.2
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version.Version=${VERSION} -X github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version.Commit=${COMMIT} -X github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/dvs ./cmd/dvs

FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

LABEL org.opencontainers.image.title="Denvora Sentinel"
LABEL org.opencontainers.image.description="Cross-platform defensive security CLI/TUI toolkit (Secrets, Config, Deps, Domain/URL, Code, Git History, SARIF/HTML, SBOM)"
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
