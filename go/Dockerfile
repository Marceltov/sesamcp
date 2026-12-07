# sesamcp, the Go service (ADR 0011): proxy and OpenAPI mode, one static binary on an empty image.
#
# The binary is built on the build machine's platform for the target's (Go cross-compiles, no emulation), without cgo, and
# shipped alone with the CA certificates, as a non-root user. No shell, so the health check is the binary's own.

FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/usr/local/bin/sesamcp ./cmd/sesamcp \
    && mkdir -p /out/data/oauth /out/etc/ssl/certs \
    && cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/ \
    && chown -R 10001:10001 /out/data

FROM scratch
COPY --from=builder /out /
USER 10001:10001
ENV PATH=/usr/local/bin \
    SESAMCP_DATA=/data/oauth
VOLUME /data
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["sesamcp", "healthcheck"]
CMD ["sesamcp"]
