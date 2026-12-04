# --- Build stage ---
FROM golang:1.25-alpine AS build

ARG GIT_COMMIT=unknown
ARG GIT_TAG=unknown
ARG BUILD_TIME=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

# Pure Go (modernc sqlite): no cgo, static binary.
RUN CGO_ENABLED=0 go build \
    -ldflags="-s -w \
        -X github.com/itsatony/go-version.GitCommit=${GIT_COMMIT} \
        -X github.com/itsatony/go-version.GitTag=${GIT_TAG} \
        -X github.com/itsatony/go-version.BuildTime=${BUILD_TIME}" \
    -o /dropper ./cmd/dropper/

# --- Runtime stage: the relay ---
FROM alpine:3.21

RUN apk add --no-cache ca-certificates \
    && addgroup -g 10001 -S dropper \
    && adduser -u 10001 -S -G dropper -h /var/lib/dropper dropper \
    && mkdir -p /var/lib/dropper /etc/dropper \
    && chown -R dropper:dropper /var/lib/dropper \
    && chmod 700 /var/lib/dropper

COPY --from=build /dropper /usr/local/bin/dropper

# State (sqlite, encrypted spool, audit log) lives on this volume.
VOLUME ["/var/lib/dropper"]
EXPOSE 8080
USER 10001:10001

# The container listens on all interfaces; compose publishes the port on the host loopback only.
ENV DROPPER_RELAY_LISTEN_ADDR=0.0.0.0

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["dropper", "relay"]
CMD ["--config", "/etc/dropper/relay.yaml"]
