# Pinned by digest for reproducible, tamper-evident builds.
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder
WORKDIR /build
COPY go.mod .
COPY go.sum .
# Get dependancies - will also be cached if we won't change mod/sum
RUN go mod download
# Build
COPY . .
RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
# There is no guarantee this is the latest TAG
# caddy-mirror is versioned independently of this repo; bump its pinned tag
# below when a new caddy-mirror release should be picked up by default.
RUN /go/bin/xcaddy build \
    --with github.com/loafoe/caddy-token@{{TAG}} \
    --with github.com/loafoe/caddy-mirror@v0.1.3

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# Run as an unprivileged user rather than root.
RUN addgroup -S caddy && adduser -S -G caddy caddy
# Alpine 3.25's openssl package hardened /etc/ssl/private to drwxr-x---
# root:root, which blocks any non-root uid (including arbitrary uids set via
# a Kubernetes securityContext, not just the "caddy" user above) from even
# traversing into it to read a TLS key mounted there. Nothing sensitive
# lives in the directory itself -- nothing is shipped inside it at all, it's
# purely a mount point for a Kubernetes Secret volume -- so widen it back to
# traversable/readable by anyone.
RUN chmod 0755 /etc/ssl/private
COPY --from=builder /build/caddy /usr/bin/caddy
# No file capabilities are set on the binary. An effective-bit file capability
# (setcap cap_net_bind_service=+ep) makes the kernel refuse to execve() the
# binary under NoNewPrivs (Kubernetes allowPrivilegeEscalation: false with all
# capabilities dropped), failing with "operation not permitted". Deployments
# should listen on high ports (>= 1024); to bind privileged ports, grant
# NET_BIND_SERVICE via the container securityContext instead.
USER caddy
ENTRYPOINT ["/usr/bin/caddy"]
