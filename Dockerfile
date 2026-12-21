# Two images from one build: the Weft client (the last stage, the default)
# and the enrollment server (--target server). Each is a static binary in an
# otherwise empty image.
#
# The client:
#
#   docker run --cap-add NET_ADMIN --cap-add IPC_LOCK --device /dev/net/tun \
#     -v /etc/weft:/etc/weft:ro -p 4242:4242/udp ghcr.io/justusjz/weft
#
# The configuration and the files it refers to (key, certificate, CAs) are
# expected in /etc/weft; an enrolled node's state directory (/var/lib/weft
# by default) needs a writable mount of its own. Inside a container, publish the same port that Weft
# listens on, or better, use the host's network (--network host): with a
# different published port, outgoing packets may leave from a different
# port than the one peers send to.
#
# The enrollment server, ghcr.io/justusjz/weft-server: weft-server, built
# with the feature `server` (its web interface, its SQLite store, and a
# Weft node for its lighthouse); see docs/compose/compose.yaml and
# docs/quick-start.md. Its state directory, /var/lib/weft-server, is only
# root's (mode 0700), and so is a new named volume mounted there.

# On Alpine, Rust targets musl natively, so the binary is static. The base
# image is pinned by digest (the multi-architecture index), so a moved tag
# can't change the build; update both together. musl-dev isn't pinned to a
# version: Alpine keeps only the newest one per branch, and the digest fixes
# the branch (3.24), which only gets security updates.
FROM rust:1.100.1-alpine3.24@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS build
RUN apk add --no-cache musl-dev
# cargo-auditable embeds the dependency list (from Cargo.lock) in the binary,
# so that deployed binaries and images can be checked against advisories
# published later, e.g. with `cargo audit bin`, Trivy or Grype. Built from
# crates.io with its own lock file, like cargo-deny in CI.
RUN cargo install --locked cargo-auditable@0.7.8
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY src src
COPY crates crates
COPY vendor vendor
RUN cargo auditable build --release --locked --bin weft && cp target/release/weft /weft

# The server, on top of the client's build (whose dependencies it reuses):
# Node.js for its web interface (web/, see build.rs)
FROM build AS build-server
RUN apk add --no-cache nodejs npm
COPY web/package.json web/package-lock.json web/index.html web/tsconfig.json web/vite.config.ts web/
COPY web/src web/src
RUN cargo auditable build --release --locked --features server --bin weft-server \
    && cp target/release/weft-server /weft-server
# its state directory, only root's: a named volume mounted there starts as
# a copy of it, mode included
RUN mkdir -p /rootfs/var/lib/weft-server && chmod 700 /rootfs/var/lib/weft-server

FROM scratch AS server
COPY --from=build-server /rootfs/ /
COPY --from=build-server /weft-server /weft-server
ENTRYPOINT ["/weft-server"]
CMD ["run"]

FROM scratch AS client
COPY --from=build /weft /weft
ENTRYPOINT ["/weft"]
CMD ["run", "--config", "/etc/weft/config.toml"]
