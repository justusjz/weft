# A static Weft binary in an otherwise empty image.
#
#   docker run --cap-add NET_ADMIN --cap-add IPC_LOCK --device /dev/net/tun \
#     -v /etc/weft:/etc/weft:ro -p 4242:4242/udp ghcr.io/justusjz/weft
#
# The configuration and the files it refers to (key, certificate, CAs) are
# expected in /etc/weft. Inside a container, publish the same port that Weft
# listens on, or better, use the host's network (--network host): with a
# different published port, outgoing packets may leave from a different
# port than the one peers send to.

# On Alpine, Rust targets musl natively, so the binary is static. The base
# image is pinned by digest (the multi-architecture index), so a moved tag
# can't change the build; update both together. musl-dev isn't pinned to a
# version: Alpine keeps only the newest one per branch, and the digest fixes
# the branch (3.24), which only gets security updates.
FROM rust:1.100.1-alpine3.24@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked && cp target/release/weft /weft

FROM scratch
COPY --from=build /weft /weft
ENTRYPOINT ["/weft"]
CMD ["run", "--config", "/etc/weft/config.toml"]
