# A static Weft binary in an otherwise empty image.
#
#   docker run --cap-add NET_ADMIN --device /dev/net/tun \
#     -v /etc/weft:/etc/weft:ro -p 4242:4242/udp ghcr.io/justusjz/weft
#
# The configuration and the files it refers to (key, certificate, CAs) are
# expected in /etc/weft. Inside a container, publish the same port that Weft
# listens on, or better, use the host's network (--network host): with a
# different published port, outgoing packets may leave from a different
# port than the one peers send to.

# On Alpine, Rust targets musl natively, so the binary is static.
FROM rust:alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked && cp target/release/weft /weft

FROM scratch
COPY --from=build /weft /weft
ENTRYPOINT ["/weft"]
CMD ["run", "--config", "/etc/weft/config.toml"]
