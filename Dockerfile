# syntax=docker/dockerfile:1
FROM rust:1.100.1-alpine3.24 AS build
WORKDIR /src
RUN apk add --no-cache build-base ca-certificates cmake pkgconf
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .sqlx .sqlx
COPY crates crates
ARG VERGEN_GIT_SHA=unknown
ENV SQLX_OFFLINE=true
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --locked --release --package server \
    && install -Dm755 target/release/server /out/send-server

FROM alpine:3.25
RUN apk add --no-cache ca-certificates \
    && mkdir -p /data/cache && chown -R 10001:10001 /data
COPY --from=build /out/send-server /usr/local/bin/send-server
ENV SERVER__HOST=0.0.0.0 \
    SERVER__PORT=4000 \
    DATABASE__URL=sqlite:///data/server.sqlite \
    UPLOAD__CACHE_DIRECTORY=/data/cache \
    RUST_LOG=info
WORKDIR /data
USER 10001:10001
EXPOSE 4000
ENTRYPOINT ["/usr/local/bin/send-server"]
