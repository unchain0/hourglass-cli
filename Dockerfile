FROM rust:1.85-alpine AS builder

RUN apk add --no-cache build-base

ARG APP_VERSION=dev
ARG VCS_REF=unknown
ENV APP_VERSION=${APP_VERSION} \
    VCS_REF=${VCS_REF} \
    CARGO_TERM_COLOR=always \
    RUSTFLAGS="-D warnings"

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY xtask ./xtask
COPY parity ./parity
RUN cargo build --release --locked --bin cli --bin token-refresh

FROM alpine:3.23@sha256:fd791d74b68913cbb027c6546007b3f0d3bc45125f797758156952bc2d6daf40

ARG APP_VERSION=dev
ARG VCS_REF=unknown

LABEL org.opencontainers.image.title="Hourglass Rejections CLI" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.source="https://github.com/unchain0/hourglass-rejections-cli"

# No Chromium: headless renews via WebAuthn. Bootstrap is host-side setup-auth.
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -g 1000 -S cli && \
    adduser -u 1000 -S cli -G cli && \
    mkdir -p /home/cli/.hourglass-cli && \
    chmod 700 /home/cli/.hourglass-cli && \
    chown -R cli:cli /home/cli

WORKDIR /app
COPY --from=builder --chown=cli:cli /app/target/release/cli /app/target/release/token-refresh ./

USER cli
ENV TZ=America/Sao_Paulo \
    TOKENS_PATH=/home/cli/.hourglass-cli/auth-tokens.json \
    WEBAUTHN_TOKENS_PATH=/home/cli/.hourglass-cli/auth-tokens.json

VOLUME ["/home/cli/.hourglass-cli"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=5 \
    CMD test "$(cat /proc/1/comm)" = "cli"
ENTRYPOINT ["./cli"]
