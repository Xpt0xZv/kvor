# Multi-stage static musl build for kvor (pure std, zero external crates).
# Builder uses digest-pinned rust:1.100.1-alpine (code uses let_chains, Rust 1.88+).
FROM rust:1.100.1-alpine@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0 AS builder

ENV RUSTUP_TOOLCHAIN=1.100.1 \
    CARGO_INCREMENTAL=0

RUN apk add --no-cache musl-dev file

WORKDIR /src

COPY Cargo.toml Cargo.lock LICENSE-MIT LICENSE-APACHE ./
COPY crates ./crates

RUN set -eu; \
    if grep -Eq '^[[:space:]]*source[[:space:]]*=' Cargo.lock; then \
      echo "error: external crate dependencies detected in Cargo.lock" >&2; \
      exit 1; \
    fi; \
    RUSTFLAGS="-C target-feature=+crt-static" \
      cargo build --release --locked --offline --package kvor-cli; \
    BIN="target/release/kvor"; \
    FILE_OUT="$(file "$BIN")"; \
    echo "$FILE_OUT"; \
    case "$FILE_OUT" in \
      *"dynamically linked"*) \
        echo "error: kvor binary is dynamically linked: $BIN" >&2; \
        exit 1 \
        ;; \
      *"statically linked"*|*"static-pie linked"*) ;; \
      *) \
        echo "error: unexpected file(1) output for kvor binary: $FILE_OUT" >&2; \
        exit 1 \
        ;; \
    esac; \
    mkdir -p /out; \
    install -m 0755 "$BIN" /out/kvor

# Minimal Alpine runtime keeps ca-certificates, curl, and BusyBox tar/gzip for `kvor install`.
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS runtime

RUN set -eu; \
    apk add --no-cache ca-certificates curl; \
    TAR_TARGET="$(readlink -f "$(command -v tar)")"; \
    GZIP_TARGET="$(readlink -f "$(command -v gzip)")"; \
    case "$TAR_TARGET" in \
      */busybox) ;; \
      *) echo "error: expected BusyBox tar, got $TAR_TARGET" >&2; exit 1 ;; \
    esac; \
    case "$GZIP_TARGET" in \
      */busybox) ;; \
      *) echo "error: expected BusyBox gzip, got $GZIP_TARGET" >&2; exit 1 ;; \
    esac; \
    addgroup -g 65532 -S kvor; \
    adduser -u 65532 -G kvor -h /home/kvor -s /sbin/nologin -D -S kvor; \
    mkdir -p /home/kvor /usr/share/licenses/kvor /workspace; \
    chown 65532:65532 /home/kvor; \
    chmod 0700 /home/kvor; \
    chmod 0755 /workspace

COPY --from=builder --chown=root:root --chmod=0755 /out/kvor /usr/local/bin/kvor
COPY --chown=root:root --chmod=0644 LICENSE-MIT LICENSE-APACHE /usr/share/licenses/kvor/

ENV HOME=/home/kvor

USER 65532:65532
WORKDIR /workspace

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["kvor", "--version"]

ENTRYPOINT ["kvor"]
CMD ["--help"]
