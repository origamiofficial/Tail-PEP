# syntax=docker/dockerfile:1
ARG CHEF_IMAGE=lukemathwalker/cargo-chef:0.1.78-rust-1.100.1-alpine3.25
ARG ALPINE_IMAGE=alpine:3.25.0
FROM --platform=$BUILDPLATFORM ${CHEF_IMAGE} AS chef
WORKDIR /app
RUN apk add --no-cache zig binutils
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked --mount=type=cache,target=/usr/local/cargo/git,sharing=locked cargo install --locked cargo-zigbuild --version 0.25.0
FROM --platform=$BUILDPLATFORM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json
FROM --platform=$BUILDPLATFORM chef AS builder
ARG TARGETPLATFORM
ENV CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_S390X_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no"
RUN set -eu; case "${TARGETPLATFORM}" in linux/386) RUST_TARGET="i686-unknown-linux-musl" ;; linux/amd64) RUST_TARGET="x86_64-unknown-linux-musl" ;; linux/arm/v6) RUST_TARGET="arm-unknown-linux-musleabihf" ;; linux/arm/v7) RUST_TARGET="armv7-unknown-linux-musleabihf" ;; linux/arm64) RUST_TARGET="aarch64-unknown-linux-musl" ;; linux/ppc64le) RUST_TARGET="powerpc64le-unknown-linux-musl" ;; linux/riscv64) RUST_TARGET="riscv64gc-unknown-linux-musl" ;; linux/s390x) RUST_TARGET="s390x-unknown-linux-musl" ;; *) echo "ERROR: unsupported TARGETPLATFORM '${TARGETPLATFORM}'" >&2; exit 1 ;; esac; printf '%s\n' "${RUST_TARGET}" > /tmp/rust-target; if [ "${TARGETPLATFORM}" = "linux/s390x" ]; then rustup component add rust-src; mkdir -p /app/.cargo; printf '[unstable]\nbuild-std = ["std", "panic_abort"]\n' > /app/.cargo/config.toml; touch /tmp/use-build-std; else rustup target add "${RUST_TARGET}"; fi
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked --mount=type=cache,target=/usr/local/cargo/git,sharing=locked --mount=type=cache,id=zig-cache-${TARGETPLATFORM},target=/root/.cache/zig set -eu; RUST_TARGET="$(cat /tmp/rust-target)"; if [ -f /tmp/use-build-std ]; then RUSTC_BOOTSTRAP=1 CARGO_PROFILE_RELEASE_PANIC=abort cargo chef cook --release --zigbuild --target "${RUST_TARGET}" --recipe-path recipe.json; else cargo chef cook --release --locked --zigbuild --target "${RUST_TARGET}" --recipe-path recipe.json; fi
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked --mount=type=cache,target=/usr/local/cargo/git,sharing=locked --mount=type=cache,id=zig-cache-${TARGETPLATFORM},target=/root/.cache/zig set -eu; RUST_TARGET="$(cat /tmp/rust-target)"; if [ -f /tmp/use-build-std ]; then RUSTC_BOOTSTRAP=1 CARGO_PROFILE_RELEASE_PANIC=abort cargo zigbuild --release --target "${RUST_TARGET}" --bin tailscale-splitter; else cargo zigbuild --release --locked --target "${RUST_TARGET}" --bin tailscale-splitter; fi; BIN_PATH="target/${RUST_TARGET}/release/tailscale-splitter"; test -f "${BIN_PATH}"; if readelf -l "${BIN_PATH}" | grep -q 'INTERP'; then echo "ERROR: dynamically linked" >&2; exit 1; fi; mkdir -p /out; cp "${BIN_PATH}" /out/tail-pep; chmod 0755 /out/tail-pep
FROM ${ALPINE_IMAGE} AS runtime
LABEL org.opencontainers.image.title="tail-pep" org.opencontainers.image.description="Transparent TCP PEP splitter for Tailscale exit nodes"
RUN set -eu; apk upgrade --no-cache; apk add --no-cache ca-certificates iptables iptables-legacy iproute2; command -v iptables-nft >/dev/null; command -v ip6tables-nft >/dev/null; command -v iptables-legacy >/dev/null; command -v ip6tables-legacy >/dev/null; command -v ip >/dev/null; test ! -e /bin/bash; mkdir -p /etc/tail-pep /run/tail-pep; chmod 0755 /etc/tail-pep /run/tail-pep
COPY --from=builder --chmod=0755 /out/tail-pep /usr/local/bin/tail-pep
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY --chmod=0644 config.env.example /etc/tail-pep/config.env.example
COPY --chmod=0644 deploy/netflix-cidrs.txt /etc/tail-pep/netflix-cidrs.txt.default
HEALTHCHECK --interval=30s --timeout=5s --start-period=75s --retries=3 CMD ["/usr/local/bin/entrypoint.sh", "health"]
USER 0:0
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD []
