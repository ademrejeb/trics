# syntax=docker/dockerfile:1.7
# TRICS CLI image. Analysis is local; pass a project volume.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p trics-cli

FROM debian:bookworm-slim AS runtime
ARG VERSION=0.1.1
ARG REVISION=unknown
LABEL org.opencontainers.image.title="TRICS" \
      org.opencontainers.image.description="Unified engineering intelligence: Atlas, Lens, Guard" \
      org.opencontainers.image.source="https://github.com/ademrejeb/trics" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin trics
COPY --from=build /src/target/release/trics /usr/local/bin/trics
ENV HOME=/home/trics \
    XDG_DATA_HOME=/home/trics/.local/share \
    XDG_CONFIG_HOME=/home/trics/.config \
    XDG_CACHE_HOME=/home/trics/.cache
RUN mkdir -p /home/trics/.local/share /home/trics/.config /home/trics/.cache /workspace \
    && chown -R trics:trics /home/trics /workspace
USER trics
WORKDIR /workspace
ENTRYPOINT ["trics"]
CMD ["--help"]
