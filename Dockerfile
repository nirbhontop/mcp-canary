# Stage 1: build a release binary.
# The bookworm variant of rust:1-slim keeps glibc in step with the runtime image.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# Stage 2: small runtime image with a non-root user.
FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin canary
COPY --from=build /src/target/release/canary /usr/local/bin/canary
USER canary
WORKDIR /work
ENTRYPOINT ["canary"]
CMD ["--help"]
