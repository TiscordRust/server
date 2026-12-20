FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/crypto ./crates/crypto
COPY apps/admin ./apps/admin
COPY crates/server ./crates/server
RUN cargo build --locked --release -p tiscord-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/tiscord-server /usr/local/bin/tiscord-server
ENV TISCORD_WEB_DIR=""
EXPOSE 8080
CMD ["tiscord-server"]
