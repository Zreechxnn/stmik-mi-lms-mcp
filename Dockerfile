FROM rust:1.99-slim AS chef
RUN cargo install cargo-chef
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml ./
COPY crates ./crates
COPY api ./api
COPY migrations ./migrations
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY Cargo.toml ./
COPY crates ./crates
COPY api ./api
COPY migrations ./migrations
RUN cargo build --release --bin stmik-mi-lms-mcp

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system appuser \
    && useradd --system --gid appuser --create-home appuser \
    && mkdir -p /data/downloads \
    && chown -R appuser:appuser /data

ENV MCP_TRANSPORT=streamable-http \
    MCP_HOST=0.0.0.0 \
    MCP_PATH=/mcp \
    LMS_DOWNLOAD_DIR=/data/downloads \
    LMS_SESSION_PATH=/data/session.json

COPY --from=builder /app/target/release/stmik-mi-lms-mcp /usr/local/bin/stmik-mi-lms-mcp
USER appuser
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD sh -c 'curl -fsS "http://127.0.0.1:${MCP_PORT:-${PORT:-8000}}/health" >/dev/null'

CMD ["stmik-mi-lms-mcp"]
