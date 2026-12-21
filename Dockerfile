# Multi-stage build for AegisMCP (Native Rust Policy Kernel + Zero-Dep Node.js MCP Runtime)
FROM rust:1-bookworm AS kernel-builder
WORKDIR /build
COPY kernel-rs/Cargo.toml kernel-rs/Cargo.lock ./kernel-rs/
COPY kernel-rs/src ./kernel-rs/src
RUN cargo build --release --manifest-path kernel-rs/Cargo.toml

FROM node:22-bookworm-slim AS ts-builder
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci
COPY src ./src
RUN npm run build

FROM node:22-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production
COPY --from=kernel-builder /build/kernel-rs/target/release/aegis-kernel /app/kernel-rs/target/release/aegis-kernel
COPY --from=ts-builder /app/dist/src /app/dist/src
COPY package.json policy.example.yaml policy.example.json README.md LICENSE ./
ENTRYPOINT ["node", "/app/dist/src/cli.js"]
CMD ["mcp"]
