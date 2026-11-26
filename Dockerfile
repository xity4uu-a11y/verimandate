FROM rust:1.85-bookworm AS rust-builder
WORKDIR /app
COPY Cargo.toml ./
COPY crates ./crates
COPY plugins ./plugins
RUN cargo build --release --bin verimandate

FROM node:22-alpine AS ui-builder
WORKDIR /ui
COPY ui/package*.json ./
RUN npm ci
COPY ui ./
RUN npm run build

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=rust-builder /app/target/release/verimandate /usr/local/bin/verimandate
COPY --from=rust-builder /app/plugins /app/plugins
COPY --from=ui-builder /ui/dist /app/ui/dist
EXPOSE 4780
ENTRYPOINT ["verimandate"]
CMD ["serve", "--addr", "127.0.0.1:4780", "--plugins-dir", "/app/plugins", "--ui-dir", "/app/ui/dist"]
