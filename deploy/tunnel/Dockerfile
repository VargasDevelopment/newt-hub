FROM cloudflare/cloudflared:2026.11.2@sha256:a402a90577df31aa392dbce73d056ece0fe9083642eeefff28a5a94656e9e4a2 AS cloudflared
FROM debian:bookworm-slim@sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f
COPY --from=cloudflared /usr/local/bin/cloudflared /usr/local/bin/
COPY --from=cloudflared /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY start.sh /usr/local/bin/start-tunnel
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/start-tunnel"]
