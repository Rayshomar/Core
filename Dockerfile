# Runtime stage - uses pre-built binary from local machine
FROM debian:bookworm-slim

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the pre-built binary from local machine
COPY target/release/Rayshomar-CryptoAPI /app/rayshomar-cryptoapi

# Default DB connection for runtime (can be overridden with `docker run -e DATABASE_URL=...`)
ENV DATABASE_URL=postgresql://parsa:parsa@172.200.200.40:5432/crypto_db?sslmode=disable

# Expose the port the app runs on
EXPOSE 4591

# Run the binary
CMD ["/app/rayshomar-cryptoapi"]
