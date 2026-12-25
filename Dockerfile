# Build Stage
FROM golang:latest AS builder

WORKDIR /app

# Copy go mod and sum files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the binary
RUN CGO_ENABLED=0 go build -o go-judge ./cmd/go-judge

# Runtime Stage
FROM ubuntu:22.04

# Avoid interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Update and install languages
# - Build tools: gcc, g++
# - Python: python3
# - Java: openjdk-17-jdk
# - Node.js
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    python3 \
    python3-pip \
    openjdk-17-jdk \
    nodejs \
    npm \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && ln -s /usr/bin/python3 /usr/bin/python

# Verify versions (optional log)
RUN python3 --version && java -version && node -v && gcc --version

WORKDIR /opt

# Copy the binary from builder
COPY --from=builder /app/go-judge /opt/go-judge

# Copy mount config
COPY mount.yaml /opt/mount.yaml

# Expose port
EXPOSE 5050

# Run go-judge
ENTRYPOINT ["/opt/go-judge", "-http-addr", "0.0.0.0:5050", "-enable-grpc"]
