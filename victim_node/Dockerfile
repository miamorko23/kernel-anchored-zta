FROM python:3.9-slim-bullseye

# Install Go, NFTables, Conntrack, and Inotify-Tools
RUN apt-get update && apt-get install -y     nftables     iproute2     procps     golang     curl     inotify-tools     conntrack     && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

# 1. Compile Workload
RUN go build -o ot_service ot_service.go

# 2. UPGRADE C: Generate Golden Hash at Build Time
# This ensures we trust the binary *before* it runs in the wild.
RUN sha256sum ot_service | awk '{print $1}' > /etc/ot_service.sha256

RUN chmod +x /app/*.py
