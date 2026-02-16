# Kernel-Anchored Zero Trust PoC

This repository contains the Proof of Concept (PoC) implementation for **"Kernel-Anchored Zero Trust: Event-Driven Enforcement of Immutable Workload Identity in Sensitive Operational Zones."**

## Overview
This project demonstrates a Zero Trust architecture that binds network policy to process identity using Linux Kernel events. It utilizes `sys/inotify` for directory monitoring and `nftables` for atomic enforcement, eliminating the race conditions found in polling-based agents.

### Key Features
* **Event-Driven Detection:** <1ms latency for file tampering events.
* **Trust Anchor:** Build-time SHA-256 hash verification.
* **Enforcement:** Atomic Nftables sets and active connection termination via Conntrack.
* **Fileless Defense:** Heuristic detection of `memfd_create` (memory-resident) execution.

## Repository Structure
* `victim_node/`: Contains the protected service (`ot_service.go`) and the security agent (`sentinel_agent.py`).
* `docker-compose.yml`**: Orchestrates the User Network, Sensitive Network, and Gateway.

## Usage Instructions

### 1. Build the Environment
```bash
docker compose up -d --build
```

### 2. Verify Security Mechanisms
The system is designed to "Fail-Closed" upon detection of any anomaly.

**Test A: Rename/Replace Attack**
```bash
# Simulate an attacker replacing the binary
docker exec zta-victim touch /app/malware
docker exec zta-victim chmod +x /app/malware
docker exec zta-victim mv /app/malware /app/ot_service
# Expected Result: Connection blocked immediately.
```

**Test B: Fileless Execution**
```bash
# Run a memory-only process to bypass disk checks
# (Refer to the paper for the specific python payload using ctypes/syscall 319)
```

## Requirements
* Docker Engine
* Linux Kernel 5.4+ (for full inotify/nftables support)
