# PUF-Based Secure IoT Authentication Module

A hardware-rooted authentication system for IoT devices, built on the ESP32-S3. This project integrates Static RAM Physical Unclonable Functions (SRAM PUFs) with a lightweight cryptographic protocol to establish device identity without storing persistent secrets.

The system uses the manufacturing-induced power-up behavior of SRAM cells as a unique, unclonable device fingerprint. This fingerprint drives a challenge-response protocol that enables mutual authentication between the device and a server, with replay attack prevention through one-time-use CRP pairs.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Key Implementation Details](#key-implementation-details)
- [Security Properties](#security-properties)
- [Prerequisites](#prerequisites)
- [Build and Flash (ESP32-S3)](#build-and-flash-esp32-s3)
- [Run the Server](#run-the-server)
- [Workflow](#workflow)

---

## Overview

Physical Unclonable Functions exploit natural process variation in silicon manufacturing. On every cold power-up, each SRAM cell settles to a bit value determined by its physical characteristics. This behavior is consistent across power cycles for a given chip but statistically unique across different chips, making it suitable as a hardware identity root.

This module captures the SRAM power-up state on the ESP32-S3, hashes it into a 32-byte fingerprint, and uses that fingerprint to participate in a challenge-response authentication protocol with a Python-based server over either Wi-Fi (TCP) or UART.

---

## Architecture

```
Device (ESP32-S3)                         Server (Python)
-----------------                         ---------------
SRAM PUF capture
    |
SHA-256 fingerprint
    |
NVS storage
    |
Transport layer (UART or TCP)  <------->  Transport layer (UART or TCP)
    |                                          |
Protocol state machine         <------->  Protocol state machine
    |                                          |
Enrollment: send CRP pairs  ---------->  Store CRP pairs in JSON DB
    |                                          |
Authentication: respond      <--------   Send challenge + server nonce
to challenge, verify ACK     -------->   Verify response, send ACK
```

---

## Project Structure

```
PUF-Based-Secure-IoT-Authentication-Module/
├── CMakeLists.txt                       # ESP-IDF project root
├── sdkconfig.defaults                   # ESP32-S3 target, hardware SHA enabled
├── main/
│   ├── CMakeLists.txt                   # Component registration (7 source files)
│   ├── Kconfig.projbuild                # menuconfig: transport, Wi-Fi, device ID, mode
│   ├── main.c                           # app_main: PUF capture, NVS, transport, protocol
│   ├── puf.h / puf.c                    # SRAM PUF via __NOINIT_ATTR + SHA-256
│   ├── crypto.h / crypto.c              # XOR, SHA-256 (hardware-accelerated), nonce, secure_compare
│   ├── transport.h / transport.c        # Binary frame protocol over UART or TCP
│   ├── wifi_connect.h / wifi_connect.c  # Wi-Fi STA event-driven connection
│   └── protocol.h / protocol.c          # Enrollment and authentication state machines
├── server/
│   ├── requirements.txt                 # Python dependencies (pyserial)
│   ├── server.py                        # TCP/UART server with frame protocol
│   └── crp_database.py                  # Thread-safe JSON CRP store
└── README.md
```

---

## Key Implementation Details

### SRAM PUF (puf.c)

The `__NOINIT_ATTR` attribute places a 1024-byte array in the `.noinit` linker section, which the runtime never zeroes at boot. On a cold power-up, SRAM cells settle to manufacturing-dependent random values. This initial state is immediately captured and SHA-256 hashed into a 32-byte device fingerprint.

### Cryptographic Layer (crypto.c)

Hardware-accelerated SHA-256 is provided via mbedTLS on the ESP32-S3.

The cryptographic derivations are as follows:

- **Response**: `SHA-256(fingerprint XOR challenge)`
- **Auth token**: `SHA-256(response || server_nonce || device_nonce)`
- **Server ACK**: `SHA-256(auth_token || "SERVER_ACK")`

Constant-time comparison (`secure_compare`) is used throughout to prevent timing side-channel attacks.

### Transport Layer (transport.c)

A binary frame protocol is used for all communication:

```
0xAA | TYPE (1 byte) | LEN (2 bytes, little-endian) | PAYLOAD | XOR_CHK (1 byte)
```

The transport backend is selected at compile time via `CONFIG_PUF_AUTH_TRANSPORT_WIFI` or `CONFIG_PUF_AUTH_TRANSPORT_UART`. The protocol layer is fully transport-agnostic.

### Protocol Layer (protocol.c)

Two state machines are implemented:

- **Enrollment**: Generates N challenge-response pairs (CRPs) and sends them to the server for storage.
- **Authentication**: The device receives a challenge and server nonce, computes the response and auth token, and sends them. The server verifies the response and returns a signed ACK for mutual authentication.

CRP pairs are consumed (deleted from the server database) after each successful authentication to prevent replay attacks.

---

## Security Properties

| Property | Mechanism |
|---|---|
| Device identity | SRAM PUF fingerprint (hardware-rooted, no stored secret) |
| Replay prevention | CRP pairs are single-use and deleted after authentication |
| Mutual authentication | Server ACK is a keyed hash the device verifies |
| Timing attack resistance | Constant-time comparison for all MAC verification |
| Freshness | Both device and server contribute nonces to the auth token |

---

## Prerequisites

- ESP-IDF v5.x installed, with the ESP-IDF Command Prompt available
- ESP32-S3 development board
- Python 3.8 or later (for the server)
- USB cable for flashing and/or UART communication

---

## Build and Flash (ESP32-S3)

All firmware build commands must be run from the ESP-IDF Command Prompt (the shortcut installed with ESP-IDF). The toolchain environment variables are not available in a standard terminal.

```bash
cd PUF-Based-Secure-IoT-Authentication-Module
idf.py set-target esp32s3
idf.py menuconfig    # Configure transport, Wi-Fi credentials, device ID, and mode
idf.py build
idf.py flash monitor
```

Key menuconfig options:

- `CONFIG_PUF_AUTH_TRANSPORT_WIFI` or `CONFIG_PUF_AUTH_TRANSPORT_UART` - select transport
- `CONFIG_PUF_DEVICE_ID` - unique string identifier for this device
- `CONFIG_PUF_MODE_ENROLL` or `CONFIG_PUF_MODE_AUTH` - select operational mode

---

## Run the Server

```bash
cd server
pip install -r requirements.txt

# TCP mode
python server.py --transport tcp --port 5555

# UART mode
python server.py --transport uart --serial-port COM3 --baud 115200
```

The server stores CRP pairs in a thread-safe JSON database (`crp_database.py`). Each device is identified by its configured device ID string.

---

## Workflow

1. **Enrollment phase**: Set `PUF_MODE_ENROLL` in menuconfig, build, and flash. The device captures its PUF fingerprint, generates N CRP pairs, and sends them to the server for storage.

2. **Authentication phase**: Set `PUF_MODE_AUTH` in menuconfig, rebuild, and flash. On each boot, the device requests a challenge from the server, computes its response using the PUF fingerprint, and completes mutual authentication. The consumed CRP pair is removed from the server database.

Each authentication consumes exactly one CRP pair. When the CRP pool is exhausted, re-enrollment is required.

---

## License

This project does not currently specify a license. All rights reserved by the author unless otherwise stated.