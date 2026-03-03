# PUF-Based-Secure-IoT-Authentication-Module
implementation involving integrating hardware unclonable functions with a lightweight cryptographic protocol.
Here's a summary of what was created:

Project Structure
Key Implementation Details
SRAM PUF (puf.c): Uses __NOINIT_ATTR to place a 1024-byte array in the .noinit linker section, which is never zeroed at boot. On cold power-up, SRAM cells settle to manufacturing-dependent random values. This is immediately captured and SHA-256 hashed into a 32-byte fingerprint.

Crypto (crypto.c): Hardware-accelerated SHA-256 via mbedTLS. Response = SHA-256(fingerprint XOR challenge). Auth token = SHA-256(response || server_nonce || device_nonce). Server ACK = SHA-256(auth_token || "SERVER_ACK") for mutual authentication. Uses constant-time comparison to prevent timing attacks.

Transport (transport.c): Binary frame protocol (0xAA | TYPE | LEN_LE | PAYLOAD | XOR_CHK). Compile-time switch via CONFIG_PUF_AUTH_TRANSPORT_WIFI / CONFIG_PUF_AUTH_TRANSPORT_UART. Abstracts away the transport so protocol logic is transport-agnostic.

Protocol (protocol.c): Full enrollment (N challenge-response pairs) and authentication (with mutual auth via server ACK) state machines. CRP pairs are consumed after successful auth to prevent replay attacks.

How to Build and Run
ESP32-S3 (from ESP-IDF Command Prompt):

Server (from regular terminal):

Workflow: Run enrollment first (set PUF_MODE_ENROLL in menuconfig), then switch to PUF_MODE_AUTH and rebuild/flash to authenticate. Each authentication consumes one CRP pair.

The build must be done from the ESP-IDF Command Prompt window (the shortcut installed with ESP-IDF), as the toolchain environment can't be loaded from this bash shell.
PUF-Based-Secure-IoT-Authentication-Module/
├── CMakeLists.txt              # ESP-IDF project root
├── sdkconfig.defaults          # ESP32-S3 target, HW SHA enabled
├── main/
│   ├── CMakeLists.txt          # Component registration (7 source files)
│   ├── Kconfig.projbuild       # menuconfig: transport, Wi-Fi, device ID, mode
│   ├── main.c                  # app_main: PUF capture → NVS → transport → protocol
│   ├── puf.h / puf.c           # SRAM PUF via __NOINIT_ATTR + SHA-256
│   ├── crypto.h / crypto.c     # XOR, SHA-256 (HW-accel), nonce, secure_compare
│   ├── transport.h / transport.c  # Binary frame protocol over UART or TCP
│   ├── wifi_connect.h / wifi_connect.c  # Wi-Fi STA event-driven connection
│   └── protocol.h / protocol.c # Enrollment + Authentication state machines
├── server/
│   ├── requirements.txt        # pyserial
│   ├── server.py               # TCP/UART server with frame protocol
│   └── crp_database.py         # Thread-safe JSON CRP store
└── README.md
# Key implemetations

SRAM PUF (puf.c): Uses __NOINIT_ATTR to place a 1024-byte array in the .noinit linker section, which is never zeroed at boot. On cold power-up, SRAM cells settle to manufacturing-dependent random values. This is immediately captured and SHA-256 hashed into a 32-byte fingerprint.

Crypto (crypto.c): Hardware-accelerated SHA-256 via mbedTLS. Response = SHA-256(fingerprint XOR challenge). Auth token = SHA-256(response || server_nonce || device_nonce). Server ACK = SHA-256(auth_token || "SERVER_ACK") for mutual authentication. Uses constant-time comparison to prevent timing attacks.

Transport (transport.c): Binary frame protocol (0xAA | TYPE | LEN_LE | PAYLOAD | XOR_CHK). Compile-time switch via CONFIG_PUF_AUTH_TRANSPORT_WIFI / CONFIG_PUF_AUTH_TRANSPORT_UART. Abstracts away the transport so protocol logic is transport-agnostic.

Protocol (protocol.c): Full enrollment (N challenge-response pairs) and authentication (with mutual auth via server ACK) state machines. CRP pairs are consumed after successful auth to prevent replay attacks.

How to Build and Run
ESP32-S3 (from ESP-IDF Command Prompt):
cd PUF-Based-Secure-IoT-Authentication-Module
idf.py set-target esp32s3
idf.py menuconfig    # Configure transport, Wi-Fi creds, device ID, mode
idf.py build
idf.py flash monitor

Server (from regular terminal):
cd server
pip install -r requirements.txt

# TCP mode:
python server.py --transport tcp --port 5555

# UART mode:
python server.py --transport uart --serial-port COM3 --baud 115200

Workflow: Run enrollment first (set PUF_MODE_ENROLL in menuconfig), then switch to PUF_MODE_AUTH and rebuild/flash to authenticate. Each authentication consumes one CRP pair.

The build must be done from the ESP-IDF Command Prompt window (the shortcut installed with ESP-IDF), as the toolchain environment can't be loaded from this bash shell.