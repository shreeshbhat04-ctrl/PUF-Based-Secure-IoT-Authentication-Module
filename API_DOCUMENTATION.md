# PUF Authentication System - API Documentation

## Overview

This system implements Physical Unclonable Function (PUF) based authentication for IoT devices. It extends the existing ESP32 SRAM PUF firmware with a Node.js/Express backend and Android mobile client.

**Architecture:**
```
ESP32 Device ──(TCP/UART)──> Python Server (existing)
Android App  ──(HTTPS/REST)──> Node.js Backend (new)
                                    │
                                    ▼
                                 MongoDB
```

## Base URL

```
Development: http://localhost:3000/api
Android Emulator: http://10.0.2.2:3000/api
Production: https://your-domain.com/api
```

---

## Endpoints

### 1. POST /api/enrollment

Enroll a device by storing Challenge-Response Pairs (CRPs).

**Request (Batch):**
```json
{
  "device_id": "0123456789abcdef0123456789abcdef",
  "crp_pairs": [
    {
      "challenge": "a1b2c3...64 hex chars",
      "response": "d4e5f6...64 hex chars"
    }
  ]
}
```

**Request (Single):**
```json
{
  "device_id": "0123456789abcdef0123456789abcdef",
  "challenge": "a1b2c3...64 hex chars",
  "response": "d4e5f6...64 hex chars"
}
```

**Response (201):**
```json
{
  "success": true,
  "device_id": "0123456789abcdef0123456789abcdef",
  "pairs_enrolled": 16,
  "total_pairs": 16,
  "message": "Enrollment successful"
}
```

**curl Example:**
```bash
curl -X POST http://localhost:3000/api/enrollment \
  -H "Content-Type: application/json" \
  -d '{
    "device_id": "0123456789abcdef0123456789abcdef",
    "crp_pairs": [
      {
        "challenge": "aaaa...64chars",
        "response": "bbbb...64chars"
      }
    ]
  }'
```

---

### 2. POST /api/generateChallenge

Generate a challenge for device authentication. Returns an unused CRP challenge and server nonce.

**Request:**
```json
{
  "device_id": "0123456789abcdef0123456789abcdef"
}
```

**Response (200):**
```json
{
  "success": true,
  "device_id": "0123456789abcdef0123456789abcdef",
  "challenge": "random 256-bit challenge (64 hex chars)",
  "server_nonce": "random 128-bit nonce (32 hex chars)"
}
```

**curl Example:**
```bash
curl -X POST http://localhost:3000/api/generateChallenge \
  -H "Content-Type: application/json" \
  -d '{"device_id": "0123456789abcdef0123456789abcdef"}'
```

---

### 3. POST /api/authenticate

Verify a device's PUF response. Supports two modes:

#### Simple Mode
```json
{
  "device_id": "0123456789abcdef0123456789abcdef",
  "response": "computed PUF response (64 hex chars)"
}
```

#### Mutual Authentication Mode (recommended, mirrors ESP32 protocol)
```json
{
  "device_id": "0123456789abcdef0123456789abcdef",
  "auth_token": "SHA-256(response || server_nonce || device_nonce)",
  "device_nonce": "random 128-bit nonce (32 hex chars)"
}
```

**Response (200 - success):**
```json
{
  "success": true,
  "device_id": "0123456789abcdef0123456789abcdef",
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "server_ack": "SHA-256(auth_token || 'SERVER_ACK')",
  "crp_stats": {
    "total": 16,
    "used": 5,
    "available": 11
  },
  "message": "Authentication successful"
}
```

**Response (401 - failure):**
```json
{
  "success": false,
  "error": "Authentication failed. Response does not match.",
  "attempts": 3
}
```

**curl Example:**
```bash
# Step 1: Get challenge
CHALLENGE=$(curl -s -X POST http://localhost:3000/api/generateChallenge \
  -H "Content-Type: application/json" \
  -d '{"device_id": "0123456789abcdef0123456789abcdef"}')

# Step 2: Authenticate (compute response externally)
curl -X POST http://localhost:3000/api/authenticate \
  -H "Content-Type: application/json" \
  -d '{
    "device_id": "0123456789abcdef0123456789abcdef",
    "auth_token": "computed_token_hex",
    "device_nonce": "random_nonce_hex"
  }'
```

---

### 4. GET /api/device/:deviceId/status (Protected)

Get device enrollment status. Requires JWT Bearer token.

**Response (200):**
```json
{
  "device_id": "0123456789abcdef0123456789abcdef",
  "enrolled_at": "2024-01-15T10:30:00.000Z",
  "last_auth_at": "2024-01-15T12:00:00.000Z",
  "auth_attempts": 5,
  "is_active": true,
  "crp_stats": { "total": 16, "used": 5, "available": 11 }
}
```

### 5. GET /api/audit/:deviceId (Protected)

Get audit logs. Requires JWT Bearer token.

---

## Error Codes

| HTTP Code | Error | Description |
|-----------|-------|-------------|
| 400 | Invalid request | Missing or malformed parameters |
| 401 | Auth failed | PUF response doesn't match stored CRP |
| 403 | Device deactivated | Device has been disabled |
| 404 | Device not found | Device ID not enrolled |
| 408 | Challenge expired | Challenge timeout (5 min) |
| 409 | No CRPs available | All CRP pairs consumed, re-enrollment needed |
| 429 | Rate limited | Max 3 auth attempts per minute per device |
| 500 | Server error | Internal error |

---

## Authentication Flow

```
┌──────────┐                          ┌──────────┐
│  Mobile   │                          │  Backend  │
│   App     │                          │  Server   │
└────┬─────┘                          └────┬─────┘
     │                                      │
     │  POST /generateChallenge             │
     │  { device_id }                       │
     │─────────────────────────────────────>│
     │                                      │ Look up unused CRP
     │  { challenge, server_nonce }         │ Generate server_nonce
     │<─────────────────────────────────────│
     │                                      │
     │ Compute:                             │
     │  response = PUF(fingerprint, challenge)
     │  device_nonce = random(16 bytes)     │
     │  auth_token = SHA256(response ||     │
     │               server_nonce ||        │
     │               device_nonce)          │
     │                                      │
     │  POST /authenticate                  │
     │  { device_id, auth_token,            │
     │    device_nonce }                    │
     │─────────────────────────────────────>│
     │                                      │ Compute expected auth_token
     │                                      │ Compare (constant-time)
     │                                      │ Generate JWT
     │  { token, server_ack, crp_stats }    │ Mark CRP as used
     │<─────────────────────────────────────│
     │                                      │
     │ Verify server_ack =                  │
     │   SHA256(auth_token || "SERVER_ACK") │
     │                                      │
     │ Store JWT token securely             │
     └──────────────────────────────────────┘
```

---

## PUF Response Computation

### ESP32 Mode (compatible with existing firmware)
```
response = SHA-256(fingerprint XOR challenge)
```

### Android Mobile Mode
```
response = HMAC-SHA256(key=fingerprint, data=challenge)
```

### Mutual Authentication Token
```
auth_token = SHA-256(response || server_nonce || device_nonce)
server_ack = SHA-256(auth_token || "SERVER_ACK")
```

---

## Security Best Practices

1. **HTTPS Only** - Use TLS 1.3 in production
2. **Certificate Pinning** - Pin server certificate in mobile app
3. **Rate Limiting** - 3 attempts per minute per device
4. **CRP Single-Use** - Each CRP pair is consumed after one authentication
5. **Mutual Authentication** - Server proves identity via server_ack
6. **Encrypted Storage** - JWT and CRPs stored in EncryptedSharedPreferences
7. **Biometric Gate** - Optional fingerprint/face verification before PUF auth
8. **Audit Logging** - All auth events logged on client and server
9. **Challenge Timeout** - Challenges expire after 5 minutes
10. **Constant-Time Comparison** - Prevents timing attacks

---

## Quick Start

### Backend Setup
```bash
cd backend
npm install
# Start MongoDB
# Configure .env
npm start
```

### Android App
1. Open `android-app/` in Android Studio
2. Set `BASE_URL` in `app/build.gradle.kts` to your server
3. Build and run on device/emulator

### Run Tests
```bash
cd backend
node tests/e2e-test.js     # E2E crypto tests
npm test                     # Jest unit tests (requires MongoDB)
```
