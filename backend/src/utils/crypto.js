const crypto = require('crypto');

/**
 * Generate a random 256-bit (32-byte) challenge as hex string.
 */
function generateChallenge() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Compute PUF response: SHA-256(fingerprint XOR challenge).
 * This mirrors the ESP32 implementation in crypto.c.
 * Both fingerprint and challenge are 32-byte hex strings (64 hex chars).
 */
function computeResponse(fingerprintHex, challengeHex) {
  const fingerprint = Buffer.from(fingerprintHex, 'hex');
  const challenge = Buffer.from(challengeHex, 'hex');

  if (fingerprint.length !== 32 || challenge.length !== 32) {
    throw new Error('Fingerprint and challenge must be 32 bytes (64 hex chars)');
  }

  const xored = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    xored[i] = fingerprint[i] ^ challenge[i];
  }

  return crypto.createHash('sha256').update(xored).digest('hex');
}

/**
 * Generate a random 16-byte nonce as hex string.
 */
function generateNonce() {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Compute auth token: SHA-256(response || serverNonce || deviceNonce).
 * Mirrors the ESP32 mutual authentication protocol.
 */
function computeAuthToken(responseHex, serverNonceHex, deviceNonceHex) {
  const response = Buffer.from(responseHex, 'hex');
  const serverNonce = Buffer.from(serverNonceHex, 'hex');
  const deviceNonce = Buffer.from(deviceNonceHex, 'hex');

  const combined = Buffer.concat([response, serverNonce, deviceNonce]);
  return crypto.createHash('sha256').update(combined).digest('hex');
}

/**
 * Compute server ACK: SHA-256(authToken || "SERVER_ACK").
 */
function computeServerAck(authTokenHex) {
  const authToken = Buffer.from(authTokenHex, 'hex');
  const ackStr = Buffer.from('SERVER_ACK', 'utf8');
  const combined = Buffer.concat([authToken, ackStr]);
  return crypto.createHash('sha256').update(combined).digest('hex');
}

/**
 * Constant-time comparison of two hex strings.
 */
function secureCompare(a, b) {
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  return crypto.timingSafeEqual(bufA, bufB);
}

module.exports = {
  generateChallenge,
  computeResponse,
  generateNonce,
  computeAuthToken,
  computeServerAck,
  secureCompare
};
