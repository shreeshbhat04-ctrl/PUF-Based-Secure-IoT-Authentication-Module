const crypto = require('crypto');
const {
  generateChallenge,
  computeResponse,
  generateNonce,
  computeAuthToken,
  computeServerAck,
  secureCompare
} = require('../src/utils/crypto');

describe('Crypto Utils', () => {
  test('generateChallenge returns 64-char hex string', () => {
    const challenge = generateChallenge();
    expect(challenge).toMatch(/^[0-9a-f]{64}$/);
  });

  test('generateChallenge produces unique values', () => {
    const c1 = generateChallenge();
    const c2 = generateChallenge();
    expect(c1).not.toBe(c2);
  });

  test('computeResponse produces deterministic output', () => {
    const fingerprint = 'a'.repeat(64);
    const challenge = 'b'.repeat(64);
    const r1 = computeResponse(fingerprint, challenge);
    const r2 = computeResponse(fingerprint, challenge);
    expect(r1).toBe(r2);
    expect(r1).toMatch(/^[0-9a-f]{64}$/);
  });

  test('computeResponse produces different output for different challenges', () => {
    const fingerprint = 'a'.repeat(64);
    const c1 = '0'.repeat(64);
    const c2 = '1'.repeat(64);
    const r1 = computeResponse(fingerprint, c1);
    const r2 = computeResponse(fingerprint, c2);
    expect(r1).not.toBe(r2);
  });

  test('generateNonce returns 32-char hex', () => {
    const nonce = generateNonce();
    expect(nonce).toMatch(/^[0-9a-f]{32}$/);
  });

  test('computeAuthToken is deterministic', () => {
    const response = 'a'.repeat(64);
    const sNonce = 'b'.repeat(32);
    const dNonce = 'c'.repeat(32);
    const t1 = computeAuthToken(response, sNonce, dNonce);
    const t2 = computeAuthToken(response, sNonce, dNonce);
    expect(t1).toBe(t2);
  });

  test('computeServerAck is deterministic', () => {
    const authToken = 'a'.repeat(64);
    const ack1 = computeServerAck(authToken);
    const ack2 = computeServerAck(authToken);
    expect(ack1).toBe(ack2);
  });

  test('secureCompare returns true for equal hex strings', () => {
    const hex = crypto.randomBytes(32).toString('hex');
    expect(secureCompare(hex, hex)).toBe(true);
  });

  test('secureCompare returns false for different hex strings', () => {
    const a = '0'.repeat(64);
    const b = '1'.repeat(64);
    expect(secureCompare(a, b)).toBe(false);
  });
});
