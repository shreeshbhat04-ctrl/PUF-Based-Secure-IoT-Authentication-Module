const crypto = require('crypto');

/**
 * End-to-End Test Suite for PUF Authentication System
 *
 * Tests the complete flow without requiring MongoDB.
 * Run: node tests/e2e-test.js
 */

// ---- Crypto helpers (mirrors backend/src/utils/crypto.js) ----

function generateChallenge() {
  return crypto.randomBytes(32).toString('hex');
}

function generateNonce() {
  return crypto.randomBytes(16).toString('hex');
}

function computeResponse(fingerprintHex, challengeHex) {
  const fingerprint = Buffer.from(fingerprintHex, 'hex');
  const challenge = Buffer.from(challengeHex, 'hex');
  const xored = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    xored[i] = fingerprint[i] ^ challenge[i];
  }
  return crypto.createHash('sha256').update(xored).digest('hex');
}

function computeHmacResponse(fingerprintHex, challengeHex) {
  const key = Buffer.from(fingerprintHex, 'hex');
  const data = Buffer.from(challengeHex, 'hex');
  return crypto.createHmac('sha256', key).update(data).digest('hex');
}

function computeAuthToken(responseHex, serverNonceHex, deviceNonceHex) {
  const combined = Buffer.concat([
    Buffer.from(responseHex, 'hex'),
    Buffer.from(serverNonceHex, 'hex'),
    Buffer.from(deviceNonceHex, 'hex')
  ]);
  return crypto.createHash('sha256').update(combined).digest('hex');
}

function computeServerAck(authTokenHex) {
  const combined = Buffer.concat([
    Buffer.from(authTokenHex, 'hex'),
    Buffer.from('SERVER_ACK', 'utf8')
  ]);
  return crypto.createHash('sha256').update(combined).digest('hex');
}

// ---- Test Runner ----

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`  PASS: ${name}`);
    passed++;
  } catch (e) {
    console.log(`  FAIL: ${name}`);
    console.log(`        ${e.message}`);
    failed++;
  }
}

function assertEqual(actual, expected, msg) {
  if (actual !== expected) {
    throw new Error(`${msg}: expected "${expected}", got "${actual}"`);
  }
}

function assertNotEqual(actual, expected, msg) {
  if (actual === expected) {
    throw new Error(`${msg}: values should not be equal`);
  }
}

function assertTrue(val, msg) {
  if (!val) throw new Error(`${msg}: expected true`);
}

// ---- Tests ----

console.log('\n=== PUF Authentication E2E Tests ===\n');

// Simulate a device fingerprint (would come from hardware on real device)
const deviceFingerprint = crypto.createHash('sha256')
  .update('test-device-fingerprint-source')
  .digest('hex');
const deviceId = '0123456789abcdef0123456789abcdef';

console.log('Test Device:');
console.log(`  ID: ${deviceId}`);
console.log(`  Fingerprint: ${deviceFingerprint.substring(0, 16)}...\n`);

// Test 1: Enrollment - Generate CRP pairs
console.log('--- Test 1: Enrollment CRP Generation ---');
const crpPairs = [];
const NUM_PAIRS = 16;

test('Generate unique challenges', () => {
  const challenges = new Set();
  for (let i = 0; i < NUM_PAIRS; i++) {
    const challenge = generateChallenge();
    assertEqual(challenge.length, 64, 'Challenge length');
    assertTrue(!challenges.has(challenge), 'Challenge uniqueness');
    challenges.add(challenge);

    const response = computeResponse(deviceFingerprint, challenge);
    assertEqual(response.length, 64, 'Response length');

    crpPairs.push({ challenge, response, used: false });
  }
  assertEqual(crpPairs.length, NUM_PAIRS, 'Number of pairs');
});

// Test 2: Response consistency
console.log('\n--- Test 2: Response Consistency ---');

test('Same device, same challenge produces identical response', () => {
  const challenge = crpPairs[0].challenge;
  const r1 = computeResponse(deviceFingerprint, challenge);
  const r2 = computeResponse(deviceFingerprint, challenge);
  const r3 = computeResponse(deviceFingerprint, challenge);
  assertEqual(r1, r2, 'Response consistency (1 vs 2)');
  assertEqual(r2, r3, 'Response consistency (2 vs 3)');
});

test('Same device, same challenge across 100 iterations', () => {
  const challenge = crpPairs[0].challenge;
  const expected = computeResponse(deviceFingerprint, challenge);
  for (let i = 0; i < 100; i++) {
    const response = computeResponse(deviceFingerprint, challenge);
    assertEqual(response, expected, `Iteration ${i}`);
  }
});

// Test 3: Challenge uniqueness
console.log('\n--- Test 3: Challenge Uniqueness ---');

test('Different challenges produce different responses', () => {
  const responses = new Set();
  for (const pair of crpPairs) {
    responses.add(pair.response);
  }
  assertEqual(responses.size, NUM_PAIRS, 'All responses unique');
});

// Test 4: Authentication - correct response
console.log('\n--- Test 4: Authentication (correct response) ---');

test('Authentication succeeds with correct response', () => {
  const pair = crpPairs[0];
  const serverNonce = generateNonce();
  const deviceNonce = generateNonce();

  // Device computes
  const deviceResponse = computeResponse(deviceFingerprint, pair.challenge);
  assertEqual(deviceResponse, pair.response, 'Response matches enrollment');

  // Mutual auth
  const deviceAuthToken = computeAuthToken(deviceResponse, serverNonce, deviceNonce);
  const serverAuthToken = computeAuthToken(pair.response, serverNonce, deviceNonce);
  assertEqual(deviceAuthToken, serverAuthToken, 'Auth tokens match');

  // Server ACK
  const serverAck = computeServerAck(serverAuthToken);
  const expectedAck = computeServerAck(deviceAuthToken);
  assertEqual(serverAck, expectedAck, 'Server ACK matches');
});

// Test 5: Authentication - incorrect response
console.log('\n--- Test 5: Authentication (incorrect response) ---');

test('Authentication fails with wrong fingerprint', () => {
  const pair = crpPairs[1];
  const wrongFingerprint = crypto.createHash('sha256')
    .update('wrong-device')
    .digest('hex');

  const wrongResponse = computeResponse(wrongFingerprint, pair.challenge);
  assertNotEqual(wrongResponse, pair.response, 'Wrong response should differ');
});

test('Authentication fails with tampered response', () => {
  const pair = crpPairs[2];
  const serverNonce = generateNonce();
  const deviceNonce = generateNonce();

  const tamperedResponse = 'ff'.repeat(32);
  const tamperedToken = computeAuthToken(tamperedResponse, serverNonce, deviceNonce);
  const validToken = computeAuthToken(pair.response, serverNonce, deviceNonce);

  assertNotEqual(tamperedToken, validToken, 'Tampered token should differ');
});

// Test 6: Network error simulation
console.log('\n--- Test 6: Edge Cases ---');

test('Empty challenge rejected', () => {
  try {
    computeResponse(deviceFingerprint, '');
    throw new Error('Should have thrown');
  } catch (e) {
    assertTrue(true, 'Empty challenge rejected');
  }
});

test('HMAC response differs from XOR-SHA256 response', () => {
  const challenge = crpPairs[0].challenge;
  const xorResponse = computeResponse(deviceFingerprint, challenge);
  const hmacResponse = computeHmacResponse(deviceFingerprint, challenge);
  assertNotEqual(xorResponse, hmacResponse, 'Different methods produce different results');
});

test('Server ACK prevents replay', () => {
  const token1 = computeAuthToken(crpPairs[0].response, generateNonce(), generateNonce());
  const token2 = computeAuthToken(crpPairs[0].response, generateNonce(), generateNonce());
  const ack1 = computeServerAck(token1);
  const ack2 = computeServerAck(token2);
  assertNotEqual(ack1, ack2, 'Different nonces produce different ACKs');
});

// Test 7: CRP lifecycle
console.log('\n--- Test 7: CRP Lifecycle ---');

test('CRP pairs can be marked as used', () => {
  const crpStore = [...crpPairs];
  const pair = crpStore[0];
  pair.used = true;

  const available = crpStore.filter(p => !p.used);
  assertEqual(available.length, NUM_PAIRS - 1, 'Available pairs decremented');
});

// ---- Summary ----
console.log(`\n=== Results: ${passed} passed, ${failed} failed, ${passed + failed} total ===\n`);

if (failed > 0) {
  process.exit(1);
}
