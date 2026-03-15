const express = require('express');
const jwt = require('jsonwebtoken');
const Device = require('../models/Device');
const AuditLog = require('../models/AuditLog');
const { generateChallenge, secureCompare, generateNonce, computeAuthToken, computeServerAck } = require('../utils/crypto');
const { authRateLimiter } = require('../middleware/rateLimiter');
const { authenticateToken } = require('../middleware/auth');
const logger = require('../utils/logger');

const router = express.Router();

// Pending challenges: Map<deviceId, { challenge, serverNonce, timestamp }>
const pendingChallenges = new Map();

// Challenge timeout (5 minutes)
const CHALLENGE_TIMEOUT_MS = 5 * 60 * 1000;

/**
 * POST /enrollment
 * Accepts device_id and challenge-response pair, stores CRP in database.
 * Body: { device_id: string, challenge: string, response: string }
 * Or for batch: { device_id: string, crp_pairs: [{ challenge, response }] }
 */
router.post('/enrollment', async (req, res) => {
  try {
    const { device_id, challenge, response, crp_pairs } = req.body;

    if (!device_id) {
      return res.status(400).json({ error: 'device_id is required' });
    }

    if (!device_id.match(/^[0-9a-fA-F]{32}$/)) {
      return res.status(400).json({ error: 'device_id must be a 32-character hex string' });
    }

    let pairs = [];

    if (crp_pairs && Array.isArray(crp_pairs)) {
      // Batch enrollment
      for (const pair of crp_pairs) {
        if (!pair.challenge || !pair.response) {
          return res.status(400).json({ error: 'Each CRP pair must have challenge and response' });
        }
        if (!pair.challenge.match(/^[0-9a-fA-F]{64}$/) || !pair.response.match(/^[0-9a-fA-F]{64}$/)) {
          return res.status(400).json({ error: 'Challenge and response must be 64-character hex strings' });
        }
        pairs.push({ challenge: pair.challenge.toLowerCase(), response: pair.response.toLowerCase(), used: false });
      }
    } else if (challenge && response) {
      // Single CRP enrollment
      if (!challenge.match(/^[0-9a-fA-F]{64}$/) || !response.match(/^[0-9a-fA-F]{64}$/)) {
        return res.status(400).json({ error: 'Challenge and response must be 64-character hex strings' });
      }
      pairs.push({ challenge: challenge.toLowerCase(), response: response.toLowerCase(), used: false });
    } else {
      return res.status(400).json({ error: 'Provide challenge/response or crp_pairs array' });
    }

    const deviceIdLower = device_id.toLowerCase();

    let device = await Device.findOne({ deviceId: deviceIdLower });

    if (device) {
      // Append new CRP pairs to existing device
      device.crpPairs.push(...pairs);
      await device.save();
    } else {
      // Create new device enrollment
      device = await Device.create({
        deviceId: deviceIdLower,
        crpPairs: pairs
      });
    }

    const stats = device.getStats();

    await AuditLog.create({
      deviceId: deviceIdLower,
      action: 'enrollment',
      details: { pairsAdded: pairs.length, totalPairs: stats.total },
      ipAddress: req.ip
    });

    logger.info('Device enrolled', { deviceId: deviceIdLower, pairsAdded: pairs.length, totalPairs: stats.total });

    res.status(201).json({
      success: true,
      device_id: deviceIdLower,
      pairs_enrolled: pairs.length,
      total_pairs: stats.total,
      message: 'Enrollment successful'
    });
  } catch (err) {
    logger.error('Enrollment error', { error: err.message });
    res.status(500).json({ error: 'Internal server error during enrollment' });
  }
});

/**
 * POST /generateChallenge
 * Generates a random 256-bit challenge for a device.
 * Body: { device_id: string }
 */
router.post('/generateChallenge', async (req, res) => {
  try {
    const { device_id } = req.body;

    if (!device_id) {
      return res.status(400).json({ error: 'device_id is required' });
    }

    if (!device_id.match(/^[0-9a-fA-F]{32}$/)) {
      return res.status(400).json({ error: 'device_id must be a 32-character hex string' });
    }

    const deviceIdLower = device_id.toLowerCase();
    const device = await Device.findOne({ deviceId: deviceIdLower });

    if (!device) {
      return res.status(404).json({ error: 'Device not found. Please enroll first.' });
    }

    if (!device.isActive) {
      return res.status(403).json({ error: 'Device is deactivated' });
    }

    // Get an unused CRP pair
    const unusedCrp = device.getUnusedCrp();
    if (!unusedCrp) {
      return res.status(409).json({
        error: 'No unused challenge-response pairs available. Re-enrollment required.',
        stats: device.getStats()
      });
    }

    const serverNonce = generateNonce();

    // Store pending challenge with timeout
    pendingChallenges.set(deviceIdLower, {
      challenge: unusedCrp.challenge,
      expectedResponse: unusedCrp.response,
      serverNonce,
      timestamp: Date.now()
    });

    await AuditLog.create({
      deviceId: deviceIdLower,
      action: 'challenge_generated',
      details: { challengePrefix: unusedCrp.challenge.substring(0, 8) + '...' },
      ipAddress: req.ip
    });

    logger.info('Challenge generated', { deviceId: deviceIdLower });

    res.json({
      success: true,
      device_id: deviceIdLower,
      challenge: unusedCrp.challenge,
      server_nonce: serverNonce
    });
  } catch (err) {
    logger.error('Generate challenge error', { error: err.message });
    res.status(500).json({ error: 'Internal server error generating challenge' });
  }
});

/**
 * POST /authenticate
 * Verifies a device's PUF response against stored CRP.
 * Body: { device_id: string, auth_token: string, device_nonce: string }
 *   OR simple mode: { device_id: string, response: string }
 */
router.post('/authenticate', authRateLimiter, async (req, res) => {
  try {
    const { device_id, response, auth_token, device_nonce } = req.body;

    if (!device_id) {
      return res.status(400).json({ error: 'device_id is required' });
    }

    const deviceIdLower = device_id.toLowerCase();
    const device = await Device.findOne({ deviceId: deviceIdLower });

    if (!device) {
      return res.status(404).json({ error: 'Device not found' });
    }

    if (!device.isActive) {
      return res.status(403).json({ error: 'Device is deactivated' });
    }

    // Get pending challenge
    const pending = pendingChallenges.get(deviceIdLower);
    if (!pending) {
      return res.status(400).json({ error: 'No pending challenge. Call /generateChallenge first.' });
    }

    // Check challenge timeout
    if (Date.now() - pending.timestamp > CHALLENGE_TIMEOUT_MS) {
      pendingChallenges.delete(deviceIdLower);
      return res.status(408).json({ error: 'Challenge expired. Request a new challenge.' });
    }

    let authenticated = false;
    let serverAck = null;

    if (auth_token && device_nonce) {
      // Full mutual authentication (mirrors ESP32 protocol)
      const expectedToken = computeAuthToken(pending.expectedResponse, pending.serverNonce, device_nonce);
      authenticated = secureCompare(auth_token.toLowerCase(), expectedToken);

      if (authenticated) {
        serverAck = computeServerAck(expectedToken);
      }
    } else if (response) {
      // Simple mode: direct response comparison
      authenticated = secureCompare(response.toLowerCase(), pending.expectedResponse);
    } else {
      pendingChallenges.delete(deviceIdLower);
      return res.status(400).json({ error: 'Provide response or auth_token + device_nonce' });
    }

    // Clean up pending challenge
    pendingChallenges.delete(deviceIdLower);

    // Update device stats
    device.authAttempts += 1;
    device.lastAttemptAt = new Date();

    if (authenticated) {
      // Mark CRP as used
      device.markCrpUsed(pending.challenge);
      device.lastAuthAt = new Date();
      await device.save();

      // Generate JWT
      const token = jwt.sign(
        {
          deviceId: deviceIdLower,
          authenticatedAt: new Date().toISOString()
        },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRY || '1h' }
      );

      await AuditLog.create({
        deviceId: deviceIdLower,
        action: 'auth_success',
        details: { crpStats: device.getStats() },
        ipAddress: req.ip
      });

      logger.info('Authentication successful', { deviceId: deviceIdLower });

      const result = {
        success: true,
        device_id: deviceIdLower,
        token,
        crp_stats: device.getStats(),
        message: 'Authentication successful'
      };

      if (serverAck) {
        result.server_ack = serverAck;
      }

      return res.json(result);
    } else {
      await device.save();

      await AuditLog.create({
        deviceId: deviceIdLower,
        action: 'auth_failure',
        details: { attemptNumber: device.authAttempts },
        ipAddress: req.ip
      });

      logger.warn('Authentication failed', { deviceId: deviceIdLower, attempts: device.authAttempts });

      return res.status(401).json({
        success: false,
        error: 'Authentication failed. Response does not match.',
        attempts: device.authAttempts
      });
    }
  } catch (err) {
    logger.error('Authentication error', { error: err.message });
    res.status(500).json({ error: 'Internal server error during authentication' });
  }
});

/**
 * GET /device/:deviceId/status
 * Get device enrollment status and CRP statistics (protected).
 */
router.get('/device/:deviceId/status', authenticateToken, async (req, res) => {
  try {
    const deviceIdLower = req.params.deviceId.toLowerCase();
    const device = await Device.findOne({ deviceId: deviceIdLower });

    if (!device) {
      return res.status(404).json({ error: 'Device not found' });
    }

    res.json({
      device_id: device.deviceId,
      enrolled_at: device.enrolledAt,
      last_auth_at: device.lastAuthAt,
      auth_attempts: device.authAttempts,
      is_active: device.isActive,
      crp_stats: device.getStats()
    });
  } catch (err) {
    logger.error('Device status error', { error: err.message });
    res.status(500).json({ error: 'Internal server error' });
  }
});

/**
 * GET /audit/:deviceId
 * Get audit logs for a device (protected).
 */
router.get('/audit/:deviceId', authenticateToken, async (req, res) => {
  try {
    const deviceIdLower = req.params.deviceId.toLowerCase();
    const limit = parseInt(req.query.limit) || 50;
    const logs = await AuditLog.find({ deviceId: deviceIdLower })
      .sort({ timestamp: -1 })
      .limit(limit);

    res.json({ device_id: deviceIdLower, logs });
  } catch (err) {
    logger.error('Audit log error', { error: err.message });
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Clean up expired pending challenges periodically
setInterval(() => {
  const now = Date.now();
  for (const [deviceId, challenge] of pendingChallenges.entries()) {
    if (now - challenge.timestamp > CHALLENGE_TIMEOUT_MS) {
      pendingChallenges.delete(deviceId);
      logger.debug('Expired pending challenge cleaned up', { deviceId });
    }
  }
}, 60000);

module.exports = router;
