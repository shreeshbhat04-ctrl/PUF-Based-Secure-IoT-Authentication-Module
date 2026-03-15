const rateLimit = require('express-rate-limit');
const AuditLog = require('../models/AuditLog');
const logger = require('../utils/logger');

const authRateLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS) || 60000,
  max: parseInt(process.env.MAX_AUTH_ATTEMPTS) || 3,
  message: {
    error: 'Too many authentication attempts. Please try again later.',
    retryAfterMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS) || 60000
  },
  keyGenerator: (req) => {
    return req.body.device_id || req.ip;
  },
  handler: async (req, res, next, options) => {
    const deviceId = req.body.device_id || 'unknown';
    logger.warn('Rate limit exceeded', { deviceId, ip: req.ip });

    try {
      await AuditLog.create({
        deviceId,
        action: 'rate_limited',
        details: { ip: req.ip },
        ipAddress: req.ip
      });
    } catch (err) {
      logger.error('Failed to log rate limit event', { error: err.message });
    }

    res.status(429).json(options.message);
  },
  standardHeaders: true,
  legacyHeaders: false
});

module.exports = { authRateLimiter };
