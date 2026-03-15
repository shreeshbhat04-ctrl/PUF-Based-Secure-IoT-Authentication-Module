const mongoose = require('mongoose');

const crpPairSchema = new mongoose.Schema({
  challenge: {
    type: String,
    required: true
  },
  response: {
    type: String,
    required: true
  },
  used: {
    type: Boolean,
    default: false
  },
  usedAt: {
    type: Date,
    default: null
  }
});

const deviceSchema = new mongoose.Schema({
  deviceId: {
    type: String,
    required: true,
    unique: true,
    index: true
  },
  crpPairs: [crpPairSchema],
  enrolledAt: {
    type: Date,
    default: Date.now
  },
  lastAuthAt: {
    type: Date,
    default: null
  },
  authAttempts: {
    type: Number,
    default: 0
  },
  lastAttemptAt: {
    type: Date,
    default: null
  },
  isActive: {
    type: Boolean,
    default: true
  }
});

deviceSchema.methods.getUnusedCrp = function () {
  return this.crpPairs.find(pair => !pair.used);
};

deviceSchema.methods.markCrpUsed = function (challenge) {
  const pair = this.crpPairs.find(p => p.challenge === challenge);
  if (pair) {
    pair.used = true;
    pair.usedAt = new Date();
  }
  return pair;
};

deviceSchema.methods.getStats = function () {
  const total = this.crpPairs.length;
  const used = this.crpPairs.filter(p => p.used).length;
  return { total, used, available: total - used };
};

module.exports = mongoose.model('Device', deviceSchema);
