require('dotenv').config({ quiet: true });

module.exports = {
  port: Number(process.env.PORT) || 4500,
  mongoUri: process.env.MONGODB_URI,
  publicBaseUrl: (process.env.PUBLIC_BASE_URL || 'http://localhost:4500').replace(/\/$/, ''),
  maxBodyBytes: Number(process.env.MAX_BODY_BYTES) || 512 * 1024,
  retentionDays: Number(process.env.RETENTION_DAYS) || 7,
  // Read on each replay, so it can be switched while the server runs (and in tests).
  allowPrivateTargets: () => process.env.ALLOW_PRIVATE_TARGETS === 'true',
};
