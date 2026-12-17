const mongoose = require('mongoose');
const config = require('./config');

const { Schema, model } = mongoose;

const Inbox = model(
  'Inbox',
  new Schema(
    {
      publicId: { type: String, required: true, unique: true },
      name: { type: String, default: 'Untitled inbox' },
      tokenHash: { type: String, required: true },
      provider: { type: String, enum: ['none', 'paystack', 'flutterwave', 'stripe', 'github'], default: 'none' },
      secret: { type: String, default: null },
    },
    { timestamps: true }
  )
);

const replaySchema = new Schema(
  {
    targetUrl: String,
    status: Number,
    durationMs: Number,
    error: String,
    responseSnippet: String,
    at: { type: Date, default: Date.now },
  },
  { _id: false }
);

const capturedSchema = new Schema({
  inbox: { type: Schema.Types.ObjectId, ref: 'Inbox', required: true },
  method: String,
  path: String,
  query: Schema.Types.Mixed,
  headers: Schema.Types.Mixed,
  body: String, // utf-8 text, or base64 when the body isn't text
  bodyEncoding: { type: String, enum: ['utf8', 'base64'], default: 'utf8' },
  size: Number,
  contentType: String,
  ip: String,
  verification: { status: String, reason: String },
  replays: [replaySchema],
  capturedAt: { type: Date, default: Date.now },
});
capturedSchema.index({ inbox: 1, capturedAt: -1 });
// Captures delete themselves after RETENTION_DAYS.
capturedSchema.index({ capturedAt: 1 }, { expireAfterSeconds: config.retentionDays * 86400 });
const CapturedRequest = model('CapturedRequest', capturedSchema);

module.exports = { Inbox, CapturedRequest };
