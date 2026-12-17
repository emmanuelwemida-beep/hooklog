const crypto = require('crypto');
const { EventEmitter } = require('events');
const express = require('express');
const { httpLogger } = require('./logger');
const helmet = require('helmet');
const cors = require('cors');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const config = require('./config');
const { Inbox, CapturedRequest } = require('./models');
const signatures = require('./signatures');
const { replay } = require('./replay');
const { sha256, safeEqual } = require('./crypto');
const { validate, notFoundHandler, errorHandler } = require('./middleware');
const { notFound, unauthorized } = require('./errors');

const live = new EventEmitter();
live.setMaxListeners(1000);

const schemas = {
  inbox: z.object({
    name: z.string().trim().max(80).optional(),
    provider: z.enum(['none', 'paystack', 'flutterwave', 'stripe', 'github']).default('none'),
    secret: z.string().min(1).max(500).optional(),
  }),
  replay: z.object({ targetUrl: z.url({ protocol: /^https?$/ }) }),
};

const NOISE = new Set(['x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host', 'x-real-ip', 'cf-connecting-ip', 'true-client-ip']);
const isText = (type = '') => /json|text|xml|x-www-form-urlencoded|javascript/i.test(type) || type === '';

const summary = (c) => ({
  id: c.id,
  method: c.method,
  path: c.path,
  contentType: c.contentType,
  size: c.size,
  verification: c.verification,
  replays: c.replays?.length || 0,
  capturedAt: c.capturedAt,
});
const detail = (c) => ({ ...summary(c), query: c.query, headers: c.headers, body: c.body, bodyEncoding: c.bodyEncoding, ip: c.ip, replays: c.replays });

/** Inbox owners prove themselves with the token they got at creation (header or ?token= for SSE). */
async function ownInbox(req) {
  const inbox = await Inbox.findOne({ publicId: req.params.id });
  if (!inbox) throw notFound('No such inbox.');
  const token = String(req.get('authorization') || '').replace(/^Bearer /, '') || String(req.query.token || '');
  if (!token || !safeEqual(sha256(token), inbox.tokenHash)) throw unauthorized('Send the inbox token.');
  return inbox;
}

function createApp() {
  const app = express();
  app.use(httpLogger);
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // ---- Capture: any method, any content type, raw bytes kept exactly as sent ----
  app.all(
    ['/h/:id', '/h/:id/*rest'],
    rateLimit({ windowMs: 60 * 1000, limit: 600, standardHeaders: 'draft-7', legacyHeaders: false }),
    express.raw({ type: () => true, limit: config.maxBodyBytes }),
    async (req, res) => {
      const inbox = await Inbox.findOne({ publicId: req.params.id });
      if (!inbox) throw notFound('No such inbox.');
      const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      const contentType = req.get('content-type') || '';
      const text = isText(contentType);
      const headers = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !NOISE.has(k)));
      const captured = await CapturedRequest.create({
        inbox: inbox._id,
        method: req.method,
        path: req.path.replace(`/h/${inbox.publicId}`, '') || '/',
        query: req.query,
        headers,
        body: raw.toString(text ? 'utf8' : 'base64'),
        bodyEncoding: text ? 'utf8' : 'base64',
        size: raw.length,
        contentType,
        ip: req.ip,
        verification: signatures.verify(inbox, raw.toString('utf8'), req.headers),
      });
      live.emit(inbox.publicId, summary(captured));
      res.status(200).json({ received: true, id: captured.id });
    }
  );

  app.use(helmet());
  app.use(cors());
  app.use(express.json({ limit: '20kb' }));
  app.get('/health', (req, res) => res.json({ ok: true }));

  // ---- Inboxes ----
  app.post('/api/inboxes', validate(schemas.inbox), async (req, res) => {
    const token = `hl_${crypto.randomBytes(24).toString('hex')}`;
    const inbox = await Inbox.create({
      publicId: crypto.randomBytes(9).toString('base64url'),
      name: req.body.name,
      provider: req.body.provider,
      secret: req.body.secret || null,
      tokenHash: sha256(token),
    });
    res.status(201).json({
      inbox: { id: inbox.publicId, name: inbox.name, provider: inbox.provider, url: `${config.publicBaseUrl}/h/${inbox.publicId}` },
      token,
      note: 'Point your webhook at the url. Keep the token: you need it to read what arrives.',
    });
  });

  app.get('/api/inboxes/:id/requests', async (req, res) => {
    const inbox = await ownInbox(req);
    const limit = Math.min(Number(req.query.limit) || 50, 200);
    const list = await CapturedRequest.find({ inbox: inbox._id }).sort({ capturedAt: -1 }).limit(limit);
    res.json({ requests: list.map(summary) });
  });

  app.get('/api/inboxes/:id/requests/:rid', async (req, res) => {
    const inbox = await ownInbox(req);
    const c = await CapturedRequest.findOne({ _id: req.params.rid, inbox: inbox._id });
    if (!c) throw notFound('No such request in this inbox.');
    res.json({ request: detail(c) });
  });

  app.post('/api/inboxes/:id/requests/:rid/replay', validate(schemas.replay), async (req, res) => {
    const inbox = await ownInbox(req);
    const c = await CapturedRequest.findOne({ _id: req.params.rid, inbox: inbox._id });
    if (!c) throw notFound('No such request in this inbox.');
    const result = await replay(c, req.body.targetUrl);
    await CapturedRequest.updateOne({ _id: c._id }, { $push: { replays: result } });
    res.json({ replay: result });
  });

  // ---- Live feed (Server-Sent Events) ----
  app.get('/api/inboxes/:id/stream', async (req, res) => {
    const inbox = await ownInbox(req);
    res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    res.flushHeaders();
    res.write(`event: ready\ndata: ${JSON.stringify({ inbox: inbox.publicId })}\n\n`);
    const send = (item) => res.write(`event: request\ndata: ${JSON.stringify(item)}\n\n`);
    const ping = setInterval(() => res.write(': ping\n\n'), 25000);
    live.on(inbox.publicId, send);
    req.on('close', () => {
      clearInterval(ping);
      live.off(inbox.publicId, send);
    });
  });

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

module.exports = { createApp };
