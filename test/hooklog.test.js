process.env.NODE_ENV = 'test';
process.env.PUBLIC_BASE_URL = 'https://hooks.example.com';

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const http = require('http');
const request = require('supertest');
const { createApp } = require('../src/app');
const { isPrivate } = require('../src/replay');
const { presets } = require('../src/signatures');
const { startTestDB, clearTestDB, stopTestDB } = require('./testdb');

let app;
before(startTestDB);
after(stopTestDB);
beforeEach(async () => {
  await clearTestDB();
  delete process.env.ALLOW_PRIVATE_TARGETS;
  app = createApp();
});

async function inbox(body = {}) {
  const res = await request(app).post('/api/inboxes').send(body);
  return { id: res.body.inbox.id, url: res.body.inbox.url, token: res.body.token };
}
const auth = (r, box) => r.set('authorization', `Bearer ${box.token}`);
const list = async (box) => (await auth(request(app).get(`/api/inboxes/${box.id}/requests`), box)).body.requests;

test('an inbox captures any request exactly as it arrived', async () => {
  const box = await inbox({ name: 'Paystack test' });
  assert.equal(box.url, `https://hooks.example.com/h/${box.id}`);

  const body = '{"event":"charge.success","data":{"amount":500000}}';
  const res = await request(app).post(`/h/${box.id}/paystack?source=test`).set('content-type', 'application/json').set('x-custom', 'yes').send(body);
  assert.equal(res.status, 200);
  await request(app).put(`/h/${box.id}`).set('content-type', 'application/x-www-form-urlencoded').send('a=1&b=2');
  await request(app).get(`/h/${box.id}`);

  const items = await list(box);
  assert.deepEqual(items.map((i) => i.method), ['GET', 'PUT', 'POST']);
  const full = await auth(request(app).get(`/api/inboxes/${box.id}/requests/${items[2].id}`), box);
  const r = full.body.request;
  assert.equal(r.body, body, 'byte-for-byte');
  assert.equal(r.path, '/paystack');
  assert.deepEqual(r.query, { source: 'test' });
  assert.equal(r.headers['x-custom'], 'yes');
  assert.equal(r.verification.status, 'not_checked');
});

test('binary bodies are kept as base64', async () => {
  const box = await inbox();
  const bytes = Buffer.from([0, 1, 2, 250, 255]);
  await request(app).post(`/h/${box.id}`).set('content-type', 'application/octet-stream').send(bytes);
  const [item] = await list(box);
  const full = await auth(request(app).get(`/api/inboxes/${box.id}/requests/${item.id}`), box);
  assert.equal(full.body.request.bodyEncoding, 'base64');
  assert.deepEqual(Buffer.from(full.body.request.body, 'base64'), bytes);
});

test('reading an inbox needs its token', async () => {
  const box = await inbox();
  assert.equal((await request(app).get(`/api/inboxes/${box.id}/requests`)).status, 401);
  assert.equal((await request(app).get(`/api/inboxes/${box.id}/requests`).set('authorization', 'Bearer hl_wrong')).status, 401);
  assert.equal((await request(app).post('/h/doesnotexist').send('x')).status, 404);
});

test('Paystack signatures are checked with HMAC-SHA512', async () => {
  const box = await inbox({ provider: 'paystack', secret: 'sk_test_abc' });
  const raw = '{"event":"charge.success"}';
  const good = crypto.createHmac('sha512', 'sk_test_abc').update(raw).digest('hex');
  await request(app).post(`/h/${box.id}`).set('content-type', 'application/json').set('x-paystack-signature', good).send(raw);
  await request(app).post(`/h/${box.id}`).set('content-type', 'application/json').set('x-paystack-signature', 'f'.repeat(128)).send(raw);
  await request(app).post(`/h/${box.id}`).set('content-type', 'application/json').send(raw);
  const statuses = (await list(box)).map((i) => i.verification.status);
  assert.deepEqual(statuses, ['unsigned', 'failed', 'verified']);
});

test('Stripe, GitHub and Flutterwave presets', () => {
  const raw = '{"id":"evt_1"}';
  const t = Math.floor(Date.now() / 1000);
  const v1 = crypto.createHmac('sha256', 'whsec_x').update(`${t}.${raw}`).digest('hex');
  assert.equal(presets.stripe(raw, { 'stripe-signature': `t=${t},v1=${v1}` }, 'whsec_x').status, 'verified');
  assert.equal(presets.stripe(raw, { 'stripe-signature': `t=${t - 900},v1=${v1}` }, 'whsec_x').reason, 'Timestamp outside the 5-minute tolerance');

  const gh = `sha256=${crypto.createHmac('sha256', 'ghsecret').update(raw).digest('hex')}`;
  assert.equal(presets.github(raw, { 'x-hub-signature-256': gh }, 'ghsecret').status, 'verified');
  assert.equal(presets.github(raw, { 'x-hub-signature-256': 'sha256=00' }, 'ghsecret').status, 'failed');

  assert.equal(presets.flutterwave(raw, { 'verif-hash': 'my-hash' }, 'my-hash').status, 'verified');
  assert.equal(presets.flutterwave(raw, {}, 'my-hash').status, 'unsigned');
});

test('replaying sends the same method, headers and body to another server', async () => {
  process.env.ALLOW_PRIVATE_TARGETS = 'true';
  const seen = [];
  const target = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ method: req.method, headers: req.headers, body });
      res.statusCode = 201;
      res.end('created on my laptop');
    });
  });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));

  const box = await inbox();
  await request(app).post(`/h/${box.id}`).set('content-type', 'application/json').set('x-paystack-signature', 'abc').send('{"n":1}');
  const [item] = await list(box);
  const res = await auth(request(app).post(`/api/inboxes/${box.id}/requests/${item.id}/replay`), box).send({ targetUrl: `http://127.0.0.1:${target.address().port}/webhooks` });
  target.close();

  assert.equal(res.status, 200);
  assert.equal(res.body.replay.status, 201);
  assert.equal(res.body.replay.responseSnippet, 'created on my laptop');
  assert.equal(seen[0].method, 'POST');
  assert.equal(seen[0].body, '{"n":1}');
  assert.equal(seen[0].headers['x-paystack-signature'], 'abc', 'signature header kept, so your handler can verify it');
  assert.equal(seen[0].headers['x-hooklog-replay'], item.id);
  assert.equal((await list(box))[0].replays, 1);
});

test('replays to private addresses are blocked by default (SSRF protection)', async () => {
  const box = await inbox();
  await request(app).post(`/h/${box.id}`).send('x');
  const [item] = await list(box);
  for (const targetUrl of ['http://127.0.0.1:8080/', 'http://169.254.169.254/latest/meta-data/', 'http://[::1]/', 'http://localhost/']) {
    const res = await auth(request(app).post(`/api/inboxes/${box.id}/requests/${item.id}/replay`), box).send({ targetUrl });
    assert.equal(res.status, 422, targetUrl);
    assert.equal(res.body.error.code, 'blocked_target', targetUrl);
  }
  assert.equal(isPrivate('10.0.0.8'), true);
  assert.equal(isPrivate('192.168.1.10'), true);
  assert.equal(isPrivate('8.8.8.8'), false);
  assert.equal(isPrivate('::ffff:127.0.0.1'), true);
});

test('the live stream pushes new requests as they arrive', async () => {
  const box = await inbox();
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  const controller = new AbortController();
  try {
    const res = await fetch(`${base}/api/inboxes/${box.id}/stream?token=${box.token}`, { signal: controller.signal });
    assert.match(res.headers.get('content-type'), /^text\/event-stream/);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let text = '';
    const until = async (needle) => {
      while (!text.includes(needle)) text += decoder.decode((await reader.read()).value);
    };
    await until('event: ready');
    await fetch(`${base}/h/${box.id}/live`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"hello":"world"}' });
    await until('event: request');
    const data = JSON.parse(text.split('event: request\ndata: ')[1].split('\n')[0]);
    assert.equal(data.method, 'POST');
    assert.equal(data.path, '/live');
  } finally {
    controller.abort();
    server.closeAllConnections();
    server.close();
  }
});
