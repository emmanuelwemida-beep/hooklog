// Re-sends a captured request to another URL (your local tunnel, a staging server...).
// Because the server makes the request, the target is checked first: private, loopback and
// link-local addresses are refused unless ALLOW_PRIVATE_TARGETS=true (SSRF protection).
const dns = require('dns').promises;
const net = require('net');
const config = require('./config');
const { HttpError } = require('./errors');

const HOP_BY_HOP = new Set(['host', 'connection', 'content-length', 'transfer-encoding', 'keep-alive', 'upgrade', 'accept-encoding', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host', 'x-real-ip']);

function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const v6 = ip.toLowerCase();
  if (v6.startsWith('::ffff:')) return isPrivate(v6.slice(7));
  return v6 === '::1' || v6 === '::' || v6.startsWith('fc') || v6.startsWith('fd') || v6.startsWith('fe80');
}

async function checkTarget(targetUrl) {
  const url = new URL(targetUrl);
  if (!['http:', 'https:'].includes(url.protocol)) throw new HttpError(422, 'bad_target', 'Replays go to http(s) URLs only.');
  if (config.allowPrivateTargets()) return url;
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const addresses = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true }).catch(() => [])).map((a) => a.address);
  if (!addresses.length) throw new HttpError(422, 'bad_target', `Could not resolve ${host}.`);
  if (addresses.some(isPrivate)) {
    throw new HttpError(422, 'blocked_target', 'That address is on a private network. Set ALLOW_PRIVATE_TARGETS=true when running HookLog locally.');
  }
  return url;
}

async function replay(captured, targetUrl) {
  const url = await checkTarget(targetUrl);
  const headers = Object.fromEntries(Object.entries(captured.headers || {}).filter(([k]) => !HOP_BY_HOP.has(k.toLowerCase())));
  headers['x-hooklog-replay'] = captured.id;
  const body = ['GET', 'HEAD'].includes(captured.method) ? undefined : Buffer.from(captured.body || '', captured.bodyEncoding === 'base64' ? 'base64' : 'utf8');

  const started = Date.now();
  try {
    const res = await fetch(url, { method: captured.method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(10000) });
    const text = await res.text().catch(() => '');
    return { targetUrl: url.toString(), status: res.status, durationMs: Date.now() - started, responseSnippet: text.slice(0, 500) };
  } catch (err) {
    return { targetUrl: url.toString(), status: null, durationMs: Date.now() - started, error: err.name === 'TimeoutError' ? 'Timed out after 10s' : err.message };
  }
}

module.exports = { replay, isPrivate, checkTarget };
