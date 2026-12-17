// Checks a captured webhook the way each provider says it should be checked.
// Returns { status: 'verified' | 'failed' | 'unsigned' | 'not_checked', reason }.
const { hmac, safeEqual } = require('./crypto');

const header = (headers, name) => headers[name.toLowerCase()];

const presets = {
  // HMAC-SHA512 of the raw body with your secret key.
  paystack(raw, headers, secret) {
    const sig = header(headers, 'x-paystack-signature');
    if (!sig) return { status: 'unsigned', reason: 'No x-paystack-signature header' };
    return safeEqual(hmac('sha512', secret, raw), sig) ? { status: 'verified' } : { status: 'failed', reason: 'HMAC-SHA512 does not match' };
  },

  // The secret hash you set in the dashboard, sent as-is.
  flutterwave(raw, headers, secret) {
    const sig = header(headers, 'verif-hash');
    if (!sig) return { status: 'unsigned', reason: 'No verif-hash header' };
    return safeEqual(secret, sig) ? { status: 'verified' } : { status: 'failed', reason: 'verif-hash does not match' };
  },

  // Stripe-Signature: t=<timestamp>,v1=<HMAC-SHA256 of "t.body">; reject anything older than 5 minutes.
  stripe(raw, headers, secret, now = Date.now()) {
    const sig = header(headers, 'stripe-signature');
    if (!sig) return { status: 'unsigned', reason: 'No Stripe-Signature header' };
    const parts = sig.split(',').map((p) => p.split('='));
    const t = Number(parts.find(([k]) => k === 't')?.[1]);
    const v1s = parts.filter(([k]) => k === 'v1').map(([, v]) => v);
    if (!t || !v1s.length) return { status: 'failed', reason: 'Malformed Stripe-Signature' };
    if (Math.abs(now / 1000 - t) > 300) return { status: 'failed', reason: 'Timestamp outside the 5-minute tolerance' };
    const expected = hmac('sha256', secret, `${t}.${raw}`);
    return v1s.some((v) => safeEqual(expected, v)) ? { status: 'verified' } : { status: 'failed', reason: 'HMAC-SHA256 does not match' };
  },

  // X-Hub-Signature-256: sha256=<HMAC-SHA256 of the body>.
  github(raw, headers, secret) {
    const sig = header(headers, 'x-hub-signature-256');
    if (!sig) return { status: 'unsigned', reason: 'No X-Hub-Signature-256 header' };
    return safeEqual(`sha256=${hmac('sha256', secret, raw)}`, sig) ? { status: 'verified' } : { status: 'failed', reason: 'HMAC-SHA256 does not match' };
  },
};

function verify(inbox, raw, headers) {
  if (inbox.provider === 'none' || !inbox.secret) return { status: 'not_checked' };
  return presets[inbox.provider](raw, headers, inbox.secret);
}

module.exports = { verify, presets };
