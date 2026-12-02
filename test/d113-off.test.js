// lily.srv D113 kill switch: NATIVE_APP_RELIEF=0 restores the D105 behaviour -
// the app UA is no longer cookie-holding and /native/* is scored again.
// Env consts are read at module load, hence a file of its own.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bb-d113-off-'));

process.env.NATIVE_APP_RELIEF = '0';
delete process.env.DIRECT_ENTRY_CHALLENGE;
process.env.TURNSTILE_SITE_KEY = '1x00000000000000000000AA';
process.env.TURNSTILE_SECRET_KEY = '1x0000000000000000000000000000000AA';
process.env.CHALLENGE_COOKIE_SECRET = 'test-secret-for-unit-tests';
process.env.SCORING_MODE = 'challenge';
process.env.RATE_LIMIT = '100000';
process.env.PUZZLE_SCRAPE_THRESHOLD = '100000';
process.env.PROFILE_SCRAPE_THRESHOLD = '100000';
process.env.LOG_DIR = path.join(tmp, 'logs');
fs.mkdirSync(process.env.LOG_DIR, { recursive: true });

const bb = require('../server.js');

const IOS_APP = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) MySpeedPuzzling iOS/1.0.0; Hotwire Native iOS; Turbo Native iOS; bridge-components: [social-sign-in]';
const ANDROID_APP = 'Mozilla/5.0 (Linux; Android 15; Pixel 8 Build/AP4A.250105.002; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/157.0.0.0 Mobile Safari/537.36 MySpeedPuzzling Android/1.0.0; Hotwire Native Android; Turbo Native Android; bridge-components: [social-sign-in]';
const SAFARI = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1';
const ANDROID_CH = {
  'sec-ch-ua': '"Android WebView";v="157", "Chromium";v="157", "Not_A Brand";v="24"',
  'sec-ch-ua-mobile': '?1',
  'sec-ch-ua-platform': '"Android"',
};
const NAV = {
  'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'accept-language': 'en-GB,en;q=0.9',
  'sec-fetch-site': 'none',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-dest': 'document',
};

let port;
function request(ip, uri, ua, extra = {}) {
  const headers = {
    'x-forwarded-for': ip,
    'x-forwarded-uri': uri,
    'x-forwarded-method': 'GET',
    'user-agent': ua,
    ...NAV,
    ...extra,
  };
  return new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: '/', headers }, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode, reason: res.headers['x-blocked-reason'] || null }));
    }).on('error', reject);
  });
}

before(async () => {
  await new Promise((resolve) => bb.server.listen(0, '127.0.0.1', resolve));
  port = bb.server.address().port;
});
after(async () => {
  await new Promise((resolve) => bb.server.close(resolve));
});

test('kill switch: the app marker no longer counts and /native/* is not exempt', () => {
  assert.strictEqual(bb.NATIVE_APP_RELIEF, false);
  assert.strictEqual(bb.isNativeAppUa(IOS_APP), false);
  assert.strictEqual(bb.isScoringExemptPath('/native/tab/home'), false);
  assert.strictEqual(bb.isScoringExemptPath('/en/login'), true);   // the auth pages are untouched
  const r = bb.computeRiskScore('198.51.100.30', IOS_APP, '/en/puzzle', NAV, 0);
  assert.strictEqual(r.floor, 'cookieless_direct_entry');
});

test('kill switch: iOS and Android app cold boots are challenged again (D105), at any pressure', async () => {
  for (const [ip, uri, ua, extra] of [
    ['198.51.100.31', '/native/tab/home', IOS_APP, {}],
    ['198.51.100.31', '/en/puzzle', IOS_APP, {}],
    ['198.51.100.32', '/native/tab/home', ANDROID_APP, ANDROID_CH],
    ['198.51.100.32', '/en/puzzle', ANDROID_APP, ANDROID_CH],
  ]) {
    const res = await request(ip, uri, ua, extra);
    assert.strictEqual(res.status, 403, uri);
    assert.strictEqual(res.reason, 'risk_score', uri);
  }
});

test('kill switch: Safari on /native/auth/google/start is challenged again', async () => {
  const res = await request('198.51.100.33', '/native/auth/google/start?challenge=x', SAFARI);
  assert.strictEqual(res.status, 403);
  assert.strictEqual(res.reason, 'risk_score');
});
