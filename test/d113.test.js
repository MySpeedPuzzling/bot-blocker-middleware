// lily.srv D113 (2026-12-02): the MySpeedPuzzling apps (Hotwire Native
// WebViews) count as cookie-holding in the risk ladder, and /native/* (the
// apps' plumbing) is ladder-exempt. Every tab's first load is cookieless,
// referer-less, Sec-Fetch-Site: none on a 2+ segment path - the D105 floor -
// and the app can only show the challenge as a native "Forbidden" screen.
// The kill switch (NATIVE_APP_RELIEF=0) is covered in d113-off.test.js.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bb-d113-'));

// GeoDB fixture (same shape as d108.test.js): 203.0.113.0/24 is a datacenter
// ASN, 198.51.100.0/24 residential.
const HOSTING_IP = '203.0.113.10';
(function writeGeodb(dir) {
  const ip = (a, b, c, d) => ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  const country = Buffer.alloc(18);
  country.writeUInt32BE(ip(198, 51, 100, 0), 0);
  country.writeUInt32BE(ip(198, 51, 100, 255), 4);
  country.writeUInt8(0, 8);
  country.writeUInt32BE(ip(203, 0, 113, 0), 9);
  country.writeUInt32BE(ip(203, 0, 113, 255), 13);
  country.writeUInt8(0, 17);
  const asn = Buffer.alloc(10);
  asn.writeUInt32BE(ip(203, 0, 113, 0), 0);
  asn.writeUInt32BE(ip(203, 0, 113, 255), 4);
  asn.writeUInt16BE(0, 8);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'country.bin'), country);
  fs.writeFileSync(path.join(dir, 'asn.bin'), asn);
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({
    built: 'test', countries: ['US'], dcOrgs: ['TestHost'],
  }));
})(path.join(tmp, 'geodb'));

delete process.env.NATIVE_APP_RELIEF;
delete process.env.DIRECT_ENTRY_CHALLENGE;
process.env.TURNSTILE_SITE_KEY = '1x00000000000000000000AA';
process.env.TURNSTILE_SECRET_KEY = '1x0000000000000000000000000000000AA';
process.env.CHALLENGE_COOKIE_SECRET = 'test-secret-for-unit-tests';
process.env.SCORING_MODE = 'challenge';
process.env.SURGE_BASELINE_5M = '2';   // a handful of scorable requests = pressure 2.5 (the cap)
process.env.RATE_LIMIT = '20';
process.env.PUZZLE_SCRAPE_THRESHOLD = '100000';
process.env.PROFILE_SCRAPE_THRESHOLD = '100000';
process.env.LOG_DIR = path.join(tmp, 'logs');
fs.mkdirSync(process.env.LOG_DIR, { recursive: true });

const bb = require('../server.js');

// The shells' real prefix (iOS observed in production; Android constructed from
// Hotwire Native Android's default - replace once a device has sent it).
const IOS_APP = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) MySpeedPuzzling iOS/1.0.0; Hotwire Native iOS; Turbo Native iOS; bridge-components: [social-sign-in]';
const ANDROID_APP = 'Mozilla/5.0 (Linux; Android 15; Pixel 8 Build/AP4A.250105.002; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/157.0.0.0 Mobile Safari/537.36 MySpeedPuzzling Android/1.0.0; Hotwire Native Android; Turbo Native Android; bridge-components: [social-sign-in]';
const SAFARI = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1';
const MAC_CHROME = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36';

const ANDROID_CH = {
  'sec-ch-ua': '"Android WebView";v="157", "Chromium";v="157", "Not_A Brand";v="24"',
  'sec-ch-ua-mobile': '?1',
  'sec-ch-ua-platform': '"Android"',
};
const MAC_CH = { 'sec-ch-ua': '"Chromium";v="157"', 'sec-ch-ua-platform': '"macOS"' };

// A WebView cold boot: top-level navigation, no cookie, no referer.
const NAV = {
  'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'accept-language': 'en-GB,en;q=0.9',
  'sec-fetch-site': 'none',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-dest': 'document',
};

let port;
let ipSeq = 1;
const freshIp = () => `198.51.100.${ipSeq++}`;

function request(ip, uri, ua, extra = {}) {
  const headers = {
    'x-forwarded-for': ip,
    'x-forwarded-uri': uri,
    'x-forwarded-method': 'GET',
    'x-forwarded-proto': 'https',
    'x-forwarded-host': 'myspeedpuzzling.com',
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
  assert.strictEqual(bb.initGeoDb(path.join(tmp, 'geodb')), true);
  await new Promise((resolve) => bb.server.listen(0, '127.0.0.1', resolve));
  port = bb.server.address().port;
  // Raise the crawl pressure to the 2.5 cap: scorable requests from returning
  // visitors (cookie, referer, coherent headers) feed the 5-minute window.
  for (let i = 0; i < 8; i++) {
    const res = await request(freshIp(), '/en/puzzles', MAC_CHROME,
      { ...MAC_CH, cookie: 'x=1', referer: 'https://myspeedpuzzling.com/en', 'sec-fetch-site': 'same-origin' });
    assert.strictEqual(res.status, 200);
  }
});
after(async () => {
  await new Promise((resolve) => bb.server.close(resolve));
});

// --- the pure parts -----------------------------------------------------------

test('the app marker matches the iOS and Android shells only', () => {
  assert.strictEqual(bb.NATIVE_APP_RELIEF, true);
  assert.strictEqual(bb.isNativeAppUa(IOS_APP), true);
  assert.strictEqual(bb.isNativeAppUa(ANDROID_APP), true);
  for (const ua of [SAFARI, MAC_CHROME, '', undefined,
    'MySpeedPuzzling/1013 CFNetwork/3896.200.61 Darwin/27.2.0',           // URLSession (path configuration)
    'Mozilla/5.0 (iPhone) MySpeedPuzzling iOS/1.0.0; Turbo Native iOS',   // no Hotwire Native marker
    'Mozilla/5.0 (iPhone) Hotwire Native iOS; MySpeedPuzzling iOS/1.0.0', // marker order reversed
    'Mozilla/5.0 (iPhone) MySpeedPuzzling Windows/1.0.0; Hotwire Native iOS']) {
    assert.strictEqual(bb.isNativeAppUa(ua), false, String(ua));
  }
});

test('/native/* is ladder-exempt; dot-segments and look-alike prefixes are not', () => {
  for (const p of ['/native/tab/home', '/native/tab/puzzles?x=1', '/native/en/welcome', '/native/en/sign-in/add',
    '/native/auth/google/start?challenge=x', '/native/path-configuration/ios_v1.json', '/native/tab/home/']) {
    assert.strictEqual(bb.isScoringExemptPath(p), true, p);
  }
  for (const p of ['/native', '/nativeX/tab/home', '/en/native/tab/home', '/native/../en/puzzle',
    '/native/%2e%2e/en/puzzle', '/native/x/..%2f..%2fen/puzzle', '/native/..\\en/puzzle', '/en/puzzle']) {
    assert.strictEqual(bb.isScoringExemptPath(p), false, p);
  }
});

test('score: an app cold boot loses the cookieless signals and the D105 floor at full pressure', () => {
  for (const [ua, extra] of [[IOS_APP, {}], [ANDROID_APP, ANDROID_CH]]) {
    for (const p of ['/en/puzzle', '/en/puzzlers', '/vysledek/0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b']) {
      const r = bb.computeRiskScore('198.51.100.200', ua, p, { ...NAV, ...extra }, 10000);
      for (const c of ['cookieless_deep_direct', 'direct_entry', 'surge_locale_cookieless',
        'default_locale_lang_mismatch', 'stale_browser']) {
        assert.strictEqual(r.components[c], undefined, `${c} ${p} ${ua.slice(-60)}`);
      }
      assert.strictEqual(r.floor, undefined, p);
      assert.ok(r.score < bb.SCORE_THRESHOLD, `${p} score ${r.score}`);
    }
  }
});

test('score: an app UA keeps the non-cookie signals (datacentre, header coherence)', () => {
  const dc = bb.computeRiskScore(HOSTING_IP, IOS_APP, '/en/puzzle', NAV, 10000);
  assert.strictEqual(dc.components.dc_asn, bb.SCORE_WEIGHTS.dc_asn);
  assert.ok(dc.score >= bb.SCORE_THRESHOLD, `score ${dc.score}`);
  const noCh = bb.computeRiskScore('198.51.100.200', ANDROID_APP, '/en/puzzle', NAV, 10000);
  assert.strictEqual(noCh.components.no_sec_ch_ua, bb.SCORE_WEIGHTS.no_sec_ch_ua);
  assert.ok(noCh.score >= bb.SCORE_THRESHOLD, `score ${noCh.score}`);
});

// --- over HTTP, at pressure 2.5 -----------------------------------------------

test('iOS app cold boot: /native/tab/* and the redirect targets pass', async () => {
  const ip = freshIp();
  for (const uri of ['/native/tab/home', '/native/tab/puzzles', '/native/tab/add', '/native/tab/community',
    '/native/tab/profile', '/native/en/welcome', '/native/en/sign-in/add', '/en/puzzle', '/en/puzzlers']) {
    const res = await request(ip, uri, IOS_APP);
    assert.strictEqual(res.status, 200, `${uri} ${res.reason}`);
  }
});

test('Android app cold boot (with sec-ch-ua): /native/tab/home and /en/puzzle pass', async () => {
  const ip = freshIp();
  for (const uri of ['/native/tab/home', '/en/puzzle']) {
    const res = await request(ip, uri, ANDROID_APP, ANDROID_CH);
    assert.strictEqual(res.status, 200, `${uri} ${res.reason}`);
  }
});

test('Android app WITHOUT sec-ch-ua on a content page is still challenged at high pressure (Chromium claim)', async () => {
  const res = await request(freshIp(), '/en/puzzle', ANDROID_APP);
  assert.strictEqual(res.status, 403);
  assert.strictEqual(res.reason, 'risk_score');
});

test('system-browser sign-in leg: Safari on /native/auth/google/start passes', async () => {
  const res = await request(freshIp(), '/native/auth/google/start?challenge=x', SAFARI);
  assert.strictEqual(res.status, 200, res.reason);
});

test('control: Mac Chrome without the marker, cookieless direct deep link - still challenged', async () => {
  const res = await request(freshIp(), '/en/puzzle', MAC_CHROME, MAC_CH);
  assert.strictEqual(res.status, 403);
  assert.strictEqual(res.reason, 'risk_score');
});

test('control: the dot-segment trick does not borrow the /native/ exemption', async () => {
  const res = await request(freshIp(), '/native/%2e%2e/en/puzzle', MAC_CHROME, MAC_CH);
  assert.strictEqual(res.status, 403);
  assert.strictEqual(res.reason, 'risk_score');
});

test('app UA on a datacentre exit: content pages still challenged at high pressure, /native/ passes', async () => {
  const content = await request(HOSTING_IP, '/en/puzzle', IOS_APP);
  assert.strictEqual(content.status, 403);
  assert.strictEqual(content.reason, 'risk_score');
  const plumbing = await request(HOSTING_IP, '/native/tab/home', IOS_APP);
  assert.strictEqual(plumbing.status, 200, plumbing.reason);
});

test('app UA is still subject to the IP+UA rate limit, even on /native/', async () => {
  const ip = freshIp();
  let last;
  for (let i = 0; i < 25; i++) {
    last = await request(ip, '/native/tab/home', IOS_APP);
    if (last.status !== 200) break;
  }
  assert.strictEqual(last.status, 429);
  assert.strictEqual(last.reason, 'rate_limit');
});

test('app UA is still subject to the hard rules: blocked paths and bad-bot UAs', async () => {
  const envFile = await request(freshIp(), '/native/.env', IOS_APP);
  assert.strictEqual(envFile.status, 403);
  assert.match(envFile.reason, /Environment file/);
  const bot = await request(freshIp(), '/native/tab/home', `${IOS_APP} AhrefsBot/7.0`);
  assert.strictEqual(bot.status, 403);
  assert.match(bot.reason, /SEO scraper/);
});
