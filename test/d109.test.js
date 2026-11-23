// D109 (2026-11-23): published crawler lists verify crawler UAs by address;
// an rDNS *error* no longer verifies a UA whose operator's list is loaded and
// does not contain the IP; Google-Apps-Script loses its Google pass.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bb-d109-'));
fs.writeFileSync(path.join(tmp, 'google-ranges.json'), JSON.stringify({
  built: '2026-11-23T00:00:00Z',
  lists: {
    'common-crawlers': ['66.249.64.0/27'],
    'user-triggered-fetchers': ['34.116.22.0/24'],
  },
}));
fs.writeFileSync(path.join(tmp, 'crawler-ranges.json'), JSON.stringify({
  built: '2026-11-23T00:00:00Z',
  lists: {
    apple: ['17.166.152.0/24'],
    bing: ['157.55.39.0/24'],
    duckduckgo: ['20.191.45.212/32'],
  },
}));

process.env.TURNSTILE_SITE_KEY = '1x00000000000000000000AA';
process.env.TURNSTILE_SECRET_KEY = '1x0000000000000000000000000000000AA';
process.env.CHALLENGE_COOKIE_SECRET = 'test-secret-for-unit-tests';
process.env.SCORING_MODE = 'challenge';
process.env.WHITELIST_BOT_CAP = '5';
process.env.LOG_DIR = path.join(tmp, 'logs');
process.env.GEODB_DIR = path.join(tmp, 'no-geodb');
fs.mkdirSync(process.env.LOG_DIR, { recursive: true });

const {
  server, checkWhitelistedBot, _setDnsForTests, loadGoogleRanges, setGoogleRanges,
  loadCrawlerRanges, setCrawlerRanges, crawlerRangeVerdict,
} = require('../server.js');

const GOOGLEBOT_UA = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const APPLEBOT_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) '
  + 'Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)';
const BINGBOT_UA = 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)';
const DDG_UA = 'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)';
const SEZNAM_UA = 'Mozilla/5.0 (compatible; SeznamBot/4.0; +https://o-seznam.cz/napoveda/vyhledavani/en/seznambot-crawler/)';
const APPS_SCRIPT_UA = 'Mozilla/5.0 (compatible; Google-Apps-Script; beanserver; +https://script.google.com; id: UAEmdDd8hI)';
const DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';

function servfail() {
  const err = new Error('queryPtr ESERVFAIL');
  err.code = 'ESERVFAIL';
  return err;
}

function dnsBroken() {
  _setDnsForTests(async () => { throw servfail(); }, async () => { throw servfail(); });
}

function reloadLists() {
  loadGoogleRanges(tmp);
  loadCrawlerRanges(tmp);
}

let port;
before(async () => {
  reloadLists();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = server.address().port;
});
after(async () => {
  await new Promise((resolve) => server.close(resolve));
});
beforeEach(() => {
  reloadLists();
  _setDnsForTests(
    async () => { throw new Error('unexpected reverse lookup'); },
    async () => { throw new Error('unexpected forward lookup'); },
  );
});

function forward(ip, uri, ua) {
  return new Promise((resolve, reject) => {
    http.get({
      host: '127.0.0.1', port, path: '/',
      headers: {
        'x-forwarded-for': ip, 'x-forwarded-uri': uri, 'user-agent': ua,
        'x-forwarded-method': 'GET', 'accept': 'text/html', 'accept-language': 'en',
      },
    }, (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject);
  });
}

test('list verdicts: in, out, no list, other family; Google uses only Google-owned lists', () => {
  assert.strictEqual(crawlerRangeVerdict('apple', '17.166.152.205'), true);
  assert.strictEqual(crawlerRangeVerdict('apple', '14.186.86.1'), false);
  assert.strictEqual(crawlerRangeVerdict('apple', '2a01:4f8::1'), null);    // v4-only list
  assert.strictEqual(crawlerRangeVerdict('nobody', '1.2.3.4'), null);
  assert.strictEqual(crawlerRangeVerdict('google', '66.249.64.5'), true);
  assert.strictEqual(crawlerRangeVerdict('google', '34.116.22.7'), false); // Apps Script list ≠ Googlebot
  assert.strictEqual(crawlerRangeVerdict('google', '2001:db8::1'), null);
});

test('a listed crawler is verified without any DNS lookup', async () => {
  // beforeEach resolvers throw "unexpected" — they must not be called
  assert.deepStrictEqual(await checkWhitelistedBot(APPLEBOT_UA, '17.166.152.205'),
    { name: 'Apple (Siri/Spotlight)', allow: true });
  assert.deepStrictEqual(await checkWhitelistedBot(GOOGLEBOT_UA, '66.249.64.9'),
    { name: 'Googlebot', allow: true });
  assert.deepStrictEqual(await checkWhitelistedBot(BINGBOT_UA, '157.55.39.4'),
    { name: 'Bingbot', allow: true });
});

test('rDNS error + loaded list + IP not listed → fake (falls through to the pipeline)', async () => {
  dnsBroken();
  const g = await checkWhitelistedBot(GOOGLEBOT_UA, '14.186.86.1');
  assert.strictEqual(g.fake, true);
  assert.match(g.why, /not in the published list/);
  assert.strictEqual((await checkWhitelistedBot(APPLEBOT_UA, '14.186.86.2')).fake, true);
  assert.strictEqual((await checkWhitelistedBot(BINGBOT_UA, '14.186.86.3')).fake, true);
});

test('rDNS error with no list verdict keeps the D98 fail-open', async () => {
  dnsBroken();
  // IPv6 client against IPv4-only lists
  assert.deepStrictEqual(await checkWhitelistedBot(APPLEBOT_UA, '2a01:4f8::1'),
    { name: 'Apple (Siri/Spotlight)', allow: true });
  // Seznam has no published list
  assert.deepStrictEqual(await checkWhitelistedBot(SEZNAM_UA, '77.75.77.1'),
    { name: 'Seznam', allow: true });
  // Google list empty (never loaded / refresh failed)
  loadGoogleRanges(path.join(tmp, 'nothing-here'));
  assert.deepStrictEqual(await checkWhitelistedBot(GOOGLEBOT_UA, '14.186.86.4'),
    { name: 'Googlebot', allow: true });
});

test('a broken list document never replaces a good list', () => {
  assert.strictEqual(setCrawlerRanges({ apple: ['not-a-cidr'] }, 'test'), false);
  assert.strictEqual(crawlerRangeVerdict('apple', '17.166.152.205'), true);
  assert.strictEqual(setGoogleRanges({ 'common-crawlers': [] }, 'test'), false);
});

test('definitive rDNS answers are unchanged for unlisted IPs', async () => {
  _setDnsForTests(async () => ['crawl-66-249-66-1.googlebot.com'], async () => ['66.249.66.1']);
  assert.deepStrictEqual(await checkWhitelistedBot(GOOGLEBOT_UA, '66.249.66.1'), { name: 'Googlebot', allow: true });
  _setDnsForTests(async () => ['host.example.net'], async () => []);
  assert.strictEqual((await checkWhitelistedBot(GOOGLEBOT_UA, '203.0.113.50')).fake, true);
});

test('DuckDuckBot: listed IP passes uncapped; unlisted stays on the capped UA-only path', async () => {
  for (let i = 0; i < 8; i++) {
    assert.strictEqual((await checkWhitelistedBot(DDG_UA, '20.191.45.212')).allow, true);
  }
  const codes = [];
  for (let i = 0; i < 7; i++) codes.push((await checkWhitelistedBot(DDG_UA, '198.51.100.77')).allow === true);
  assert.deepStrictEqual(codes, [true, true, true, true, true, false, false]);
});

function logged(type, ip) {
  const dir = process.env.LOG_DIR;
  return fs.readdirSync(dir).filter(f => f.startsWith('blocked-'))
    .flatMap(f => fs.readFileSync(path.join(dir, f), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)))
    .filter(e => e.type === type && e.ip === ip);
}

async function settle() { await new Promise(r => setTimeout(r, 50)); }

test('E2E: impostor Googlebot with broken rDNS loses the crawler pass; listed Applebot keeps it', async () => {
  dnsBroken();
  await forward('14.186.86.20', '/en/puzzle/abc', GOOGLEBOT_UA);
  assert.strictEqual(await forward('17.166.152.205', '/en/puzzle/abc', APPLEBOT_UA), 200);
  await settle();
  const fake = logged('fake_crawler', '14.186.86.20');
  assert.strictEqual(fake.length, 1);
  assert.match(fake[0].reason, /not in the published list/);
  assert.strictEqual(logged('fake_crawler', '17.166.152.205').length, 0);
});

test('E2E: Google-Apps-Script from the user-controlled list is scored; other UAs there keep the Google pass', async () => {
  await forward('34.116.22.10', '/en/puzzle/abc', APPS_SCRIPT_UA);
  assert.strictEqual(await forward('34.116.22.11', '/en/puzzle/abc', DESKTOP_UA), 200);
  await settle();
  assert.strictEqual(logged('apps_script_scored', '34.116.22.10').length, 1);
  assert.strictEqual(logged('apps_script_scored', '34.116.22.11').length, 0);
});
