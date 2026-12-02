# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

Bot Blocker Middleware is a Traefik ForwardAuth middleware for blocking bots and rate limiting requests. It's a single-file Node.js HTTP server (`server.js`) that integrates with Traefik's forward authentication.

## Commands

```bash
npm start          # Start the server (runs node server.js)
npm test           # Unit tests (node --test test/*.test.js) — gate the image build in CI
node scripts/build-geodb.mjs <dir>   # Compile DB-IP lite into the geodb binary files
```

No build step or linting is configured. Tests run per-file in separate
processes; env consts are read at module load, so each test file sets
`process.env` BEFORE requiring `../server.js`.

## Architecture

The middleware receives forwarded requests from Traefik and decides whether to allow (200) or block (403/429) them.

**Request flow:**
1. Static asset check → bypass rate limiting for `/build/`, `/css/`, `/img/`, etc.
2. Crawler whitelist, TIERED (2026-08): rDNS-verified (Google/Bing/Seznam/Yandex/Apple — forward-confirmed PTR, cached, fail-OPEN on DNS trouble) → 200 unlimited; UA-only entries (preview bots; Meta = `facebookexternalhit` only) → 200 under a per-IP cap, 429 above; rDNS-refuted impersonators → logged `fake_crawler` and FALL THROUGH to the full pipeline.
2a. **Google published fetcher ranges** (2026-09-29): IP in Google's four published lists (common-crawlers, special-crawlers, user-triggered-fetchers, user-triggered-fetchers-google) → 200 under the per-IP `WHITELIST_BOT_CAP`, whatever the UA (OAuth brand verification sends just `Google`). Baked into `geodb/google-ranges.json` at build, refreshed at runtime every `GOOGLE_RANGES_REFRESH_HOURS` (24; 0 = off), per-list last-good kept on failure.
2b. Challenge-solve callback (`?__bb_token=`), then **trusted-human cookie** (`__bb_trust`, minted by the app for logged-in users) → immediate 200, bypasses EVERYTHING below including permabans and rate limits (competition WiFi: 1000+ users, one IP). Not IP-bound; a golden-vector test pins the wire format against the app repo.
3. Permanent ban check → immediate 403 for banned IPs
4. Blocked path check → immediate 403 for WordPress exploits, `.env`, `.git` access
5. Bot detection → 403 for known bad user agents (SEO bots, AI crawlers incl. `meta-webindexer`/`meta-externalagent`/`ShapBot` since 2026-11-09, impossible browser combos). Never block `facebookexternalhit` — it renders Facebook previews of shared results
6. CIDR subnet check → 403 for known malicious IP ranges (43.104.33.0/24, 43.173.168.0/21)
7. Chinese botnet check → 403 for 43.x IPs + Windows 10 + Chrome (any version)
8. Fake iOS bot check → 403 for 43.x IPs with iPhone OS 13_2_3
9. Cloud botnet check → 403 for HTTP/1.1 + browser UA + cloud provider IPs (requires Traefik plugin)
10. HTTP/1.1 browser check → 403 for HTTP/1.1 + Chrome/Firefox UA from any IP (real browsers use HTTP/2+)
11. ~~UA velocity check~~ — **removed 2026-05-12**: flagged mainstream Chrome 133–145 on Win+Mac (plus Edge variants) — i.e. the most common real-user browsers globally. With Chrome UA Reduction (Chrome 110+) every real user on a given Chrome version sends the exact same UA string, so per-UA aggregation is inseparable from the "same UA from 40+ IPs hitting different UUID pages" signature any time a popular puzzle is shared. 130k+ blocks/day against 115k+ distinct IPs and 309 permabans accumulated in <24h before removal. Same fundamental problem as the Chrome version span rule: aggregate behavioral signatures cannot distinguish bots from real users without per-session fingerprinting we don't have.
12. ~~Chrome version span check~~ — **removed 2026-04-30**: shared-IP NAT (cafes/offices/conferences) routinely produces 10+ Chrome version spans across many real users (Chrome + Edge + stale Electron app bundles like Slack/Discord/VS Code). Could not distinguish that from bot rotation without per-user fingerprinting.
13. Locale switching check → 403 + permaban if 4 locales with 3+ hits in 60s
14. Page scraping check → 429/403 for rapid puzzle/profile page scraping (IP+UA keyed)
15. Rate limiting → 429 if IP+UA exceeds `RATE_LIMIT` requests per `RATE_WINDOW`
16. **Risk-scoring ladder** (skipped for `SCORING_EXEMPT_PATHS`: home + privacy/terms/data-deletion in all 6 locales — reviewers' pages — and `AUTH_PAGE_PATTERN`: login / register / login-link / social-login in any locale, because the challenge page tells people to log in and the login page must not challenge them again; and, D113, `/native/*`: the mobile apps' plumbing, which must stay plumbing-only; deterministic rules still apply. D113 also counts a Hotwire Native app UA (`MySpeedPuzzling iOS|Android/<ver>; … Hotwire Native iOS|Android`) as cookie-holding, so app cold boots skip the D101/D103/D105 cookieless signals; kill switch `NATIVE_APP_RELIEF=0`) (2026-08, D50 in lily.srv) → for anonymous HTML GETs only: weak signals (datacenter ASN via baked-in DB-IP GeoDB, audience-prior country, impossible-Chromium header sets, Accept-Language/locale mismatch, cookie-persistence anomalies) × global crawl-pressure multiplier; score ≥ `SCORE_THRESHOLD` serves the Turnstile challenge — NEVER a hard block, honoring the lesson of the two removed aggregate rules above. `SCORING_MODE=log` (default) is shadow-only; flip to `challenge` only after shadow logs confirm the threshold on real traffic.
17. Allow → 200 OK — via `allowRequest()`: a hosting-class exit (datacenter/ISP-proxy ASN or cloud CIDR, `hostingClass()`) without a trust cookie gets `X-BB-Analytics: off` (Traefik `authResponseHeaders` hands it to the app, which then skips Google Analytics); `ALLOW_SAMPLE_RATE` (1%) of allows are logged as `allow_sample` (via, hosting, would-be score, header facts — never cookie values). The daily summary counts them apart from blocks.

**Pass cookie lifetime + budget (2026-11-16, lily.srv D96).** `__bb_pass` lasts `CHALLENGE_COOKIE_TTL_HOURS` (24; was 7 days) and only `HOSTING_PASS_TTL_MIN` (60) on a hosting-class IP; a pass whose remaining life exceeds its class TTL (+60 s) is void, so older 7-day passes died on deploy. Each pass covers `PASS_PAGE_BUDGET` (300) / `HOSTING_PASS_PAGE_BUDGET` (60) scorable requests (frames and `*/*` fetches count too, ~3 per page view); after that the request is scored again — a hosting exit with `pass_exhausted` (+25; 40+25 = re-challenge at any pressure), a residential one with no extra component (live pressure is ≥1.5 most of the time, so a residential +25 would re-challenge heavy readers). Over-budget pass holders read the surge pressure but never feed it. iCloud Private Relay egress (Apple's list → `geodb/apple-relay.bin`, fail-open) is never hosting. Why: in the 2026-11-13..15 wave, DigitalOcean exits solved Turnstile ~94% of the time and ISP-proxy pools ~50-70% (humans ~1-2%), and one solve used to buy a 7-day ladder bypass. The cookie wire format is unchanged. ASN-number hosting classification (Oculus Networks, Web2Objects, Multacom, code200, the Cox-labelled AFRINIC/45.x leases) lives in `scripts/build-geodb.mjs` (`DC_ASNS`, `DC_ASN_OCTETS`).

**Key data structures in `server.js`:**
- `STATIC_ASSET_PATTERNS` - regex array for paths excluded from all checks. Includes generic top-level static-extension match (`/foo.svg`, `/foo.png`, `/foo.css` etc.).
- `WHITELISTED_BOTS` - objects with `pattern` and `name` for search engine/social media bot whitelisting
- `BLOCKED_PATHS` - objects with `pattern` and `reason` for malicious path detection
- `BLOCKED_BOTS` - objects with `pattern` and `reason` for user agent blocking
- `BLOCKED_CIDRS` - objects with `prefix` and `reason` for subnet blocking
- `CLOUD_PROVIDER_CIDRS` - CIDR ranges for BytePlus, Tencent Cloud, Alibaba Cloud (proper bitmask matching)
- `isChineseBotnet()` - detects 43.x + Windows 10 + Chrome (any version)
- `isCloudBotnet()` - detects cloud IP + HTTP/1.1 + browser UA (requires X-Original-Protocol header)
- `isHTTP1Browser()` - detects HTTP/1.1 + Chrome/Firefox UA from any IP (real browsers always use HTTP/2+)
- `isFakeIOSBot()` - detects 43.x + ancient iOS user agents
- `requests` Map - in-memory rate limit tracking per IP+UA
- `bannedIPs` Map - persisted permanent bans (loaded from `banned-ips.json`)
- `localeTracker` Map - in-memory locale switching detection per IP

**D98 hardening (2026-11-16, lily.srv D98).** The D97 nginx gate in front fails OPEN on connect error / 6 s timeout / 5xx, so a crash or stall here is a bypass: UAs are truncated to `MAX_UA_LENGTH` (512) before any regex/Map/log; every per-key Map is capped at `MAX_MAP_ENTRIES` (`capMap`, oldest evicted); cookie parsers never throw (`__bb_pass` signature must be 64 lowercase hex before `timingSafeEqual`); bans are written async + coalesced. Stripe's uncapped allow is only `POST /webhook/stripe`. Apple's on-device link-preview UA (2015 Safari + `facebookexternalhit`) is a capped (10/min) allow ahead of the Meta ASN check. `dc_asn` is not scored for Safari-family UAs on iCloud Private Relay egress. Sitemaps are never scored. Log-only telemetry (every decision, deduped per rule+IP per 10 min) as `would_cap`/`would_deny`/`would_score` with `extra.rule`: `rdns_error_unverified` (rDNS SERVFAIL/timeout for an IP that never verified — still allowed; an IP that verified within 7 days keeps its 'ok'), `google_com_rdns_only` (Googlebot UA verified only by a `.google.com` PTR, not in Google's lists), `google_user_triggered` (IP only in Google's user-controlled fetcher list), `non_html_accept` (a GET skipping the ladder via a non-HTML Accept that would have been challenged), `trust_fanout` (one trust uid on `TRUST_FANOUT_LOG`=10 /24s within the hour); hourly `crawler_spread` (UA-only crawler names by distinct /24) and `trust_spread` (uids on ≥3 /24s). `allow_sample` carries `uid` for trust allows. Enforcement of these waits for the data.

**D101 (2026-11-16) — the never-challenged swarm.** A residential-proxy swarm ("Mac Chrome", cookieless direct deep links to unprefixed Czech URLs, residential IPs) scored ~25 and passed clean, loading GA. Two components, **cookieless requests only**: `stale_browser` (+20, desktop Chrome/Edge more than `STALE_CHROME_LAG`=9 majors behind the calendar-estimated stable: Chrome 153 on 2026-09-08 + 1 per 14 days; `STALE_CHROME_MIN_MAJOR` pins it; Samsung/Opera/Yandex/UC/Vivaldi/mobile exempt) and `default_locale_lang_mismatch` (+10, unprefixed deep URL whose Accept-Language has no cs/sk — 10 so that a modern-browser foreigner opening a shared Czech link never crosses 60 even at pressure 2.5). Measured: stale in 95% of the swarm vs 12% of logged-in users' Chrome; returning visitors (cookies) and logged-in users are never affected.

**Traefik headers used:**
- `X-Forwarded-For` - client IP
- `User-Agent` - the client's user agent (forwardAuth copies request headers). **Never** `X-Forwarded-User-Agent`: nothing on the path sets it, so it is client-chosen (D98).
- `X-Forwarded-Method` - original method
- `X-Forwarded-URI` - original request path
- `X-Original-Protocol` - original HTTP protocol version (from Traefik plugin, e.g. `HTTP/2.0`)

**Rate limiting is keyed by IP+UA** (not IP-only) because during puzzle competitions, 1000+ users share the same WiFi/IP. IP-only rate limiting would block all attendees.

## Traefik Plugin

The `traefik-plugin-protocol-header/` directory contains a custom Traefik middleware plugin that adds the `X-Original-Protocol` header with the original HTTP version (HTTP/1.1, HTTP/2.0, HTTP/3.0). This is critical for bot detection because:
- Real browsers negotiate HTTP/2+ via TLS ALPN
- Bot HTTP libraries (Python requests, Go net/http, curl) use HTTP/1.1
- ForwardAuth always uses HTTP/1.1 internally, so without this plugin the middleware can't see the original protocol

**Deployment:** Mount the plugin directory at `/plugins-local/src/github.com/myspeedpuzzling/traefik-plugin-protocol-header` in the Traefik container and enable it in static config under `experimental.localPlugins`.

## Adding Bot Patterns

Add entries to the `BLOCKED_BOTS` array:
```javascript
{ pattern: /BotName/i, reason: 'Description' }
```

## Adding Blocked Subnets

Add entries to the `BLOCKED_CIDRS` array (uses prefix matching, no external dependencies):
```javascript
{ prefix: '43.104.33.', reason: 'Known botnet subnet' }
```

## Adding Cloud Provider CIDR Ranges

Add entries to the `CLOUD_PROVIDER_CIDRS` array (uses proper bitmask matching):
```javascript
{ network: 0x96058000, mask: 0xFFFF8000, name: 'ProviderName' }  // 150.5.128.0/17
```
Use `ipToInt()` to convert IP addresses. Source for ranges: https://github.com/ipverse/asn-ip

## Environment Variables

- `PORT` (3000) - server port
- `RATE_LIMIT` (45) - max requests per window
- `RATE_WINDOW` (60000) - window in ms
- `LOCALE_THRESHOLD` (4) - unique locales to trigger ban
- `LOCALE_MIN_HITS` (3) - min requests per locale
- `LOCALE_WINDOW` (60000) - detection window in ms
- `BAN_DURATION` (30 days) - ban duration in ms
- `CONTACT_EMAIL` - shown on block pages
- `LOG_DIR` (/var/log/bot-blocker) - log output directory
