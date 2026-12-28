# DNS Lookup Tool

Cloudflare Worker for comprehensive DNS analysis of a domain, with a focus on email security and DNSSEC validation.

## Features

### Basic DNS records
- **NS** — domain nameservers
- **A / AAAA** — IPv4 and IPv6 addresses
- **MX** — mail exchange records (sorted by priority)
- **SPF** — Sender Policy Framework (extracted from TXT)
- **Null MX** detection (RFC 7505) - a sole null MX indicates no mail service; mixed null and ordinary MX records are reported as a configuration conflict
- **CNAME metadata** - preserves the alias chain and distinguishes an existing alias from an NXDOMAIN target
- **IDN** support — Unicode domains (e.g. `háčkydomény.cz`) are automatically converted to A-label (punycode)

### Email security
| Record | DNS query | Description |
|---|---|---|
| **DKIM** | `<selector>._domainkey.<domain>` (CNAME + TXT) | Defaults to the Microsoft 365 selectors `selector1` / `selector2`. Override with `?selectors=` (comma-separated, max 5). Each selector is queried as **CNAME** (Microsoft 365 delegation) and **TXT** (direct keys, e.g. Google Workspace, Mailgun). |
| **DMARC** | RFC 9989 DNS Tree Walk | Checks the Author Domain first, then walks toward the root (max 8 queries) to discover inherited Organizational Domain or Public Suffix Domain policy. Reports `p`, `sp`, `np`, `psd`, and `t` effects. |
| **MTA-STS TXT** | `_mta-sts.<domain>` | MTA Strict Transport Security identifier |
| **MTA-STS Policy** | `https://mta-sts.<domain>/.well-known/mta-sts.txt` | Validate policy syntax and match every receiving MX against its patterns, including backup MX hosts |
| **TLS-RPT** | `_smtp._tls.<domain>` | SMTP TLS Reporting |
| **BIMI** | `default._bimi.<domain>` | Brand Indicators for Message Identification |
| **DANE / TLSA** | `_25._tcp.<mx-host>` for each MX | DNS-based Authentication of Named Entities (with DNSSEC validation). MX hosts are sorted by priority and capped at 15; coverage metadata makes truncation explicit. Domains with no MX but a valid A/AAAA record use the RFC 5321 implicit MX. For a securely resolved implicit MX alias, TLSA is checked at the canonical name first and then the original name if necessary. |

### DNSSEC
Every DoH query uses the `do=1` flag and reads the **AD bit** (Authenticated Data) from the response. Each relevant UI panel distinguishes **DNSSEC authenticated** from **DNSSEC not authenticated**. The latter is informational for ordinary DNS records; an unauthenticated TLSA record is explicitly marked untrusted because DANE depends on DNSSEC.

### Configuration validation
The UI warns about common configuration mistakes:
- Multiple SPF / DMARC / MTA-STS / TLS-RPT records (RFC violation)
- Inherited DMARC policy, its policy domain, test mode, and requested versus effective policy
- Invalid MTA-STS discovery records, policy files, and MX-pattern mismatches
- TLSA records without DNSSEC validation
- A truncated DANE scan when more than 15 unique MX hosts are published
- Null MX (informational) and conflicting MX records
- NXDOMAIN for the domain or its alias target; inherited DMARC results remain visible

For protocols that are only discovered, the UI says **Found**, not **OK**.
MTA-STS reports **Syntax and MX valid**, **MX mismatch**, **MX not checked**,
or **Disabled**. SMTP STARTTLS support, certificate validity, and certificate
matching against TLSA are not tested; the tool does not claim end-to-end mail
delivery validation. **DNSSEC authenticated** refers to the DNS response only.
Resolver failures are shown as lookup errors and never as missing records.

## API

```
GET /api/dns?name=example.com
```

Returns JSON with all results. DNS queries run in parallel via DNS-over-HTTPS (`cloudflare-dns.com`).

**Optional query parameters:**
- `selectors` — comma-separated DKIM selectors to look up **instead of** the default Microsoft 365 selectors (`selector1`, `selector2`). Each is validated as DNS label(s), deduplicated and capped at 5. Example: `?name=example.com&selectors=google,20221208`.

### Example response

```json
{
  "domain": "example.com",
  "domainExists": true,
  "canonicalName": "example.com",
  "aliasTargetMissing": false,
  "aliases": [],
  "ns": [{ "data": "ns1.example.com", "ttl": 3600 }],
  "a": [{ "data": "93.184.216.34", "ttl": 300 }],
  "aaaa": [],
  "mx": [{ "preference": 10, "exchange": "mail.example.com", "ttl": 3600 }],
  "nullMx": false,
  "nullMxConflict": false,
  "spf": ["v=spf1 include:_spf.google.com ~all"],
  "dkim": [
    { "selector": "selector1", "cname": [{ "data": "selector1-example-com._domainkey.example.onmicrosoft.com", "ttl": 3600 }], "txt": [] },
    { "selector": "selector2", "cname": [], "txt": [] }
  ],
  "dkimCustom": false,
  "dmarc": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
  "dmarcDiscovery": { "found": true, "valid": true, "policyDomain": "example.com", "source": "author", "inherited": false, "requestedPolicy": "reject", "effectivePolicy": "reject", "testing": false, "dnssec": true },
  "mtaSts": ["v=STSv1; id=20240101000000Z"],
  "mtaStsValidation": { "found": true, "valid": true, "record": "v=STSv1; id=20240101000000Z", "id": "20240101000000Z" },
  "mtaStsPolicy": {
    "found": true,
    "valid": true,
    "syntaxValid": true,
    "tlsChecked": false,
    "policy": { "version": "STSv1", "mode": "enforce", "max_age": "604800", "mx": ["*.example.com"] },
    "mxValidation": { "checked": true, "valid": true, "hosts": [{ "mx": "mail.example.com", "matched": true }], "reason": null }
  },
  "tlsRpt": ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
  "bimi": ["v=BIMI1; l=https://example.com/logo.svg"],
  "dane": [{ "mx": "mail.example.com", "preference": 10, "implicit": false, "tlsaBaseDomain": "mail.example.com", "tlsa": [], "mxDnssec": true, "dnssec": true, "status": 0 }],
  "daneMeta": { "candidates": 1, "checked": 1, "truncated": false, "limit": 15, "implicitMx": false },
  "dnssec": { "ns": true, "a": true, "aaaa": true, "mx": true, "txt": true, "dmarc": true, "mtaStsTxt": true, "tlsRpt": true, "bimi": true },
  "status":  { "ns": 0, "a": 0, "aaaa": 0, "mx": 0, "txt": 0, "dmarc": 0, "mtaStsTxt": 0, "tlsRpt": 0, "bimi": 0 },
  "errors":  { "ns": null, "a": null, "aaaa": null, "mx": null, "txt": null, "dmarc": null, "mtaStsTxt": null, "tlsRpt": null, "bimi": null }
}
```

DoH `Status` codes: `0` = OK, `2` = SERVFAIL, `3` = NXDOMAIN.
Resolver errors (other than NXDOMAIN) and transport failures are also exposed in
`errors`. If all five base DNS queries fail, the API returns `502` instead of
a misleading empty `200` response.

`domainExists` is `true`, `false`, or `null` when existence could not be
determined because the base queries disagree. `aliases` contains
`{name, target, ttl}` entries from the first successful lookup in NS, A, AAAA,
MX, TXT order. `canonicalName` is its final name. A CNAME followed by NXDOMAIN
sets `aliasTargetMissing` to true while the original alias exists.

The `dnssec` flag on a DANE entry describes the TLSA response. `mxDnssec`
describes authentication of the MX lookup and, for implicit MX, the address
records used for discovery. The UI warns when TLSA is authenticated but the
route to the mail server is not.

DMARC policy precedence is Author Domain, Organizational Domain, then PSD.
Invalid policy tags use the RFC 9989 reporting-only `p=none` fallback when a
valid `rua` URI is available. Otherwise the discovered record is retained with
`valid: false` and null requested/effective policies. Reasons are returned in
`dmarcDiscovery.warnings` and displayed in the UI. If existence is uncertain
and the inherited non-existent subdomain policy differs, a valid record can
also have null requested and effective policies. `dnssec.dmarc` requires
authenticated responses throughout discovery. The individual AD bits remain
available under `dmarcDiscovery.queries`.

`mtaStsPolicy.valid` requires valid syntax and matching receiving MX hosts,
except that a valid `mode: none` policy is a successful opt-out. A policy can
have `syntaxValid: true` and `valid: false` when MX patterns do not match or MX
discovery failed. `mxValidation.valid` is null when matching was not performed.
The wildcard `*.example.com` matches exactly one label, not the apex or a
multi-level subdomain. All MX candidates are checked, independently of the
DANE scan limit. `tlsChecked: false` explicitly excludes SMTP TLS checks.

### Input validation
- Max 253 characters total, max 63 characters per label
- A label must not start or end with a hyphen
- At least 2 labels (TLD + SLD)
- Unicode → punycode via the `URL` parser
- Domain-only input: URL components, credentials, ports, paths, IP literals,
  whitespace and backslashes are rejected rather than silently normalized
- DKIM `selectors` (optional): each validated as DNS label(s), deduplicated, capped at 5 (invalid input → `400`)

### CORS
The endpoint returns `Access-Control-Allow-Origin: *` and supports preflight `OPTIONS`.
Only `GET` is accepted; other methods return `405 Method Not Allowed` with an `Allow: GET, OPTIONS` header.

## UI

The root path (`/`) supports GET and HEAD. Unknown paths return 404.
The HTML form announces lookup progress and the domain of the completed result.
Results are displayed in panels with colored indicators:
- **Found** — a matching record was discovered but not fully validated
- **Valid** - MTA-STS TXT syntax was validated
- **Syntax and MX valid** - the MTA-STS policy is syntactically valid and matches the receiving MX hosts
- **DNSSEC authenticated** - the resolver authenticated the DNS response
- **Missing / Invalid** — a record was not found or failed validation
- **Warning / Lookup failed** — duplicate records, unauthenticated TLSA, resolver errors, null MX, etc.

Starting a new lookup aborts the previous browser request and ignores any stale
response that finishes later, so older results cannot replace the latest query.
DNS names and keys wrap inside their panels at desktop and mobile widths.

## Security

The worker sends a complete set of security headers:
- `Content-Security-Policy` with exact SHA-256 sources for the inline script and style (no `'unsafe-inline'`), `object-src 'none'`, and restricted image/connect/form/frame sources
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`

The UI remains a single Worker file. A regression test recalculates both CSP
hashes from the returned HTML, so changing inline CSS or JavaScript without
updating the corresponding policy fails CI instead of silently blocking the UI.
Each HTML response also supplies a fresh script nonce for Cloudflare's injected
JavaScript Detections bootstrap. The only external script path allowed is
`/cdn-cgi/challenge-platform/` on the page's origin.

**MTA-STS policy fetch** is hardened against SSRF / abuse:
- Performed only after one syntactically valid `_mta-sts` discovery TXT record
  with a valid `id` is found
- Domain re-validated before being used in the URL
- 5s timeout (`AbortController`)
- 64 KB limit (RFC 8461), enforced while streaming so an oversized body is never fully buffered
- `redirect: "manual"` — redirects are reported but never followed (RFC 8461 §3.3; prevents redirect-based SSRF to an arbitrary target)
- Strict `Content-Type: text/plain`, version, mode, `max_age` and MX-pattern validation
- `cache: "no-store"` — RFC 8461 forbids HTTP caching by policy clients
- The `global_fetch_strictly_public` compatibility flag in `wrangler.toml` sends requests for hostnames in the Worker's own zone through the public Cloudflare edge instead of directly to the origin

### Production rate limiting

The production deployment is protected by an active Cloudflare rate limiting
rule configured in **Security rules → Rate limiting rules**:

- Match expression: `(http.request.uri.path eq "/api/dns")`
- Counting characteristic: source IP
- Threshold: 10 requests per 10 seconds
- Action: block for 10 seconds
- Execution order: first

This is dashboard-managed infrastructure and is therefore not represented in
`wrangler.toml` or automatically inherited by forks and separate deployments.
Operators of another deployment should recreate an equivalent rule in their
own Cloudflare zone.

Cloudflare rate limiting rules are zone-scoped. Both production and preview
`*.workers.dev` URLs are explicitly disabled in `wrangler.toml` so they cannot
provide an alternate endpoint that bypasses the custom domain's zone-level
rate limit.

### Request resource bounds

Workers Free allows 50 subrequests per invocation. User-controlled fan-out is
bounded to 5 DKIM selectors (10 DNS queries), 15 TLSA hosts, and 8 DMARC Tree
Walk queries. Together with fixed DNS and optional MTA-STS policy requests, the
worst case is 42 subrequests, leaving headroom below the platform limit.
The canonical/original TLSA fallback is used only for the sole implicit MX, so
it does not increase that worst case. Each DoH or policy fetch has a 5-second
timeout covering response headers and body reading. All fetches share a
15-second lookup deadline, including sequential DMARC discovery, and observe
the incoming request's cancellation signal. The Worker refuses DoH redirects
and caps each JSON response at 512 KiB while streaming. It checks the echoed
question when present, validates record data and rejects contradictory or
truncated answers. Failures are isolated to the affected query.

## Caching

- **HTML** template — `Cache-Control: no-store` to prevent reuse of the CSP nonce
- **JSON API** — `Cache-Control: no-store` because results can contain partial failures and HTTPS policy data
- **DoH queries** — use the resolver's caching policy without forcing a fixed edge TTL
- **MTA-STS policy** — never HTTP-cached (`cache: "no-store"`)

## Deployment

The development toolchain requires **Node.js 24 LTS** (also recorded in
`.nvmrc` and `package.json`). The repository ships a lockfile and a
ready-to-use `wrangler.toml` (no secrets). Install, test, and deploy with:

```bash
npm ci
npx playwright install chromium
npm run ci
npm run deploy
```

Or, without `npm install`:

```bash
npx wrangler deploy worker.js
```

The committed `wrangler.toml` sets `workers_dev = false` and
`preview_urls = false`, disabling both production and preview `*.workers.dev`
URLs on deployment, including Cloudflare Workers Builds. Keep both flags
explicit so later deployments do not override dashboard-only settings.
Serve the Worker through your own custom domain or route, configured in the
Cloudflare dashboard or through `routes` in `wrangler.toml`. Existing custom
domains and routes managed in the dashboard are left unchanged.

`npm run ci` performs a syntax check, runs the dependency-free Node API tests
and Playwright browser tests, and verifies Wrangler packaging with
`deploy --dry-run`, then runs `npm run audit` on all locked dependencies,
including development tools. `npm test` runs only the fast Node tests;
`npm run test:browser` starts and stops its own local Worker and checks desktop,
375px, and 320px viewports without external DNS dependencies. Set
`PLAYWRIGHT_PORT` to override its default port, 8975.

GitHub Actions runs on pull requests, pushes to `main`, and manual runs; newer
PR commits cancel superseded PR runs without cancelling main or scheduled runs.
The required `test` job lints workflow definitions with actionlint, installs
Chromium and its OS dependencies, and runs `npm run test:ci` on Node.js 24.
Generated Playwright failure traces and screenshots are retained as CI artifacts
for seven days. An independent `Dependency audit` job rejects high/critical
advisories from the lockfile with `npm run audit`, including development dependencies,
without installing packages. The audit
also runs daily on the default branch. Dependabot
checks npm and GitHub Actions weekly. Wrangler and Playwright npm patch/minor
updates are grouped. A separate workflow verifies the signed change after
successful PR CI and squash-merges only that tested revision if it is current.
Major, lockfile-only and GitHub Actions changes require manual review. Cloudflare Workers Builds deploys changes that reach `main`.
See [Dependency updates](CONTRIBUTING.md#dependency-updates) for the automation
policy and [Testing](CONTRIBUTING.md#testing) for lockfile and override maintenance.

## Forking / running your own instance

A few personal touches are baked into `worker.js`. If you are deploying your
own instance you will probably want to change them:

- **Favicon redirect** (`/favicon.ico` → `https://www.lukasberan.cz/img/logo.png`)
  and the `<link rel="icon">` in the HTML template. Replace with your own URL
  or remove the redirect entirely.
- **Footer link** in the HTML template ("Created by Lukas Beran").
- **`img-src` in the Content-Security-Policy** — currently allows
  `https://www.lukasberan.cz`. Update it to match whatever host serves your
  favicon / images, or drop it if you remove the external image.
- **`<meta name="robots" content="noindex, nofollow">`** in the HTML
  template prevents search engines from indexing the UI. Remove it if you
  want your public instance to be indexable.
- **`name` in `wrangler.toml`** — currently `nslookup`. If you deploy via
  Cloudflare Workers Builds, make sure it matches the Worker you connected
  (or rename both); add your own `routes` / `account_id` there if needed.

## Technologies

- [Cloudflare Workers](https://workers.cloudflare.com/) (Modules syntax)
- [DNS-over-HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) via `cloudflare-dns.com`
