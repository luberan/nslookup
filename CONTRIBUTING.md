# Contributing

Thanks for your interest in improving the DNS Lookup Tool! This document
describes how to set up the project locally, the conventions used in the
codebase, and the process for submitting changes.

## Project overview

This repository contains a single Cloudflare Worker (`worker.js`) that performs
DNS analysis via DNS-over-HTTPS and renders both a JSON API and an HTML UI.
There is intentionally no build step and no `node_modules` checked in — the
whole worker is a single file using the Modules syntax.

See [README.md](README.md) for the feature list and API reference.

## Prerequisites

- [Node.js](https://nodejs.org/) 24 LTS. The required major version is also
   recorded in `.nvmrc` and `package.json`.
- A [Cloudflare account](https://dash.cloudflare.com/) if you want to deploy.
- [Wrangler](https://developers.cloudflare.com/workers/wrangler/) — invoked via
  `npx`, no global install required.

## Local development

Clone the repository, install dev dependencies, and start the worker locally:

```bash
git clone https://github.com/luberan/nslookup.git
cd nslookup
npm install
npx playwright install chromium
npm test
npm run dev
```

Wrangler prints a local URL (typically <http://127.0.0.1:8787>). Open it in a
browser for the UI, or query the JSON API:

```bash
curl "http://127.0.0.1:8787/api/dns?name=example.com"
```

> `wrangler.toml` is committed but contains no secrets. Keep your personal
> `account_id` and private routes out of it — use the Cloudflare dashboard or
> the `CLOUDFLARE_ACCOUNT_ID` env var so they are never pushed.

## Deployment

```bash
npm run deploy
```

You need to be authenticated against your Cloudflare account (`npx wrangler
login`). The committed `wrangler.toml` already provides `name` / `main`.

## How to contribute

1. **Open an issue first** for non-trivial changes (new features, breaking
   changes, large refactors) so the design can be discussed before you invest
   time in a pull request.
2. **Fork** the repository and create a topic branch from `main`:
   ```bash
   git checkout -b feat/short-description
   ```
3. **Make your change** in `worker.js` (and update `README.md` if behavior or
   the API surface changes).
4. **Run `npm run ci`**, then test manually with `npm run dev` against a few
   representative domains — see [Testing](#testing) below.
5. **Commit** using a [Conventional Commits](https://www.conventionalcommits.org/)
   style prefix (see below).
6. **Open a pull request** against `main` and describe the motivation,
   approach, and how you tested the change.

### Commit message style

Use Conventional Commits. Examples:

- `feat: add DNAME record lookup`
- `fix: handle empty TXT records without crashing`
- `docs: clarify MTA-STS policy parsing`
- `refactor: extract DoH helper`
- `chore: bump security headers`

Keep the subject line under 72 characters and write it in the imperative mood.

### Pull request checklist

- [ ] The change is focused — one logical change per PR.
- [ ] `README.md` is updated if the API, UI, or deployment story changes.
- [ ] No secrets, API tokens, or personal domains are committed.
- [ ] Security-relevant code paths (input validation, SSRF guards, security
      headers) keep their existing safeguards.
- [ ] `npm run ci` passes on Node.js 24 LTS.
- [ ] You tested the change locally with `npx wrangler dev`.

## Coding conventions

- **One file.** Keep the worker in `worker.js`. Do not introduce a bundler or
  a `src/` tree unless there is a strong reason and it has been agreed in an
  issue.
- **No runtime dependencies.** The worker should run on Cloudflare's standard
  runtime without `node_modules`. Use platform APIs (`fetch`, `URL`,
  `TextEncoder`, `AbortController`, etc.).
- **Style.** Match the surrounding code: 2-space indent, double quotes,
  semicolons, `const`/`let` (never `var`), early returns, small helpers.
- **Naming.** `camelCase` for variables and functions, `UPPER_SNAKE_CASE` only
  for true constants.
- **HTML / CSS in the worker.** Keep template strings readable; prefer small
   helper functions over giant interpolations. Inline script and style blocks
   are authorized by exact SHA-256 hashes in `htmlHeaders()`; update those
   hashes whenever either block changes. The CSP regression test verifies them.
- **Protocol versions.** Implement DMARC discovery according to RFC 9989 (DNS
   Tree Walk), not the obsolete RFC 7489 Public Suffix List algorithm.

## Security considerations

This worker is a network tool that issues outbound DNS and HTTPS requests on
behalf of user input. When changing it, please keep the following in mind:

- **Validate input** before using it in URLs or DNS queries (length, label
  rules, punycode conversion via the `URL` parser).
- **Preserve SSRF protections** around the MTA-STS policy fetch:
  re-validation, timeout, streamed response size limit, `redirect: "manual"`
  (report but never follow redirects), `Content-Type` check.
- **Do not weaken security headers** (`Content-Security-Policy`, `HSTS`,
  `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
- **Propagate the DNSSEC AD bit** for any new DoH-based lookup, and surface
  failures in the UI.
- **Preserve the subrequest budget.** Free Workers allow 50 subrequests per
   invocation; user-controlled query fan-out currently has a worst case of 42.

If you find a vulnerability, please follow [SECURITY.md](SECURITY.md) instead
of opening a public issue or PR.

## Testing

Install Chromium once, then run the automated regression suites, packaging
check, and dependency audit:

```bash
npx playwright install chromium
npm run ci
```

`npm test` runs the fast, dependency-free Node API, rendering, and Dependabot
auto-merge policy tests.
`npm run test:browser` runs Chromium against a real local Worker with mocked
DNS API results, covering CSP, XSS, NXDOMAIN, and overflow at desktop, 375px,
and 320px widths. It starts its own server on port 8975 and shuts it down when
finished; set `PLAYWRIGHT_PORT` if that port is occupied. Linux environments
may need `npx playwright install --with-deps chromium` for OS dependencies.

`npm run test:ci` runs the syntax check, both test suites, and the Wrangler
deployment dry run. `npm run audit` checks all locked dependencies, including
development tools, and fails on high or critical advisories. `npm run ci`
runs both commands so local validation includes the same audit as GitHub CI.

GitHub CI runs functional checks (`test`) and `Dependency audit` as independent
jobs: an audit failure must not prevent the regression tests from running.
Both jobs run on pushes to `main`, pull requests, and manual workflow runs.
Feature-branch pushes alone do not start CI, avoiding duplicate push and PR
runs. A newer commit to a PR cancels its superseded CI run; pushes to `main`,
manual runs, and scheduled runs use separate, run-specific concurrency groups.
The audit also runs daily at 06:23 UTC on the default branch to detect new
advisories without waiting for a dependency PR. Both checks are required by
the default branch's repository ruleset, and pull request branches must be up
to date before merging. These requirements and the repository's auto-merge
setting are managed in GitHub settings, not in workflow files.

The `test` job first checks all GitHub Actions workflows with the versioned
official actionlint Docker image. Workflow syntax, expression, or shell
lint errors therefore fail the existing required `test` check. If actionlint
is installed locally, run `actionlint` before submitting workflow changes.

When tests fail and Playwright has generated diagnostics, CI uploads its
`trace.zip` files and PNG screenshots as `playwright-failure-<run_attempt>`,
retained for seven days. Download the artifact from the workflow run and open
a trace with `npx playwright show-trace <path-to-trace.zip>`. Successful and
cancelled runs do not upload diagnostics, and upload failures do not hide the
original test failure. Errors before browser diagnostics are generated remain
available in the job logs.

An audit failure is not necessarily a functional regression: the advisory
database can change even when the lockfile does not. Inspect the failed step
and use `npm ls <package> --all` to trace the affected dependency. Keep the
high-severity gate and include development dependencies; Wrangler's local
server and deployment tooling still need security updates. Prefer updating the
parent dependency. If upstream still pins a vulnerable version, use a scoped
override within the same major version rather than `npm audit fix --force`,
which can downgrade the parent across major versions.

Review `package.json` overrides when updating dependencies. They are temporary
workarounds for upstream pins, not permanent exemptions from updates. The
Undici override stays within major version 7 and requires at least 7.29.1;
the `ws` override only applies when Miniflare's requirement overlaps the
affected 8.x range ([GHSA-37g9-w4hg-h9qr](https://github.com/advisories/GHSA-37g9-w4hg-h9qr)).
It requires at least 8.23.0 within major version 8 and does not override an
upstream requirement for a patched release or a later major.
Remove each override when Miniflare's own dependency resolves to a patched
compatible version. Ranges allow compatible updates, but `npm ci` still
installs exactly what is in `package-lock.json`. After changing an override,
regenerate the lockfile with `npm install --package-lock-only --ignore-scripts`,
run `npm ci` and `npm run ci`, and commit both dependency files together.

Include `AD: true` and `AD: false` resolver fixtures for DNSSEC changes. Use
Node mock timers for timeout tests and streaming bodies for size-limit tests.
Keep protocol regressions in `test/worker.test.js` and browser regressions in
`test/browser/ui.spec.js`. Browser traces and screenshots remain gitignored;
use the CI artifacts described above to inspect browser failures.

Then perform at least the following manual checks against your local
`wrangler dev` instance before opening a PR:

1. A well-configured domain (e.g. `microsoft.com`) returns all expected
   records.
2. An NXDOMAIN (e.g. `this-domain-does-not-exist.example`) is reported
   cleanly.
3. An IDN domain (e.g. `háčkydomény.cz`) is accepted and converted to
   punycode.
4. Invalid input (empty, too long, label starting with `-`, single label) is
   rejected with a clear error.
5. The `/api/dns` endpoint returns valid JSON and the documented fields.
6. The HTML UI renders without console errors and the security headers are
   present in the response (check DevTools → Network).

## Dependency updates

Dependabot checks npm and GitHub Actions weekly. Minor and patch version
updates to the development dependencies `@playwright/test` and `wrangler` are
grouped into one npm pull request. Major updates remain separate.

The Dependabot auto-merge workflow enables squash auto-merge only when every
reported update is a minor or patch update to one of these two direct npm
development dependencies in the repository root. It requires exactly one
verified Dependabot commit at the current PR head and only enables auto-merge
for non-draft pull requests from branches in this repository targeting the
default branch. On PR updates, it revokes any previous auto-merge decision
before validating again, including when commits are added, the base branch
changes, or the PR becomes a draft. Eligible security updates can also
auto-merge. Major updates, other dependencies, GitHub Actions updates, and
PRs with additional commits remain manual.

The workflow uses `pull_request_target` for write permissions but never checks
out or executes pull request code. Keep that separation when changing it.
Auto-merge does not bypass the required `test` and `Dependency audit` checks or
the up-to-date branch requirement. Cloudflare Workers Builds deploys changes
after they reach `main`; no separate deployment workflow is needed here.

## License

By contributing, you agree that your contributions will be licensed under the
same license as the rest of this repository — see [LICENSE](LICENSE).
