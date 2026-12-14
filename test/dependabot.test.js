import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { eligible, mergeUpdate, verifiedUpdate } from "../.github/scripts/dependabot.mjs";

const before = { devDependencies: { wrangler: "^4.170.0", "@playwright/test": "^1.65.1" } };
const after = { devDependencies: { wrangler: "^4.171.1", "@playwright/test": "^1.65.2" } };
const base = "a".repeat(40);
const sha = "b".repeat(40);
const bot = { login: "dependabot[bot]" };
const repo = { full_name: "owner/nslookup", owner: { login: "owner" }, default_branch: "main" };
const branch = "dependabot/npm_and_yarn/development-tools-95ac6b559e";

for (const [version, allowed] of [
  ["^4.170.1", true], ["^4.171.0", true], ["^4.170.0", false], ["^4.169.5", false],
  ["^5.0.0", false], ["^4.171.0-beta", false], ["^4.0171.0", false], ["^4.171.0 || ^5", false],
  ["latest", false], ["file:local", false], [null, false], [["^4.170.1"], false],
]) {
  test("Dependabot Wrangler version " + JSON.stringify(version), () => {
    assert.equal(eligible(before, { devDependencies: { ...before.devDependencies, wrangler: version } }), allowed);
  });
}

test("Dependabot limits grouped changes to the two root development tools", () => {
  assert.equal(eligible(before, after), true);
  assert.equal(eligible(before, { devDependencies: { ...before.devDependencies, "@playwright/test": "^1.66.0" } }), true);
  for (const extra of [
    { scripts: { test: "true" } }, { dependencies: { wrangler: "^4.171.1" } },
    { devDependencies: { ...after.devDependencies, another: "^1.0.0" } },
    { devDependencies: { ...after.devDependencies, "@playwright/test": "^2.0.0" } },
    { devDependencies: { wrangler: "^4.171.1" } },
  ]) assert.equal(eligible(before, { ...after, ...extra }), false);
});

function fixture() {
  const run = {
    actor: bot, event: "pull_request", conclusion: "success", path: ".github/workflows/ci.yml",
    head_repository: repo, head_sha: sha, head_branch: branch, pull_requests: [],
  };
  const pr = {
    number: 44, state: "open", draft: false, user: bot, commits: 1, changed_files: 2,
    base: { repo, ref: "main", sha: base },
    head: { repo, ref: branch, sha },
  };
  const commit = {
    author: bot, sha, parents: [{ sha: base }], commit: { verification: { verified: true } },
    files: ["package-lock.json", "package.json"].map(filename => ({ filename, status: "modified" })),
  };
  const pulls = [{ number: pr.number, user: bot }];
  const responses = {
    ["pulls?state=open&per_page=2&head=" + encodeURIComponent("owner:" + branch)]: pulls,
    "pulls/44": pr,
    ["commits/" + sha]: commit,
    ["contents/package.json?ref=" + base]: { content: Buffer.from(JSON.stringify(before)).toString("base64") },
    ["contents/package.json?ref=" + sha]: { content: Buffer.from(JSON.stringify(after)).toString("base64") },
  };
  return { run, pr, commit, pulls, get: path => {
    assert.ok(Object.hasOwn(responses, path), path);
    return responses[path];
  } };
}

function evaluate({ run, get }) {
  return verifiedUpdate({ repository: repo, workflow_run: run }, base, get);
}

test("Dependabot resolves an open PR and returns only the tested commit", () => {
  assert.deepEqual(evaluate(fixture()), { number: 44, sha });
});

for (const [name, change] of [
  ["failed CI", f => f.run.conclusion = "failure"],
  ["cancelled CI", f => f.run.conclusion = "cancelled"],
  ["push", f => f.run.event = "push"],
  ["other workflow", f => f.run.path = ".github/workflows/other.yml"],
  ["human actor", f => f.run.actor = { login: "someone" }],
  ["fork run", f => f.run.head_repository = { full_name: "fork/nslookup" }],
  ["Actions update", f => f.run.head_branch = "dependabot/github_actions/checkout"],
  ["no open PR", f => f.pulls.pop()],
  ["ambiguous PR", f => f.pulls.push(f.pr)],
  ["human author", f => f.pr.user = { login: "someone" }],
  ["closed", f => f.pr.state = "closed"],
  ["draft", f => f.pr.draft = true],
  ["moved head", f => f.pr.head.sha = base],
  ["other branch", f => f.pr.head.ref = "other"],
  ["fork PR", f => f.pr.head.repo = { full_name: "fork/nslookup" }],
  ["retargeted", f => f.pr.base.ref = "dev"],
  ["base advanced", f => f.pr.base.sha = sha],
  ["multiple commits", f => f.pr.commits++],
  ["extra files", f => f.pr.changed_files++],
  ["unexpected commit", f => f.commit.sha = base],
  ["human commit", f => f.commit.author = { login: "someone" }],
  ["unsigned", f => f.commit.commit.verification.verified = false],
  ["merge commit", f => f.commit.parents.push({ sha })],
  ["stale parent", f => f.commit.parents[0].sha = sha],
  ["workflow change", f => f.commit.files[0].filename = ".github/workflows/ci.yml"],
  ["renamed file", f => f.commit.files[1].status = "renamed"],
]) {
  test("Dependabot skips " + name, () => {
    const f = fixture();
    change(f);
    assert.equal(evaluate(f), null);
  });
}

test("The merge is conditional on the tested SHA and never retried without it", () => {
  const { run, get } = fixture();
  for (const merged of [true, false]) {
    const requests = [];
    function api(path, ...args) {
      if (!args.length) return get(path);
      requests.push([path, ...args]);
      return { merged };
    }
    const execute = () => mergeUpdate({ repository: repo, workflow_run: run }, base, api);
    if (merged) assert.equal(execute(), 44);
    else assert.throws(execute, /did not merge/);
    assert.deepEqual(requests, [["pulls/44/merge", "--method", "PUT", "-f", "merge_method=squash", "-f", "sha=" + sha]]);
  }
});

test("An API failure aborts verification before any merge request", () => {
  const { run, get } = fixture();
  assert.throws(() => mergeUpdate({ repository: repo, workflow_run: run }, base, (path, ...args) => {
    assert.equal(args.length, 0);
    if (path.startsWith("contents/")) throw new Error("API unavailable");
    return get(path);
  }), /API unavailable/);
});

test("Privileged workflow uses only trusted code and a conditional merge", () => {
  const workflow = readFileSync(new URL("../.github/workflows/dependabot-auto-merge.yml", import.meta.url), "utf8");
  const script = readFileSync(new URL("../.github/scripts/dependabot.mjs", import.meta.url), "utf8");
  assert.match(workflow, /workflow_run:\s+workflows: \[CI\]\s+types: \[completed\]/);
  assert.match(workflow, /ref: \$\{\{ github.sha \}\}/);
  assert.match(workflow, /persist-credentials: false/);
  assert.match(workflow, /package-manager-cache: false/);
  assert.match(workflow, /run: node \.github\/scripts\/dependabot\.mjs/);
  assert.doesNotMatch(workflow, /pull_request_target|download-artifact|actions\/cache|npm (ci|install)|head_sha/);
  assert.doesNotMatch(script, /--admin|--auto/);
});
