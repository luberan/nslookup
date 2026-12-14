import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";

const bot = "dependabot[bot]";
const allowed = ["@playwright/test", "wrangler"];

function isUpgrade(before, after) {
  const range = /^\^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
  const from = range.exec(before);
  const to = range.exec(after);
  if (!from || !to || from[1] !== to[1] || from[1] === "0") return false;
  return Number(to[2]) > Number(from[2]) ||
    (to[2] === from[2] && Number(to[3]) > Number(from[3]));
}

// Compare the actual manifests at the signed commit and its parent. Ignore
// mutable PR titles and descriptions, including any embedded instructions.
export function eligible(before, after) {
  const expected = structuredClone(before);
  let changed = false;
  for (const name of allowed) {
    const from = before.devDependencies?.[name];
    const to = after.devDependencies?.[name];
    if (from === to) continue;
    if (typeof from !== "string" || typeof to !== "string" || !isUpgrade(from, to)) return false;
    expected.devDependencies[name] = to;
    changed = true;
  }
  return changed && isDeepStrictEqual(expected, after);
}

export function verifiedUpdate({ repository, workflow_run: run }, baseSha, get) {
  const repo = repository.full_name;
  if (run.event !== "pull_request" || run.conclusion !== "success" ||
      run.path !== ".github/workflows/ci.yml" || run.actor?.login !== bot ||
      run.head_repository?.full_name !== repo || !run.head_branch?.startsWith("dependabot/npm_and_yarn/") ||
      !/^[a-f0-9]{40}$/.test(run.head_sha)) return null;

  // workflow_run.pull_requests may be empty. Resolve the open PR afresh.
  const head = encodeURIComponent(repository.owner.login + ":" + run.head_branch);
  const pulls = get("pulls?state=open&per_page=2&head=" + head);
  if (pulls.length !== 1 || pulls[0].user?.login !== bot) return null;
  const pr = get("pulls/" + pulls[0].number);
  if (pr.state !== "open" || pr.draft !== false || pr.user?.login !== bot ||
      pr.head.repo?.full_name !== repo || pr.head.ref !== run.head_branch || pr.head.sha !== run.head_sha ||
      pr.base.repo?.full_name !== repo || pr.base.ref !== repository.default_branch || pr.base.sha !== baseSha ||
      pr.commits !== 1 || pr.changed_files !== 2) return null;

  const commit = get("commits/" + run.head_sha);
  if (commit.sha !== run.head_sha || commit.parents.length !== 1 || commit.parents[0].sha !== baseSha ||
      commit.author?.login !== bot || commit.commit?.verification?.verified !== true ||
      commit.files.length !== 2 || !["package.json", "package-lock.json"].every(name =>
        commit.files.some(file => file.filename === name && file.status === "modified"))) return null;

  const manifest = sha => JSON.parse(Buffer.from(get("contents/package.json?ref=" + sha).content, "base64"));
  if (!eligible(manifest(baseSha), manifest(run.head_sha))) return null;
  return { number: pr.number, sha: run.head_sha };
}

export function mergeUpdate(event, baseSha, api) {
  const update = verifiedUpdate(event, baseSha, api);
  if (!update) return null;
  // One conditional request. Never leave a standing approval for later pushes.
  const result = api("pulls/" + update.number + "/merge", "--method", "PUT",
    "-f", "merge_method=squash", "-f", "sha=" + update.sha);
  if (result.merged !== true) throw new Error("GitHub did not merge the verified update.");
  return update.number;
}

if (import.meta.main) {
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
  const api = (path, ...args) => JSON.parse(execFileSync("gh",
    ["api", "repos/" + process.env.GITHUB_REPOSITORY + "/" + path, ...args],
    { encoding: "utf8" }));
  const number = mergeUpdate(event, process.env.GITHUB_SHA, api);
  console.log(number ? "Merged Dependabot PR #" + number : "No eligible Dependabot update at this CI revision.");
}
