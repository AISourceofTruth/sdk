#!/usr/bin/env node
// check-release: the release dry run for the public client packages. It reads
// every package manifest and checks what npm and PyPI would get, without
// publishing anything:
//
//   - the four npm packages and the Python package carry one version (one
//     release tag, packages-v<version>, covers them all);
//   - the CLI and adapters ask for the SDK version in this tree;
//   - each manifest names this repo, case for case (npm provenance refuses a
//     package whose repository does not match the repo that built it);
//   - `npm pack --dry-run` ships every file the manifest points at, and each
//     bin starts with a node shebang.
//
// Flags (the release workflow passes them; preflight runs with none):
//   --tag <ref>   the pushed tag must be packages-v<version>
//   --registry    ask npm and PyPI whether this version is already out, and
//                 fail if it is (a version number can never be reused)
//   --publish     only this: NPM_TOKEN (env) is set and npm accepts it, and
//                 the source repo is public (REPO_PRIVATE env, from the
//                 workflow event; anything but "false" counts as private).
//                 It reads no manifest and packs nothing, so the job that
//                 holds the token runs no install or test code first.
//
// Exit 0 when the tree is ready, 1 with one line per problem otherwise.

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** Publish order: the CLI and the adapters depend on the SDK. */
export const NPM_PACKAGES = ["sdk", "adapters", "cli", "verify"];
/** The repo that builds the packages (GitHub keeps the case npm compares). */
export const REPO = "AISourceofTruth/sdk";
export const REPO_URL = `git+https://github.com/${REPO}.git`;
export const TAG_PREFIX = "packages-v";
const SDK_NAME = "@aisourceoftruth/sdk";
const SEMVER = /^\d+\.\d+\.\d+$/;

/** Read the Python package's version from pyproject.toml and __init__.py. */
export function pythonVersions(pyproject, init) {
  const project = pyproject.split(/^\[/m).find((s) => s.startsWith("project]")) ?? "";
  return {
    pyproject: project.match(/^version\s*=\s*"([^"]+)"/m)?.[1] ?? null,
    init: init.match(/^__version__\s*=\s*"([^"]+)"/m)?.[1] ?? null,
    source: pyproject.match(/^Source\s*=\s*"([^"]+)"/m)?.[1] ?? null,
  };
}

/** Every file a manifest points at (main, types, exports, bin). */
export function referencedFiles(pkg) {
  const out = new Set();
  const add = (p) => typeof p === "string" && out.add(p.replace(/^\.\//, ""));
  add(pkg.main);
  add(pkg.module);
  add(pkg.types);
  const walk = (v) => (typeof v === "string" ? add(v) : v && typeof v === "object" && Object.values(v).forEach(walk));
  walk(pkg.exports);
  if (typeof pkg.bin === "string") add(pkg.bin);
  else if (pkg.bin) Object.values(pkg.bin).forEach(add);
  return [...out];
}

/** The offline checks over the manifests. `manifests` maps a folder name in
 *  packages/ to its parsed package.json. Returns a list of problems. */
export function checkManifests(manifests, python, tag) {
  const problems = [];
  const versions = new Set();
  const sdk = manifests.sdk;
  for (const dir of NPM_PACKAGES) {
    const pkg = manifests[dir];
    if (!pkg) {
      problems.push(`packages/${dir}: no package.json`);
      continue;
    }
    const at = `${pkg.name}`;
    if (!SEMVER.test(pkg.version ?? "")) problems.push(`${at}: version "${pkg.version}" is not x.y.z`);
    versions.add(pkg.version);
    if (pkg.private) problems.push(`${at}: marked private`);
    if (pkg.license !== "Apache-2.0") problems.push(`${at}: license is "${pkg.license}", expected Apache-2.0`);
    if (pkg.repository?.url !== REPO_URL) problems.push(`${at}: repository.url is "${pkg.repository?.url}", expected "${REPO_URL}" (npm provenance compares it, case for case)`);
    if (pkg.repository?.directory !== `packages/${dir}`) problems.push(`${at}: repository.directory is "${pkg.repository?.directory}", expected "packages/${dir}"`);
    if (pkg.publishConfig?.access !== "public") problems.push(`${at}: publishConfig.access must be "public"`);
    if (pkg.publishConfig?.provenance !== true) problems.push(`${at}: publishConfig.provenance must be true`);
    if (pkg.bin && typeof pkg.bin === "object") {
      for (const [name, target] of Object.entries(pkg.bin)) {
        if (target.startsWith("./")) problems.push(`${at}: bin "${name}" is "${target}"; write it without "./" (npm rewrites it at publish)`);
      }
    }
    const range = pkg.dependencies?.[SDK_NAME];
    if (range !== undefined && sdk && range !== `^${sdk.version}`) {
      problems.push(`${at}: depends on ${SDK_NAME} "${range}", but the tree's SDK is ${sdk.version} (expected "^${sdk.version}")`);
    }
  }
  versions.add(python.pyproject);
  versions.add(python.init);
  if (python.pyproject !== python.init) problems.push(`aisot (Python): pyproject.toml says ${python.pyproject}, __init__.py says ${python.init}`);
  if (!python.source?.includes(`github.com/${REPO}/`)) problems.push(`aisot (Python): Source URL "${python.source}" does not name ${REPO}`);
  if (versions.size > 1) problems.push(`versions differ (${[...versions].join(", ")}); one release tag covers every package, so bump them together`);
  if (tag !== undefined) {
    const want = `${TAG_PREFIX}${sdk?.version}`;
    const got = tag.replace(/^refs\/tags\//, "");
    if (got !== want) problems.push(`tag "${got}" does not match the tree (expected "${want}")`);
  }
  return problems;
}

/** Check one `npm pack --dry-run --json` entry against its manifest. */
export function checkPacked(pkg, packed, readText) {
  const problems = [];
  const files = new Set(packed.files.map((f) => f.path));
  for (const f of [...referencedFiles(pkg), "README.md", "package.json"]) {
    if (!files.has(f)) problems.push(`${pkg.name}: the tarball is missing ${f}`);
  }
  const bins = typeof pkg.bin === "string" ? [pkg.bin] : Object.values(pkg.bin ?? {});
  for (const b of bins) {
    if (!readText(b).startsWith("#!/usr/bin/env node")) problems.push(`${pkg.name}: bin ${b} does not start with "#!/usr/bin/env node"`);
  }
  if (packed.version !== pkg.version) problems.push(`${pkg.name}: packed version ${packed.version} is not ${pkg.version}`);
  return problems;
}

/** Ask the registries whether a version is already out. `fetchStatus(url)`
 *  returns the HTTP status; 404 means the version is free. */
export async function checkRegistries(manifests, python, fetchStatus) {
  const problems = [];
  const urls = NPM_PACKAGES.map((dir) => {
    const { name, version } = manifests[dir];
    return [`${name}@${version} on npm`, `https://registry.npmjs.org/${name.replace("/", "%2f")}/${version}`];
  });
  urls.push([`aisot ${python.pyproject} on PyPI`, `https://pypi.org/pypi/aisot/${python.pyproject}/json`]);
  for (const [what, url] of urls) {
    const status = await fetchStatus(url);
    if (status === 200) problems.push(`${what} is already published; bump the version`);
    else if (status !== 404) problems.push(`${what}: the registry answered ${status}, cannot tell whether it is published`);
  }
  return problems;
}

/** Whether npm can publish from this run: the NPM_TOKEN secret is set, npm
 *  accepts it, and the source repo is public (npm provenance refuses a private
 *  one, decisions.md 2026-11-01). `whoami()` returns { ok, detail }. Returns a
 *  list of problems. */
export function checkPublish({ token, repoPrivate, whoami }) {
  const problems = [];
  if (!token) {
    problems.push(
      "the NPM_TOKEN repository secret is empty or not set. On npmjs.com, signed in as an owner of the aisourceoftruth org: " +
        "Access Tokens, Generate New Token, Granular Access Token, All packages, Read and write, bypass two-factor allowed. " +
        `Then run \`gh secret set NPM_TOKEN -R ${REPO}\` and paste it at the prompt (docs/runbooks/release-packages.md).`,
    );
  } else {
    const r = whoami();
    if (!r.ok) problems.push(`npm rejects NPM_TOKEN (npm whoami: ${r.detail}); it is expired, revoked or mistyped. Make a new one and run \`gh secret set NPM_TOKEN -R ${REPO}\`.`);
  }
  if (repoPrivate) {
    problems.push(`${REPO} is private (or the run could not tell), and npm provenance needs a public source repo. Make it public or release from a public repo (docs/runbooks/release-packages.md, decisions.md 2026-11-01).`);
  }
  return problems;
}

/** `npm whoami` against the public registry with NPM_TOKEN. The npmrc holds
 *  the literal `${NPM_TOKEN}`, which npm reads from the environment, so the
 *  token never touches the disk or the command line. */
function npmWhoami(token) {
  const dir = mkdtempSync(join(tmpdir(), "aisot-npmrc-"));
  const rc = join(dir, ".npmrc");
  writeFileSync(rc, "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n");
  try {
    const r = spawnSync("npm whoami --registry=https://registry.npmjs.org/", {
      encoding: "utf8",
      shell: true,
      cwd: dir, // no project .npmrc can outrank the temp one
      env: { ...process.env, NPM_TOKEN: token, NPM_CONFIG_USERCONFIG: rc },
    });
    const code = (r.stderr || "").match(/^npm error code (E\w+)/m)?.[1] ?? `exit ${r.status}`;
    return r.status === 0 ? { ok: true, detail: r.stdout.trim() } : { ok: false, detail: code };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function main(argv) {
  if (argv.includes("--publish")) {
    const cred = process.env.NPM_TOKEN;
    const repoPrivate = process.env.REPO_PRIVATE !== "false";
    const problems = checkPublish({ token: cred, repoPrivate, whoami: () => npmWhoami(cred) });
    for (const p of problems) process.stdout.write(`[check-release] ${p}\n`);
    if (problems.length) process.exit(1);
    process.stdout.write("[check-release] npm accepts the npm credential and the source repo is public.\n");
    return;
  }
  const root = join(fileURLToPath(import.meta.url), "..", "..");
  const tagAt = argv.indexOf("--tag");
  const tag = tagAt >= 0 ? argv[tagAt + 1] ?? "" : undefined;
  const manifests = {};
  for (const dir of NPM_PACKAGES) manifests[dir] = JSON.parse(readFileSync(join(root, "packages", dir, "package.json"), "utf8"));
  const python = pythonVersions(
    readFileSync(join(root, "packages", "python", "pyproject.toml"), "utf8"),
    readFileSync(join(root, "packages", "python", "aisot", "__init__.py"), "utf8"),
  );
  const problems = checkManifests(manifests, python, tag);

  // One command line through the shell (npm is npm.cmd on Windows); every
  // word in it is a constant from this file.
  const cmd = `npm pack --dry-run --json --ignore-scripts ${NPM_PACKAGES.map((d) => `--workspace packages/${d}`).join(" ")}`;
  const r = spawnSync(cmd, { cwd: root, encoding: "utf8", shell: true });
  if (r.status !== 0) {
    problems.push(`npm pack --dry-run failed: ${(r.stderr || "").trim().split("\n").pop()}`);
  } else {
    const packed = JSON.parse(r.stdout);
    for (const dir of NPM_PACKAGES) {
      const pkg = manifests[dir];
      const entry = packed.find((p) => p.name === pkg.name);
      if (!entry) problems.push(`${pkg.name}: npm pack did not pack it`);
      else problems.push(...checkPacked(pkg, entry, (f) => readFileSync(join(root, "packages", dir, f), "utf8")));
    }
  }

  if (argv.includes("--registry")) {
    problems.push(...(await checkRegistries(manifests, python, async (url) => (await fetch(url, { method: "GET" })).status)));
  }

  if (problems.length) {
    for (const p of problems) process.stdout.write(`[check-release] ${p}\n`);
    process.stdout.write(`[check-release] ${problems.length} problem(s); do not release.\n`);
    process.exit(1);
  }
  process.stdout.write(`[check-release] ${NPM_PACKAGES.length} npm packages and the Python package are ready at ${manifests.sdk.version}.\n`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  await main(process.argv.slice(2));
}
