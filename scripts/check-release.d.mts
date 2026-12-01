// Types for the release dry run (plain-JS module), so its test typechecks.
export type Manifest = Record<string, any>;
export type PackageDir = "sdk" | "adapters" | "cli" | "verify";
export interface PythonVersions {
  pyproject: string | null;
  init: string | null;
  source: string | null;
}
export interface Packed {
  version: string;
  files: { path: string }[];
}
export const NPM_PACKAGES: PackageDir[];
export const REPO: string;
export const REPO_URL: string;
export const TAG_PREFIX: string;
export function pythonVersions(pyproject: string, init: string): PythonVersions;
export function referencedFiles(pkg: Manifest): string[];
export function checkManifests(manifests: Record<PackageDir, Manifest>, python: PythonVersions, tag: string | undefined): string[];
export function checkPacked(pkg: Manifest, packed: Packed, readText: (file: string) => string): string[];
export function checkPublish(opts: {
  token: string | undefined;
  repoPrivate: boolean;
  whoami: () => { ok: boolean; detail: string };
}): string[];
export function checkRegistries(
  manifests: Record<PackageDir, Manifest>,
  python: PythonVersions,
  fetchStatus: (url: string) => Promise<number>,
): Promise<string[]>;
