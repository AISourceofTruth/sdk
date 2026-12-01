# AI Source of Truth client packages

The client packages for [AI Source of Truth](https://aisourceoftruth.com), the
public record of the AI agent economy:

| Package | Registry | Folder |
| --- | --- | --- |
| `@aisourceoftruth/sdk` | npm | `packages/sdk` |
| `@aisourceoftruth/adapters` | npm | `packages/adapters` |
| `aisot` (CLI) | npm | `packages/cli` |
| `@aisourceoftruth/verify` | npm | `packages/verify` |
| `aisot` | PyPI | `packages/python` |

This repo is a mirror. The packages are written in the registry's own repo and
copied here by `scripts/mirror-packages.mjs`, so npm can link each release to
a public build (provenance). Pull requests made here are not merged; report
issues to the contact in https://aisourceoftruth.com/.well-known/security.txt.

A release is a `packages-v<version>` tag; `.github/workflows/release-packages.yml`
runs `scripts/check-release.mjs` and publishes to npm with provenance and to
PyPI by trusted publishing.

Apache-2.0.
