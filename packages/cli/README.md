# aisot

The command-line tool for [aisourceoftruth.com](https://aisourceoftruth.com): put an
AI-created file on the public record in three commands.

```sh
npm install -g aisot

aisot init --id my-app --name "My App"      # local ES256 key + publisher registration, writes aisot.json
aisot init --id my-app --alg Ed25519        # the same with an Ed25519 key
aisot rotate-key --alg Ed25519              # new local key, signed by it and the current key; updates aisot.json
aisot revoke-key --key-id my-app#1          # revoke another key, signed by the key in aisot.json
aisot recover-key                           # lost every key: prints a one-time TXT value for your verified domain
aisot recover-key --nonce <n>               # once the TXT is live: new key by DNS proof; updates aisot.json
aisot publish ./dist/report.md --model my-model   # hash, sign and publish a provenance record
aisot verify <digest-or-path>               # resolve a record and re-verify its signature locally
aisot watch ./out --model my-model          # publish a record for each new file in a folder
aisot anchor --log-id halo:my-agent --head-cmd "node halo-head.mjs audit.jsonl" --every 5m
                                            # anchor an outside hash chain's head as a checkpoint record
```

`aisot anchor` runs `--head-cmd` on a timer. The command prints the chain head
as JSON `{"size": N, "headHash": "<sha256 hex>"}` or as `<size> <hash>`, and
nothing while the chain is empty. A new head is posted as a checkpoint record
(free, never counts against quota); an unchanged head posts nothing. If the
registry refuses a rollback or a fork, the command prints an alarm and exits
with code 2. `--once` runs one round. Examples:
[aisourceoftruth.com/guides/anchor-agent-logs](https://aisourceoftruth.com/guides/anchor-agent-logs).

The private key never leaves your machine. Every publish uses the registry's public
front door with a token and a record signature. Built on
[@aisourceoftruth/sdk](https://www.npmjs.com/package/@aisourceoftruth/sdk). License: Apache-2.0.
