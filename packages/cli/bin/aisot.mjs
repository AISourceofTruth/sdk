#!/usr/bin/env node
// aisot - the aisourceoftruth.com CLI. Three commands from artifact to a
// permanent public record: init, publish, verify (plus watch and anchor).
import { parseArgs } from "../lib/config.mjs";
import * as cmd from "../lib/commands.mjs";

const HELP = `aisot - publish AI provenance to aisourceoftruth.com

Usage:
  aisot init --id <slug> --name <name> [--origin <url>] [--class verification] [--alg ES256|Ed25519]
      Local keygen (ES256 unless --alg Ed25519) + publisher registration.
      Writes aisot.json. The private key never leaves this machine.

  aisot rotate-key [--alg ES256|Ed25519]
      Make a new key locally and add it with POST /v1/keys, signed by the new
      key and by the current key in aisot.json. The registry holds the new key
      as pending until active_from (a waiting period, 24 hours by default);
      aisot.json keeps signing with the current key and switches to the new
      one on the first command after active_from.

  aisot revoke-key --key-id <publisher#version>
      Revoke another of your keys (forward-only; past records still verify),
      or cancel a pending rotation. Signed by the key in aisot.json, which
      must be a different active key: a token alone revokes nothing.

  aisot recover-key [--nonce <n>] [--alg ES256|Ed25519]
      For a publisher with a verified domain that lost its keys. Without
      --nonce: prints a one-time TXT value to publish at _aisot.<domain>.
      With --nonce, once that TXT is live: adds a new key by DNS proof,
      revokes the old ones, and updates aisot.json.

  aisot publish <path> [--model <m>] [--creator <c>] [--type <mime>]
      Hash the file, build + sign a provenance record, and POST it.

  aisot verify <digest|path>
      Resolve a record and re-verify its signature locally, or look up a file's
      asset page by content hash.

  aisot watch <dir> [--interval <ms>] [--model <m>]
      Publish a provenance record for each new file appearing in <dir>.

  aisot anchor --log-id <id> --head-cmd <cmd> [--every 5m] [--once]
      Anchor an outside hash chain (halo-record, agentproofs, any JSONL hash
      chain). Every interval, run <cmd>; it prints the chain head as JSON
      {"size": N, "headHash": "<sha256 hex>"} or as "<size> <hash>". A new
      head is posted as a checkpoint record (free, never counts against
      quota); an unchanged head posts nothing. If the registry refuses a
      rollback or a fork, the command prints an alarm and exits with code 2.

Every publish uses the public front door (POST /v1/records) with a token AND a
record signature. There is no private ingest path.`;

async function main() {
  const argv = process.argv.slice(2);
  const command = argv[0];
  const { flags, positional } = parseArgs(argv.slice(1));

  try {
    switch (command) {
      case "init": {
        const r = await cmd.init(flags, {});
        console.log(`Registered publisher "${r.publisher_id}" (${r.class}), ${r.alg} key ${r.key_id}. Wrote aisot.json.`);
        console.log("Keep aisot.json private: it holds your signing key.");
        break;
      }
      case "rotate-key": {
        const r = await cmd.rotateKey(flags, {});
        if (r.status === "pending") {
          console.log(`Added ${r.alg} key ${r.key_id}, pending until ${r.active_from}. It cannot sign before then; aisot.json keeps the current key until it is active.`);
          if (r.replaces.length) console.log(`Stops signing when ${r.key_id} is active: ${r.replaces.join(", ")}`);
          console.log(`Did not ask for this? Cancel it: aisot revoke-key --key-id ${r.key_id} (signed by another active key).`);
        } else {
          console.log(`Added ${r.alg} key ${r.key_id}. Updated aisot.json.`);
        }
        if (r.revoked.length) console.log(`Revoked for future appends: ${r.revoked.join(", ")}`);
        break;
      }
      case "revoke-key": {
        const r = await cmd.revokeKey(flags, {});
        console.log(r.cancelled ? `Cancelled the pending rotation to ${r.key_id}; it never signs.` : `Revoked ${r.key_id} for future appends (authorized by ${r.authorized_by}). Past records still verify.`);
        break;
      }
      case "recover-key": {
        const r = await cmd.recoverKey(flags, {});
        if (r.step === "challenge") {
          console.log(`Publish this TXT record, then run: aisot recover-key --nonce ${r.nonce}`);
          console.log(`  ${r.txt_name}  TXT  "${r.txt_value}"`);
          console.log(`It expires at ${r.expires_at}.`);
        } else {
          console.log(`Recovered with ${r.alg} key ${r.key_id}. Updated aisot.json.`);
          if (r.revoked.length) console.log(`Revoked for future appends: ${r.revoked.join(", ")}`);
        }
        break;
      }
      case "publish": {
        const r = await cmd.publish(positional, flags, {});
        if (r.duplicate) console.log(`Already recorded: ${r.url}`);
        else console.log(`Published ${r.file}: ${r.url} (log index ${r.log_index})`);
        break;
      }
      case "verify": {
        const r = await cmd.verify(positional, flags, {});
        console.log(JSON.stringify(r, null, 2));
        break;
      }
      case "watch": {
        const r = await cmd.watch(positional, flags, { onPublish: (p) => console.log(`Published ${p.file}: ${p.url}`) });
        console.log(`Watching ${r.watched} for new files. Ctrl-C to stop.`);
        break;
      }
      case "anchor": {
        const r = await cmd.anchor(flags, {
          onAnchor: (a) => console.log(a.status === "anchored" ? `Anchored ${a.logId} at size ${a.size}: ${a.digest}` : `Already anchored: ${a.logId} at size ${a.size}`),
          onAlarm: (a) => {
            console.error(`aisot: ALARM ${a.kind} on ${a.logId} (size ${a.size}): ${a.message}`);
            process.exitCode = 2;
          },
          onError: (e) => console.error(`aisot: anchor: ${e.message}`),
        });
        if (r.result) {
          if (r.result.status !== "anchored" && r.result.status !== "already-anchored" && r.result.status !== "alarm") console.log(`${r.log_id}: ${r.result.status}`);
        } else {
          console.log(`Anchoring ${r.log_id} every ${r.every_ms / 1000}s. Ctrl-C to stop.`);
        }
        break;
      }
      case "help":
      case "--help":
      case "-h":
      case undefined:
        console.log(HELP);
        break;
      default:
        console.error(`Unknown command: ${command}\n`);
        console.log(HELP);
        process.exit(1);
    }
  } catch (e) {
    console.error(`aisot: ${e.message}`);
    if (e.body) console.error(JSON.stringify(e.body, null, 2));
    process.exit(1);
  }
}

main();
