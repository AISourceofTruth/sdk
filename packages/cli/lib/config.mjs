// aisot.json config load/save. The private key lives here, on the caller's
// machine, and never leaves it (the registry only ever receives the public key
// and record signatures).
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";

export const CONFIG_FILE = "aisot.json";

export function configPath(cwd = process.cwd()) {
  return resolve(cwd, CONFIG_FILE);
}

export function loadConfig(cwd = process.cwd()) {
  const p = configPath(cwd);
  if (!existsSync(p)) return null;
  return JSON.parse(readFileSync(p, "utf8"));
}

export function saveConfig(config, cwd = process.cwd()) {
  writeFileSync(configPath(cwd), JSON.stringify(config, null, 2) + "\n");
}

export function requireConfig(cwd = process.cwd()) {
  const c = loadConfig(cwd);
  if (!c) {
    throw new Error("no aisot.json found. Run `aisot init --id <slug> --name <name>` first.");
  }
  return c;
}

/** Parse `--flag value` / `--flag=value` / positional args from argv. */
export function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq >= 0) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else if (argv[i + 1] && !argv[i + 1].startsWith("--")) {
        flags[a.slice(2)] = argv[++i];
      } else {
        flags[a.slice(2)] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { flags, positional };
}
