// Type declarations for @aisourceoftruth/sdk/gate.
import type { Jwk } from "./index.js";

export type GateMode = "off" | "dry-run" | "live";
export type Approval = "auto" | "manual";

export interface Finding {
  rule: string;
  path: string;
}

export interface KindSpec<T = any> {
  profile: "provenance" | "verification" | "incident" | "evidence" | "checkpoint" | "research_call" | "research_grade";
  /** Copy named fields into a record. Never spread the source object. */
  build(item: T): Record<string, unknown>;
  /** Default "manual": submit() returns the record for a person to approve. */
  approval?: Approval;
  /** Top-level keys this kind adds beyond the profile's own. */
  extraKeys?: string[];
}

export interface GateCredentials {
  origin?: string;
  clientId?: string;
  clientSecret?: string;
  keyId?: string;
  privateJwk?: Jwk;
  privateKeyPem?: string;
}

export interface GateResult {
  status: "off" | "disabled" | "blocked" | "ready" | "needs-approval" | "dry-run" | "published";
  kind: string;
  record?: Record<string, unknown>;
  findings?: Finding[];
  approval?: Approval;
  digest?: string;
  url?: string;
  duplicate?: boolean;
}

export const DEFAULT_MAX_BYTES: number;
export const MODES: GateMode[];
export const PROFILE_KEYS: Record<string, string[]>;
export const SCAN_RULES: { id: string; re: RegExp }[];

export function scanRecord(record: unknown, opts?: { maxBytes?: number }): Finding[];
export function checkShape(record: unknown, profile: string, extraKeys?: string[]): Finding[];
export function pemToJwk(pem: string): Promise<Jwk>;
export function canonicalJson(v: unknown): string;

export class PublishGate {
  mode: GateMode;
  constructor(opts: {
    kinds: Record<string, KindSpec>;
    mode?: GateMode;
    enabledKinds?: Iterable<string>;
    credentials?: GateCredentials;
    maxBytes?: number;
    log?: (event: Record<string, unknown>) => void;
    fetch?: typeof fetch;
  });
  static fromEnv(env: Record<string, string | undefined>, kinds: Record<string, KindSpec>, opts?: { maxBytes?: number; log?: (event: Record<string, unknown>) => void; fetch?: typeof fetch }): PublishGate;
  prepare(kind: string, item: unknown): GateResult;
  submit(kind: string, item: unknown, opts?: { idempotencyKey?: string }): Promise<GateResult>;
  publishApproved(kind: string, record: Record<string, unknown>, opts?: { idempotencyKey?: string }): Promise<GateResult>;
}

export default PublishGate;
