// Type declarations for @aisourceoftruth/sdk.

/** A publisher key: EC P-256 (ES256) has x and y; OKP Ed25519 has x only. */
export interface Jwk {
  kty: string;
  crv: string;
  x: string;
  y?: string;
  d?: string;
  [k: string]: unknown;
}

export interface AisotClientOptions {
  origin?: string;
  token?: string | null;
  keyId?: string | null;
  privateJwk?: Jwk | null;
  fetch?: typeof fetch;
}

export interface RegisterResult {
  publisher_id: string;
  class: string;
  key_id: string;
  client_id: string;
  client_secret: string;
  token_endpoint: string;
  scope: string;
}

export function sha256Hex(data: Uint8Array | string): Promise<string>;
export type KeyAlg = "ES256" | "Ed25519";
/** Generate a publisher keypair. ES256 unless { alg: "Ed25519" }. */
export function generateKey(opts?: { alg?: KeyAlg }): Promise<{ publicJwk: Jwk; privateJwk: Jwk }>;
/** The signature algorithm of a publisher JWK, or null when unsupported. */
export function keyAlg(jwk: Jwk | null | undefined): KeyAlg | null;
/** Verify a signature over bytes with a public JWK, by the key's own type. */
export function verifySignature(publicJwk: Jwk, bytes: Uint8Array, sigBytes: Uint8Array): Promise<boolean>;

/** ISO-8601 UTC string (ending in Z) or a Date. */
export type IsoTime = string | Date;

export interface IncidentArgs {
  /** sha256 hex of the incident bundle (the bundle stays with you). */
  bundleDigest: string;
  incidentId: string;
  occurredAt: IsoTime;
  title?: string;
  severity?: string;
  /** Handles or hashes only, never a person's name or email. */
  attribution?: { commit?: string; prRef?: string; sessionId?: string; promptHash?: string; model?: string; developer?: string };
  mediaType?: string;
  version?: string;
  lineage?: string[];
  createdAt?: IsoTime;
}

export interface EvidenceArgs {
  /** sha256 hex of the item's bytes (the item stays with you). */
  itemDigest: string;
  caseId: string;
  itemId: string;
  kind?: string;
  capturedAt?: IsoTime;
  mediaType?: string;
  version?: string;
  /** Digest of your earlier evidence record this one amends. */
  amends?: string;
  /** The uploader's own signature over the item, made on their device and
   *  passed through as is. Becomes `uploader { key_thumbprint, signature?,
   *  signature_sha256?, statement }` on the record. */
  uploader?: {
    /** One-line handle of the uploader's key (1 to 200 characters). */
    keyThumbprint: string;
    /** base64 or base64url, at most MAX_SIGNATURE_LENGTH characters. */
    signature?: string;
    /** SHA-256 hex (64 lowercase characters) of the raw signature bytes, for
     *  a publisher that keeps the signature itself out of the record. */
    signatureSha256?: string;
    /** One-line name of the signed statement format, e.g. "rooms-upload-v1". */
    statement: string;
  };
  createdAt?: IsoTime;
}

export interface CheckpointArgs {
  logId: string;
  treeSize: number;
  /** sha256 hex root of the log at treeSize. */
  rootHash: string;
  algorithm?: "rfc6962-sha256" | "sha256-chain";
  periodEnd?: IsoTime;
  /** The last checkpoint you published for this log: refuses a rollback or a fork. */
  previous?: { treeSize: number; rootHash: string };
  createdAt?: IsoTime;
}

export const MAX_HANDLE_LENGTH: number;
export const MAX_SIGNATURE_LENGTH: number;
export const CHECKPOINT_ALGORITHMS: string[];
export function buildIncident(args: IncidentArgs): Record<string, unknown>;
export function buildEvidence(args: EvidenceArgs): Record<string, unknown>;
export function buildCheckpoint(args: CheckpointArgs): Record<string, unknown>;

export type IdentityKind = "web-bot-auth" | "mcp-namespace" | "a2a-agent-card" | "wimse";
export const IDENTITY_KINDS: IdentityKind[];
export interface IdentityArgs {
  kind: IdentityKind;
  /** Key directory URL, MCP server name, Agent Card URL, or WIMSE id. */
  subject: string;
  /** The publisher key the check must match (<publisher>#<version>). */
  keyId?: string;
  /** End an earlier binding (its record digest) with the same kind and subject. */
  revokes?: string;
  createdAt?: IsoTime;
}
/** An identity record; artifact.digest is the sha256 of the subject. */
export function buildIdentity(args: IdentityArgs): Promise<Record<string, unknown>>;

export interface HashEnvelopeStatementArgs {
  /** The artifact's sha256, 64 lowercase hex: the statement's payload. */
  artifactDigest: string;
  /** Your registry key id (<publisher>#<version>), the COSE kid. */
  keyId: string;
  /** An ES256 or Ed25519 private JWK; never sent. */
  privateJwk: Jwk;
  /** CWT iss: your publisher id, its /p/ page URL, verified domain or a verified binding subject. */
  iss: string;
  /** CWT sub: what the statement is about. */
  sub: string;
  /** RFC 9995 preimage_content_type (259), the hashed artifact's media type. */
  preimageContentType?: string;
  /** RFC 9995 payload_location (260). */
  location?: string;
}
/** A SCITT hash-envelope signed statement (tagged COSE_Sign1 bytes). */
export function buildHashEnvelopeStatement(args: HashEnvelopeStatementArgs): Promise<Uint8Array>;

export type PaymentProtocol = "ap2" | "acp" | "x402" | "ack-pay" | "other";
export type MandateType = "intent" | "cart" | "checkout" | "payment" | "open-checkout" | "open-payment";
export type PaymentDigestMethod = "exact-bytes" | "jcs";
export const PAYMENT_PROTOCOLS: PaymentProtocol[];
export const MANDATE_TYPES: MandateType[];
export const PAYMENT_DIGEST_METHODS: PaymentDigestMethod[];
/** RFC 8785 (JCS) canonical JSON. */
export function canonicalJson(value: unknown): string;
/** SHA-256 of a signed string or bytes (exact-bytes), or of a JSON object's JCS form (jcs). */
export function paymentDigest(value: string | Uint8Array | Record<string, unknown>): Promise<{ digest: string; method: PaymentDigestMethod }>;
/** An AP2 receipt reference (base64url SHA-256) as hex. */
/** sha256 hex of the RFC 8785 form of { period, unit, value }: the digest a
 *  record's artifact carries so an investor update figure reads "matches"
 *  (spec/trust-packet.md section 7). */
export function figureDigest(figure: { value: number; unit: string; period: { from: string; to: string } }): Promise<string>;
export function ap2ReferenceHex(reference: string): string;
export interface MandateArgs {
  /** The mandate itself: hashed locally, never sent. Or pass mandateDigest. */
  mandate?: string | Uint8Array | Record<string, unknown>;
  mandateDigest?: string;
  digestMethod?: PaymentDigestMethod;
  protocol: PaymentProtocol;
  mandateType: MandateType;
  /** Pseudonymous handles, never names, emails, cards or wallets. */
  payer?: string;
  payee?: string;
  agent?: string;
  issuedAt: IsoTime;
  expiresAt?: IsoTime;
  createdAt?: IsoTime;
}
export interface SettlementArgs {
  /** The receipt itself: hashed locally, never sent. Or pass receiptDigest. */
  receipt?: string | Uint8Array | Record<string, unknown>;
  receiptDigest?: string;
  digestMethod?: PaymentDigestMethod;
  protocol: PaymentProtocol;
  /** The digest of the mandate RECORD this settles. */
  settles: string;
  settledAt: IsoTime;
  status?: string;
  createdAt?: IsoTime;
}
export function buildMandate(args: MandateArgs): Promise<Record<string, unknown>>;
export function buildSettlement(args: SettlementArgs): Promise<Record<string, unknown>>;
/** An answer of GET /v1/proofs/inclusion/{digest}. */
export interface InclusionProofAnswer {
  digest: string;
  leaf_index: number;
  tree_size: number;
  root_hash: string;
  audit_path: string[];
  checkpoint?: string | null;
  checkpoint_at?: string;
}
export function verifyInclusionProof(digestHex: string, index: number, size: number, path: string[], rootHex: string): Promise<boolean>;
export interface OrderCheck {
  ok: boolean;
  checks: { check: string; ok: boolean | null }[];
}
/** Offline: was the mandate record in the log before the settlement that names it? */
export function verifyMandateOrder(args: { mandateProof: InclusionProofAnswer; settlementProof: InclusionProofAnswer; mandateEarlyProof?: InclusionProofAnswer; settlementRecord?: string | Uint8Array }): Promise<OrderCheck>;

export interface SigstoreProvenanceArgs {
  /** A Sigstore bundle (v0.1 to v0.3) or an OpenSSF Model Signing model.sig, as JSON or text. */
  bundle: Record<string, unknown> | string;
  creator: string;
  model: string;
  /** A sha256 the bundle signs; defaults to the first (the OMS manifest digest). */
  artifactDigest?: string;
  artifactType?: string;
  version?: string;
  title?: string;
  /** PEM public key, only for a bundle signed by a bare key. */
  publicKeyPem?: string;
  lineage?: string[];
  createdAt?: IsoTime;
}
/** The sha256 digests a Sigstore bundle signs. */
export function sigstoreSignedDigests(bundle: Record<string, unknown>): string[];
/** A provenance record with the bundle as its verified `sigstore` attachment. */
export function buildSigstoreProvenance(args: SigstoreProvenanceArgs): Record<string, unknown>;

export interface BindingResult {
  digest: string;
  kind: IdentityKind;
  subject: string;
  state: "verified";
  verified_at: string;
  verified_by: { method: "key" | "domain" | "github"; key_id?: string; domain?: string; github_owner?: string };
  evidence: string;
  url: string;
}

export interface RotateResult {
  key_id: string;
  version: number;
  /** "pending" during the waiting period, "active" when the delay is zero. */
  status: "pending" | "active";
  active_from: string;
  delay_seconds: number;
  authorized_by: string;
  /** Keys revoked by this call (delay zero only). */
  revoked: string[];
  /** Keys that stop signing when the new key goes live (plans with one active key). */
  replaces: string[];
  note?: string;
}

export interface KeyEntry {
  key_id: string;
  publisher: string;
  version: number;
  algorithm: string;
  alg: string;
  status: "active" | "pending" | "revoked";
  public_jwk: Jwk;
  created_at: string;
  active_from: string;
  revoked_at: string | null;
}

export interface PublishResult {
  digest: string;
  url: string;
  log_index?: number;
  duplicate?: boolean;
}

export class AisotClient {
  origin: string;
  token: string | null;
  keyId: string | null;
  privateJwk: Jwk | null;
  constructor(opts?: AisotClientOptions);
  registerPublisher(args: { id: string; name: string; publicJwk: Jwk; privateJwk?: Jwk; klass?: string; domain?: string; idempotencyKey?: string }): Promise<RegisterResult>;
  verifyDomain(opts?: { idempotencyKey?: string }): Promise<{ publisher_id: string; domain: string; domain_verified: boolean; already_verified?: boolean }>;
  /** POST /v1/publishers/domain. Signed by the client key (keyId + privateJwk), which must be active for the publisher. A change resets domain_verified to false. */
  setDomain(domain: string, opts?: { publisherId?: string; issuedAt?: string; idempotencyKey?: string }): Promise<{ publisher_id: string; domain: string; domain_verified: boolean; changed: boolean; previous?: string | null; verify?: { txt_name: string; txt_value: string; then: string } }>;
  /** POST /v1/keys. The body { public_jwk, issued_at } (issued_at is now, so the registry can refuse a replayed request) is signed by privateJwk (the NEW key) and by the current active key (currentKeyId + currentPrivateJwk, defaulting to the client's keyId and privateJwk). A pending key (status "pending" until active_from) is held in pendingKey and the client keeps signing with the current key; call usePendingKey() after active_from. An active key is used at once. */
  rotateKey(args: { publicJwk: Jwk; privateJwk: Jwk; currentKeyId?: string; currentPrivateJwk?: Jwk; idempotencyKey?: string }): Promise<RotateResult>;
  /** The key from a pending rotation, until usePendingKey() switches to it. */
  pendingKey: { keyId: string; privateJwk: Jwk; activeFrom: string } | null;
  /** Switch to pendingKey once its activeFrom has passed. True when it switched. */
  usePendingKey(now?: number): boolean;
  /** Revoke a key, active or pending: POST /v1/keys/{version}/revoke with body { key_id } signed by ANOTHER active key (a token alone revokes nothing). */
  revokeKey(args: { keyId: string; currentKeyId?: string; currentPrivateJwk?: Jwk; idempotencyKey?: string }): Promise<{ key_id: string; status: string; cancelled?: boolean; authorized_by: string; note: string }>;
  /** Cancel a pending rotation: POST /v1/keys/{version}/revoke with body { key_id } signed by another active key. */
  cancelRotation(args?: { keyId?: string; currentKeyId?: string; currentPrivateJwk?: Jwk; idempotencyKey?: string }): Promise<{ key_id: string; status: string; cancelled?: boolean; authorized_by?: string; note: string }>;
  /** POST /v1/keys/delay: the publisher's own rotation waiting period, 0 up to the default; applies after the delay in force now (effective_at). */
  setKeyDelay(delaySeconds: number, opts?: { publisherId?: string; issuedAt?: string; idempotencyKey?: string }): Promise<{ publisher_id: string; delay_seconds: number; delay_in_force_seconds: number; effective_at: string; authorized_by: string; note: string }>;
  /** GET /v1/keys/{publisher}: the public key directory with status (active, pending, revoked) and active_from. */
  keys(publisherId?: string): Promise<{ count: number; keys: KeyEntry[] }>;
  /** GET /v1/agent-status with each record behind it checked (sha256 and signature). */
  agentStatus(args: { publisher: string; versionId?: string; digest?: string; thumbprint?: string; check?: boolean }): Promise<AgentStatusResult>;
  /** GET /v1/authority-status with each record behind it checked. */
  authorityStatus(args: { publisher: string; jtiSha256?: string; mandateId?: string; check?: boolean }): Promise<AuthorityStatusResult>;
  /** GET /v1/model/state/{type}/{key}: the world model state receipt of "<type>:<key>". */
  getState(entity: string, opts?: { asOf?: number | string }): Promise<ModelReceipt & { entity: string; state: string; facts: Record<string, unknown>; reasons: ModelReason[] }>;
  /** GET /v1/model/assess: rely, check or do_not_rely, with reasons, terms owed and proof. */
  assess(args: { digest?: string; asset?: string; asOf?: number | string }): Promise<AssessResult>;
  /** GET /v1/model/impact: exactly one of key (with optional since), agentVersion, erratum. */
  getImpact(args: { key?: string; since?: string; agentVersion?: string; erratum?: string; asOf?: number | string }): Promise<ModelReceipt>;
  /** GET /v1/model/changes: one page of the state change feed. */
  modelChanges(args?: { cursor?: string; entity?: string; type?: string }): Promise<ModelChangesPage>;
  /** GET /v1/model/diff: one entity's diff between two as_of points, with the consistency proof. */
  modelDiff(entity: string, args: { from: number | string; to?: number | string }): Promise<ModelDiff>;
  /** POST /v1/keys/recover/challenge (verified domain only): the one-time TXT value to publish. */
  startKeyRecovery(args?: { idempotencyKey?: string }): Promise<{ nonce: string; txt_name: string; txt_value: string; expires_at: string }>;
  /** POST /v1/keys/recover. Needs the TXT from startKeyRecovery() to be live. Revokes every other active key. */
  recoverKey(args: { publicJwk: Jwk; privateJwk: Jwk; nonce: string; idempotencyKey?: string }): Promise<{ key_id: string; version: number; status: string; active_from: string; revoked: string[]; method: string; domain: string }>;
  authenticate(clientId: string, clientSecret: string, scope?: string): Promise<{ access_token: string; expires_in: number; scope: string }>;
  publish(record: Record<string, unknown>, opts?: { idempotencyKey?: string }): Promise<PublishResult>;
  publishIncident(args: IncidentArgs, opts?: { idempotencyKey?: string }): Promise<PublishResult>;
  publishEvidence(args: EvidenceArgs, opts?: { idempotencyKey?: string }): Promise<PublishResult>;
  publishCheckpoint(args: CheckpointArgs, opts?: { idempotencyKey?: string }): Promise<PublishResult>;
  /** Build and publish an identity binding record (see buildIdentity). */
  publishIdentity(args: IdentityArgs, opts?: { idempotencyKey?: string }): Promise<PublishResult>;
  /** Build and publish a mandate record (see buildMandate). */
  publishMandate(args: MandateArgs, opts?: { idempotencyKey?: string }): Promise<PublishResult>;
  /** Build and publish a settlement record (see buildSettlement). */
  publishSettlement(args: SettlementArgs, opts?: { idempotencyKey?: string }): Promise<PublishResult>;
  /** Fetch the proofs for a settlement and its mandate and run verifyMandateOrder. */
  checkMandateOrder(settlementDigest: string): Promise<OrderCheck>;
  /** POST /v1/identity-bindings/verify: run the binding's check; appends identity.verified on success. */
  verifyBinding(digest: string, opts?: { idempotencyKey?: string }): Promise<BindingResult>;
  provenanceRecord(args: { artifactDigest: string; artifactType?: string; version?: string; creator: string; model: string; inputs?: string[]; lineage?: string[] }): Record<string, unknown>;
  verify(digest: string): Promise<{ record: unknown; registry: { publisher: string; key_id: string; verified: boolean }; signature_verifies: boolean }>;
  verifyBatch(digests: string[]): Promise<{ checked: number; present: number; results: unknown[] }>;
  publishSourceClaim(args: { sourceId: string; method: string; proof: string }): Promise<unknown>;
  publishTerms(args: { sourceId: string; licenseId: string }): Promise<unknown>;
  publishErratum(args: { recordDigest: string; correction: string; claimId?: string }): Promise<unknown>;
  /** SCRAPI POST /entries: receipt is the COSE receipt on 201, null on 202 (pending). */
  registerStatement(statement: Uint8Array, opts?: { respondAsync?: boolean }): Promise<{ status: 201 | 202; location: string | null; entryId: string | null; receipt: Uint8Array | null }>;
  /** SCRAPI GET /entries/{id}: the COSE receipt, or null while pending. */
  receipt(entryId: string): Promise<Uint8Array | null>;
}

/** Client-side pacing defaults for anchorChain. */
export const ANCHOR_DEFAULTS: Readonly<{ intervalMs: number; timeoutMs: number; maxAttempts: number; backoffBaseMs: number; backoffMaxMs: number }>;

/** An outside chain's head: its entry count and the hash of its last entry. */
export interface ChainHead {
  /** Overrides AnchorChainOptions.logId for this head. */
  logId?: string;
  /** Entries in the chain (halo-record: record count; agentproofs: last sequence). */
  size: number;
  /** Lowercase sha256 hex of the last entry (the chain head). */
  headHash: string;
}

export interface AnchorAlarm {
  kind: "rollback" | "fork";
  /** "registry": ingest refused the record. "local": the chain went back from a head this helper anchored. */
  source: "registry" | "local";
  logId: string;
  size: number;
  headHash: string;
  last: { size: number; headHash: string } | null;
  message: string;
}

export type AnchorTickResult =
  | { status: "anchored"; logId: string; size: number; headHash: string; digest: string; duplicate: boolean }
  | { status: "already-anchored"; logId: string; size: number; headHash: string }
  | { status: "unchanged"; size: number }
  | { status: "empty" }
  | { status: "deferred"; until?: string; error?: unknown }
  | { status: "error"; error: unknown }
  | { status: "running" | "stopped" | "alarmed" }
  | ({ status: "alarm" } & AnchorAlarm);

export interface AnchorChainOptions {
  /** A handle for the chain (never a person). getHead() may return its own. */
  logId?: string;
  /** "sha256-chain" (default) for a linked hash chain, or "rfc6962-sha256" for a Merkle tree. */
  algorithm?: "rfc6962-sha256" | "sha256-chain";
  /** Read the chain head now; null when the chain is empty. */
  getHead: () => ChainHead | null | Promise<ChainHead | null>;
  /** The publisher signing key. */
  signer: { keyId: string; privateJwk: Jwk };
  /** A Tier-2 token, or clientId + clientSecret to mint (and re-mint) one. */
  token?: string;
  clientId?: string;
  clientSecret?: string;
  origin?: string;
  fetch?: typeof fetch;
  /** Time between ticks; 0 starts no timer. Default ANCHOR_DEFAULTS.intervalMs. */
  intervalMs?: number;
  timeoutMs?: number;
  maxAttempts?: number;
  backoffBaseMs?: number;
  backoffMaxMs?: number;
  /** The last head you anchored for this log (from an earlier run), if known. */
  previous?: { size: number; headHash: string };
  /** Called once on a rollback or fork; the helper then stops for good. */
  onAlarm?: (alarm: AnchorAlarm) => void;
  onAnchor?: (result: AnchorTickResult) => void;
  onError?: (err: unknown) => void;
  /** Unref the timer so it never holds a Node process open (default true). */
  unref?: boolean;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

export interface ChainAnchor {
  tick(): Promise<AnchorTickResult>;
  stop(): void;
  readonly state: "running" | "stopped" | "alarmed";
  readonly last: { size: number; headHash: string } | null;
}

/** Post an outside hash chain's head to the registry on a timer as a checkpoint record. */
export function anchorChain(opts: AnchorChainOptions): ChainAnchor;
/** The Idempotency-Key anchorChain sends for one head. */
export function anchorIdempotencyKey(logId: string, treeSize: number, headHash: string): Promise<string>;

export default AisotClient;

/** Agent records (add-aisot-agent-registry). */
export type AgentRecordStatus = "active" | "pending_review" | "revoked" | "withdrawn" | "unknown";
export interface RecordCheck {
  digest: string;
  ok: boolean;
}
export interface AgentStatusResult {
  status: AgentRecordStatus;
  publisher: string;
  subject?: string;
  agent_id?: string;
  version_id?: string;
  digest?: string;
  records: string[];
  revoked_by?: string;
  reason_code?: string;
  revoked_at?: string;
  history: { digest: string; profile: string; at: string; url: string; [k: string]: unknown }[];
  gaps: { from: string; to?: string; withdrawal: string; resumption?: string }[];
  same_operator: boolean;
  operator?: string;
  same_operator_note?: string;
  checks?: RecordCheck[];
  signatures_ok?: boolean;
}
export interface AuthorityStatusResult {
  status: "active" | "consumed" | "revoked" | "expired" | "exhausted" | "pending_signatures" | "withdrawn" | "unknown";
  publisher: string;
  subject?: string;
  agent_version_id?: string;
  period_end?: string;
  expires_at?: string;
  record?: string;
  records: string[];
  revoked_by?: string;
  reason_code?: string;
  revoked_at?: string;
  same_operator: boolean;
  operator?: string;
  same_operator_note?: string;
  checks?: RecordCheck[];
  signatures_ok?: boolean;
}

/** World model receipts (spec/world-model.md): pinned to a signed checkpoint. */
export interface ModelReceipt {
  type: string;
  rules: string;
  as_of: { tree_size: number; root_hash: string; checkpoint_at: string };
  relied_on: string[];
  events_relied_on: string[];
  receipt_sha256: string;
  [field: string]: unknown;
}

export interface ModelReason {
  code: string;
  message: string;
  digest?: string;
}

export interface AssessResult extends ModelReceipt {
  type: "aisot-assess-receipt-v1";
  record: string | null;
  verdict: "rely" | "check" | "do_not_rely";
  reasons: (ModelReason & { effect: "check" | "do_not_rely" })[];
  state: string;
  facts: Record<string, unknown>;
  terms_owed: { source: string; license: string; terms_id: string; terms_digest: string | null; offered_by: string | null; claim_verified: boolean; claimed_by: string[] }[];
  proof: {
    checkpoint: { tree_size: number; root_hash: string; checkpoint_at: string };
    state_receipt: { entity: string; receipt_sha256: string; path: string } | null;
    export: { method: "POST"; path: "/v1/export"; body: { digests: string[] }; truncated: boolean };
  };
  notes: string[];
  /** Rule results and freshness (add-wm-rule-results). Beside the hashed
   *  fields: to check receipt_sha256, remove it and `explain`, then hash the
   *  JCS of the rest. */
  explain: AssessExplain;
}

export type AssessRule = "signature" | "key_state" | "seal" | "errata" | "agent_status" | "terms";

export interface AssessRuleResult {
  rule: AssessRule;
  /** pass, the verdict the rule's reasons force, or not_run when an earlier rule ended the answer. */
  result: "pass" | "check" | "do_not_rely" | "not_run";
  codes: string[];
  message: string;
  /** Record digests the rule read. */
  relied_on: string[];
  /** Event rows the rule read (event:<table>:<id>). */
  events_relied_on: string[];
}

export interface AssessExplain {
  rules: AssessRuleResult[];
  freshness: {
    tree_size: number;
    checkpoint_at: string;
    t_from?: "anchor";
    checkpoint_path: string;
    /** Independent witness cosignatures stored for that checkpoint now. */
    witness_cosignatures: number;
    witness_required: number;
    quorum_met: boolean;
  };
}

export interface ModelChange {
  seq: number;
  at: string;
  tree_size_hint: number | null;
  entity: string;
  field: string;
  from: string | null;
  to: string | null;
  cause: string;
}

export interface ModelDiffSide {
  as_of: { tree_size: number; root_hash: string; checkpoint_at: string; t_from?: "anchor" };
  pin: string;
  state: string;
  reasons: ModelReason[];
  facts: Record<string, unknown>;
}

export interface ModelDiffLink {
  side: "out" | "in";
  rel: string;
  entity: string;
  origin: string;
  closed_by?: string | null;
}

export interface ModelDiff extends ModelReceipt {
  type: "aisot-model-diff-v1";
  entity: string;
  from: ModelDiffSide;
  to: ModelDiffSide;
  state_changed: boolean;
  links: { added: ModelDiffLink[]; closed: ModelDiffLink[] };
  events: Omit<ModelChange, "entity">[];
  truncated: boolean;
  max_items: number;
  consistency: { algorithm: "rfc6962-sha256"; from_tree_size: number; to_tree_size: number; from_root_hash: string; to_root_hash: string; proof: string[]; proof_path: string };
  notes: string[];
}

export interface ModelChangesPage {
  type: "aisot-model-changes-v1";
  changes: ModelChange[];
  next_cursor: string;
  has_more: boolean;
  page_size: number;
  latest_checkpoint: { tree_size: number; checkpoint_at: string } | null;
  notes: string[];
}
