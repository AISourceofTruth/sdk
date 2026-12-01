// Type declarations for @aisourceoftruth/sdk/c2pa.

/** The pinned C2PA soft binding algorithm list (the registry pins the same). */
export declare const C2PA_SOFT_BINDING_ALGS: readonly string[];
export declare const C2PA_SOFT_BINDINGS_MAX: number;
export declare const C2PA_SOFT_BINDING_VALUE_MAX_BYTES: number;

export declare class C2paError extends Error {
  constructor(message: string);
}

export declare class CborTag {
  constructor(tag: number, value: unknown);
  tag: number;
  value: unknown;
}

export interface SoftBinding {
  alg: string;
  /** The soft binding value bytes as standard base64. */
  value: string;
}

export interface C2paValidation {
  /** "Valid": the claim signature checks against its x5chain certificate and
   *  no checked hash mismatched. "Invalid": a check failed. "Unknown": the
   *  signature could not be checked. Never "Trusted": no trust list ships. */
  state: "Valid" | "Invalid" | "Unknown";
  trusted: false;
  claim_signature: "claimSignature.validated" | "claimSignature.mismatch" | null;
  signature_alg: string | null;
  assertion_hashes: { checked: number; mismatched: string[] };
  /** Soft binding assertions the claim does not reference (left out). */
  unreferenced_soft_bindings: string[];
  hard_binding: { label: string; checked: boolean; matches: boolean | null } | null;
  detail?: string;
  note: string;
}

export interface C2paManifest {
  /** "sha256:<hex>" of the active manifest superbox contents (C2PA 8.4.2.3). */
  manifest_digest: string;
  /** The active manifest's JUMBF label (urn:c2pa:... in C2PA 2.x). */
  manifest_label: string;
  manifest_count: number;
  claim_version: 1 | 2;
  instance_id: string | null;
  soft_bindings: SoftBinding[];
  validation: C2paValidation;
}

export interface C2paBlock {
  manifest_digest?: string;
  manifest_label?: string;
  instance_id?: string;
  soft_bindings?: SoftBinding[];
  /** Not serialized: soft bindings left out, and why. */
  readonly skipped: { alg: string; reason: string }[];
}

/** The manifest store bytes in a JPEG, PNG or raw .c2pa file, or null. */
export declare function extractManifestStore(file: Uint8Array | ArrayBuffer): Uint8Array | null;
/** Read the active manifest, locally. Resolves null when there is none. */
export declare function readC2paManifest(file: Uint8Array | ArrayBuffer): Promise<C2paManifest | null>;
/** The record's `c2pa` block from a read manifest, plus extra soft bindings. */
export declare function buildC2paBlock(manifest: C2paManifest | null, opts?: { softBindings?: { alg: string; value: string | Uint8Array }[] }): C2paBlock;
/** Decode one CBOR item (lenient key order, bounded). */
export declare function decodeCbor(bytes: Uint8Array): unknown;
/** The COSE Sig_structure for a COSE_Sign1 (RFC 9052 section 4.4). */
export declare function sigStructure(protectedBytes: Uint8Array, payload: Uint8Array): Uint8Array;
