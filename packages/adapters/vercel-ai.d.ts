import type { AisotClient } from "@aisourceoftruth/sdk";

export interface AisotProvenanceOptions {
  /** Your publisher id (records name their creator). Required. */
  creator: string;
  /** Observe publish failures (publishing never fails the generation). */
  onError?: (err: unknown) => void;
  /** Block the generation on the publish and attach the record to
   *  providerMetadata.aisot.record. Default false (fire-and-forget). */
  await?: boolean;
}

/** Vercel AI SDK language-model middleware: publishes a provenance record per
 *  generation. Pass to wrapLanguageModel({ model, middleware }). */
export function aisotProvenance(client: AisotClient, options: AisotProvenanceOptions): {
  middlewareVersion: "v2";
  wrapGenerate: (args: { doGenerate: () => PromiseLike<Record<string, unknown>>; params?: Record<string, unknown> }) => Promise<Record<string, unknown>>;
};
