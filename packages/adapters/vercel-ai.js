// Vercel AI SDK adapter: language-model middleware that publishes a provenance
// record per generation (spec/sdk.md: a thin wrapper, under 30 lines of logic).
// Usage:
//   import { wrapLanguageModel } from "ai";
//   import { aisotProvenance } from "@aisourceoftruth/adapters/vercel-ai";
//   const model = wrapLanguageModel({ model: openai("gpt-4o"), middleware: aisotProvenance(client, { creator: "my-publisher" }) });
// Publishing is fire-and-forget by default (never blocks or fails the
// generation); pass { onError } to observe failures, { await: true } to block.

import { sha256Hex } from "@aisourceoftruth/sdk";

export function aisotProvenance(client, { creator, onError, await: awaitPublish = false } = {}) {
  if (!creator) throw new Error("aisotProvenance requires { creator } (your publisher id)");
  return {
    middlewareVersion: "v2",
    wrapGenerate: async ({ doGenerate, params }) => {
      const result = await doGenerate();
      const text = (result.content ?? []).filter((p) => p.type === "text").map((p) => p.text).join("") || result.text || "";
      const publish = (async () => {
        const record = client.provenanceRecord({
          artifactDigest: await sha256Hex(text),
          artifactType: "text/plain",
          creator,
          model: result.response?.modelId || params?.model || "unknown-model",
        });
        return client.publish(record);
      })().catch((err) => {
        if (onError) onError(err);
        return null;
      });
      if (awaitPublish) result.providerMetadata = { ...result.providerMetadata, aisot: { record: await publish } };
      return result;
    },
  };
}
