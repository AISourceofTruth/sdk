// LangChain adapter: a callback handler that publishes a provenance record per
// LLM generation (spec/sdk.md: a thin wrapper, under 30 lines of logic).
// Usage:
//   import { AisotCallbackHandler } from "@aisourceoftruth/adapters/langchain";
//   const llm = new ChatOpenAI({ callbacks: [new AisotCallbackHandler(client, { creator: "my-publisher" })] });
// Duck-typed against LangChain's BaseCallbackHandler surface, so this package
// needs no langchain dependency. Publishing never throws into the chain; pass
// { onError } to observe failures.

import { sha256Hex } from "@aisourceoftruth/sdk";

export class AisotCallbackHandler {
  constructor(client, { creator, onError } = {}) {
    if (!creator) throw new Error("AisotCallbackHandler requires { creator } (your publisher id)");
    this.name = "aisot-provenance";
    this.client = client;
    this.creator = creator;
    this.onError = onError;
    this.ignoreChain = true;
    this.ignoreAgent = true;
    this.ignoreRetriever = true;
  }

  async handleLLMEnd(output) {
    try {
      const generations = (output.generations ?? []).flat();
      for (const g of generations) {
        const text = g.text ?? g.message?.content ?? "";
        if (!text) continue;
        const record = this.client.provenanceRecord({
          artifactDigest: await sha256Hex(String(text)),
          artifactType: "text/plain",
          creator: this.creator,
          model: output.llmOutput?.model_name || output.llmOutput?.modelName || "unknown-model",
        });
        await this.client.publish(record);
      }
    } catch (err) {
      if (this.onError) this.onError(err);
    }
  }
}
