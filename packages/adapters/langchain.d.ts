import type { AisotClient } from "@aisourceoftruth/sdk";

export interface AisotCallbackOptions {
  /** Your publisher id (records name their creator). Required. */
  creator: string;
  /** Observe publish failures (publishing never throws into the chain). */
  onError?: (err: unknown) => void;
}

/** LangChain callback handler: publishes a provenance record per LLM
 *  generation. Duck-typed against BaseCallbackHandler; no langchain dep. */
export class AisotCallbackHandler {
  name: string;
  ignoreChain: boolean;
  ignoreAgent: boolean;
  ignoreRetriever: boolean;
  constructor(client: AisotClient, options: AisotCallbackOptions);
  handleLLMEnd(output: {
    generations?: Array<Array<{ text?: string; message?: { content?: string } }>>;
    llmOutput?: { model_name?: string; modelName?: string };
  }): Promise<void>;
}
