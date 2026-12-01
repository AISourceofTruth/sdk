# @aisourceoftruth/adapters

Thin framework adapters for [aisourceoftruth.com](https://aisourceoftruth.com):
publish a provenance record per generation, through the public front door,
with the digest of the exact generated text. Each adapter is deliberately
under 30 lines of logic (spec/sdk.md).

```sh
npm install @aisourceoftruth/adapters @aisourceoftruth/sdk
```

## Vercel AI SDK (middleware)

```js
import { wrapLanguageModel } from "ai";
import { AisotClient } from "@aisourceoftruth/sdk";
import { aisotProvenance } from "@aisourceoftruth/adapters/vercel-ai";

const client = new AisotClient({ origin, token, keyId, privateJwk });
const model = wrapLanguageModel({
  model: yourModel,
  middleware: aisotProvenance(client, { creator: "my-publisher" }),
});
// every generateText/streamText result is attested on the registry
```

Fire-and-forget by default (publishing never blocks or fails a generation);
pass `{ await: true }` to attach the published record to
`providerMetadata.aisot.record`, and `{ onError }` to observe failures.

## LangChain (callback handler)

```js
import { AisotCallbackHandler } from "@aisourceoftruth/adapters/langchain";

const llm = new ChatOpenAI({
  callbacks: [new AisotCallbackHandler(client, { creator: "my-publisher" })],
});
```

Both adapters are duck-typed: no dependency on `ai` or `langchain`.
