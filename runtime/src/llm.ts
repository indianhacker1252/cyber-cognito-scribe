import { createOpenAICompatible } from "@ai-sdk/openai-compatible";
import { createGoogleGenerativeAI } from "@ai-sdk/google";
import { createRuntimeAIFetch } from "./gateway-fetch.js";

function gemini(model: string) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw new Error("GEMINI_API_KEY not set");
  // Native Google provider — the OpenAI-compat endpoint omits `index`
  // on tool_call deltas which breaks AI SDK 5 stream parsing.
  return createGoogleGenerativeAI({ apiKey: key })(model.replace(/^google\//, ""));
}

export function pickProvider(provider: string, model: string) {
  if (provider === "openai") {
    const key = process.env.OPENAI_API_KEY;
    if (!key) throw new Error("OPENAI_API_KEY not set");
    const p = createOpenAICompatible({
      name: "openai",
      baseURL: "https://api.openai.com/v1",
      headers: { Authorization: `Bearer ${key}` },
      supportsStructuredOutputs: true,
    });
    return p(model.replace(/^openai\//, ""));
  }
  // Self-hosted mode: no cloud AI gateway exists, so Gemini and cloud-model sessions run on the
  // model verified for the VPS key (see ensureGeminiModel), not the dashboard's default name.
  if (process.env.SELFHOST_AI === "gemini" && (provider === "gemini" || provider === "lovable" || !provider)) {
    return gemini(process.env.GEMINI_MODEL || "gemini-flash-latest");
  }
  if (provider === "gemini") return gemini(model);
  // default: lovable gateway
  const baseURL = process.env.SUPABASE_URL;
  const secret = process.env.RUNTIME_SECRET;
  if (!baseURL || !secret) throw new Error("SUPABASE_URL and RUNTIME_SECRET are required for cloud AI");
  const p = createOpenAICompatible({
    name: "lovable",
    baseURL: "https://ai.gateway.lovable.dev/v1",
    fetch: createRuntimeAIFetch(baseURL, secret),
  });
  return p(model);
}
