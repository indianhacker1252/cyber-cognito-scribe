// Resolves a Gemini model that the VPS owner's own key can actually use.
// Google retires model names for new keys (e.g. gemini-2.5-flash, gemini-2.0-flash-exp),
// so a hard-coded name makes every scan session and watcher review fail.
type Fetch = typeof fetch;
let cached: string | null = null;

const strip = (name: string) => name.replace(/^models\//, "").replace(/^google\//, "");

/** Ranks usable text models: stable Flash first, newest version first; Lite, preview and special-purpose models last. */
export function rankGeminiModels(names: string[]): string[] {
  const usable = names.map(strip).filter(n => /^gemini-/.test(n) && !/(image|tts|audio|live|embedding|vision|aqa|computer-use|native)/i.test(n));
  const version = (n: string) => Number(n.match(/^gemini-(\d+(?:\.\d+)?)/)?.[1] ?? 0);
  const score = (n: string) =>
    (/flash/.test(n) ? 0 : 100) + (/lite/.test(n) ? 20 : 0) + (/(preview|exp|thinking)/.test(n) ? 10 : 0) + (/-\d{3,}$/.test(n) ? 1 : 0);
  return [...usable].sort((a, b) => score(a) - score(b) || version(b) - version(a) || a.localeCompare(b));
}

export function chooseGeminiModel(configured: string | undefined, available: string[]): { model: string; reason: string } {
  const names = available.map(strip);
  const wanted = configured ? strip(configured) : "";
  if (wanted && names.includes(wanted)) return { model: wanted, reason: "configured model is available" };
  const best = rankGeminiModels(names)[0];
  if (!best) throw new Error("Your Gemini key lists no usable text models; check the key in Google AI Studio");
  return { model: best, reason: wanted ? `configured model ${wanted} is not available to this key` : "no model configured" };
}

export async function listGeminiModels(key: string, fetchFn: Fetch = fetch): Promise<string[]> {
  const names: string[] = [];
  let page = "";
  for (let i = 0; i < 5; i++) {
    const url = `https://generativelanguage.googleapis.com/v1beta/models?pageSize=200${page ? `&pageToken=${page}` : ""}`;
    const r = await fetchFn(url, { headers: { "x-goog-api-key": key }, signal: AbortSignal.timeout(8000) });
    if (!r.ok) throw new Error(`Gemini model list rejected (HTTP ${r.status}); check GEMINI_API_KEY`);
    const body: any = await r.json();
    for (const m of body.models ?? []) if ((m.supportedGenerationMethods ?? []).includes("generateContent")) names.push(m.name);
    if (!body.nextPageToken) break;
    page = body.nextPageToken;
  }
  return names;
}

/** Call once at startup; afterwards pickProvider uses process.env.GEMINI_MODEL. */
export async function ensureGeminiModel(log: (m: string) => void = console.log, fetchFn: Fetch = fetch): Promise<string | null> {
  if (cached) return cached;
  const key = process.env.GEMINI_API_KEY;
  if (process.env.SELFHOST_AI !== "gemini" || !key) return null;
  try {
    const { model, reason } = chooseGeminiModel(process.env.GEMINI_MODEL, await listGeminiModels(key, fetchFn));
    process.env.GEMINI_MODEL = model;
    cached = model;
    log(`[ai] using Gemini model ${model} (${reason})`);
    return model;
  } catch (e) {
    log(`[ai] could not verify Gemini model: ${e instanceof Error ? e.message : String(e)}`);
    return null;
  }
}
