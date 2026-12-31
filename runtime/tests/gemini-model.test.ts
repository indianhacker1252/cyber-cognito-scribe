import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { chooseGeminiModel, ensureGeminiModel, rankGeminiModels } from '../src/gemini-model';

const read = (p: string) => readFileSync(new URL(`../../${p}`, import.meta.url), 'utf8');

describe('Gemini model available to the VPS key', () => {
  it('keeps the configured model when the key can use it', () => {
    expect(chooseGeminiModel('gemini-2.5-flash', ['models/gemini-2.5-flash', 'models/gemini-3.0-flash']).model).toBe('gemini-2.5-flash');
  });
  it('replaces a retired configured model with the newest stable Flash', () => {
    const r = chooseGeminiModel('gemini-2.0-flash-exp', ['models/gemini-2.5-flash-lite', 'models/gemini-2.5-flash', 'models/gemini-3.0-flash-preview', 'models/gemini-2.5-pro']);
    expect(r.model).toBe('gemini-2.5-flash');
    expect(r.reason).toContain('not available');
  });
  it('never picks image, speech or embedding models', () => {
    expect(rankGeminiModels(['models/gemini-2.5-flash-image', 'models/gemini-2.5-flash-preview-tts', 'models/gemini-2.5-pro'])).toEqual(['gemini-2.5-pro']);
  });
  it('fails clearly when the key lists no usable model', () => {
    expect(() => chooseGeminiModel('x', ['models/embedding-001'])).toThrow(/no usable text models/);
  });
  it('sets GEMINI_MODEL from the provider list at startup', async () => {
    process.env.SELFHOST_AI = 'gemini'; process.env.GEMINI_API_KEY = 'k'; process.env.GEMINI_MODEL = 'gemini-2.0-flash-exp';
    const fake = (async () => new Response(JSON.stringify({ models: [{ name: 'models/gemini-2.5-flash', supportedGenerationMethods: ['generateContent'] }] }))) as typeof fetch;
    expect(await ensureGeminiModel(() => {}, fake)).toBe('gemini-2.5-flash');
    expect(process.env.GEMINI_MODEL).toBe('gemini-2.5-flash');
  });
  it('self-hosted sessions ignore the dashboard default model name', () => {
    expect(read('runtime/src/llm.ts')).toMatch(/SELFHOST_AI === "gemini" && \(provider === "gemini" \|\| provider === "lovable"/);
  });
});

describe('self-hosted scanner limits', () => {
  it('gives scanner workers more than the 2s default CPU budget', () => {
    const router = read('deploy/selfhost/functions-main/index.ts');
    expect(router).toMatch(/cpuTimeHardLimitMs: 5 \* 60 \* 1000/);
    expect(router).toMatch(/memoryLimitMb: 256/);
  });
  it('recon checkpoints endpoints before JS analysis and refuses overlapping runs', () => {
    const recon = read('supabase/functions/recon-engine/index.ts');
    expect(recon.indexOf('Checkpoint: saved')).toBeLessThan(recon.indexOf('Step 5: JS File Analysis'));
    expect(recon).toContain('recon_already_running');
  });
});
