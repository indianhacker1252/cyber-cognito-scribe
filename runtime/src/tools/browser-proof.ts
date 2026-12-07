// Deterministic Playwright Proof Oracle with Screenshot Evidence
// Executes payloads in a real browser and captures proof artifacts:
// - XSS: triggers dialog, captures screenshot + console
// - CSRF: submits forged form in isolated context, verifies state mutation
// - DOM clobbering / prototype pollution: evaluates JS expressions
import { z } from "zod";
import { tool } from "ai";
import { chromium, type Browser, type Page } from "playwright";
import { emit, metric } from "../db.js";
import { checkCancellation, closeOnAbort, requestSignal } from "../cancellation.js";

let proofBrowser: Browser | null = null;

async function getBrowser(): Promise<Browser> {
  checkCancellation();
  if (!proofBrowser) {
    proofBrowser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  }
  return closeOnAbort(proofBrowser);
}

export async function closeProofBrowser() {
  if (proofBrowser) { await proofBrowser.close(); proofBrowser = null; }
}

// ---- XSS Proof ----
const xssProofSchema = z.object({
  proof_type: z.literal("xss"),
  url: z.string().url().describe("URL with the XSS payload embedded"),
  wait_ms: z.number().int().min(500).max(10000).default(2000),
  interaction: z.object({
    selector: z.string().optional().describe("CSS selector to click after page load (for stored/DOM XSS)"),
    input_selector: z.string().optional().describe("Input field to type payload into"),
    input_value: z.string().optional(),
  }).optional(),
});

async function proveXss(args: z.infer<typeof xssProofSchema>) {
  const browser = await getBrowser();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } });
  const page = await ctx.newPage();
  const consoleLogs: string[] = [];
  let dialogFired = false;
  let dialogText = "";

  page.on("console", m => consoleLogs.push(`[${m.type()}] ${m.text()}`.slice(0, 300)));
  page.on("dialog", async d => {
    dialogFired = true;
    dialogText = d.message();
    await d.dismiss().catch(() => {});
  });

  try {
    await page.goto(args.url, { waitUntil: "domcontentloaded", timeout: 15000 });

    // Optional interaction (type into field, click button)
    if (args.interaction?.input_selector && args.interaction?.input_value) {
      await page.fill(args.interaction.input_selector, args.interaction.input_value);
    }
    if (args.interaction?.selector) {
      await page.click(args.interaction.selector).catch(() => {});
    }

    await page.waitForTimeout(args.wait_ms);

    // Take screenshot as base64
    const screenshotBuf = await page.screenshot({ type: "png" });
    const screenshotB64 = screenshotBuf.toString("base64");

    // Check for DOM-based XSS markers
    const html = await page.content();
    const scriptReflected = /<script[^>]*>[^<]*cs_xss_|<img[^>]+onerror\s*=/i.test(html);
    const domXssMarker = await page.evaluate(() => {
      return !!(window as any).__cs_xss_proof || !!(document as any).__cs_xss_proof;
    }).catch(() => false);

    const proven = dialogFired || scriptReflected || domXssMarker;

    return {
      ok: proven,
      proof_type: "xss",
      dialog_fired: dialogFired,
      dialog_text: dialogText,
      script_reflected: scriptReflected,
      dom_marker: domXssMarker,
      console_logs: consoleLogs.slice(0, 20),
      screenshot_b64: screenshotB64.slice(0, 50000), // cap at ~37KB image
      final_url: page.url(),
      reason: proven
        ? dialogFired ? "JS dialog fired" : scriptReflected ? "Script tag reflected unescaped" : "DOM XSS marker set"
        : "No dialog, no script reflection, no DOM marker",
    };
  } finally {
    await ctx.close();
  }
}

// ---- CSRF Proof ----
const csrfProofSchema = z.object({
  proof_type: z.literal("csrf"),
  target_url: z.string().url().describe("URL of the form action being forged"),
  method: z.enum(["POST", "PUT", "PATCH", "DELETE"]).default("POST"),
  form_data: z.record(z.string(), z.string()).describe("Form fields to submit"),
  verify_url: z.string().url().describe("URL to check for state mutation after submission"),
  verify_contains: z.string().describe("String that should appear in verify_url response if mutation succeeded"),
  cookies: z.string().optional().describe("Victim's cookies to include"),
});

async function proveCsrf(args: z.infer<typeof csrfProofSchema>) {
  const browser = await getBrowser();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } });
  const page = await ctx.newPage();

  try {
    // Build a forged HTML form on a data: URI (simulating cross-origin)
    const formFields = Object.entries(args.form_data)
      .map(([k, v]) => `<input name="${k}" value="${v}">`)
      .join("");
    const formHtml = `<html><body><form id="f" method="${args.method}" action="${args.target_url}">${formFields}</form><script>document.getElementById('f').submit()</script></body></html>`;

    // Set victim cookies if provided
    if (args.cookies) {
      const pairs = args.cookies.split(";").map(s => s.trim()).filter(Boolean);
      const domain = new URL(args.target_url).hostname;
      for (const pair of pairs) {
        const eq = pair.indexOf("=");
        if (eq > 0) {
          await ctx.addCookies([{
            name: pair.slice(0, eq).trim(),
            value: pair.slice(eq + 1).trim(),
            domain,
            path: "/",
          }]);
        }
      }
    }

    // Submit the forged form
    await page.setContent(formHtml, { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(2000);

    const submitScreenshot = await page.screenshot({ type: "png" });

    // Verify state mutation
    await page.goto(args.verify_url, { waitUntil: "domcontentloaded", timeout: 10000 });
    await page.waitForTimeout(1000);
    const verifyContent = await page.content();
    const mutated = verifyContent.includes(args.verify_contains);

    const verifyScreenshot = await page.screenshot({ type: "png" });

    return {
      ok: mutated,
      proof_type: "csrf",
      state_mutated: mutated,
      reason: mutated
        ? `State mutation confirmed: "${args.verify_contains}" found after forged form submission`
        : `No state mutation: "${args.verify_contains}" not found in verification page`,
      submit_screenshot_b64: submitScreenshot.toString("base64").slice(0, 50000),
      verify_screenshot_b64: verifyScreenshot.toString("base64").slice(0, 50000),
    };
  } finally {
    await ctx.close();
  }
}

// ---- Auth Bypass Proof ----
const authBypassProofSchema = z.object({
  proof_type: z.literal("auth_bypass"),
  protected_url: z.string().url().describe("URL that should require authentication"),
  bypass_headers: z.record(z.string(), z.string()).optional().describe("Headers for the bypass attempt"),
  expect_content: z.string().optional().describe("Content that proves access to protected data"),
});

async function proveAuthBypass(args: z.infer<typeof authBypassProofSchema>) {
  const browser = await getBrowser();
  const ctx = await browser.newContext({
    viewport: { width: 1280, height: 720 },
    extraHTTPHeaders: args.bypass_headers ?? {},
  });
  const page = await ctx.newPage();

  try {
    await page.goto(args.protected_url, { waitUntil: "domcontentloaded", timeout: 15000 });
    await page.waitForTimeout(1500);

    const html = await page.content();
    const title = await page.title();
    const screenshot = await page.screenshot({ type: "png" });

    const loginPattern = /login|sign\s*in|unauthori[sz]ed|forbidden|403|401/i;
    const isLoginPage = loginPattern.test(html.slice(0, 3000)) || loginPattern.test(title);
    const hasProtectedContent = args.expect_content ? html.includes(args.expect_content) : !isLoginPage && html.length > 1000;

    return {
      ok: hasProtectedContent,
      proof_type: "auth_bypass",
      is_login_page: isLoginPage,
      has_protected_content: hasProtectedContent,
      page_title: title,
      body_length: html.length,
      screenshot_b64: screenshot.toString("base64").slice(0, 50000),
      reason: hasProtectedContent
        ? "Protected content accessible without valid auth"
        : "Page shows login/auth wall — bypass failed",
    };
  } finally {
    await ctx.close();
  }
}

// ---- Combined tool ----
const browserProofSchema = z.discriminatedUnion("proof_type", [
  xssProofSchema,
  csrfProofSchema,
  authBypassProofSchema,
]);

export function buildBrowserProofTool(sessionId: string, targetId: string) {
  return tool({
    description:
      "Deterministic browser-based proof oracle. Executes payloads in a real Chromium instance and captures " +
      "screenshot evidence + DOM state. Supports XSS (dialog detection, script reflection), CSRF (forged form " +
      "submission + state mutation verification), and Auth Bypass (protected page access without credentials). " +
      "Returns base64 screenshots as evidence. Use AFTER identifying a potential vuln — this PROVES it.",
    inputSchema: browserProofSchema,
    execute: async (args) => {
      checkCancellation();
      await metric(sessionId, targetId, "browser_proof_calls", 1, { type: args.proof_type });

      let result: any;
      switch (args.proof_type) {
        case "xss":
          result = await proveXss(args);
          break;
        case "csrf":
          result = await proveCsrf(args);
          break;
        case "auth_bypass":
          result = await proveAuthBypass(args);
          break;
      }

      await emit(sessionId, targetId, "critique", {
        stage: "browser_proof",
        proof_type: args.proof_type,
        ok: result.ok,
        reason: result.reason,
      });

      if (result.ok) {
        await metric(sessionId, targetId, "browser_proofs_confirmed", 1, { type: args.proof_type });
      }

      return result;
    },
  });
}
