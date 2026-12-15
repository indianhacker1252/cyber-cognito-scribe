// Deterministic Playwright Proof Oracle with Screenshot Evidence
// Executes payloads in a real browser and captures proof artifacts:
// - XSS: triggers dialog, captures screenshot + console
// - CSRF: submits forged form in isolated context, verifies state mutation
// - DOM clobbering / prototype pollution: evaluates JS expressions
import { z } from "zod";
import { tool } from "ai";
import { chromium, type Browser, type Page } from "playwright";
import { emit, metric } from "../db.js";
import { requireToolApproval } from "./approval.js";
import { checkCancellation, closeOnAbort } from "../cancellation.js";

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
  marker: z.string().min(8).max(128).describe("Unique marker in the payload's dialog or __cs_xss_proof value"),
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
    const domXssMarker = await page.evaluate((marker) => {
      return (window as any).__cs_xss_proof === marker || (document as any).__cs_xss_proof === marker;
    }, args.marker).catch(() => false);

    const proven = (dialogFired && dialogText === args.marker) || domXssMarker;

    return {
      ok: proven,
      proof_type: "xss",
      dialog_fired: dialogFired,
      dialog_text: dialogText,
      script_reflected: scriptReflected,
      dom_marker: domXssMarker,
      console_logs: consoleLogs.slice(0, 20),
      screenshot_b64: screenshotB64,
      final_url: page.url(),
      reason: proven
        ? dialogFired ? "JS dialog fired" : "DOM XSS marker set"
        : "No executed dialog or DOM marker (reflection alone is not proof)",
    };
  } finally {
    await ctx.close();
  }
}

// ---- CSRF Proof ----
const csrfProofSchema = z.object({
  proof_type: z.literal("csrf"),
  target_url: z.string().url().describe("URL of the form action being forged"),
  method: z.literal("POST").default("POST"),
  form_data: z.record(z.string(), z.string()).describe("Form fields to submit"),
  verify_url: z.string().url().describe("URL to check for state mutation after submission"),
  verify_contains: z.string().min(1).describe("String that should appear in verify_url response if mutation succeeded"),
  cookies: z.string().optional().describe("Victim's cookies to include"),
});

async function proveCsrf(args: z.infer<typeof csrfProofSchema>) {
  const browser = await getBrowser();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } });
  const page = await ctx.newPage();

  try {
    const escape = (value: string) => value.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    // An opaque-origin document provides a real cross-origin form submission.
    const formFields = Object.entries(args.form_data)
      .map(([k, v]) => `<input name="${escape(k)}" value="${escape(v)}">`)
      .join("");
    const formHtml = `<html><body><form id="f" method="${args.method}" action="${escape(args.target_url)}">${formFields}</form><script>document.getElementById('f').submit()</script></body></html>`;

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

    await page.goto(args.verify_url, { waitUntil: "domcontentloaded", timeout: 10000 });
    const before = await page.content();
    if (before.includes(args.verify_contains)) {
      return { ok: false, proof_type: "csrf", reason: "Marker already present in baseline; mutation not proven" };
    }
    // Submit from a separate opaque-origin document, not the target origin.
    await page.goto(`data:text/html,${encodeURIComponent(formHtml)}`, { waitUntil: "domcontentloaded", timeout: 15000 });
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
      submit_screenshot_b64: submitScreenshot.toString("base64"),
      verify_screenshot_b64: verifyScreenshot.toString("base64"),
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
  expect_content: z.string().min(1).describe("Content that proves access to protected data"),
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
    const hasProtectedContent = !isLoginPage && html.includes(args.expect_content);

    return {
      ok: hasProtectedContent,
      proof_type: "auth_bypass",
      is_login_page: isLoginPage,
      has_protected_content: hasProtectedContent,
      page_title: title,
      body_length: html.length,
      screenshot_b64: screenshot.toString("base64"),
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
      const approval = await requireToolApproval(targetId, "browser.proof", args);
      if (approval) return approval;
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
