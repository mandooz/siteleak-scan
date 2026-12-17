import assert from "node:assert/strict";
import { scanDomain, validateTargetDomain } from "../src/scanner.ts";
import worker from "../src/index.ts";

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err instanceof Error ? err.stack || err.message : String(err)}`);
  }
}

function makeResponse(body, { status = 200, headers = {} } = {}) {
  return new Response(body, { status, headers });
}

function createMockCtx() {
  const pending = [];
  return {
    waitUntil(promise) {
      pending.push(Promise.resolve(promise));
    },
    passThroughOnException() {},
    async flush() {
      await Promise.allSettled(pending);
    },
  };
}

console.log("\n=== SiteLeakScan Automated Verification Suite ===\n");

await test("SSRF validator blocks private IPs, localhost, metadata hosts, credentials & bad ports", () => {
  const blockedInputs = [
    "",
    "   ",
    "127.0.0.1",
    "http://127.0.0.1/",
    "169.254.169.254",
    "http://169.254.169.254/latest/meta-data/",
    "localhost",
    "LOCALHOST",
    "sub.localhost",
    "192.168.1.1",
    "10.0.0.1",
    "172.16.0.1",
    "0.0.0.0",
    "[::1]",
    "http://[::1]/",
    "http://user:pass@evil.com",
    "https://admin:secret@example.com/path",
    "printer.local",
    "metadata.google.internal",
    "db.internal",
    "example.com:8080",
    "https://example.com:8443/",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "2130706433",
    "0x7f000001",
    "0177.0.0.1",
    `${"a".repeat(260)}.com`,
    "singlelabel",
  ];

  for (const input of blockedInputs) {
    const res = validateTargetDomain(input);
    assert.equal(
      res.ok,
      false,
      `Expected SSRF validator to block "${input}", but got ok=true (${res.ok ? res.domain : ""})`
    );
  }
});

await test("SSRF validator accepts and normalizes valid public domains & URLs", () => {
  const cases = [
    ["example.com", "example.com"],
    ["https://Example.COM/pricing?utm_source=x#top", "example.com"],
    ["http://www.example.com/about", "example.com"],
    ["docs.cloudflare.com", "docs.cloudflare.com"],
    ["my-startup.co.uk", "my-startup.co.uk"],
  ];

  for (const [input, expected] of cases) {
    const res = validateTargetDomain(input);
    assert.equal(res.ok, true, `Expected "${input}" to be valid, got error: ${!res.ok ? res.error : ""}`);
    assert.equal(res.domain, expected);
  }
});

await test("Scanner detects www+apex 200 OK leak, missing HTTPS redirect, missing llms.txt & missing security headers", async () => {
  const leakyHtml = `<!DOCTYPE html>
  <html lang="en">
    <head>
      <title>Acme Leaky SaaS</title>
    </head>
    <body>
      <h1>Welcome to Acme Leaky SaaS</h1>
    </body>
  </html>`;

  const mockFetch = async (input) => {
    const url = String(input);
    if (url === "http://acme-leaky.com/") {
      return makeResponse(leakyHtml, {
        status: 200,
        headers: { "content-type": "text/html" },
      });
    }
    if (url === "https://acme-leaky.com/") {
      return makeResponse(leakyHtml, {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "x-powered-by": "Express",
          server: "nginx/1.24",
        },
      });
    }
    if (url === "https://www.acme-leaky.com/") {
      return makeResponse(leakyHtml, {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    }
    if (url === "https://acme-leaky.com/robots.txt") {
      return makeResponse("Not Found", { status: 404 });
    }
    if (url === "https://acme-leaky.com/llms.txt") {
      return makeResponse("Not Found", { status: 404 });
    }
    return makeResponse("Unexpected", { status: 404 });
  };

  const report = await scanDomain("acme-leaky.com", { fetchFn: mockFetch });

  assert.equal(report.domain, "acme-leaky.com");
  assert.equal(report.redirects.bothApexAndWww200, true);
  assert.equal(report.redirects.httpRedirectsToHttps, false);
  assert.equal(report.ai.robotsTxtFound, false);
  assert.equal(report.ai.llmsTxtFound, false);
  assert.equal(report.ai.aiBots.length, 6);
  assert.equal(report.security.exposesPoweredBy, true);
  assert.ok(
    report.security.missingSecurityHeaders.includes("Strict-Transport-Security")
  );
  assert.ok(
    report.security.missingSecurityHeaders.includes("Content-Security-Policy")
  );
  assert.ok(
    report.security.missingSecurityHeaders.includes("X-Content-Type-Options")
  );
  assert.ok(report.scores.overall < 55, `Expected degraded score < 55, got ${report.scores.overall}`);

  const findingIds = new Set(report.findings.map((f) => f.id));
  assert.ok(findingIds.has("duplicate-www-apex-200"));
  assert.ok(findingIds.has("http-no-https-redirect"));
  assert.ok(findingIds.has("missing-canonical"));
  assert.ok(findingIds.has("llms-txt-missing"));
  assert.ok(findingIds.has("exposed-x-powered-by"));

  // Validate Instant Copy-Paste Fix Code Generator output
  const snippetsById = new Map(report.fixes.snippets.map((s) => [s.id, s]));
  assert.equal(report.fixes.hasIssues, true);
  assert.ok(snippetsById.has("cloudflare-redirects"));
  assert.ok(snippetsById.has("robots-txt"));
  assert.ok(snippetsById.has("llms-txt"));
  assert.ok(snippetsById.has("cloudflare-headers"));
  assert.ok(snippetsById.has("seo-head-tags"));

  const redirectFix = snippetsById.get("cloudflare-redirects").code;
  assert.ok(redirectFix.includes('(http.host eq "www.acme-leaky.com")'));
  assert.ok(redirectFix.includes('concat("https://acme-leaky.com", http.request.uri.path)'));
  assert.ok(redirectFix.includes("Status Code:       301"));
  assert.ok(redirectFix.includes('(http.request.scheme eq "http")'));

  const robotsFix = snippetsById.get("robots-txt").code;
  assert.ok(robotsFix.includes("Sitemap: https://acme-leaky.com/sitemap.xml"));
  assert.ok(robotsFix.includes("User-agent: GPTBot"));
  assert.ok(robotsFix.includes("User-agent: ClaudeBot"));
  assert.ok(robotsFix.includes("User-agent: PerplexityBot"));
  assert.ok(robotsFix.includes("Disallow: /*?utm_*"));

  const llmsFix = snippetsById.get("llms-txt").code;
  assert.ok(llmsFix.includes("# Acme Leaky SaaS"));
  assert.ok(llmsFix.includes("https://acme-leaky.com/"));

  const headersFix = snippetsById.get("cloudflare-headers").code;
  assert.ok(headersFix.includes("Strict-Transport-Security:"));
  assert.ok(headersFix.includes("Content-Security-Policy:"));
  assert.ok(headersFix.includes("X-Content-Type-Options: nosniff"));
  assert.ok(headersFix.includes("X-Frame-Options: SAMEORIGIN"));
  assert.ok(headersFix.includes("Referrer-Policy: strict-origin-when-cross-origin"));
  assert.ok(headersFix.includes("! X-Powered-By"));

  const seoFix = snippetsById.get("seo-head-tags").code;
  assert.ok(seoFix.includes('<link rel="canonical" href="https://acme-leaky.com/">'));
  assert.ok(seoFix.includes('<meta name="description"'));
  assert.ok(seoFix.includes('application/ld+json'));
});

await test("Clean hardened site scores A+, parses AI bot rules accurately, and produces zero unnecessary patches", async () => {
  const cleanHtml = `<!DOCTYPE html>
  <html lang="en">
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>CleanEdge — Fast Global Edge Platform for Developers</title>
      <meta name="description" content="CleanEdge delivers fast, secure global edge computing, zero-cold-start Workers, and automatic HTTPS canonical routing for modern web teams.">
      <link rel="canonical" href="https://clean-edge.dev/">
      <meta property="og:title" content="CleanEdge Platform">
      <meta property="og:description" content="Fast global edge computing.">
      <meta property="og:image" content="https://clean-edge.dev/og.png">
      <script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"CleanEdge","url":"https://clean-edge.dev/"}</script>
    </head>
    <body>
      <h1>Build Faster at the Edge</h1>
    </body>
  </html>`;

  const cleanHeaders = {
    "content-type": "text/html; charset=utf-8",
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cache-control": "public, max-age=300",
    "cf-ray": "8c1234567890-IAD",
    server: "cloudflare",
  };

  const robotsBody = [
    "User-agent: *",
    "Allow: /",
    "Disallow: /*?utm_*",
    "",
    "User-agent: GPTBot",
    "Disallow: /",
    "",
    "User-agent: OAI-SearchBot",
    "Allow: /",
    "",
    "User-agent: ClaudeBot",
    "Allow: /",
    "",
    "User-agent: PerplexityBot",
    "Allow: /",
    "",
    "User-agent: Google-Extended",
    "Allow: /",
    "",
    "User-agent: CCBot",
    "Disallow: /",
    "",
    "Sitemap: https://clean-edge.dev/sitemap.xml",
  ].join("\n");

  const llmsBody = "# CleanEdge\n\n> Global edge platform for developers.\n\n- [Docs](https://clean-edge.dev/docs)\n";

  const mockFetch = async (input) => {
    const url = String(input);
    if (url === "http://clean-edge.dev/") {
      return makeResponse(null, {
        status: 301,
        headers: { location: "https://clean-edge.dev/" },
      });
    }
    if (url === "https://www.clean-edge.dev/") {
      return makeResponse(null, {
        status: 301,
        headers: { location: "https://clean-edge.dev/" },
      });
    }
    if (url === "https://clean-edge.dev/") {
      return makeResponse(cleanHtml, { status: 200, headers: cleanHeaders });
    }
    if (url === "https://clean-edge.dev/robots.txt") {
      return makeResponse(robotsBody, {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    }
    if (url === "https://clean-edge.dev/llms.txt") {
      return makeResponse(llmsBody, {
        status: 200,
        headers: { "content-type": "text/markdown; charset=utf-8" },
      });
    }
    return makeResponse("Not Found", { status: 404 });
  };

  const report = await scanDomain("clean-edge.dev", { fetchFn: mockFetch });

  assert.equal(report.redirects.bothApexAndWww200, false);
  assert.equal(report.redirects.httpRedirectsToHttps, true);
  assert.equal(report.redirects.httpUses301, true);
  assert.equal(report.ai.llmsTxtFound, true);
  assert.equal(report.ai.sitemaps[0], "https://clean-edge.dev/sitemap.xml");
  assert.equal(report.security.techFingerprint.cfRay, true);
  assert.equal(report.security.missingSecurityHeaders.length, 0);

  const botMap = new Map(report.ai.aiBots.map((b) => [b.bot, b.status]));
  assert.equal(botMap.get("GPTBot"), "blocked");
  assert.equal(botMap.get("CCBot"), "blocked");
  assert.equal(botMap.get("PerplexityBot"), "allowed");
  assert.equal(botMap.get("OAI-SearchBot"), "allowed");
  assert.equal(botMap.get("ClaudeBot"), "allowed");
  assert.equal(botMap.get("Google-Extended"), "allowed");

  assert.ok(report.scores.overall >= 95, `Expected score >= 95, got ${report.scores.overall}`);
  assert.equal(report.scores.grade, "A+");
  assert.equal(report.fixes.snippets.length, 0);
});

await test("Scanner flags HTML soft-404 on /llms.txt and blocks SSRF redirect traps", async () => {
  const mockFetch = async (input) => {
    const url = String(input);
    if (url === "http://spa-soft404.com/") {
      return makeResponse(null, {
        status: 301,
        headers: { location: "https://spa-soft404.com/" },
      });
    }
    if (url === "https://www.spa-soft404.com/") {
      return makeResponse(null, {
        status: 302,
        headers: { location: "http://169.254.169.254/latest/meta-data/" },
      });
    }
    if (url === "https://spa-soft404.com/") {
      return makeResponse("<html><head><title>SPA App Site</title></head><body><h1>SPA</h1></body></html>", {
        status: 200,
        headers: { "content-type": "text/html" },
      });
    }
    if (url === "https://spa-soft404.com/llms.txt") {
      return makeResponse("<!DOCTYPE html><html><head><title>404</title></head><body>Not found</body></html>", {
        status: 200,
        headers: { "content-type": "text/html" },
      });
    }
    return makeResponse("", { status: 404 });
  };

  const report = await scanDomain("spa-soft404.com", { fetchFn: mockFetch });
  assert.equal(report.ai.llmsTxtFound, false);
  assert.equal(report.ai.llmsTxtIsSoft404, true);
  assert.ok(
    report.redirects.wwwProbe.error &&
      report.redirects.wwwProbe.error.includes("Blocked unsafe redirect target"),
    `Expected SSRF redirect block on wwwProbe, got: ${report.redirects.wwwProbe.error}`
  );
  assert.ok(report.fixes.snippets.some((s) => s.id === "llms-txt"));
});

await test("Worker fetch router serves homepage, SEO files, trust pages & blocks SSRF on API/report routes", async () => {
  const env = { SITE_NAME: "SiteLeakScan" };
  const ctx = createMockCtx();

  const homeRes = await worker.fetch(new Request("https://siteleak.test/"), env, ctx);
  assert.equal(homeRes.status, 200);
  const homeHtml = await homeRes.text();
  assert.ok(homeHtml.includes("SiteLeakScan"));
  assert.ok(homeHtml.includes("scan-form"));
  assert.equal(homeRes.headers.get("x-content-type-options"), "nosniff");

  const robotsRes = await worker.fetch(new Request("https://siteleak.test/robots.txt"), env, ctx);
  assert.equal(robotsRes.status, 200);
  const robotsText = await robotsRes.text();
  assert.ok(robotsText.includes("Disallow: /api/"));
  assert.ok(robotsText.includes("Disallow: /*?"));
  assert.ok(robotsText.includes("Sitemap: https://siteleak.test/sitemap.xml"));

  const sitemapRes = await worker.fetch(new Request("https://siteleak.test/sitemap.xml"), env, ctx);
  assert.equal(sitemapRes.status, 200);
  const sitemapXml = await sitemapRes.text();
  assert.ok(sitemapXml.includes("<loc>https://siteleak.test/</loc>"));
  assert.ok(sitemapXml.includes("<loc>https://siteleak.test/about</loc>"));

  const adsRes = await worker.fetch(new Request("https://siteleak.test/ads.txt"), env, ctx);
  assert.equal(adsRes.status, 200);

  const healthRes = await worker.fetch(new Request("https://siteleak.test/api/health"), env, ctx);
  assert.equal(healthRes.status, 200);
  const healthJson = await healthRes.json();
  assert.equal(healthJson.status, "ok");

  for (const path of ["/about", "/privacy-policy", "/terms", "/contact"]) {
    const res = await worker.fetch(new Request(`https://siteleak.test${path}`), env, ctx);
    assert.equal(res.status, 200, `Expected 200 on ${path}`);
  }

  const ssrfApiRes = await worker.fetch(
    new Request("https://siteleak.test/api/scan?domain=127.0.0.1"),
    env,
    ctx
  );
  assert.equal(ssrfApiRes.status, 400);
  assert.equal(ssrfApiRes.headers.get("x-robots-tag"), "noindex, nofollow");

  const credApiRes = await worker.fetch(
    new Request("https://siteleak.test/api/scan?domain=http://user:pass@evil.com"),
    env,
    ctx
  );
  assert.equal(credApiRes.status, 400);

  const badReportRes = await worker.fetch(
    new Request("https://siteleak.test/report/localhost"),
    env,
    ctx
  );
  assert.equal(badReportRes.status, 400);
  assert.equal(badReportRes.headers.get("x-robots-tag"), "noindex, nofollow");

  const notFoundRes = await worker.fetch(
    new Request("https://siteleak.test/does-not-exist"),
    env,
    ctx
  );
  assert.equal(notFoundRes.status, 404);
  assert.equal(notFoundRes.headers.get("x-robots-tag"), "noindex, nofollow");

  await ctx.flush();
});

await test("Public /report/:domain enforces index only for valid KV reports and scheduled cron runs cleanly", async () => {
  const store = new Map();
  const mockKv = {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, String(value));
    },
  };

  // Seed a valid cached report and an invalid (unreachable) cached report
  const validReport = await scanDomain("cached-valid.com", {
    fetchFn: async (input) => {
      const url = String(input);
      if (url === "http://cached-valid.com/") {
        return makeResponse(null, { status: 301, headers: { location: "https://cached-valid.com/" } });
      }
      if (url === "https://www.cached-valid.com/") {
        return makeResponse(null, { status: 301, headers: { location: "https://cached-valid.com/" } });
      }
      if (url === "https://cached-valid.com/") {
        return makeResponse("<html><head><title>Cached Valid Site Example</title></head><body><h1>Hello</h1></body></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      return makeResponse("", { status: 404 });
    },
  });

  const invalidReport = { ...validReport, domain: "failed-scan.com", validForIndex: false };
  store.set("scan:cached-valid.com", JSON.stringify(validReport));
  store.set("scan:failed-scan.com", JSON.stringify(invalidReport));
  store.set("sitemap:domains", JSON.stringify(["cached-valid.com"]));

  const envWithKv = { SITE_NAME: "SiteLeakScan", SCAN_KV: mockKv };
  const ctx = createMockCtx();

  const indexedRes = await worker.fetch(
    new Request("https://siteleak.test/report/cached-valid.com"),
    envWithKv,
    ctx
  );
  assert.equal(indexedRes.status, 200);
  assert.equal(indexedRes.headers.get("x-robots-tag"), "index, follow");
  const indexedHtml = await indexedRes.text();
  assert.ok(indexedHtml.includes('<meta name="robots" content="index, follow">'));

  const noindexRes = await worker.fetch(
    new Request("https://siteleak.test/report/failed-scan.com"),
    envWithKv,
    ctx
  );
  assert.equal(noindexRes.status, 200);
  assert.equal(noindexRes.headers.get("x-robots-tag"), "noindex, nofollow");
  const noindexHtml = await noindexRes.text();
  assert.ok(noindexHtml.includes('<meta name="robots" content="noindex, nofollow">'));

  const sitemapRes = await worker.fetch(
    new Request("https://siteleak.test/sitemap.xml"),
    envWithKv,
    ctx
  );
  const sitemapXml = await sitemapRes.text();
  assert.ok(sitemapXml.includes("https://siteleak.test/report/cached-valid.com"));

  await worker.scheduled(
    { cron: "0 */6 * * *", scheduledTime: Date.now() },
    envWithKv,
    ctx
  );
  await ctx.flush();
  assert.ok(store.has("health:cron"), "Expected scheduled health cron to write health:cron key to KV");
});

console.log(`\nResults: ${passed} passed, ${failed} failed\n`);
if (failed > 0) {
  process.exit(1);
}
