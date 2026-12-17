import { renderAdsTxt } from "./config/monetization.ts";
import { scanDomain, validateTargetDomain } from "./scanner.ts";
import type { Env, ScanReport } from "./types.ts";
import {
  renderAboutPage,
  renderContactPage,
  renderErrorPage,
  renderHomePage,
  renderPrivacyPage,
  renderReportPage,
  renderTermsPage,
} from "./ui.ts";

export interface RecentAuditSummary {
  domain: string;
  score: number;
  grade: string;
  critical: number;
  warning: number;
  scannedAt: string;
}

const DEFAULT_CACHE_TTL_SECONDS = 1800;
const RATE_LIMIT_MAX_PER_MIN = 20;
const RATE_LIMIT_WINDOW_MS = 60_000;
const MAX_LOCAL_RL_KEYS = 500;
const MAX_SITEMAP_DOMAINS = 50;
const SITEMAP_KV_KEY = "sitemap:domains";
const RECENT_KV_KEY = "recent:audits";
const AUTO_AUDIT_CURSOR_KEY = "cron:audit_cursor";
const INDEXNOW_KEY = "w360idx2026a9f4c2e1";
const CURATED_AUDIT_TARGETS = [
  "world360hub.com",
  "yallacalc.com",
  "bench.world360hub.com",
  "saas.world360hub.com",
  "salary.world360hub.com",
  "visa.world360hub.com",
  "astro.build",
  "cloudflare.com",
  "github.com",
  "huggingface.co",
  "ollama.com",
  "n8n.io",
  "supabase.com",
  "vercel.com",
  "stripe.com",
  "linear.app",
  "notion.so",
  "figma.com",
  "openai.com",
  "anthropic.com",
  "mistral.ai",
  "docker.com",
  "netlify.com",
  "fly.io",
  "railway.app",
  "tailwindcss.com",
  "vite.dev",
  "typescriptlang.org",
  "resend.com",
  "posthog.com",
];

interface LocalRateEntry {
  count: number;
  resetAt: number;
}

// Isolate-local soft rate-limit fallback when SCAN_KV is not bound.
// Stores only hashed IP buckets with short TTLs; never stores user or scan payloads.
const localRateBuckets = new Map<string, LocalRateEntry>();

interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
}

function getSiteName(env: Env): string {
  return (env.SITE_NAME || "SiteLeakScan").trim();
}

function getSiteOrigin(request: Request, env: Env): string {
  if (env.SITE_ORIGIN && /^https?:\/\//i.test(env.SITE_ORIGIN.trim())) {
    return env.SITE_ORIGIN.trim().replace(/\/+$/, "");
  }
  const url = new URL(request.url);
  return url.origin.replace(/\/+$/, "");
}

function getCacheTtl(env: Env): number {
  const parsed = Number.parseInt(env.CACHE_TTL_SECONDS || "", 10);
  if (!Number.isFinite(parsed)) return DEFAULT_CACHE_TTL_SECONDS;
  return Math.max(60, Math.min(86400, parsed));
}

function baseSecurityHeaders(isHtml: boolean): Headers {
  const headers = new Headers();
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "SAMEORIGIN");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (isHtml) {
    headers.set(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline' https://pagead2.googlesyndication.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'"
    );
  }
  return headers;
}

function htmlResponse(
  html: string,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  const headers = baseSecurityHeaders(true);
  headers.set("Content-Type", "text/html; charset=utf-8");
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      headers.set(key, value);
    }
  }
  return new Response(html, { status, headers });
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  const headers = baseSecurityHeaders(false);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      headers.set(key, value);
    }
  }
  return new Response(JSON.stringify(data), { status, headers });
}

function textResponse(
  text: string,
  contentType: string,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  const headers = baseSecurityHeaders(false);
  headers.set("Content-Type", contentType);
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      headers.set(key, value);
    }
  }
  return new Response(text, { status, headers });
}

function getClientIp(request: Request): string {
  const cfIp = request.headers.get("cf-connecting-ip");
  if (cfIp) return cfIp.trim();
  const forwarded = request.headers.get("x-forwarded-for");
  if (forwarded) return forwarded.split(",")[0].trim();
  return "unknown";
}

async function hashIp(ip: string): Promise<string> {
  const bytes = new TextEncoder().encode(`siteleak-rl:${ip}`);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest).subarray(0, 12))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function checkRateLimit(
  request: Request,
  env: Env,
  ctx: ExecutionContext
): Promise<RateLimitResult> {
  const ipHash = await hashIp(getClientIp(request));
  const now = Date.now();
  const minuteBucket = Math.floor(now / RATE_LIMIT_WINDOW_MS);
  const secondsIntoMinute = Math.floor((now % RATE_LIMIT_WINDOW_MS) / 1000);
  const retryAfterSeconds = Math.max(1, 60 - secondsIntoMinute);

  if (env.SCAN_KV) {
    const kvKey = `rl:${ipHash}:${minuteBucket}`;
    try {
      const existingRaw = await env.SCAN_KV.get(kvKey);
      const current = existingRaw ? Number.parseInt(existingRaw, 10) || 0 : 0;
      const next = current + 1;
      if (next > RATE_LIMIT_MAX_PER_MIN) {
        return {
          allowed: false,
          limit: RATE_LIMIT_MAX_PER_MIN,
          remaining: 0,
          retryAfterSeconds,
        };
      }
      ctx.waitUntil(
        env.SCAN_KV.put(kvKey, String(next), { expirationTtl: 120 }).catch(
          (err) => {
            console.error(
              JSON.stringify({
                event: "rate_limit_kv_write_error",
                error: err instanceof Error ? err.message : String(err),
              })
            );
          }
        )
      );
      return {
        allowed: true,
        limit: RATE_LIMIT_MAX_PER_MIN,
        remaining: Math.max(0, RATE_LIMIT_MAX_PER_MIN - next),
        retryAfterSeconds,
      };
    } catch {
      // Fall through to isolate-local soft limiter on KV hiccup
    }
  }

  // Prune expired buckets to keep map bounded
  if (localRateBuckets.size >= MAX_LOCAL_RL_KEYS) {
    for (const [k, entry] of localRateBuckets.entries()) {
      if (entry.resetAt <= now) {
        localRateBuckets.delete(k);
      }
    }
    if (localRateBuckets.size >= MAX_LOCAL_RL_KEYS) {
      const oldestKey = localRateBuckets.keys().next().value;
      if (oldestKey) localRateBuckets.delete(oldestKey);
    }
  }

  const key = `${ipHash}:${minuteBucket}`;
  const existing = localRateBuckets.get(key);
  const count = existing && existing.resetAt > now ? existing.count + 1 : 1;
  localRateBuckets.set(key, {
    count,
    resetAt: (minuteBucket + 1) * RATE_LIMIT_WINDOW_MS,
  });

  return {
    allowed: count <= RATE_LIMIT_MAX_PER_MIN,
    limit: RATE_LIMIT_MAX_PER_MIN,
    remaining: Math.max(0, RATE_LIMIT_MAX_PER_MIN - count),
    retryAfterSeconds,
  };
}

function scanCacheKey(domain: string): string {
  return `scan:${domain}`;
}

async function readCachedReport(
  env: Env,
  domain: string
): Promise<ScanReport | null> {
  if (!env.SCAN_KV) return null;
  try {
    const raw = await env.SCAN_KV.get(scanCacheKey(domain));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as ScanReport;
    if (!parsed || parsed.domain !== domain || !parsed.scores) {
      return null;
    }
    return { ...parsed, cached: true };
  } catch {
    return null;
  }
}

async function persistReportToKv(
  env: Env,
  report: ScanReport,
  ttlSeconds: number
): Promise<void> {
  if (!env.SCAN_KV || !report.validForIndex) return;
  try {
    await env.SCAN_KV.put(scanCacheKey(report.domain), JSON.stringify(report), {
      expirationTtl: ttlSeconds,
    });

    const rawIndex = await env.SCAN_KV.get(SITEMAP_KV_KEY);
    let domains: string[] = [];
    if (rawIndex) {
      try {
        const parsed = JSON.parse(rawIndex);
        if (Array.isArray(parsed)) {
          domains = parsed.filter(
            (d): d is string => typeof d === "string" && d.length > 0
          );
        }
      } catch {
        domains = [];
      }
    }

    const updated = [
      report.domain,
      ...domains.filter((d) => d !== report.domain),
    ].slice(0, MAX_SITEMAP_DOMAINS);

    await env.SCAN_KV.put(SITEMAP_KV_KEY, JSON.stringify(updated));

    const rawRecent = await env.SCAN_KV.get(RECENT_KV_KEY);
    let recent: RecentAuditSummary[] = [];
    if (rawRecent) {
      try {
        const parsed = JSON.parse(rawRecent);
        if (Array.isArray(parsed)) recent = parsed as RecentAuditSummary[];
      } catch {
        recent = [];
      }
    }
    const nextSummary: RecentAuditSummary = {
      domain: report.domain,
      score: report.scores.overall,
      grade: report.scores.grade,
      critical: report.counts.critical,
      warning: report.counts.warning,
      scannedAt: report.scannedAt,
    };
    const updatedRecent = [
      nextSummary,
      ...recent.filter((item) => item.domain !== report.domain),
    ].slice(0, 24);
    await env.SCAN_KV.put(RECENT_KV_KEY, JSON.stringify(updatedRecent));
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "kv_cache_write_error",
        domain: report.domain,
        error: err instanceof Error ? err.message : String(err),
      })
    );
  }
}

async function readRecentAudits(env: Env): Promise<RecentAuditSummary[]> {
  if (!env.SCAN_KV) return [];
  try {
    const raw = await env.SCAN_KV.get(RECENT_KV_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as RecentAuditSummary[]).slice(0, 12) : [];
  } catch {
    return [];
  }
}

function buildLlmsTxt(siteName: string, siteOrigin: string): string {
  return [
    `# ${siteName}`,
    "",
    `> Live Cloudflare Edge SEO, Redirect, Security Headers & AI-Readiness Leak Scanner with an Instant Copy-Paste Fix Code Generator.`,
    "",
    "## Core Endpoints",
    `- [Live Scanner](${siteOrigin}/): Audit any public domain for HTTP/HTTPS/www duplicate-host leaks, canonical tags, AI bots (GPTBot, ClaudeBot, PerplexityBot), /llms.txt, and security headers.`,
    `- [Methodology](${siteOrigin}/about): Full scoring weights and SSRF safety architecture.`,
    `- [XML Sitemap](${siteOrigin}/sitemap.xml): Public index of verified live domain audit reports.`,
    "",
    "## World360 Network",
    "- [World360 AI Tools Radar](https://world360hub.com)",
    "- [LocalAI Bench](https://bench.world360hub.com)",
    "- [SaaS Exit Radar](https://saas.world360hub.com)",
    "- [TrueSalaryMap](https://salary.world360hub.com)",
    "- [VisaPulse](https://visa.world360hub.com)",
    "- [YallaCalc](https://yallacalc.com)",
    "",
  ].join("\n");
}

function buildRobotsTxt(siteOrigin: string): string {
  return [
    "# SiteLeakScan robots.txt",
    "User-agent: *",
    "Allow: /",
    "Disallow: /api/",
    "Disallow: /*?",
    "",
    `Sitemap: ${siteOrigin}/sitemap.xml`,
    "",
  ].join("\n");
}

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

async function buildSitemapXml(
  siteOrigin: string,
  env: Env
): Promise<string> {
  const staticPaths = [
    { path: "/", priority: "1.0", changefreq: "weekly" },
    { path: "/about", priority: "0.7", changefreq: "monthly" },
    { path: "/privacy-policy", priority: "0.4", changefreq: "yearly" },
    { path: "/terms", priority: "0.4", changefreq: "yearly" },
    { path: "/contact", priority: "0.5", changefreq: "yearly" },
  ];

  const entries = staticPaths.map(
    (item) =>
      `  <url><loc>${escapeXml(`${siteOrigin}${item.path}`)}</loc><changefreq>${item.changefreq}</changefreq><priority>${item.priority}</priority></url>`
  );

  if (env.SCAN_KV) {
    try {
      const rawIndex = await env.SCAN_KV.get(SITEMAP_KV_KEY);
      if (rawIndex) {
        const parsed = JSON.parse(rawIndex);
        if (Array.isArray(parsed)) {
          for (const domain of parsed.slice(0, MAX_SITEMAP_DOMAINS)) {
            if (typeof domain === "string" && validateTargetDomain(domain).ok) {
              entries.push(
                `  <url><loc>${escapeXml(`${siteOrigin}/report/${encodeURIComponent(domain)}`)}</loc><changefreq>daily</changefreq><priority>0.6</priority></url>`
              );
            }
          }
        }
      }
    } catch {
      // keep static sitemap entries if KV index read fails
    }
  }

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...entries,
    "</urlset>",
    "",
  ].join("\n");
}

async function handleApiScan(
  request: Request,
  url: URL,
  env: Env,
  ctx: ExecutionContext
): Promise<Response> {
  const rawDomain = url.searchParams.get("domain") ?? "";
  const forceRefresh = url.searchParams.get("refresh") === "1";

  const validation = validateTargetDomain(rawDomain);
  if (!validation.ok) {
    return jsonResponse(
      {
        error: validation.error,
        code: validation.code,
      },
      400,
      { "Cache-Control": "no-store" }
    );
  }

  const domain = validation.domain;

  if (!forceRefresh) {
    const cached = await readCachedReport(env, domain);
    if (cached) {
      console.log(
        JSON.stringify({
          event: "api_scan_cache_hit",
          domain,
          score: cached.scores.overall,
        })
      );
      return jsonResponse(cached, 200, {
        "Cache-Control": "public, max-age=120",
        "X-Scan-Cache": "HIT",
      });
    }
  }

  const rl = await checkRateLimit(request, env, ctx);
  const rlHeaders: Record<string, string> = {
    "X-RateLimit-Limit": String(rl.limit),
    "X-RateLimit-Remaining": String(rl.remaining),
  };

  if (!rl.allowed) {
    return jsonResponse(
      {
        error: `Rate limit exceeded (${rl.limit} live scans per minute). Please retry in ${rl.retryAfterSeconds}s.`,
        code: "RATE_LIMITED",
      },
      429,
      {
        ...rlHeaders,
        "Retry-After": String(rl.retryAfterSeconds),
        "Cache-Control": "no-store",
      }
    );
  }

  const report = await scanDomain(domain);
  const ttl = getCacheTtl(env);

  if (env.SCAN_KV && report.validForIndex) {
    ctx.waitUntil(persistReportToKv(env, report, ttl));
  }

  console.log(
    JSON.stringify({
      event: "api_scan_complete",
      domain,
      score: report.scores.overall,
      critical: report.counts.critical,
      warning: report.counts.warning,
      durationMs: report.scanDurationMs,
      validForIndex: report.validForIndex,
    })
  );

  return jsonResponse(report, 200, {
    ...rlHeaders,
    "Cache-Control": report.validForIndex
      ? "public, max-age=120"
      : "no-store",
    "X-Scan-Cache": "MISS",
  });
}

async function handleReportRoute(
  request: Request,
  rawParam: string,
  env: Env,
  ctx: ExecutionContext,
  siteName: string,
  siteOrigin: string
): Promise<Response> {
  let decodedParam: string;
  try {
    decodedParam = decodeURIComponent(rawParam);
  } catch {
    return htmlResponse(
      renderErrorPage(
        400,
        "Invalid Domain Parameter",
        "The requested report domain could not be decoded.",
        siteName,
        siteOrigin,
        "/report"
      ),
      400,
      { "X-Robots-Tag": "noindex, nofollow" }
    );
  }

  const validation = validateTargetDomain(decodedParam);
  if (!validation.ok) {
    return htmlResponse(
      renderErrorPage(
        400,
        "Invalid or Blocked Domain",
        validation.error,
        siteName,
        siteOrigin,
        `/report/${encodeURIComponent(decodedParam)}`
      ),
      400,
      { "X-Robots-Tag": "noindex, nofollow" }
    );
  }

  const domain = validation.domain;
  if (decodedParam !== domain) {
    return Response.redirect(
      `${siteOrigin}/report/${encodeURIComponent(domain)}`,
      301
    );
  }

  let report = await readCachedReport(env, domain);
  let storedInKv = Boolean(report && env.SCAN_KV);

  if (!report) {
    const rl = await checkRateLimit(request, env, ctx);
    if (!rl.allowed) {
      return htmlResponse(
        renderErrorPage(
          429,
          "Rate Limit Reached",
          `Too many live scans from this connection. Please wait ${rl.retryAfterSeconds} seconds and retry.`,
          siteName,
          siteOrigin,
          `/report/${encodeURIComponent(domain)}`
        ),
        429,
        {
          "Retry-After": String(rl.retryAfterSeconds),
          "X-Robots-Tag": "noindex, nofollow",
        }
      );
    }

    report = await scanDomain(domain);
    if (env.SCAN_KV && report.validForIndex) {
      const ttl = getCacheTtl(env);
      ctx.waitUntil(persistReportToKv(env, report, ttl));
      storedInKv = true;
    }
  }

  // Zero thin-content risk: index ONLY complete valid reports backed by KV storage.
  const shouldIndex = Boolean(report.validForIndex && storedInKv);
  const robotsHeader = shouldIndex ? "index, follow" : "noindex, nofollow";

  return htmlResponse(
    renderReportPage(report, siteName, siteOrigin, shouldIndex),
    200,
    {
      "X-Robots-Tag": robotsHeader,
      "Cache-Control": shouldIndex
        ? "public, max-age=300"
        : "private, no-store",
    }
  );
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();
    const siteName = getSiteName(env);
    const siteOrigin = getSiteOrigin(request, env);

    try {
      if (method !== "GET" && method !== "HEAD") {
        return jsonResponse(
          { error: "Method not allowed. Use GET." },
          405,
          { Allow: "GET, HEAD" }
        );
      }

      if (pathname === "/api/health") {
        return jsonResponse({
          status: "ok",
          service: "siteleak-scan",
          kvBound: Boolean(env.SCAN_KV),
          timestamp: new Date().toISOString(),
        });
      }

      if (pathname === "/api/scan") {
        return await handleApiScan(request, url, env, ctx);
      }

      if (pathname === "/robots.txt") {
        return textResponse(
          buildRobotsTxt(siteOrigin),
          "text/plain; charset=utf-8",
          200,
          { "Cache-Control": "public, max-age=3600" }
        );
      }

      if (pathname === "/sitemap.xml") {
        const xml = await buildSitemapXml(siteOrigin, env);
        return textResponse(xml, "application/xml; charset=utf-8", 200, {
          "Cache-Control": "public, max-age=600",
        });
      }

      if (pathname === "/ads.txt") {
        return textResponse(
          renderAdsTxt(),
          "text/plain; charset=utf-8",
          200,
          { "Cache-Control": "public, max-age=3600" }
        );
      }

      if (pathname === "/llms.txt") {
        return textResponse(
          buildLlmsTxt(siteName, siteOrigin),
          "text/markdown; charset=utf-8",
          200,
          { "Cache-Control": "public, max-age=3600" }
        );
      }

      if (pathname === `/${INDEXNOW_KEY}.txt`) {
        return textResponse(INDEXNOW_KEY, "text/plain; charset=utf-8", 200, {
          "Cache-Control": "public, max-age=86400",
        });
      }

      if (pathname === "/") {
        const recentAudits = await readRecentAudits(env);
        return htmlResponse(renderHomePage(siteName, siteOrigin, recentAudits), 200, {
          "Cache-Control": "public, max-age=180",
        });
      }

      if (pathname === "/about") {
        return htmlResponse(renderAboutPage(siteName, siteOrigin), 200, {
          "Cache-Control": "public, max-age=3600",
        });
      }

      if (pathname === "/privacy-policy") {
        return htmlResponse(renderPrivacyPage(siteName, siteOrigin), 200, {
          "Cache-Control": "public, max-age=3600",
        });
      }

      if (pathname === "/terms") {
        return htmlResponse(renderTermsPage(siteName, siteOrigin), 200, {
          "Cache-Control": "public, max-age=3600",
        });
      }

      if (pathname === "/contact") {
        return htmlResponse(renderContactPage(siteName, siteOrigin), 200, {
          "Cache-Control": "public, max-age=3600",
        });
      }

      if (pathname.startsWith("/report/")) {
        const rawDomain = pathname.slice("/report/".length).replace(/\/+$/, "");
        if (rawDomain && !rawDomain.includes("/")) {
          return await handleReportRoute(
            request,
            rawDomain,
            env,
            ctx,
            siteName,
            siteOrigin
          );
        }
      }

      return htmlResponse(
        renderErrorPage(
          404,
          "Page Not Found",
          "The page you requested does not exist on SiteLeakScan.",
          siteName,
          siteOrigin,
          pathname
        ),
        404,
        { "X-Robots-Tag": "noindex, nofollow" }
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      console.error(
        JSON.stringify({
          event: "unhandled_fetch_error",
          method,
          path: pathname,
          error: message,
        })
      );
      if (pathname.startsWith("/api/")) {
        return jsonResponse(
          { error: "Internal server error while processing scan." },
          500,
          { "Cache-Control": "no-store" }
        );
      }
      return htmlResponse(
        renderErrorPage(
          500,
          "Unexpected Error",
          "An unexpected error occurred while processing your request. Please try again.",
          siteName,
          siteOrigin,
          pathname
        ),
        500,
        { "X-Robots-Tag": "noindex, nofollow" }
      );
    }
  },

  async scheduled(
    controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext
  ): Promise<void> {
    ctx.waitUntil(
      (async () => {
        const ssrfBlockOk =
          !validateTargetDomain("127.0.0.1").ok &&
          !validateTargetDomain("169.254.169.254").ok &&
          !validateTargetDomain("localhost").ok;
        const validDomainOk = validateTargetDomain("example.com").ok;

        let kvStatus: "not_bound" | "ok" | "error" = "not_bound";
        const autoAudited: string[] = [];
        if (env.SCAN_KV) {
          try {
            await env.SCAN_KV.put(
              "health:cron",
              new Date(controller.scheduledTime).toISOString(),
              { expirationTtl: 86400 }
            );
            kvStatus = "ok";

            // Rotate through 2 curated public domains every 6 hours to keep public reports & sitemap fresh
            const rawCursor = await env.SCAN_KV.get(AUTO_AUDIT_CURSOR_KEY);
            const cursor = rawCursor ? Number.parseInt(rawCursor, 10) || 0 : 0;
            const ttl = Math.max(getCacheTtl(env), 21600);
            for (let i = 0; i < 2; i++) {
              const target = CURATED_AUDIT_TARGETS[(cursor + i) % CURATED_AUDIT_TARGETS.length];
              try {
                const rep = await scanDomain(target);
                if (rep.validForIndex) {
                  await persistReportToKv(env, rep, ttl);
                  autoAudited.push(`${target}:${rep.scores.overall}`);
                }
              } catch {
                // Non-fatal single-target timeout
              }
            }
            await env.SCAN_KV.put(
              AUTO_AUDIT_CURSOR_KEY,
              String((cursor + 2) % CURATED_AUDIT_TARGETS.length)
            );
          } catch {
            kvStatus = "error";
          }
        }

        console.log(
          JSON.stringify({
            event: "scheduled_health_self_check",
            cron: controller.cron,
            scheduledTime: new Date(controller.scheduledTime).toISOString(),
            ssrfSelfCheckPassed: ssrfBlockOk && validDomainOk,
            kvStatus,
            autoAudited,
          })
        );
      })()
    );
  },
} satisfies ExportedHandler<Env>;
