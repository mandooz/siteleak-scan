import { generateFixPack } from "./fix-generator.ts";
import type {
  AiBotRule,
  AiBotStatus,
  AiReadinessData,
  DomainValidationResult,
  FetchLike,
  Finding,
  Grade,
  HeaderAuditItem,
  HostProbeResult,
  RedirectAuditData,
  RedirectHop,
  ScanOptions,
  ScanReport,
  ScoreBreakdown,
  SecurityAuditData,
  SeoAuditData,
  Severity,
} from "./types.ts";

const DEFAULT_TIMEOUT_MS = 6000;
const MAX_REDIRECT_HOPS = 4;
const MAX_HTML_BYTES = 256 * 1024;
const MAX_TEXT_FILE_BYTES = 64 * 1024;
const USER_AGENT =
  "SiteLeakScan/1.0 (+https://siteleak-scan.workers.dev/about)";

const RESERVED_EXACT_HOSTS = new Set([
  "localhost",
  "ip6-localhost",
  "ip6-loopback",
  "broadcasthost",
  "metadata",
  "instance-data",
  "wpad",
]);

const RESERVED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".localdomain",
  ".home.arpa",
  ".arpa",
  ".lan",
  ".corp",
  ".intranet",
  ".private",
  ".onion",
  ".invalid",
  ".test",
];

const AI_BOT_CATALOG: ReadonlyArray<{
  bot: string;
  vendor: string;
  purpose: string;
}> = [
  { bot: "GPTBot", vendor: "OpenAI", purpose: "AI Model Training" },
  {
    bot: "OAI-SearchBot",
    vendor: "OpenAI",
    purpose: "ChatGPT Search Indexing",
  },
  { bot: "ClaudeBot", vendor: "Anthropic", purpose: "Claude AI Indexing" },
  {
    bot: "PerplexityBot",
    vendor: "Perplexity",
    purpose: "AI Answer Engine",
  },
  {
    bot: "Google-Extended",
    vendor: "Google",
    purpose: "Gemini & AI Grounding",
  },
  { bot: "CCBot", vendor: "Common Crawl", purpose: "Open AI Datasets" },
];

function isIpLikeHostname(host: string): boolean {
  if (host.includes(":") || host.startsWith("[") || host.endsWith("]")) {
    return true;
  }
  // Standard dotted IPv4 (e.g. 127.0.0.1, 169.254.169.254, 192.168.1.1)
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return true;
  }
  // Obfuscated numeric / hex / octal IPv4 forms (e.g. 2130706433, 0x7f000001, 127.1, 0177.0.0.1)
  const parts = host.split(".");
  if (
    parts.length >= 1 &&
    parts.length <= 4 &&
    parts.every((part) => /^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(part))
  ) {
    return true;
  }
  return false;
}

/**
 * Strict SSRF-safe domain validator.
 * Accepts bare domains or full http(s) URLs, strips path/query/hash,
 * and rejects credentials, non-standard ports, raw IPv4/IPv6 addresses,
 * localhost, private/reserved suffixes, and malformed inputs.
 */
export function validateTargetDomain(
  rawInput: string
): DomainValidationResult {
  if (typeof rawInput !== "string") {
    return {
      ok: false,
      code: "EMPTY",
      error: "Please enter a domain name to scan.",
    };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      ok: false,
      code: "EMPTY",
      error: "Please enter a domain name to scan.",
    };
  }

  if (trimmed.length > 1024) {
    return {
      ok: false,
      code: "TOO_LONG",
      error: "Input is too long. Enter a single domain name (max 253 chars).",
    };
  }

  if (/[\u0000-\u001f\u007f\s\\]/.test(trimmed)) {
    return {
      ok: false,
      code: "INVALID_FORMAT",
      error: "Domain contains invalid whitespace or control characters.",
    };
  }

  // Reject explicit non-HTTP(S) schemes before prepending https://
  const schemeMatch = /^([a-z][a-z0-9+.-]*):/i.exec(trimmed);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    const isPortAfterBareHost =
      !trimmed.includes("://") &&
      /^[a-z0-9.-]+:\d+(?:\/|$)/i.test(trimmed);

    if (isPortAfterBareHost) {
      return {
        ok: false,
        code: "PORT_FORBIDDEN",
        error: "Custom ports are not allowed. Enter a standard domain name.",
      };
    }

    if (scheme !== "http" && scheme !== "https") {
      return {
        ok: false,
        code: "SCHEME_FORBIDDEN",
        error: `Unsupported URL scheme "${scheme}:". Only http and https domains are allowed.`,
      };
    }
  }

  const candidateUrlStr = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  // Inspect authority segment before URL parsing to catch credentials & explicit ports early
  const afterScheme = candidateUrlStr.replace(/^https?:\/\//i, "");
  const authority = afterScheme.split(/[/?#]/, 1)[0] ?? "";

  if (authority.includes("@")) {
    return {
      ok: false,
      code: "CREDENTIALS_FORBIDDEN",
      error: "Embedded URL credentials (user:pass@host) are forbidden.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(candidateUrlStr);
  } catch {
    return {
      ok: false,
      code: "INVALID_FORMAT",
      error: "Invalid domain or URL format.",
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      ok: false,
      code: "SCHEME_FORBIDDEN",
      error: "Only http and https URLs are supported.",
    };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return {
      ok: false,
      code: "CREDENTIALS_FORBIDDEN",
      error: "Embedded URL credentials are forbidden.",
    };
  }

  if (parsed.port !== "") {
    return {
      ok: false,
      code: "PORT_FORBIDDEN",
      error: "Non-standard ports are blocked for security reasons.",
    };
  }

  // Also block explicit :80 or :443 written on raw authority to keep canonical domain inputs clean
  if (/:(\d+)$/.test(authority)) {
    const explicitPort = authority.slice(authority.lastIndexOf(":") + 1);
    if (explicitPort !== "80" && explicitPort !== "443") {
      return {
        ok: false,
        code: "PORT_FORBIDDEN",
        error: "Non-standard ports are blocked for security reasons.",
      };
    }
  }

  let hostname = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!hostname) {
    return {
      ok: false,
      code: "INVALID_FORMAT",
      error: "Could not extract a valid hostname.",
    };
  }

  if (isIpLikeHostname(hostname)) {
    return {
      ok: false,
      code: "IP_FORBIDDEN",
      error:
        "Raw IP addresses (IPv4, IPv6, and private ranges) are blocked. Enter a public domain name.",
    };
  }

  if (
    RESERVED_EXACT_HOSTS.has(hostname) ||
    RESERVED_SUFFIXES.some((suffix) => hostname.endsWith(suffix))
  ) {
    return {
      ok: false,
      code: "RESERVED_HOST",
      error: "Local, internal, and reserved hostnames cannot be scanned.",
    };
  }

  if (hostname.length > 253) {
    return {
      ok: false,
      code: "TOO_LONG",
      error: "Domain name exceeds maximum DNS length of 253 characters.",
    };
  }

  const rawLabels = hostname.split(".");
  if (rawLabels.length < 2) {
    return {
      ok: false,
      code: "INVALID_FORMAT",
      error: "Enter a full public domain with a TLD (for example: example.com).",
    };
  }

  for (const label of rawLabels) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
    ) {
      return {
        ok: false,
        code: "INVALID_FORMAT",
        error: "Domain contains invalid DNS labels or characters.",
      };
    }
  }

  const tld = rawLabels[rawLabels.length - 1];
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) {
    return {
      ok: false,
      code: "INVALID_FORMAT",
      error: "Domain must end with a valid top-level domain (TLD).",
    };
  }

  // Normalize leading www. for apex/www pair auditing (e.g. www.example.com -> example.com)
  const normalizedDomain =
    hostname.startsWith("www.") && rawLabels.length >= 3
      ? hostname.slice(4)
      : hostname;

  return {
    ok: true,
    domain: normalizedDomain,
    inputNormalized: hostname,
  };
}

/**
 * Bounded stream reader — protects Worker memory from unbounded responses.
 */
async function readBoundedText(
  response: Response,
  maxBytes: number
): Promise<string> {
  if (!response.body) {
    return "";
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false, ignoreBOM: false });
  let totalBytes = 0;
  let output = "";

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      const remaining = maxBytes - totalBytes;
      if (remaining <= 0) {
        await reader.cancel();
        break;
      }

      if (value.byteLength > remaining) {
        output += decoder.decode(value.subarray(0, remaining), {
          stream: false,
        });
        totalBytes += remaining;
        await reader.cancel();
        break;
      }

      output += decoder.decode(value, { stream: true });
      totalBytes += value.byteLength;
    }
    output += decoder.decode();
  } catch {
    try {
      await reader.cancel();
    } catch {
      // ignore cancel failures
    }
  }
  return output;
}

function collectHeaders(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  headers.forEach((value, key) => {
    result[key.toLowerCase()] = value;
  });
  return result;
}

async function fetchWithTimeout(
  fetchFn: FetchLike,
  url: string,
  timeoutMs: number,
  accept: string
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        Accept: accept,
        "Accept-Language": "en-US,en;q=0.9",
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

function isRedirectStatus(status: number): boolean {
  return (
    status === 301 ||
    status === 302 ||
    status === 303 ||
    status === 307 ||
    status === 308
  );
}

interface ProbeWithBody {
  probe: HostProbeResult;
  finalBody: string | null;
  finalHeaders: Record<string, string>;
}

async function probeHost(
  startUrl: string,
  fetchFn: FetchLike,
  timeoutMs: number,
  captureFinalBody: boolean
): Promise<ProbeWithBody> {
  const startedAt = Date.now();
  const chain: RedirectHop[] = [];
  let currentUrl = startUrl;
  let firstStatus: number | null = null;
  let firstRedirectLocation: string | null = null;
  let firstHeaders: Record<string, string> = {};
  let finalStatus: number | null = null;
  let finalUrl: string | null = null;
  let finalHeaders: Record<string, string> = {};
  let finalBody: string | null = null;
  let error: string | null = null;
  const visited = new Set<string>();

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    if (visited.has(currentUrl)) {
      error = "Redirect loop detected";
      break;
    }
    visited.add(currentUrl);

    let response: Response;
    try {
      response = await fetchWithTimeout(
        fetchFn,
        currentUrl,
        timeoutMs,
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
      );
    } catch (err) {
      error =
        err instanceof Error && err.name === "AbortError"
          ? `Request timed out after ${timeoutMs}ms`
          : err instanceof Error
            ? err.message
            : "Network fetch failed";
      break;
    }

    const headersMap = collectHeaders(response.headers);
    const location = response.headers.get("location");

    if (hop === 0) {
      firstStatus = response.status;
      firstRedirectLocation = location;
      firstHeaders = headersMap;
    }

    finalStatus = response.status;
    finalUrl = currentUrl;
    finalHeaders = headersMap;

    if (isRedirectStatus(response.status) && location) {
      chain.push({
        url: currentUrl,
        status: response.status,
        location,
      });

      // Release body stream cleanly before next hop
      try {
        await response.body?.cancel();
      } catch {
        // ignore
      }

      if (hop === MAX_REDIRECT_HOPS) {
        error = `Exceeded maximum redirect hops (${MAX_REDIRECT_HOPS})`;
        break;
      }

      let nextUrl: string;
      try {
        nextUrl = new URL(location, currentUrl).toString();
      } catch {
        error = `Invalid redirect Location header: ${location}`;
        break;
      }

      // SSRF protection on every redirect target!
      const hopCheck = validateTargetDomain(nextUrl);
      if (!hopCheck.ok) {
        error = `Blocked unsafe redirect target (${hopCheck.code})`;
        break;
      }

      currentUrl = nextUrl;
      continue;
    }

    if (captureFinalBody && response.status >= 200 && response.status < 400) {
      finalBody = await readBoundedText(response, MAX_HTML_BYTES);
    } else {
      try {
        await response.body?.cancel();
      } catch {
        // ignore
      }
    }
    break;
  }

  return {
    probe: {
      url: startUrl,
      status: firstStatus,
      redirectLocation: firstRedirectLocation,
      finalUrl,
      finalStatus,
      hopCount: chain.length,
      chain,
      error,
      durationMs: Date.now() - startedAt,
      headers: firstHeaders,
    },
    finalBody,
    finalHeaders,
  };
}

async function fetchTextResource(
  url: string,
  fetchFn: FetchLike,
  timeoutMs: number
): Promise<{
  status: number | null;
  contentType: string | null;
  body: string;
  finalUrl: string;
  error: string | null;
}> {
  let currentUrl = url;

  for (let hop = 0; hop <= 2; hop++) {
    let response: Response;
    try {
      response = await fetchWithTimeout(
        fetchFn,
        currentUrl,
        timeoutMs,
        "text/plain,text/markdown;q=0.9,*/*;q=0.5"
      );
    } catch (err) {
      return {
        status: null,
        contentType: null,
        body: "",
        finalUrl: currentUrl,
        error:
          err instanceof Error && err.name === "AbortError"
            ? "Timeout"
            : err instanceof Error
              ? err.message
              : "Network error",
      };
    }

    const location = response.headers.get("location");
    if (isRedirectStatus(response.status) && location && hop < 2) {
      try {
        await response.body?.cancel();
      } catch {
        // ignore
      }
      try {
        const nextUrl = new URL(location, currentUrl).toString();
        const safeCheck = validateTargetDomain(nextUrl);
        if (!safeCheck.ok) {
          return {
            status: response.status,
            contentType: null,
            body: "",
            finalUrl: currentUrl,
            error: "Blocked unsafe redirect",
          };
        }
        currentUrl = nextUrl;
        continue;
      } catch {
        return {
          status: response.status,
          contentType: null,
          body: "",
          finalUrl: currentUrl,
          error: "Invalid redirect URL",
        };
      }
    }

    const contentType = response.headers.get("content-type");
    const body =
      response.status === 200
        ? await readBoundedText(response, MAX_TEXT_FILE_BYTES)
        : "";
    if (response.status !== 200) {
      try {
        await response.body?.cancel();
      } catch {
        // ignore
      }
    }

    return {
      status: response.status,
      contentType,
      body,
      finalUrl: currentUrl,
      error: null,
    };
  }

  return {
    status: null,
    contentType: null,
    body: "",
    finalUrl: currentUrl,
    error: "Too many redirects",
  };
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&#x([0-9a-f]+);/gi, (_, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    })
    .replace(/&#(\d+);/g, (_, dec: string) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    })
    .replaceAll("&amp;", "&")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&apos;", "'")
    .replaceAll("&nbsp;", " ");
}

function stripTags(html: string): string {
  return decodeHtmlEntities(html.replace(/<[^>]*>/g, " "))
    .replace(/\s+/g, " ")
    .trim();
}

function parseAttributes(tagSource: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrRegex =
    /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

  // Strip opening tag name first
  const body = tagSource.replace(/^<[a-zA-Z0-9:-]+/, "").replace(/\/?>$/, "");
  let match: RegExpExecArray | null;
  while ((match = attrRegex.exec(body)) !== null) {
    const key = match[1].toLowerCase();
    const rawVal = match[2] ?? match[3] ?? match[4] ?? "";
    attrs[key] = decodeHtmlEntities(rawVal).trim();
  }
  return attrs;
}

function extractJsonLdTypes(node: unknown, out: Set<string>): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) {
      extractJsonLdTypes(item, out);
    }
    return;
  }
  const record = node as Record<string, unknown>;
  const rawType = record["@type"];
  if (typeof rawType === "string" && rawType.trim()) {
    out.add(rawType.trim());
  } else if (Array.isArray(rawType)) {
    for (const item of rawType) {
      if (typeof item === "string" && item.trim()) {
        out.add(item.trim());
      }
    }
  }
  if (Array.isArray(record["@graph"])) {
    extractJsonLdTypes(record["@graph"], out);
  }
}

export function parseHtmlSeo(
  html: string,
  pageUrl: string,
  expectedHost: string,
  responseHeaders: Record<string, string>
): { seo: SeoAuditData; generator: string | null } {
  const htmlTagMatch = /<html\b[^>]*>/i.exec(html);
  const htmlAttrs = htmlTagMatch ? parseAttributes(htmlTagMatch[0]) : {};
  const htmlLang = htmlAttrs["lang"] || null;

  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  const title = titleMatch ? stripTags(titleMatch[1]) || null : null;

  let description: string | null = null;
  let robotsMeta: string | null = null;
  let ogTitle: string | null = null;
  let ogDescription: string | null = null;
  let ogImage: string | null = null;
  let viewport: string | null = null;
  let generator: string | null = null;

  const metaRegex = /<meta\b[^>]*>/gi;
  let metaMatch: RegExpExecArray | null;
  while ((metaMatch = metaRegex.exec(html)) !== null) {
    const attrs = parseAttributes(metaMatch[0]);
    const name = (attrs["name"] || "").toLowerCase();
    const property = (attrs["property"] || "").toLowerCase();
    const content = attrs["content"] || "";
    if (!content) continue;

    if (name === "description" && !description) description = content;
    else if (name === "robots" && !robotsMeta) robotsMeta = content;
    else if (name === "viewport" && !viewport) viewport = content;
    else if (name === "generator" && !generator) generator = content;
    else if ((property === "og:title" || name === "og:title") && !ogTitle)
      ogTitle = content;
    else if (
      (property === "og:description" || name === "og:description") &&
      !ogDescription
    )
      ogDescription = content;
    else if ((property === "og:image" || name === "og:image") && !ogImage)
      ogImage = content;
  }

  let canonical: string | null = null;
  const linkRegex = /<link\b[^>]*>/gi;
  let linkMatch: RegExpExecArray | null;
  while ((linkMatch = linkRegex.exec(html)) !== null) {
    const attrs = parseAttributes(linkMatch[0]);
    const relTokens = (attrs["rel"] || "")
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (relTokens.includes("canonical") && attrs["href"]) {
      canonical = attrs["href"];
      break;
    }
  }

  let canonicalHost: string | null = null;
  let canonicalIsHttps = false;
  let canonicalMatchesTarget = false;
  if (canonical) {
    try {
      const resolvedCanonical = new URL(canonical, pageUrl);
      canonicalHost = resolvedCanonical.hostname.toLowerCase();
      canonicalIsHttps = resolvedCanonical.protocol === "https:";
      canonicalMatchesTarget = canonicalHost === expectedHost.toLowerCase();
    } catch {
      canonicalHost = null;
    }
  }

  const xRobotsTag = responseHeaders["x-robots-tag"] ?? null;
  const combinedRobots = `${robotsMeta ?? ""} ${xRobotsTag ?? ""}`.toLowerCase();
  const isNoindex = /\bnoindex\b|\bnone\b/.test(combinedRobots);

  const h1Regex = /<h1\b[^>]*>([\s\S]*?)<\/h1>/gi;
  let h1Count = 0;
  let firstH1: string | null = null;
  let h1Match: RegExpExecArray | null;
  while ((h1Match = h1Regex.exec(html)) !== null) {
    const text = stripTags(h1Match[1]);
    if (text) {
      h1Count += 1;
      if (!firstH1) firstH1 = text;
    }
  }

  const jsonLdRegex =
    /<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let jsonLdCount = 0;
  let jsonLdInvalidCount = 0;
  const jsonLdTypes = new Set<string>();
  let ldMatch: RegExpExecArray | null;
  while ((ldMatch = jsonLdRegex.exec(html)) !== null) {
    const rawJson = ldMatch[1].trim();
    if (!rawJson) continue;
    try {
      const parsed = JSON.parse(rawJson);
      jsonLdCount += 1;
      extractJsonLdTypes(parsed, jsonLdTypes);
    } catch {
      jsonLdInvalidCount += 1;
    }
  }

  return {
    generator,
    seo: {
      title,
      titleLength: title ? title.length : 0,
      description,
      descriptionLength: description ? description.length : 0,
      canonical,
      canonicalHost,
      canonicalMatchesTarget,
      canonicalIsHttps,
      robotsMeta,
      xRobotsTag,
      isNoindex,
      ogTitle,
      ogDescription,
      ogImage,
      h1Count,
      firstH1,
      jsonLdCount,
      jsonLdTypes: Array.from(jsonLdTypes),
      jsonLdInvalidCount,
      htmlLang,
      viewport,
    },
  };
}

interface RobotsGroup {
  agents: string[];
  rules: Array<{ directive: "allow" | "disallow"; path: string }>;
}

function looksLikeHtmlDocument(body: string, contentType: string | null): boolean {
  if (contentType && contentType.toLowerCase().includes("text/html")) {
    return true;
  }
  const head = body.slice(0, 512).trim().toLowerCase();
  return (
    head.startsWith("<!doctype html") ||
    head.startsWith("<html") ||
    head.includes("<head>") ||
    head.includes("<body")
  );
}

function evaluateRootAccess(
  rules: Array<{ directive: "allow" | "disallow"; path: string }>
): { status: "allowed" | "blocked" | null; matchedRule: string | null } {
  let bestLen = -1;
  let bestDirective: "allow" | "disallow" | null = null;
  let bestPath = "";

  for (const rule of rules) {
    const path = rule.path.trim();
    if (rule.directive === "disallow" && path === "") {
      // Empty Disallow means allow everything
      if (0 > bestLen || (0 === bestLen && bestDirective !== "allow")) {
        bestLen = 0;
        bestDirective = "allow";
        bestPath = "";
      }
      continue;
    }

    const matchesRoot =
      path === "/" || path === "/*" || path === "*" || path === "/$";
    if (!matchesRoot) continue;

    const specificity = path.length;
    if (
      specificity > bestLen ||
      (specificity === bestLen && rule.directive === "allow")
    ) {
      bestLen = specificity;
      bestDirective = rule.directive;
      bestPath = path;
    }
  }

  if (!bestDirective) {
    return { status: null, matchedRule: null };
  }

  return {
    status: bestDirective === "disallow" ? "blocked" : "allowed",
    matchedRule: `${bestDirective === "disallow" ? "Disallow" : "Allow"}: ${bestPath}`,
  };
}

export function parseRobotsTxt(rawText: string): {
  sitemaps: string[];
  hasWildcardDisallowAll: boolean;
  hasQueryParamBlock: boolean;
  aiBots: AiBotRule[];
} {
  const groups: RobotsGroup[] = [];
  const sitemaps = new Set<string>();
  let currentAgents: string[] = [];
  let currentRules: Array<{ directive: "allow" | "disallow"; path: string }> =
    [];
  let seenRuleInGroup = false;

  const flushGroup = () => {
    if (currentAgents.length > 0) {
      groups.push({ agents: currentAgents, rules: currentRules });
    }
    currentAgents = [];
    currentRules = [];
    seenRuleInGroup = false;
  };

  for (const rawLine of rawText.split(/\r?\n/)) {
    const cleanLine = rawLine.replace(/#.*$/, "").trim();
    if (!cleanLine) {
      flushGroup();
      continue;
    }

    const colonIdx = cleanLine.indexOf(":");
    if (colonIdx === -1) continue;

    const field = cleanLine.slice(0, colonIdx).trim().toLowerCase();
    const value = cleanLine.slice(colonIdx + 1).trim();

    if (field === "sitemap") {
      if (/^https?:\/\//i.test(value)) {
        sitemaps.add(value);
      }
      continue;
    }

    if (field === "user-agent") {
      if (seenRuleInGroup) {
        flushGroup();
      }
      if (value) {
        currentAgents.push(value.toLowerCase());
      }
      continue;
    }

    if (field === "allow" || field === "disallow") {
      seenRuleInGroup = true;
      currentRules.push({ directive: field, path: value });
    }
  }
  flushGroup();

  const wildcardRules = groups
    .filter((g) => g.agents.includes("*"))
    .flatMap((g) => g.rules);

  const wildcardEval = evaluateRootAccess(wildcardRules);
  const hasWildcardDisallowAll = wildcardEval.status === "blocked";

  const hasQueryParamBlock = groups.some((g) =>
    g.rules.some(
      (r) =>
        r.directive === "disallow" &&
        (r.path.includes("?") || r.path.includes("utm_"))
    )
  );

  const aiBots: AiBotRule[] = AI_BOT_CATALOG.map((entry) => {
    const botKey = entry.bot.toLowerCase();
    const specificRules = groups
      .filter((g) => g.agents.includes(botKey))
      .flatMap((g) => g.rules);

    if (specificRules.length > 0) {
      const botEval = evaluateRootAccess(specificRules);
      const status: AiBotStatus =
        botEval.status === "blocked"
          ? "blocked"
          : botEval.status === "allowed"
            ? "allowed"
            : "allowed";
      return {
        bot: entry.bot,
        vendor: entry.vendor,
        purpose: entry.purpose,
        status,
        matchedRule:
          botEval.matchedRule ?? `User-agent: ${entry.bot} (partial rules)`,
      };
    }

    if (hasWildcardDisallowAll) {
      return {
        bot: entry.bot,
        vendor: entry.vendor,
        purpose: entry.purpose,
        status: "blocked",
        matchedRule: "Inherited from User-agent: * -> Disallow: /",
      };
    }

    return {
      bot: entry.bot,
      vendor: entry.vendor,
      purpose: entry.purpose,
      status: "unspecified",
      matchedRule: null,
    };
  });

  return {
    sitemaps: Array.from(sitemaps),
    hasWildcardDisallowAll,
    hasQueryParamBlock,
    aiBots,
  };
}

function auditSecurityHeaders(
  headers: Record<string, string>,
  generator: string | null
): SecurityAuditData {
  const hsts = headers["strict-transport-security"] ?? null;
  const csp = headers["content-security-policy"] ?? null;
  const xcto = headers["x-content-type-options"] ?? null;
  const xfo = headers["x-frame-options"] ?? null;
  const referrer = headers["referrer-policy"] ?? null;
  const permissions = headers["permissions-policy"] ?? null;
  const cacheControl = headers["cache-control"] ?? null;
  const server = headers["server"] ?? null;
  const poweredBy = headers["x-powered-by"] ?? null;
  const cfRay = Boolean(headers["cf-ray"]);

  const hstsMaxAgeMatch = hsts ? /max-age\s*=\s*(\d+)/i.exec(hsts) : null;
  const hstsMaxAge = hstsMaxAgeMatch ? Number(hstsMaxAgeMatch[1]) : 0;
  const hstsValid = Boolean(hsts && hstsMaxAge >= 15552000);

  const cspHasFrameAncestors = Boolean(
    csp && /frame-ancestors\b/i.test(csp)
  );
  const xfoValid =
    Boolean(xfo && /^(deny|sameorigin)$/i.test(xfo.trim())) ||
    cspHasFrameAncestors;
  const xctoValid = Boolean(xcto && xcto.toLowerCase().includes("nosniff"));

  const items: HeaderAuditItem[] = [
    {
      name: "Strict-Transport-Security",
      present: Boolean(hsts),
      value: hsts,
      status: hstsValid ? "pass" : hsts ? "warning" : "critical",
      recommendation: hstsValid
        ? "HSTS is enabled with a strong max-age."
        : "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
    },
    {
      name: "Content-Security-Policy",
      present: Boolean(csp),
      value: csp,
      status: csp ? "pass" : "warning",
      recommendation: csp
        ? "Content-Security-Policy header is configured."
        : "Define a Content-Security-Policy header to prevent XSS and unauthorized script injection.",
    },
    {
      name: "X-Content-Type-Options",
      present: Boolean(xcto),
      value: xcto,
      status: xctoValid ? "pass" : "warning",
      recommendation: xctoValid
        ? "MIME-sniffing protection (nosniff) is active."
        : "Add X-Content-Type-Options: nosniff.",
    },
    {
      name: "X-Frame-Options",
      present: Boolean(xfo) || cspHasFrameAncestors,
      value:
        xfo ??
        (cspHasFrameAncestors ? "Covered by CSP frame-ancestors" : null),
      status: xfoValid ? "pass" : "warning",
      recommendation: xfoValid
        ? "Clickjacking protection is active."
        : "Add X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors 'self').",
    },
    {
      name: "Referrer-Policy",
      present: Boolean(referrer),
      value: referrer,
      status: referrer ? "pass" : "warning",
      recommendation: referrer
        ? "Referrer-Policy is explicitly set."
        : "Add Referrer-Policy: strict-origin-when-cross-origin.",
    },
    {
      name: "Permissions-Policy",
      present: Boolean(permissions),
      value: permissions,
      status: permissions ? "pass" : "warning",
      recommendation: permissions
        ? "Permissions-Policy restricts unused browser APIs."
        : "Add Permissions-Policy: camera=(), microphone=(), geolocation=().",
    },
    {
      name: "Cache-Control",
      present: Boolean(cacheControl),
      value: cacheControl,
      status: cacheControl ? "pass" : "warning",
      recommendation: cacheControl
        ? "Cache-Control header is present."
        : "Configure explicit Cache-Control rules for HTML and immutable static assets.",
    },
  ];

  const missingSecurityHeaders = items
    .filter(
      (item) => item.name !== "Cache-Control" && item.status !== "pass"
    )
    .map((item) => item.name);

  return {
    headers: items,
    techFingerprint: {
      server,
      poweredBy,
      cfRay,
      cacheControl,
      generator,
    },
    missingSecurityHeaders,
    exposesPoweredBy: Boolean(poweredBy && poweredBy.trim().length > 0),
  };
}

function clampScore(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

function scoreToGrade(score: number): Grade {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

function evaluateFindingsAndScores(
  domain: string,
  redirects: RedirectAuditData,
  seo: SeoAuditData,
  ai: AiReadinessData,
  security: SecurityAuditData,
  primaryReachable: boolean
): { findings: Finding[]; scores: ScoreBreakdown } {
  const findings: Finding[] = [];
  let redirectScore = 100;
  let seoScore = 100;
  let aiScore = 100;
  let securityScore = 100;

  // --- 1. Redirects & Duplicate Host Audits ---
  if (redirects.bothApexAndWww200) {
    redirectScore -= 40;
    findings.push({
      id: "duplicate-www-apex-200",
      category: "redirects",
      severity: "critical",
      title: "Duplicate Host Leak: Both apex and www return 200 OK",
      summary: `Both https://${domain}/ and https://www.${domain}/ serve HTTP 200 OK without redirecting to a single canonical host.`,
      impact:
        "Splits backlinks, confuses search & AI crawlers, wastes crawl budget, and risks duplicate-content dilution.",
      evidence: `https://${domain}/ -> ${redirects.apexProbe.status ?? "err"} | https://www.${domain}/ -> ${redirects.wwwProbe.status ?? "err"}`,
    });
  } else if (
    redirects.apexProbe.status !== null ||
    redirects.wwwProbe.status !== null
  ) {
    findings.push({
      id: "single-canonical-host",
      category: "redirects",
      severity: "pass",
      title: "Single Canonical Host Enforced (Apex vs WWW)",
      summary: `Requests resolve cleanly toward ${redirects.preferredCanonicalHost} without serving duplicate 200 OK hosts.`,
      impact: "Consolidates PageRank and AI citations onto one canonical host.",
      evidence: `Preferred host: ${redirects.preferredCanonicalHost}`,
    });
  }

  if (!redirects.httpRedirectsToHttps) {
    redirectScore -= 35;
    findings.push({
      id: "http-no-https-redirect",
      category: "redirects",
      severity: "critical",
      title: "Missing HTTP -> HTTPS Redirect",
      summary: `http://${domain}/ did not redirect to HTTPS (status: ${redirects.httpProbe.status ?? "unreachable"}).`,
      impact:
        "Exposes visitors to plaintext traffic, causes mixed-protocol indexing, and fails modern browser trust signals.",
      evidence: redirects.httpProbe.error
        ? `Error: ${redirects.httpProbe.error}`
        : `HTTP status ${redirects.httpProbe.status}, Location: ${redirects.httpProbe.redirectLocation ?? "none"}`,
    });
  } else if (!redirects.httpUses301) {
    redirectScore -= 15;
    findings.push({
      id: "http-temp-redirect",
      category: "redirects",
      severity: "warning",
      title: "HTTP -> HTTPS Uses Temporary Redirect Instead of 301/308",
      summary: `http://${domain}/ redirects with HTTP ${redirects.httpProbe.status} instead of permanent 301/308.`,
      impact:
        "Temporary redirects delay HTTPS canonicalization and force search bots to re-verify HTTP URLs.",
      evidence: `http://${domain}/ -> ${redirects.httpProbe.status} ${redirects.httpProbe.redirectLocation ?? ""}`,
    });
  } else {
    findings.push({
      id: "http-to-https-301",
      category: "redirects",
      severity: "pass",
      title: "HTTP -> HTTPS Permanent Redirect Active",
      summary: `http://${domain}/ redirects permanently (${redirects.httpProbe.status}) to HTTPS.`,
      impact: "Transfers full link equity and upgrades visitors securely.",
      evidence: `${redirects.httpProbe.status} -> ${redirects.httpProbe.redirectLocation ?? redirects.httpProbe.finalUrl ?? ""}`,
    });
  }

  if (redirects.hasMultiHopChain) {
    redirectScore -= 15;
    const maxHops = Math.max(
      redirects.httpProbe.hopCount,
      redirects.apexProbe.hopCount,
      redirects.wwwProbe.hopCount
    );
    findings.push({
      id: "multi-hop-redirect-chain",
      category: "redirects",
      severity: "warning",
      title: `Multi-Hop Redirect Chain Detected (${maxHops} hops)`,
      summary:
        "One or more entry variants bounce through multiple redirects before landing on the final URL.",
      impact:
        "Adds mobile TTFB latency and slows down crawler discovery on large sites.",
      evidence: `http hops: ${redirects.httpProbe.hopCount}, apex hops: ${redirects.apexProbe.hopCount}, www hops: ${redirects.wwwProbe.hopCount}`,
    });
  }

  if (redirects.usesTemporaryRedirect && redirects.httpUses301) {
    redirectScore -= 10;
    findings.push({
      id: "temporary-host-redirect",
      category: "redirects",
      severity: "warning",
      title: "Temporary Redirect (302/307) Found on Host Canonicalization",
      summary:
        "A www/apex host redirect uses a temporary 302/307 status instead of permanent 301/308.",
      impact:
        "Signals to crawlers that the host change is temporary instead of canonical.",
    });
  }

  // --- 2. On-Page SEO & Schema Audits ---
  if (!primaryReachable) {
    seoScore = 0;
    findings.push({
      id: "https-unreachable",
      category: "seo",
      severity: "critical",
      title: "Primary HTTPS Page Unreachable",
      summary: `Could not fetch a valid HTML response from https://${domain}/.`,
      impact: "Search engines and users cannot access or index the homepage.",
      evidence:
        redirects.apexProbe.error ??
        `HTTP status: ${redirects.apexProbe.finalStatus ?? "none"}`,
    });
  } else {
    if (seo.isNoindex) {
      seoScore -= 45;
      findings.push({
        id: "homepage-noindex",
        category: "seo",
        severity: "critical",
        title: "Homepage Blocked With noindex Directive",
        summary:
          "The homepage serves a robots meta or X-Robots-Tag noindex directive.",
        impact:
          "Instructs Google, Bing, and AI search engines to completely drop the homepage from their index.",
        evidence: `meta robots: ${seo.robotsMeta ?? "none"} | X-Robots-Tag: ${seo.xRobotsTag ?? "none"}`,
      });
    }

    if (!seo.title) {
      seoScore -= 20;
      findings.push({
        id: "missing-title",
        category: "seo",
        severity: "critical",
        title: "Missing <title> Tag",
        summary: "No <title> element was found in the HTML <head>.",
        impact:
          "Search engines are forced to guess your headline, hurting organic CTR and relevance.",
      });
    } else if (seo.titleLength < 20 || seo.titleLength > 65) {
      seoScore -= 6;
      findings.push({
        id: "title-length-suboptimal",
        category: "seo",
        severity: "warning",
        title: `Suboptimal <title> Length (${seo.titleLength} chars)`,
        summary:
          "Recommended title length is 20–65 characters so it displays without truncation in SERPs.",
        impact: "Very short or truncated titles reduce search click-through rate.",
        evidence: seo.title,
      });
    } else {
      findings.push({
        id: "title-present",
        category: "seo",
        severity: "pass",
        title: `Healthy <title> Tag (${seo.titleLength} chars)`,
        summary: "Homepage includes a well-sized, descriptive title tag.",
        impact: "Supports strong search appearance and AI topic classification.",
        evidence: seo.title,
      });
    }

    if (!seo.description) {
      seoScore -= 15;
      findings.push({
        id: "missing-meta-description",
        category: "seo",
        severity: "warning",
        title: "Missing Meta Description",
        summary: 'No <meta name="description"> tag was detected.',
        impact:
          "Search engines and AI answer cards will auto-scrape arbitrary body text instead of your pitch.",
      });
    } else if (seo.descriptionLength < 70 || seo.descriptionLength > 165) {
      seoScore -= 5;
      findings.push({
        id: "meta-description-length",
        category: "seo",
        severity: "warning",
        title: `Meta Description Length Outside 70–165 Chars (${seo.descriptionLength})`,
        summary:
          "Aim for 120–155 characters for clean snippet presentation on desktop and mobile.",
        impact: "Descriptions that are too long get clipped mid-sentence.",
        evidence: seo.description,
      });
    } else {
      findings.push({
        id: "meta-description-present",
        category: "seo",
        severity: "pass",
        title: `Meta Description Present (${seo.descriptionLength} chars)`,
        summary: "Homepage includes a concise, search-ready meta description.",
        impact: "Improves organic CTR and snippet consistency.",
      });
    }

    if (!seo.canonical) {
      seoScore -= 18;
      findings.push({
        id: "missing-canonical",
        category: "seo",
        severity: "critical",
        title: 'Missing <link rel="canonical"> Tag',
        summary:
          "The homepage does not declare a self-referencing canonical URL.",
        impact:
          "Leaves UTM-tagged, query-string, or duplicate host URLs vulnerable to canonical confusion.",
      });
    } else if (!seo.canonicalMatchesTarget || !seo.canonicalIsHttps) {
      seoScore -= 18;
      findings.push({
        id: "canonical-mismatch",
        category: "seo",
        severity: "critical",
        title: "Canonical Tag Host or Protocol Mismatch",
        summary: `Canonical points to "${seo.canonical}", which does not match https://${redirects.preferredCanonicalHost}/.`,
        impact:
          "Can cause search engines to index the wrong host or ignore canonical signals.",
        evidence: `Found: ${seo.canonical} | Expected host: ${redirects.preferredCanonicalHost}`,
      });
    } else {
      findings.push({
        id: "canonical-valid",
        category: "seo",
        severity: "pass",
        title: "Valid Self-Referencing HTTPS Canonical",
        summary: `Canonical cleanly matches https://${redirects.preferredCanonicalHost}.`,
        impact: "Protects homepage equity from duplicate parameter URLs.",
        evidence: seo.canonical,
      });
    }

    if (seo.h1Count === 0) {
      seoScore -= 8;
      findings.push({
        id: "missing-h1",
        category: "seo",
        severity: "warning",
        title: "Missing Primary <h1> Heading",
        summary: "No visible <h1> tag was detected in the rendered HTML.",
        impact:
          "Weakens document hierarchy for accessibility, SEO parsers, and LLM content extractors.",
      });
    } else if (seo.h1Count > 1) {
      seoScore -= 4;
      findings.push({
        id: "multiple-h1",
        category: "seo",
        severity: "warning",
        title: `Multiple <h1> Headings Detected (${seo.h1Count})`,
        summary: "Best practice is a single primary <h1> heading per page.",
        impact: "Dilutes top-level topical hierarchy.",
        evidence: seo.firstH1 ?? undefined,
      });
    }

    if (!seo.ogTitle || !seo.ogImage) {
      seoScore -= 7;
      findings.push({
        id: "incomplete-opengraph",
        category: "seo",
        severity: "warning",
        title: "Incomplete OpenGraph Social Preview Tags",
        summary: `Missing ${[!seo.ogTitle && "og:title", !seo.ogImage && "og:image"].filter(Boolean).join(" and ")}.`,
        impact:
          "Links shared on LinkedIn, X, Slack, Facebook, and iMessage render without rich preview cards.",
      });
    }

    if (seo.jsonLdInvalidCount > 0) {
      seoScore -= 10;
      findings.push({
        id: "invalid-json-ld",
        category: "seo",
        severity: "warning",
        title: `Malformed JSON-LD Structured Data (${seo.jsonLdInvalidCount} block)`,
        summary:
          "One or more <script type='application/ld+json'> blocks failed JSON parsing.",
        impact: "Rich results and entity extraction silently ignore broken JSON-LD.",
      });
    } else if (seo.jsonLdCount === 0) {
      seoScore -= 8;
      findings.push({
        id: "missing-json-ld",
        category: "seo",
        severity: "warning",
        title: "No JSON-LD Structured Data Detected",
        summary: "No <script type='application/ld+json'> schema blocks found.",
        impact:
          "Misses entity disambiguation for Google Knowledge Graph and AI citation engines.",
      });
    } else {
      findings.push({
        id: "json-ld-valid",
        category: "seo",
        severity: "pass",
        title: `Valid JSON-LD Schema Found (${seo.jsonLdTypes.join(", ") || `${seo.jsonLdCount} block`})`,
        summary: `Parsed ${seo.jsonLdCount} valid JSON-LD structured data block(s).`,
        impact: "Improves machine-readable entity understanding for search & LLMs.",
      });
    }
  }

  // --- 3. Robots.txt, Sitemap & AI-Bot Readiness Audits ---
  if (!ai.robotsTxtFound) {
    aiScore -= 25;
    findings.push({
      id: "robots-missing",
      category: "ai",
      severity: "warning",
      title: "Missing or Invalid /robots.txt",
      summary: `Fetching ${ai.robotsTxtUrl} did not return a valid plain-text robots.txt (status: ${ai.robotsTxtStatus ?? "unreachable"}).`,
      impact:
        "Leaves search bots and AI crawlers without sitemap hints, crawl-budget guardrails, or explicit crawler policy.",
    });
  } else {
    if (ai.hasWildcardDisallowAll) {
      aiScore -= 55;
      findings.push({
        id: "robots-disallow-all",
        category: "ai",
        severity: "critical",
        title: "robots.txt Blocks All Crawlers (Disallow: /)",
        summary:
          "User-agent: * contains Disallow: /, blocking search engines and AI bots site-wide.",
        impact:
          "Prevents organic search indexing and AI discovery across the entire domain.",
      });
    }

    if (ai.sitemaps.length === 0) {
      aiScore -= 15;
      findings.push({
        id: "robots-no-sitemap",
        category: "ai",
        severity: "warning",
        title: "No Sitemap Declared in /robots.txt",
        summary: "No valid Sitemap: URL directive was found in /robots.txt.",
        impact:
          "Slows down new URL discovery for Googlebot, Bingbot, and AI search crawlers.",
      });
    } else {
      findings.push({
        id: "robots-sitemap-declared",
        category: "ai",
        severity: "pass",
        title: `Sitemap Declared in /robots.txt (${ai.sitemaps.length})`,
        summary: `Found ${ai.sitemaps.length} sitemap declaration(s) in robots.txt.`,
        impact: "Helps crawlers index fresh pages reliably.",
        evidence: ai.sitemaps[0],
      });
    }

    if (!ai.hasQueryParamBlock) {
      aiScore -= 8;
      findings.push({
        id: "robots-no-query-protection",
        category: "ai",
        severity: "warning",
        title: "No Query-Parameter Crawl-Budget Rules in /robots.txt",
        summary:
          "robots.txt does not block common UTM or search query parameters (e.g. /*?utm_*).",
        impact:
          "Crawlers may waste budget crawling duplicate parameterized URLs.",
      });
    }
  }

  const unspecifiedBots = ai.aiBots.filter((b) => b.status === "unspecified");
  const blockedAiSearchBots = ai.aiBots.filter(
    (b) =>
      b.status === "blocked" &&
      (b.bot === "OAI-SearchBot" ||
        b.bot === "PerplexityBot" ||
        b.bot === "ClaudeBot")
  );

  if (blockedAiSearchBots.length > 0 && !ai.hasWildcardDisallowAll) {
    aiScore -= 10;
    findings.push({
      id: "ai-search-bots-blocked",
      category: "ai",
      severity: "warning",
      title: `AI Search Crawlers Blocked (${blockedAiSearchBots.map((b) => b.bot).join(", ")})`,
      summary:
        "One or more AI search/retrieval crawlers are blocked in robots.txt.",
      impact:
        "Your brand may not appear in ChatGPT Search, Perplexity, or Claude web citations (ignore if intentional).",
    });
  } else if (unspecifiedBots.length === ai.aiBots.length) {
    aiScore -= 12;
    findings.push({
      id: "ai-bots-unspecified",
      category: "ai",
      severity: "warning",
      title: "AI Crawler Policy Unspecified in /robots.txt",
      summary:
        "None of GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, Google-Extended, or CCBot have explicit directives.",
      impact:
        "You have no explicit control distinguishing AI search citations from model-training scrapers.",
    });
  } else if (!ai.hasWildcardDisallowAll) {
    findings.push({
      id: "ai-bots-configured",
      category: "ai",
      severity: "pass",
      title: "Explicit AI Crawler Policy Detected",
      summary: `${ai.aiBots.length - unspecifiedBots.length} of ${ai.aiBots.length} tracked AI crawlers have explicit directives.`,
      impact: "Clearly communicates AI indexing preferences to crawler operators.",
    });
  }

  if (ai.llmsTxtIsSoft404) {
    aiScore -= 25;
    findings.push({
      id: "llms-txt-soft-404",
      category: "ai",
      severity: "warning",
      title: "/llms.txt Returns HTML Soft-404 Instead of Markdown",
      summary: `${ai.llmsTxtUrl} returned 200 OK with HTML content (${ai.llmsTxtContentType ?? "unknown"}) instead of text/markdown or text/plain.`,
      impact:
        "AI agents attempting to read /llms.txt receive an HTML fallback shell instead of concise site context.",
    });
  } else if (!ai.llmsTxtFound) {
    aiScore -= 25;
    findings.push({
      id: "llms-txt-missing",
      category: "ai",
      severity: "warning",
      title: "Missing /llms.txt AI Discovery File",
      summary: `${ai.llmsTxtUrl} returned status ${ai.llmsTxtStatus ?? "unreachable"}.`,
      impact:
        "Adding a lightweight /llms.txt helps LLM agents and AI coding assistants understand your canonical pages accurately.",
    });
  } else {
    findings.push({
      id: "llms-txt-valid",
      category: "ai",
      severity: "pass",
      title: "Valid /llms.txt AI Discovery File Found",
      summary: `Served 200 OK (${ai.llmsTxtLength} chars, ${ai.llmsTxtContentType ?? "text/plain"}).`,
      impact: "Gives AI crawlers clean, structured context about your domain.",
    });
  }

  // --- 4. Security & Performance Headers Audits ---
  if (!primaryReachable) {
    securityScore = 0;
  } else {
    const headerPenalties: Record<string, number> = {
      "Strict-Transport-Security": 25,
      "Content-Security-Policy": 22,
      "X-Content-Type-Options": 15,
      "X-Frame-Options": 14,
      "Referrer-Policy": 10,
      "Permissions-Policy": 6,
      "Cache-Control": 5,
    };

    for (const item of security.headers) {
      if (item.status !== "pass") {
        securityScore -= headerPenalties[item.name] ?? 5;
        findings.push({
          id: `header-${item.name.toLowerCase()}`,
          category: "security",
          severity: item.status,
          title: item.present
            ? `Weak ${item.name} Header`
            : `Missing ${item.name} Header`,
          summary: item.recommendation,
          impact:
            item.name === "Cache-Control"
              ? "Without explicit caching headers, CDNs and browsers cannot optimize repeat page speed."
              : `Missing ${item.name} leaves browsers without baseline defense-in-depth protection.`,
          evidence: item.value ?? "Header absent",
        });
      }
    }

    if (security.missingSecurityHeaders.length === 0) {
      findings.push({
        id: "security-headers-complete",
        category: "security",
        severity: "pass",
        title: "Core Security Headers Fully Configured",
        summary:
          "HSTS, CSP, X-Content-Type-Options, clickjacking protection, Referrer-Policy, and Permissions-Policy are all active.",
        impact: "Provides strong modern browser security posture.",
      });
    }

    if (security.exposesPoweredBy) {
      securityScore -= 8;
      findings.push({
        id: "exposed-x-powered-by",
        category: "security",
        severity: "warning",
        title: `Server Stack Exposed via X-Powered-By (${security.techFingerprint.poweredBy})`,
        summary: `Response broadcasts X-Powered-By: ${security.techFingerprint.poweredBy}.`,
        impact:
          "Unnecessarily leaks framework and runtime version fingerprints to automated scanners.",
        evidence: security.techFingerprint.poweredBy ?? undefined,
      });
    }
  }

  const severityOrder: Record<Severity, number> = {
    critical: 0,
    warning: 1,
    pass: 2,
  };
  findings.sort(
    (a, b) =>
      severityOrder[a.severity] - severityOrder[b.severity] ||
      a.category.localeCompare(b.category)
  );

  const clampedRedirects = clampScore(redirectScore);
  const clampedSeo = clampScore(seoScore);
  const clampedAi = clampScore(aiScore);
  const clampedSecurity = clampScore(securityScore);
  const overall = clampScore(
    clampedRedirects * 0.25 +
      clampedSeo * 0.3 +
      clampedAi * 0.25 +
      clampedSecurity * 0.2
  );

  return {
    findings,
    scores: {
      overall,
      redirects: clampedRedirects,
      seo: clampedSeo,
      ai: clampedAi,
      security: clampedSecurity,
      grade: scoreToGrade(overall),
    },
  };
}

/**
 * Runs all 4 parallel edge audits for a validated public domain
 * and generates tailored copy-paste fix code snippets.
 */
export async function scanDomain(
  rawDomain: string,
  options: ScanOptions = {}
): Promise<ScanReport> {
  const validation = validateTargetDomain(rawDomain);
  if (!validation.ok) {
    throw new Error(validation.error);
  }

  const domain = validation.domain;
  const fetchFn: FetchLike =
    options.fetchFn ?? ((input, init) => fetch(input, init));
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const startedAt = Date.now();

  const httpUrl = `http://${domain}/`;
  const apexUrl = `https://${domain}/`;
  const wwwUrl = `https://www.${domain}/`;

  // Phase 1: Parallel edge probes for HTTP, HTTPS apex, HTTPS www, /robots.txt, /llms.txt
  const [httpRes, apexRes, wwwRes, robotsRaw, llmsRaw] = await Promise.all([
    probeHost(httpUrl, fetchFn, timeoutMs, false),
    probeHost(apexUrl, fetchFn, timeoutMs, true),
    probeHost(wwwUrl, fetchFn, timeoutMs, true),
    fetchTextResource(`https://${domain}/robots.txt`, fetchFn, timeoutMs),
    fetchTextResource(`https://${domain}/llms.txt`, fetchFn, timeoutMs),
  ]);

  const httpProbe = httpRes.probe;
  const apexProbe = apexRes.probe;
  const wwwProbe = wwwRes.probe;

  const apexInitial200 = apexProbe.status === 200;
  const wwwInitial200 = wwwProbe.status === 200;
  const bothApexAndWww200 = apexInitial200 && wwwInitial200;

  const httpRedirectsToHttps = Boolean(
    httpProbe.status !== null &&
      isRedirectStatus(httpProbe.status) &&
      ((httpProbe.redirectLocation &&
        httpProbe.redirectLocation.toLowerCase().startsWith("https://")) ||
        (httpProbe.finalUrl &&
          httpProbe.finalUrl.toLowerCase().startsWith("https://")))
  );

  const httpUses301 = Boolean(
    httpRedirectsToHttps &&
      (httpProbe.status === 301 || httpProbe.status === 308)
  );

  const allHops = [...httpProbe.chain, ...apexProbe.chain, ...wwwProbe.chain];
  const usesTemporaryRedirect = allHops.some(
    (h) => h.status === 302 || h.status === 307
  );
  const hasMultiHopChain =
    httpProbe.hopCount > 1 ||
    apexProbe.hopCount > 1 ||
    wwwProbe.hopCount > 1;

  // Determine preferred canonical host
  let preferredCanonicalHost = domain;
  if (!bothApexAndWww200) {
    if (apexProbe.finalUrl) {
      try {
        const finalHost = new URL(apexProbe.finalUrl).hostname.toLowerCase();
        if (finalHost === domain || finalHost === `www.${domain}`) {
          preferredCanonicalHost = finalHost;
        }
      } catch {
        // fallback to apex
      }
    } else if (wwwInitial200 && apexProbe.status === null) {
      preferredCanonicalHost = `www.${domain}`;
    }
  }

  // Choose best primary HTML response (prefer apex final response, fallback to www if apex failed)
  const primaryResult =
    apexRes.finalBody !== null &&
    apexProbe.finalStatus !== null &&
    apexProbe.finalStatus < 400
      ? apexRes
      : wwwRes.finalBody !== null &&
          wwwProbe.finalStatus !== null &&
          wwwProbe.finalStatus < 400
        ? wwwRes
        : apexRes;

  const primaryReachable = Boolean(
    primaryResult.probe.finalStatus !== null &&
      primaryResult.probe.finalStatus >= 200 &&
      primaryResult.probe.finalStatus < 400
  );

  // If canonical host turned out to be www.<domain> and root /robots.txt or /llms.txt failed on apex, retry on www
  let effectiveRobots = robotsRaw;
  let effectiveLlms = llmsRaw;
  if (
    preferredCanonicalHost === `www.${domain}` &&
    (robotsRaw.status !== 200 || llmsRaw.status !== 200)
  ) {
    const [wwwRobots, wwwLlms] = await Promise.all([
      robotsRaw.status === 200
        ? Promise.resolve(robotsRaw)
        : fetchTextResource(
            `https://www.${domain}/robots.txt`,
            fetchFn,
            timeoutMs
          ),
      llmsRaw.status === 200
        ? Promise.resolve(llmsRaw)
        : fetchTextResource(
            `https://www.${domain}/llms.txt`,
            fetchFn,
            timeoutMs
          ),
    ]);
    effectiveRobots = wwwRobots;
    effectiveLlms = wwwLlms;
  }

  const redirects: RedirectAuditData = {
    httpProbe,
    apexProbe,
    wwwProbe,
    httpRedirectsToHttps,
    httpUses301,
    bothApexAndWww200,
    hasMultiHopChain,
    usesTemporaryRedirect,
    preferredCanonicalHost,
  };

  const finalPageUrl =
    primaryResult.probe.finalUrl ?? `https://${preferredCanonicalHost}/`;

  const { seo, generator } = parseHtmlSeo(
    primaryResult.finalBody ?? "",
    finalPageUrl,
    preferredCanonicalHost,
    primaryResult.finalHeaders
  );

  // If both apex & www returned 200 OK, and the page declares a valid canonical to www.<domain>, respect that in fix rules
  if (
    bothApexAndWww200 &&
    seo.canonicalHost &&
    (seo.canonicalHost === domain || seo.canonicalHost === `www.${domain}`)
  ) {
    redirects.preferredCanonicalHost = seo.canonicalHost;
    seo.canonicalMatchesTarget = true;
  }

  const robotsLooksHtml =
    effectiveRobots.status === 200 &&
    looksLikeHtmlDocument(effectiveRobots.body, effectiveRobots.contentType);
  const robotsTxtFound =
    effectiveRobots.status === 200 &&
    !robotsLooksHtml &&
    effectiveRobots.body.trim().length > 0;

  const parsedRobots = robotsTxtFound
    ? parseRobotsTxt(effectiveRobots.body)
    : {
        sitemaps: [],
        hasWildcardDisallowAll: false,
        hasQueryParamBlock: false,
        aiBots: AI_BOT_CATALOG.map((entry) => ({
          bot: entry.bot,
          vendor: entry.vendor,
          purpose: entry.purpose,
          status: "unspecified" as AiBotStatus,
          matchedRule: null,
        })),
      };

  const llmsIsSoft404 =
    effectiveLlms.status === 200 &&
    looksLikeHtmlDocument(effectiveLlms.body, effectiveLlms.contentType);
  const llmsTrimmed = effectiveLlms.body.trim();
  const llmsTxtFound =
    effectiveLlms.status === 200 && !llmsIsSoft404 && llmsTrimmed.length > 0;

  const ai: AiReadinessData = {
    robotsTxtFound,
    robotsTxtStatus: effectiveRobots.status,
    robotsTxtUrl: effectiveRobots.finalUrl,
    robotsTxtLength: robotsTxtFound ? effectiveRobots.body.length : 0,
    sitemaps: parsedRobots.sitemaps,
    hasWildcardDisallowAll: parsedRobots.hasWildcardDisallowAll,
    hasQueryParamBlock: parsedRobots.hasQueryParamBlock,
    aiBots: parsedRobots.aiBots,
    llmsTxtFound,
    llmsTxtStatus: effectiveLlms.status,
    llmsTxtUrl: effectiveLlms.finalUrl,
    llmsTxtContentType: effectiveLlms.contentType,
    llmsTxtLength: llmsTxtFound ? llmsTrimmed.length : 0,
    llmsTxtIsSoft404: llmsIsSoft404,
    llmsTxtPreview: llmsTxtFound ? llmsTrimmed.slice(0, 280) : null,
  };

  const security = auditSecurityHeaders(primaryResult.finalHeaders, generator);

  const { findings, scores } = evaluateFindingsAndScores(
    domain,
    redirects,
    seo,
    ai,
    security,
    primaryReachable
  );

  const fixes = generateFixPack({
    domain,
    redirects,
    seo,
    ai,
    security,
    findings,
  });

  const counts = {
    critical: findings.filter((f) => f.severity === "critical").length,
    warning: findings.filter((f) => f.severity === "warning").length,
    pass: findings.filter((f) => f.severity === "pass").length,
  };

  // Only mark complete, reachable reports with real audit signals as index-safe
  const validForIndex = Boolean(
    primaryReachable &&
      (seo.title !== null ||
        security.headers.some((h) => h.present) ||
        ai.robotsTxtFound)
  );

  return {
    domain,
    scannedAt: new Date().toISOString(),
    scanDurationMs: Date.now() - startedAt,
    cached: false,
    validForIndex,
    finalUrl: primaryResult.probe.finalUrl,
    httpStatus: primaryResult.probe.finalStatus,
    scores,
    counts,
    findings,
    redirects,
    seo,
    ai,
    security,
    fixes,
  };
}
