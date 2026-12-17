export interface Env {
  SCAN_KV?: KVNamespace;
  SITE_NAME?: string;
  SITE_ORIGIN?: string;
  CACHE_TTL_SECONDS?: string;
}

export type DomainValidationResult =
  | {
      ok: true;
      domain: string;
      inputNormalized: string;
    }
  | {
      ok: false;
      error: string;
      code:
        | "EMPTY"
        | "TOO_LONG"
        | "CREDENTIALS_FORBIDDEN"
        | "SCHEME_FORBIDDEN"
        | "PORT_FORBIDDEN"
        | "IP_FORBIDDEN"
        | "RESERVED_HOST"
        | "INVALID_FORMAT";
    };

export type Severity = "critical" | "warning" | "pass";

export type AuditCategory = "redirects" | "seo" | "ai" | "security";

export interface Finding {
  id: string;
  category: AuditCategory;
  severity: Severity;
  title: string;
  summary: string;
  impact: string;
  evidence?: string;
}

export interface RedirectHop {
  url: string;
  status: number;
  location: string | null;
}

export interface HostProbeResult {
  url: string;
  status: number | null;
  redirectLocation: string | null;
  finalUrl: string | null;
  finalStatus: number | null;
  hopCount: number;
  chain: RedirectHop[];
  error: string | null;
  durationMs: number;
  headers: Record<string, string>;
}

export interface RedirectAuditData {
  httpProbe: HostProbeResult;
  apexProbe: HostProbeResult;
  wwwProbe: HostProbeResult;
  httpRedirectsToHttps: boolean;
  httpUses301: boolean;
  bothApexAndWww200: boolean;
  hasMultiHopChain: boolean;
  usesTemporaryRedirect: boolean;
  preferredCanonicalHost: string;
}

export interface SeoAuditData {
  title: string | null;
  titleLength: number;
  description: string | null;
  descriptionLength: number;
  canonical: string | null;
  canonicalHost: string | null;
  canonicalMatchesTarget: boolean;
  canonicalIsHttps: boolean;
  robotsMeta: string | null;
  xRobotsTag: string | null;
  isNoindex: boolean;
  ogTitle: string | null;
  ogDescription: string | null;
  ogImage: string | null;
  h1Count: number;
  firstH1: string | null;
  jsonLdCount: number;
  jsonLdTypes: string[];
  jsonLdInvalidCount: number;
  htmlLang: string | null;
  viewport: string | null;
}

export type AiBotStatus = "allowed" | "blocked" | "unspecified";

export interface AiBotRule {
  bot: string;
  vendor: string;
  purpose: string;
  status: AiBotStatus;
  matchedRule: string | null;
}

export interface AiReadinessData {
  robotsTxtFound: boolean;
  robotsTxtStatus: number | null;
  robotsTxtUrl: string;
  robotsTxtLength: number;
  sitemaps: string[];
  hasWildcardDisallowAll: boolean;
  hasQueryParamBlock: boolean;
  aiBots: AiBotRule[];
  llmsTxtFound: boolean;
  llmsTxtStatus: number | null;
  llmsTxtUrl: string;
  llmsTxtContentType: string | null;
  llmsTxtLength: number;
  llmsTxtIsSoft404: boolean;
  llmsTxtPreview: string | null;
}

export interface HeaderAuditItem {
  name: string;
  present: boolean;
  value: string | null;
  status: Severity;
  recommendation: string;
}

export interface TechFingerprint {
  server: string | null;
  poweredBy: string | null;
  cfRay: boolean;
  cacheControl: string | null;
  generator: string | null;
}

export interface SecurityAuditData {
  headers: HeaderAuditItem[];
  techFingerprint: TechFingerprint;
  missingSecurityHeaders: string[];
  exposesPoweredBy: boolean;
}

export type Grade = "A+" | "A" | "B" | "C" | "D" | "F";

export interface ScoreBreakdown {
  overall: number;
  redirects: number;
  seo: number;
  ai: number;
  security: number;
  grade: Grade;
}

export interface FixSnippet {
  id: string;
  filename: string;
  title: string;
  language: "text" | "markdown" | "html" | "expression";
  targetPlatform: string;
  description: string;
  triggeredBy: string[];
  code: string;
}

export interface FixPack {
  generatedFor: string;
  hasIssues: boolean;
  summary: string;
  snippets: FixSnippet[];
}

export interface ScanReport {
  domain: string;
  scannedAt: string;
  scanDurationMs: number;
  cached: boolean;
  validForIndex: boolean;
  finalUrl: string | null;
  httpStatus: number | null;
  scores: ScoreBreakdown;
  counts: {
    critical: number;
    warning: number;
    pass: number;
  };
  findings: Finding[];
  redirects: RedirectAuditData;
  seo: SeoAuditData;
  ai: AiReadinessData;
  security: SecurityAuditData;
  fixes: FixPack;
}

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit
) => Promise<Response>;

export interface ScanOptions {
  fetchFn?: FetchLike;
  timeoutMs?: number;
}
