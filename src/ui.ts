import {
  renderAdSenseHeadScript,
  renderAdSlot,
  renderAffiliateRecommendations,
} from "./config/monetization.ts";
import type {
  AiBotStatus,
  AuditCategory,
  ScanReport,
  Severity,
} from "./types.ts";

export interface PageMeta {
  title: string;
  description: string;
  canonicalUrl: string;
  robots: "index, follow" | "noindex, nofollow";
  siteName: string;
  siteOrigin: string;
  activePath: string;
  jsonLd?: Record<string, unknown>;
}

export function escapeHtml(value: string | null | undefined): string {
  if (!value) return "";
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function safeJsonForScript(data: unknown): string {
  return JSON.stringify(data)
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e")
    .replaceAll("&", "\\u0026")
    .replaceAll("\u2028", "\\u2028")
    .replaceAll("\u2029", "\\u2029");
}

function scoreTone(score: number): "good" | "warn" | "bad" {
  if (score >= 80) return "good";
  if (score >= 55) return "warn";
  return "bad";
}

function severityLabel(severity: Severity): string {
  if (severity === "critical") return "Critical";
  if (severity === "warning") return "Warning";
  return "Pass";
}

function botStatusLabel(status: AiBotStatus): string {
  if (status === "allowed") return "Allowed";
  if (status === "blocked") return "Blocked";
  return "Unspecified";
}

const STYLES = `
:root {
  --bg: #070b12;
  --bg-elev: #0e1523;
  --bg-card: #111a2b;
  --bg-code: #090f1a;
  --border: #1e2d45;
  --border-strong: #2b3f60;
  --text: #eaf1fb;
  --text-muted: #93a6c2;
  --text-dim: #6c809e;
  --accent: #10b981;
  --accent-bright: #34d399;
  --accent-soft: rgba(16, 185, 129, 0.14);
  --cyan: #38bdf8;
  --warn: #f59e0b;
  --warn-soft: rgba(245, 158, 11, 0.14);
  --bad: #ef4444;
  --bad-soft: rgba(239, 68, 68, 0.14);
  --radius: 14px;
  --radius-sm: 9px;
  --shadow: 0 18px 45px rgba(0, 0, 0, 0.35);
  --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--font-sans); line-height: 1.55; -webkit-font-smoothing: antialiased; }
body {
  background-image:
    radial-gradient(900px 420px at 50% -120px, rgba(16, 185, 129, 0.16), transparent 65%),
    radial-gradient(600px 300px at 90% 0%, rgba(56, 189, 248, 0.09), transparent 60%);
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}
a { color: var(--accent-bright); text-decoration: none; }
a:hover { text-decoration: underline; }
code, pre { font-family: var(--font-mono); }

.container { width: 100%; max-width: 1120px; margin: 0 auto; padding: 0 20px; }
main { flex: 1; padding: 28px 0 64px; }

.topbar {
  border-bottom: 1px solid var(--border);
  background: rgba(7, 11, 18, 0.86);
  backdrop-filter: blur(10px);
  position: sticky;
  top: 0;
  z-index: 30;
}
.topbar-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  min-height: 64px;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  color: var(--text);
  font-weight: 800;
  font-size: 1.08rem;
  letter-spacing: -0.02em;
}
.brand:hover { text-decoration: none; }
.brand-mark {
  width: 30px;
  height: 30px;
  border-radius: 8px;
  background: linear-gradient(135deg, var(--accent), var(--cyan));
  display: grid;
  place-items: center;
  color: #04120d;
  font-weight: 900;
  font-size: 0.85rem;
}
.nav { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.nav a {
  color: var(--text-muted);
  font-size: 0.9rem;
  padding: 6px 11px;
  border-radius: 8px;
  transition: background 0.15s, color 0.15s;
}
.nav a:hover, .nav a.active {
  color: var(--text);
  background: rgba(255, 255, 255, 0.06);
  text-decoration: none;
}

.hero {
  text-align: center;
  padding: 24px 0 28px;
  max-width: 820px;
  margin: 0 auto;
}
.eyebrow {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 5px 12px;
  border-radius: 999px;
  background: var(--accent-soft);
  border: 1px solid rgba(16, 185, 129, 0.3);
  color: var(--accent-bright);
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  text-transform: uppercase;
  margin-bottom: 14px;
}
.hero h1 {
  margin: 0 0 12px;
  font-size: clamp(1.9rem, 4.4vw, 3rem);
  line-height: 1.12;
  letter-spacing: -0.03em;
}
.hero p {
  margin: 0 auto 22px;
  color: var(--text-muted);
  font-size: 1.04rem;
  max-width: 680px;
}

.scan-form {
  display: flex;
  gap: 10px;
  background: var(--bg-card);
  border: 1px solid var(--border-strong);
  border-radius: 14px;
  padding: 8px;
  box-shadow: var(--shadow);
  max-width: 720px;
  margin: 0 auto 14px;
}
.scan-form input {
  flex: 1;
  min-width: 0;
  background: transparent;
  border: 0;
  outline: none;
  color: var(--text);
  font-size: 1rem;
  padding: 10px 14px;
  font-family: var(--font-mono);
}
.scan-form input::placeholder { color: var(--text-dim); }

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  border: 1px solid transparent;
  border-radius: 10px;
  padding: 10px 18px;
  font-weight: 700;
  font-size: 0.92rem;
  cursor: pointer;
  transition: transform 0.12s, background 0.15s, border-color 0.15s, opacity 0.15s;
  white-space: nowrap;
}
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
.btn-primary {
  background: linear-gradient(135deg, var(--accent), #059669);
  color: #03150e;
}
.btn-primary:hover:not(:disabled) { filter: brightness(1.08); text-decoration: none; }
.btn-secondary {
  background: var(--bg-elev);
  border-color: var(--border-strong);
  color: var(--text);
}
.btn-secondary:hover:not(:disabled) { border-color: var(--accent); color: var(--accent-bright); text-decoration: none; }
.btn-sm { padding: 7px 12px; font-size: 0.82rem; border-radius: 8px; }

.quick-demos {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  align-items: center;
  gap: 8px;
  color: var(--text-dim);
  font-size: 0.84rem;
}
.demo-pill {
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: 999px;
  padding: 4px 12px;
  font-size: 0.8rem;
  font-family: var(--font-mono);
  cursor: pointer;
}
.demo-pill:hover { border-color: var(--accent); color: var(--accent-bright); }

.alert {
  border-radius: var(--radius-sm);
  padding: 13px 16px;
  margin: 16px auto;
  max-width: 720px;
  font-size: 0.92rem;
  text-align: left;
}
.alert-error { background: var(--bad-soft); border: 1px solid rgba(239, 68, 68, 0.4); color: #fecaca; }
.alert-info { background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: #bae6fd; }

.progress-card {
  max-width: 720px;
  margin: 18px auto 0;
  background: var(--bg-card);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius);
  padding: 20px;
  text-align: left;
}
.progress-head { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; font-weight: 700; }
.spinner {
  width: 18px;
  height: 18px;
  border-radius: 50%;
  border: 2.5px solid rgba(52, 211, 153, 0.25);
  border-top-color: var(--accent-bright);
  animation: spin 0.75s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
.progress-steps { list-style: none; padding: 0; margin: 0; display: grid; gap: 6px; font-size: 0.88rem; color: var(--text-muted); }
.progress-steps li.done { color: var(--accent-bright); }
.progress-steps li.active { color: var(--text); font-weight: 600; }

.card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 22px;
  margin-bottom: 20px;
  box-shadow: var(--shadow);
}
.section-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 16px;
}
.section-head h2 { margin: 0; font-size: 1.18rem; letter-spacing: -0.015em; }
.section-sub { color: var(--text-muted); font-size: 0.9rem; margin: 4px 0 0; }

.report-header {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 24px;
  align-items: center;
}
.gauge-wrap { position: relative; width: 142px; height: 142px; flex-shrink: 0; }
.gauge-svg { width: 142px; height: 142px; transform: rotate(-90deg); }
.gauge-track { fill: none; stroke: rgba(255, 255, 255, 0.08); stroke-width: 11; }
.gauge-fill { fill: none; stroke-width: 11; stroke-linecap: round; transition: stroke-dashoffset 0.5s ease; }
.gauge-fill.good { stroke: var(--accent); }
.gauge-fill.warn { stroke: var(--warn); }
.gauge-fill.bad { stroke: var(--bad); }
.gauge-center {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
}
.gauge-score { font-size: 2.15rem; font-weight: 900; line-height: 1; letter-spacing: -0.03em; }
.gauge-grade { font-size: 0.85rem; font-weight: 800; margin-top: 4px; color: var(--text-muted); }

.report-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 6px; }
.report-domain { margin: 0; font-size: 1.55rem; font-family: var(--font-mono); letter-spacing: -0.02em; word-break: break-all; }
.meta-row { display: flex; flex-wrap: wrap; gap: 12px; color: var(--text-muted); font-size: 0.85rem; margin-bottom: 14px; }
.action-row { display: flex; flex-wrap: wrap; gap: 8px; }

.badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 0.76rem;
  font-weight: 700;
  letter-spacing: 0.02em;
}
.badge-good, .badge-pass, .badge-allowed { background: var(--accent-soft); color: var(--accent-bright); border: 1px solid rgba(16, 185, 129, 0.32); }
.badge-warn, .badge-warning, .badge-unspecified { background: var(--warn-soft); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.34); }
.badge-bad, .badge-critical, .badge-blocked { background: var(--bad-soft); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.38); }
.badge-muted { background: rgba(255, 255, 255, 0.06); color: var(--text-muted); border: 1px solid var(--border); }

.subscores {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-top: 20px;
}
.subscore-card {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 14px;
}
.subscore-top { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 8px; gap: 8px; }
.subscore-name { font-size: 0.84rem; color: var(--text-muted); font-weight: 600; }
.subscore-val { font-size: 1.15rem; font-weight: 800; font-family: var(--font-mono); }
.bar-track { height: 7px; border-radius: 999px; background: rgba(255, 255, 255, 0.08); overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; }
.bar-fill.good { background: var(--accent); }
.bar-fill.warn { background: var(--warn); }
.bar-fill.bad { background: var(--bad); }

.fix-card {
  border-color: rgba(16, 185, 129, 0.45);
  background: linear-gradient(180deg, rgba(16, 185, 129, 0.07), var(--bg-card) 120px);
}
.tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.tab-btn {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: 9px;
  padding: 8px 13px;
  font-size: 0.83rem;
  font-family: var(--font-mono);
  font-weight: 600;
  cursor: pointer;
}
.tab-btn.active {
  background: var(--accent-soft);
  border-color: var(--accent);
  color: var(--accent-bright);
}
.fix-panel { display: none; }
.fix-panel.active { display: block; }
.fix-meta {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 12px;
}
.fix-title { margin: 0 0 4px; font-size: 1rem; }
.fix-desc { margin: 0; font-size: 0.88rem; color: var(--text-muted); }
.fix-triggers { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 12px; }
.code-box {
  background: var(--bg-code);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
  overflow-x: auto;
  font-size: 0.84rem;
  line-height: 1.55;
  color: #dbeafe;
  margin: 0;
  max-height: 440px;
}

.filter-bar { display: flex; flex-wrap: wrap; gap: 6px; }
.filter-btn {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: 999px;
  padding: 5px 12px;
  font-size: 0.8rem;
  font-weight: 700;
  cursor: pointer;
}
.filter-btn.active { border-color: var(--accent); color: var(--accent-bright); background: var(--accent-soft); }

.findings-list { display: grid; gap: 10px; }
.finding-item {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-left: 4px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 14px 16px;
}
.finding-item.critical { border-left-color: var(--bad); }
.finding-item.warning { border-left-color: var(--warn); }
.finding-item.pass { border-left-color: var(--accent); }
.finding-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
.finding-title { font-weight: 700; font-size: 0.96rem; }
.finding-summary { margin: 0 0 6px; font-size: 0.9rem; color: var(--text); }
.finding-impact { margin: 0; font-size: 0.84rem; color: var(--text-muted); }
.finding-evidence {
  margin-top: 8px;
  padding: 7px 10px;
  border-radius: 7px;
  background: var(--bg-code);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 0.78rem;
  color: #cbd5e1;
  word-break: break-all;
}

.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--text-dim); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; }
td code { font-size: 0.8rem; color: #cbd5e1; word-break: break-all; }

.kv-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.kv-box {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 12px;
}
.kv-label { font-size: 0.76rem; color: var(--text-dim); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 4px; }
.kv-value { font-size: 0.88rem; word-break: break-word; }

.feature-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; margin-top: 28px; }
.feature-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
}
.feature-card h3 { margin: 0 0 8px; font-size: 1.02rem; }
.feature-card p { margin: 0; font-size: 0.9rem; color: var(--text-muted); }

.prose { max-width: 820px; margin: 0 auto; }
.prose h1 { margin-top: 0; font-size: 2rem; letter-spacing: -0.025em; }
.prose h2 { margin-top: 28px; font-size: 1.25rem; }
.prose p, .prose li { color: var(--text-muted); }
.prose strong { color: var(--text); }

.partner-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }
.partner-card {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 16px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
}
.partner-kicker { font-size: 0.72rem; text-transform: uppercase; color: var(--text-dim); letter-spacing: 0.05em; }
.partner-name { margin: 4px 0 6px; font-size: 1.02rem; }
.partner-copy { margin: 0; font-size: 0.86rem; color: var(--text-muted); }

footer {
  border-top: 1px solid var(--border);
  padding: 24px 0;
  color: var(--text-dim);
  font-size: 0.85rem;
}
.footer-inner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.footer-links { display: flex; flex-wrap: wrap; gap: 14px; }
.footer-links a { color: var(--text-muted); }

.hidden { display: none !important; }

@media (max-width: 860px) {
  .report-header { grid-template-columns: 1fr; text-align: left; }
  .subscores { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .grid-2, .feature-grid, .kv-grid { grid-template-columns: 1fr; }
}
@media (max-width: 560px) {
  .scan-form { flex-direction: column; }
  .subscores { grid-template-columns: 1fr; }
}
`;

export function renderLayout(meta: PageMeta, bodyHtml: string): string {
  const navItems: Array<{ href: string; label: string }> = [
    { href: "/", label: "Scanner" },
    { href: "/about", label: "Methodology" },
    { href: "/privacy-policy", label: "Privacy" },
    { href: "/terms", label: "Terms" },
    { href: "/contact", label: "Contact" },
  ];

  const navHtml = navItems
    .map(
      (item) =>
        `<a href="${item.href}"${meta.activePath === item.href ? ' class="active"' : ""}>${escapeHtml(item.label)}</a>`
    )
    .join("");

  const jsonLdHtml = meta.jsonLd
    ? `<script type="application/ld+json">${safeJsonForScript(meta.jsonLd)}</script>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(meta.title)}</title>
  <meta name="description" content="${escapeHtml(meta.description)}">
  <meta name="robots" content="${escapeHtml(meta.robots)}">
  <link rel="canonical" href="${escapeHtml(meta.canonicalUrl)}">
  <meta property="og:type" content="website">
  <meta property="og:title" content="${escapeHtml(meta.title)}">
  <meta property="og:description" content="${escapeHtml(meta.description)}">
  <meta property="og:url" content="${escapeHtml(meta.canonicalUrl)}">
  ${renderAdSenseHeadScript()}
  ${jsonLdHtml}
  <style>${STYLES}</style>
</head>
<body>
  <header class="topbar">
    <div class="container topbar-inner">
      <a class="brand" href="/">
        <span class="brand-mark">SL</span>
        <span>${escapeHtml(meta.siteName)}</span>
      </a>
      <nav class="nav" aria-label="Primary navigation">${navHtml}</nav>
    </div>
  </header>
  <main class="container">${bodyHtml}</main>
  <footer>
    <div class="container footer-inner">
      <div>&copy; ${new Date().getUTCFullYear()} ${escapeHtml(meta.siteName)} &middot; Live Edge SEO, Redirect &amp; AI-Readiness Leak Scanner</div>
      <div class="footer-links">
        <a href="/about">About</a>
        <a href="/privacy-policy">Privacy Policy</a>
        <a href="/terms">Terms</a>
        <a href="/contact">Contact</a>
        <a href="/sitemap.xml">Sitemap</a>
        <a href="/llms.txt">llms.txt</a>
      </div>
    </div>
    <div class="container" style="margin-top:14px;padding-top:12px;border-top:1px solid var(--border);display:flex;flex-wrap:wrap;gap:12px;align-items:center;font-size:0.8rem">
      <strong style="color:var(--text-muted)">World360 Tools:</strong>
      <a href="https://world360hub.com">AI Tools Radar</a>
      <a href="https://bench.world360hub.com">LocalAI Bench</a>
      <a href="https://saas.world360hub.com">SaaS Exit Radar</a>
      <a href="https://salary.world360hub.com">TrueSalaryMap</a>
      <a href="https://visa.world360hub.com">VisaPulse</a>
      <a href="https://en.media.world360hub.com">Media Pulse</a>
      <a href="https://yallacalc.com">YallaCalc</a>
    </div>
  </footer>
</body>
</html>`;
}

export function renderReportMarkup(
  report: ScanReport,
  siteOrigin: string
): string {
  const tone = scoreTone(report.scores.overall);
  const radius = 58;
  const circumference = Math.round(2 * Math.PI * radius * 10) / 10;
  const dashOffset =
    Math.round(
      circumference * (1 - report.scores.overall / 100) * 10
    ) / 10;

  const reportUrl = `${siteOrigin}/report/${encodeURIComponent(report.domain)}`;

  const subscores: Array<{ label: string; score: number }> = [
    { label: "Redirects & Canonical", score: report.scores.redirects },
    { label: "SEO Hygiene", score: report.scores.seo },
    { label: "AI Readiness", score: report.scores.ai },
    { label: "Security Headers", score: report.scores.security },
  ];

  const subscoresHtml = subscores
    .map((item) => {
      const subTone = scoreTone(item.score);
      return `<div class="subscore-card">
        <div class="subscore-top">
          <span class="subscore-name">${escapeHtml(item.label)}</span>
          <span class="subscore-val">${item.score}/100</span>
        </div>
        <div class="bar-track"><div class="bar-fill ${subTone}" style="width:${item.score}%"></div></div>
      </div>`;
    })
    .join("");

  // Fix Code Generator section
  let fixSectionHtml: string;
  if (report.fixes.snippets.length === 0) {
    fixSectionHtml = `<section class="card fix-card" aria-label="Instant Fix Code Generator">
      <div class="section-head">
        <div>
          <h2>Instant Copy-Paste Fix Code Generator</h2>
          <p class="section-sub">${escapeHtml(report.fixes.summary)}</p>
        </div>
        <span class="badge badge-good">Zero Patches Needed</span>
      </div>
    </section>`;
  } else {
    const tabsHtml = report.fixes.snippets
      .map(
        (snippet, idx) =>
          `<button type="button" class="tab-btn${idx === 0 ? " active" : ""}" data-fix-tab="${escapeHtml(snippet.id)}">${escapeHtml(snippet.filename)}</button>`
      )
      .join("");

    const panelsHtml = report.fixes.snippets
      .map((snippet, idx) => {
        const triggersHtml = snippet.triggeredBy
          .map((t) => `<span class="badge badge-warn">${escapeHtml(t)}</span>`)
          .join("");
        return `<div class="fix-panel${idx === 0 ? " active" : ""}" data-fix-panel="${escapeHtml(snippet.id)}">
          <div class="fix-meta">
            <div>
              <h3 class="fix-title">${escapeHtml(snippet.title)} <span class="badge badge-muted">${escapeHtml(snippet.targetPlatform)}</span></h3>
              <p class="fix-desc">${escapeHtml(snippet.description)}</p>
            </div>
            <div class="action-row">
              <button type="button" class="btn btn-primary btn-sm" data-copy-snippet="${escapeHtml(snippet.id)}">Copy Code</button>
              <button type="button" class="btn btn-secondary btn-sm" data-download-snippet="${escapeHtml(snippet.id)}" data-filename="${escapeHtml(snippet.filename)}">Download ${escapeHtml(snippet.filename)}</button>
            </div>
          </div>
          <div class="fix-triggers">${triggersHtml}</div>
          <pre class="code-box" id="code-${escapeHtml(snippet.id)}"><code>${escapeHtml(snippet.code)}</code></pre>
        </div>`;
      })
      .join("");

    fixSectionHtml = `<section class="card fix-card" aria-label="Instant Fix Code Generator">
      <div class="section-head">
        <div>
          <h2>Instant Copy-Paste Fix Code Generator</h2>
          <p class="section-sub">${escapeHtml(report.fixes.summary)}</p>
        </div>
        <span class="badge badge-good">${report.fixes.snippets.length} Tailored Fix ${report.fixes.snippets.length === 1 ? "File" : "Files"}</span>
      </div>
      <div class="tabs" role="tablist">${tabsHtml}</div>
      ${panelsHtml}
    </section>`;
  }

  // Findings list
  const findingsHtml = report.findings
    .map(
      (f) => `<article class="finding-item ${f.severity}" data-finding-severity="${f.severity}">
        <div class="finding-top">
          <span class="badge badge-${f.severity}">${severityLabel(f.severity)}</span>
          <span class="badge badge-muted">${escapeHtml(f.category.toUpperCase())}</span>
          <span class="finding-title">${escapeHtml(f.title)}</span>
        </div>
        <p class="finding-summary">${escapeHtml(f.summary)}</p>
        <p class="finding-impact"><strong>Impact:</strong> ${escapeHtml(f.impact)}</p>
        ${f.evidence ? `<div class="finding-evidence">${escapeHtml(f.evidence)}</div>` : ""}
      </article>`
    )
    .join("");

  // Redirect probes table
  const probes = [
    { label: "HTTP Apex", probe: report.redirects.httpProbe },
    { label: "HTTPS Apex", probe: report.redirects.apexProbe },
    { label: "HTTPS WWW", probe: report.redirects.wwwProbe },
  ];
  const probesRows = probes
    .map(({ label, probe }) => {
      const statusText = probe.error
        ? `Error`
        : probe.status !== null
          ? String(probe.status)
          : "N/A";
      const badgeClass =
        probe.error || (probe.status !== null && probe.status >= 400)
          ? "badge-bad"
          : probe.status === 302 || probe.status === 307
            ? "badge-warn"
            : "badge-good";
      const destination = probe.error
        ? probe.error
        : probe.redirectLocation
          ? `${probe.redirectLocation} (${probe.hopCount} hop${probe.hopCount === 1 ? "" : "s"} -> ${probe.finalStatus ?? "?"})`
          : "Direct response (0 hops)";
      return `<tr>
        <td><strong>${escapeHtml(label)}</strong><br><code>${escapeHtml(probe.url)}</code></td>
        <td><span class="badge ${badgeClass}">${escapeHtml(statusText)}</span></td>
        <td><code>${escapeHtml(destination)}</code></td>
        <td>${probe.durationMs}ms</td>
      </tr>`;
    })
    .join("");

  // AI bot table
  const aiBotRows = report.ai.aiBots
    .map(
      (b) => `<tr>
        <td><strong>${escapeHtml(b.bot)}</strong><br><span style="color:var(--text-dim);font-size:0.78rem">${escapeHtml(b.vendor)} &middot; ${escapeHtml(b.purpose)}</span></td>
        <td><span class="badge badge-${b.status}">${botStatusLabel(b.status)}</span></td>
        <td><code>${escapeHtml(b.matchedRule ?? "No explicit directive")}</code></td>
      </tr>`
    )
    .join("");

  // Security headers table
  const secRows = report.security.headers
    .map(
      (h) => `<tr>
        <td><code>${escapeHtml(h.name)}</code></td>
        <td><span class="badge badge-${h.status}">${severityLabel(h.status)}</span></td>
        <td><code>${escapeHtml(h.value ?? "Not set")}</code></td>
      </tr>`
    )
    .join("");

  const failedCategories: AuditCategory[] = Array.from(
    new Set(
      report.findings
        .filter((f) => f.severity !== "pass")
        .map((f) => f.category)
    )
  );

  return `
  <section class="card" aria-label="Overall Scan Summary">
    <div class="report-header">
      <div class="gauge-wrap" aria-label="Overall score ${report.scores.overall} out of 100">
        <svg class="gauge-svg" viewBox="0 0 142 142">
          <circle class="gauge-track" cx="71" cy="71" r="${radius}"></circle>
          <circle class="gauge-fill ${tone}" cx="71" cy="71" r="${radius}" stroke-dasharray="${circumference}" stroke-dashoffset="${dashOffset}"></circle>
        </svg>
        <div class="gauge-center">
          <span class="gauge-score">${report.scores.overall}</span>
          <span class="gauge-grade">Grade ${escapeHtml(report.scores.grade)}</span>
        </div>
      </div>
      <div>
        <div class="report-title-row">
          <h1 class="report-domain">${escapeHtml(report.domain)}</h1>
          <span class="badge badge-bad">${report.counts.critical} Critical</span>
          <span class="badge badge-warn">${report.counts.warning} Warning</span>
          <span class="badge badge-good">${report.counts.pass} Pass</span>
          ${report.cached ? '<span class="badge badge-muted">Cached Edge Report</span>' : '<span class="badge badge-muted">Live Edge Scan</span>'}
        </div>
        <div class="meta-row">
          <span>Final URL: <code>${escapeHtml(report.finalUrl ?? "Unreachable")}</code></span>
          <span>Preferred Host: <code>${escapeHtml(report.redirects.preferredCanonicalHost)}</code></span>
          <span>Scanned: ${escapeHtml(report.scannedAt.replace("T", " ").slice(0, 19))} UTC (${report.scanDurationMs}ms)</span>
        </div>
        <div class="action-row">
          <a class="btn btn-secondary btn-sm" href="${escapeHtml(reportUrl)}">Permalink Report</a>
          <button type="button" class="btn btn-secondary btn-sm" data-copy-text="${escapeHtml(reportUrl)}">Copy Report Link</button>
          <button type="button" class="btn btn-secondary btn-sm" data-rescan-domain="${escapeHtml(report.domain)}">Force Fresh Re-scan</button>
        </div>
      </div>
    </div>
    <div class="subscores">${subscoresHtml}</div>
  </section>

  ${fixSectionHtml}

  ${renderAdSlot("reportMid")}

  <section class="card" aria-label="Prioritized Audit Findings">
    <div class="section-head">
      <div>
        <h2>Prioritized Findings (${report.findings.length})</h2>
        <p class="section-sub">Ordered by severity across redirects, on-page SEO, AI crawler readiness, and security headers.</p>
      </div>
      <div class="filter-bar" role="group" aria-label="Filter findings">
        <button type="button" class="filter-btn active" data-filter="all">All (${report.findings.length})</button>
        <button type="button" class="filter-btn" data-filter="critical">Critical (${report.counts.critical})</button>
        <button type="button" class="filter-btn" data-filter="warning">Warning (${report.counts.warning})</button>
        <button type="button" class="filter-btn" data-filter="pass">Pass (${report.counts.pass})</button>
      </div>
    </div>
    <div class="findings-list">${findingsHtml}</div>
  </section>

  <div class="grid-2">
    <section class="card" aria-label="HTTPS and Apex vs WWW Redirect Trace">
      <div class="section-head">
        <h2>HTTPS &amp; Apex/WWW Trace</h2>
        <span class="badge ${report.redirects.bothApexAndWww200 ? "badge-bad" : "badge-good"}">
          ${report.redirects.bothApexAndWww200 ? "Duplicate 200 OK Leak" : "No Duplicate Host"}
        </span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Endpoint</th><th>Status</th><th>Result / Chain</th><th>Time</th></tr></thead>
          <tbody>${probesRows}</tbody>
        </table>
      </div>
    </section>

    <section class="card" aria-label="AI Bot Readiness Matrix">
      <div class="section-head">
        <h2>AI Crawler &amp; /llms.txt Readiness</h2>
        <span class="badge ${report.ai.llmsTxtFound ? "badge-good" : "badge-warn"}">
          ${report.ai.llmsTxtFound ? "/llms.txt Valid" : report.ai.llmsTxtIsSoft404 ? "/llms.txt Soft-404" : "/llms.txt Missing"}
        </span>
      </div>
      <div class="kv-grid" style="margin-bottom:14px">
        <div class="kv-box">
          <div class="kv-label">/robots.txt</div>
          <div class="kv-value">${report.ai.robotsTxtFound ? `200 OK (${report.ai.robotsTxtLength} bytes)` : `Missing / Status ${report.ai.robotsTxtStatus ?? "Err"}`}</div>
        </div>
        <div class="kv-box">
          <div class="kv-label">Declared Sitemaps</div>
          <div class="kv-value">${report.ai.sitemaps.length > 0 ? `<code>${escapeHtml(report.ai.sitemaps[0])}</code>${report.ai.sitemaps.length > 1 ? ` (+${report.ai.sitemaps.length - 1})` : ""}` : "None declared"}</div>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>AI Crawler</th><th>Policy</th><th>Matched Directive</th></tr></thead>
          <tbody>${aiBotRows}</tbody>
        </table>
      </div>
    </section>
  </div>

  <div class="grid-2">
    <section class="card" aria-label="On-Page SEO and Schema Metadata">
      <div class="section-head">
        <h2>On-Page SEO &amp; JSON-LD Schema</h2>
        <span class="badge ${report.seo.isNoindex ? "badge-bad" : "badge-good"}">
          ${report.seo.isNoindex ? "NOINDEX DETECTED" : "Indexable"}
        </span>
      </div>
      <div class="kv-grid">
        <div class="kv-box">
          <div class="kv-label">&lt;title&gt; (${report.seo.titleLength} chars)</div>
          <div class="kv-value">${escapeHtml(report.seo.title ?? "Missing")}</div>
        </div>
        <div class="kv-box">
          <div class="kv-label">Meta Description (${report.seo.descriptionLength} chars)</div>
          <div class="kv-value">${escapeHtml(report.seo.description ?? "Missing")}</div>
        </div>
        <div class="kv-box">
          <div class="kv-label">Canonical URL</div>
          <div class="kv-value"><code>${escapeHtml(report.seo.canonical ?? "Missing")}</code></div>
        </div>
        <div class="kv-box">
          <div class="kv-label">Primary &lt;h1&gt; (count: ${report.seo.h1Count})</div>
          <div class="kv-value">${escapeHtml(report.seo.firstH1 ?? "Missing")}</div>
        </div>
        <div class="kv-box">
          <div class="kv-label">OpenGraph Preview</div>
          <div class="kv-value">og:title: ${report.seo.ogTitle ? "Set" : "Missing"} &middot; og:image: ${report.seo.ogImage ? "Set" : "Missing"}</div>
        </div>
        <div class="kv-box">
          <div class="kv-label">JSON-LD Schema (${report.seo.jsonLdCount} valid)</div>
          <div class="kv-value">${report.seo.jsonLdTypes.length > 0 ? escapeHtml(report.seo.jsonLdTypes.join(", ")) : "None detected"}</div>
        </div>
      </div>
    </section>

    <section class="card" aria-label="Security Headers and Tech Fingerprint">
      <div class="section-head">
        <h2>Security Headers &amp; Edge Fingerprint</h2>
        <span class="badge badge-muted">
          ${report.security.techFingerprint.cfRay ? "Cloudflare Edge Detected" : escapeHtml(report.security.techFingerprint.server ?? "Origin Detected")}
        </span>
      </div>
      <div class="kv-grid" style="margin-bottom:14px">
        <div class="kv-box">
          <div class="kv-label">Server Header</div>
          <div class="kv-value"><code>${escapeHtml(report.security.techFingerprint.server ?? "Hidden")}</code></div>
        </div>
        <div class="kv-box">
          <div class="kv-label">X-Powered-By</div>
          <div class="kv-value"><code>${escapeHtml(report.security.techFingerprint.poweredBy ?? "Hidden (Good)")}</code></div>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Header</th><th>Status</th><th>Value</th></tr></thead>
          <tbody>${secRows}</tbody>
        </table>
      </div>
    </section>
  </div>

  ${renderAffiliateRecommendations(failedCategories)}
  `;
}

const CLIENT_INTERACTION_SCRIPT = `
<script>
(function() {
  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function tone(score) {
    return score >= 80 ? "good" : score >= 55 ? "warn" : "bad";
  }

  function sevLabel(s) {
    return s === "critical" ? "Critical" : s === "warning" ? "Warning" : "Pass";
  }

  function botLabel(s) {
    return s === "allowed" ? "Allowed" : s === "blocked" ? "Blocked" : "Unspecified";
  }

  function copyString(text, btn) {
    var orig = btn.textContent;
    function markDone() {
      btn.textContent = "Copied!";
      setTimeout(function() { btn.textContent = orig; }, 1600);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markDone).catch(function() {
        fallbackCopy(text);
        markDone();
      });
    } else {
      fallbackCopy(text);
      markDone();
    }
  }

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (e) {}
    document.body.removeChild(ta);
  }

  function downloadText(filename, text) {
    var blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
  }

  function bindReportInteractions(root) {
    if (!root) return;
    root.querySelectorAll("[data-fix-tab]").forEach(function(btn) {
      btn.addEventListener("click", function() {
        var id = btn.getAttribute("data-fix-tab");
        root.querySelectorAll("[data-fix-tab]").forEach(function(b) {
          b.classList.toggle("active", b === btn);
        });
        root.querySelectorAll("[data-fix-panel]").forEach(function(p) {
          p.classList.toggle("active", p.getAttribute("data-fix-panel") === id);
        });
      });
    });

    root.querySelectorAll("[data-copy-snippet]").forEach(function(btn) {
      btn.addEventListener("click", function() {
        var id = btn.getAttribute("data-copy-snippet");
        var el = root.querySelector("#code-" + id);
        if (el) copyString(el.textContent || "", btn);
      });
    });

    root.querySelectorAll("[data-download-snippet]").forEach(function(btn) {
      btn.addEventListener("click", function() {
        var id = btn.getAttribute("data-download-snippet");
        var filename = btn.getAttribute("data-filename") || "fix.txt";
        var el = root.querySelector("#code-" + id);
        if (el) downloadText(filename, el.textContent || "");
      });
    });

    root.querySelectorAll("[data-copy-text]").forEach(function(btn) {
      btn.addEventListener("click", function() {
        copyString(btn.getAttribute("data-copy-text") || "", btn);
      });
    });

    root.querySelectorAll("[data-filter]").forEach(function(btn) {
      btn.addEventListener("click", function() {
        var filter = btn.getAttribute("data-filter");
        root.querySelectorAll("[data-filter]").forEach(function(b) {
          b.classList.toggle("active", b === btn);
        });
        root.querySelectorAll("[data-finding-severity]").forEach(function(card) {
          var sev = card.getAttribute("data-finding-severity");
          card.classList.toggle("hidden", filter !== "all" && sev !== filter);
        });
      });
    });

    root.querySelectorAll("[data-rescan-domain]").forEach(function(btn) {
      btn.addEventListener("click", function() {
        var domain = btn.getAttribute("data-rescan-domain");
        if (!domain) return;
        if (window.__siteLeakRunScan) {
          window.__siteLeakRunScan(domain, true);
        } else {
          window.location.href = "/?scan=" + encodeURIComponent(domain) + "&refresh=1";
        }
      });
    });
  }

  function renderClientReport(report) {
    var r = 58;
    var circ = Math.round(2 * Math.PI * r * 10) / 10;
    var offset = Math.round(circ * (1 - report.scores.overall / 100) * 10) / 10;
    var origin = window.location.origin;
    var reportUrl = origin + "/report/" + encodeURIComponent(report.domain);

    var subs = [
      { label: "Redirects & Canonical", score: report.scores.redirects },
      { label: "SEO Hygiene", score: report.scores.seo },
      { label: "AI Readiness", score: report.scores.ai },
      { label: "Security Headers", score: report.scores.security }
    ].map(function(s) {
      return '<div class="subscore-card">' +
        '<div class="subscore-top"><span class="subscore-name">' + esc(s.label) + '</span><span class="subscore-val">' + s.score + '/100</span></div>' +
        '<div class="bar-track"><div class="bar-fill ' + tone(s.score) + '" style="width:' + s.score + '%"></div></div>' +
      '</div>';
    }).join("");

    var fixHtml = "";
    if (!report.fixes.snippets.length) {
      fixHtml = '<section class="card fix-card"><div class="section-head"><div><h2>Instant Copy-Paste Fix Code Generator</h2><p class="section-sub">' + esc(report.fixes.summary) + '</p></div><span class="badge badge-good">Zero Patches Needed</span></div></section>';
    } else {
      var tabs = report.fixes.snippets.map(function(sn, i) {
        return '<button type="button" class="tab-btn' + (i === 0 ? " active" : "") + '" data-fix-tab="' + esc(sn.id) + '">' + esc(sn.filename) + '</button>';
      }).join("");
      var panels = report.fixes.snippets.map(function(sn, i) {
        var trigs = sn.triggeredBy.map(function(t) { return '<span class="badge badge-warn">' + esc(t) + '</span>'; }).join("");
        return '<div class="fix-panel' + (i === 0 ? " active" : "") + '" data-fix-panel="' + esc(sn.id) + '">' +
          '<div class="fix-meta"><div><h3 class="fix-title">' + esc(sn.title) + ' <span class="badge badge-muted">' + esc(sn.targetPlatform) + '</span></h3><p class="fix-desc">' + esc(sn.description) + '</p></div>' +
          '<div class="action-row"><button type="button" class="btn btn-primary btn-sm" data-copy-snippet="' + esc(sn.id) + '">Copy Code</button>' +
          '<button type="button" class="btn btn-secondary btn-sm" data-download-snippet="' + esc(sn.id) + '" data-filename="' + esc(sn.filename) + '">Download ' + esc(sn.filename) + '</button></div></div>' +
          '<div class="fix-triggers">' + trigs + '</div>' +
          '<pre class="code-box" id="code-' + esc(sn.id) + '"><code>' + esc(sn.code) + '</code></pre>' +
        '</div>';
      }).join("");
      fixHtml = '<section class="card fix-card"><div class="section-head"><div><h2>Instant Copy-Paste Fix Code Generator</h2><p class="section-sub">' + esc(report.fixes.summary) + '</p></div><span class="badge badge-good">' + report.fixes.snippets.length + ' Tailored Fix ' + (report.fixes.snippets.length === 1 ? 'File' : 'Files') + '</span></div><div class="tabs">' + tabs + '</div>' + panels + '</section>';
    }

    var findings = report.findings.map(function(f) {
      return '<article class="finding-item ' + esc(f.severity) + '" data-finding-severity="' + esc(f.severity) + '">' +
        '<div class="finding-top"><span class="badge badge-' + esc(f.severity) + '">' + sevLabel(f.severity) + '</span><span class="badge badge-muted">' + esc(f.category.toUpperCase()) + '</span><span class="finding-title">' + esc(f.title) + '</span></div>' +
        '<p class="finding-summary">' + esc(f.summary) + '</p>' +
        '<p class="finding-impact"><strong>Impact:</strong> ' + esc(f.impact) + '</p>' +
        (f.evidence ? '<div class="finding-evidence">' + esc(f.evidence) + '</div>' : '') +
      '</article>';
    }).join("");

    var probes = [
      { label: "HTTP Apex", p: report.redirects.httpProbe },
      { label: "HTTPS Apex", p: report.redirects.apexProbe },
      { label: "HTTPS WWW", p: report.redirects.wwwProbe }
    ].map(function(row) {
      var p = row.p;
      var st = p.error ? "Error" : (p.status != null ? String(p.status) : "N/A");
      var cls = (p.error || (p.status != null && p.status >= 400)) ? "badge-bad" : (p.status === 302 || p.status === 307 ? "badge-warn" : "badge-good");
      var dest = p.error ? p.error : (p.redirectLocation ? p.redirectLocation + " (" + p.hopCount + " hop" + (p.hopCount === 1 ? "" : "s") + " -> " + (p.finalStatus || "?") + ")" : "Direct response (0 hops)");
      return '<tr><td><strong>' + esc(row.label) + '</strong><br><code>' + esc(p.url) + '</code></td><td><span class="badge ' + cls + '">' + esc(st) + '</span></td><td><code>' + esc(dest) + '</code></td><td>' + p.durationMs + 'ms</td></tr>';
    }).join("");

    var bots = report.ai.aiBots.map(function(b) {
      return '<tr><td><strong>' + esc(b.bot) + '</strong><br><span style="color:var(--text-dim);font-size:0.78rem">' + esc(b.vendor) + ' &middot; ' + esc(b.purpose) + '</span></td>' +
        '<td><span class="badge badge-' + esc(b.status) + '">' + botLabel(b.status) + '</span></td>' +
        '<td><code>' + esc(b.matchedRule || "No explicit directive") + '</code></td></tr>';
    }).join("");

    var secRows = report.security.headers.map(function(h) {
      return '<tr><td><code>' + esc(h.name) + '</code></td><td><span class="badge badge-' + esc(h.status) + '">' + sevLabel(h.status) + '</span></td><td><code>' + esc(h.value || "Not set") + '</code></td></tr>';
    }).join("");

    return '<section class="card">' +
      '<div class="report-header">' +
        '<div class="gauge-wrap"><svg class="gauge-svg" viewBox="0 0 142 142"><circle class="gauge-track" cx="71" cy="71" r="' + r + '"></circle><circle class="gauge-fill ' + tone(report.scores.overall) + '" cx="71" cy="71" r="' + r + '" stroke-dasharray="' + circ + '" stroke-dashoffset="' + offset + '"></circle></svg>' +
        '<div class="gauge-center"><span class="gauge-score">' + report.scores.overall + '</span><span class="gauge-grade">Grade ' + esc(report.scores.grade) + '</span></div></div>' +
        '<div>' +
          '<div class="report-title-row"><h2 class="report-domain">' + esc(report.domain) + '</h2>' +
            '<span class="badge badge-bad">' + report.counts.critical + ' Critical</span>' +
            '<span class="badge badge-warn">' + report.counts.warning + ' Warning</span>' +
            '<span class="badge badge-good">' + report.counts.pass + ' Pass</span>' +
            '<span class="badge badge-muted">' + (report.cached ? 'Cached Edge Report' : 'Live Edge Scan') + '</span>' +
          '</div>' +
          '<div class="meta-row"><span>Final URL: <code>' + esc(report.finalUrl || "Unreachable") + '</code></span><span>Preferred Host: <code>' + esc(report.redirects.preferredCanonicalHost) + '</code></span><span>Duration: ' + report.scanDurationMs + 'ms</span></div>' +
          '<div class="action-row"><a class="btn btn-secondary btn-sm" href="' + esc(reportUrl) + '">Permalink Report</a><button type="button" class="btn btn-secondary btn-sm" data-copy-text="' + esc(reportUrl) + '">Copy Report Link</button><button type="button" class="btn btn-secondary btn-sm" data-rescan-domain="' + esc(report.domain) + '">Force Fresh Re-scan</button></div>' +
        '</div>' +
      '</div>' +
      '<div class="subscores">' + subs + '</div>' +
    '</section>' +
    fixHtml +
    '<section class="card"><div class="section-head"><div><h2>Prioritized Findings (' + report.findings.length + ')</h2><p class="section-sub">Ordered by severity across redirects, SEO, AI readiness, and security headers.</p></div>' +
      '<div class="filter-bar"><button type="button" class="filter-btn active" data-filter="all">All (' + report.findings.length + ')</button><button type="button" class="filter-btn" data-filter="critical">Critical (' + report.counts.critical + ')</button><button type="button" class="filter-btn" data-filter="warning">Warning (' + report.counts.warning + ')</button><button type="button" class="filter-btn" data-filter="pass">Pass (' + report.counts.pass + ')</button></div></div>' +
      '<div class="findings-list">' + findings + '</div></section>' +
    '<div class="grid-2">' +
      '<section class="card"><div class="section-head"><h2>HTTPS &amp; Apex/WWW Trace</h2><span class="badge ' + (report.redirects.bothApexAndWww200 ? 'badge-bad' : 'badge-good') + '">' + (report.redirects.bothApexAndWww200 ? 'Duplicate 200 OK Leak' : 'No Duplicate Host') + '</span></div><div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Status</th><th>Result / Chain</th><th>Time</th></tr></thead><tbody>' + probes + '</tbody></table></div></section>' +
      '<section class="card"><div class="section-head"><h2>AI Crawler &amp; /llms.txt Readiness</h2><span class="badge ' + (report.ai.llmsTxtFound ? 'badge-good' : 'badge-warn') + '">' + (report.ai.llmsTxtFound ? '/llms.txt Valid' : (report.ai.llmsTxtIsSoft404 ? '/llms.txt Soft-404' : '/llms.txt Missing')) + '</span></div>' +
        '<div class="kv-grid" style="margin-bottom:14px"><div class="kv-box"><div class="kv-label">/robots.txt</div><div class="kv-value">' + (report.ai.robotsTxtFound ? '200 OK (' + report.ai.robotsTxtLength + ' bytes)' : 'Missing / Status ' + (report.ai.robotsTxtStatus || 'Err')) + '</div></div>' +
        '<div class="kv-box"><div class="kv-label">Declared Sitemaps</div><div class="kv-value">' + (report.ai.sitemaps.length ? '<code>' + esc(report.ai.sitemaps[0]) + '</code>' : 'None declared') + '</div></div></div>' +
        '<div class="table-wrap"><table><thead><tr><th>AI Crawler</th><th>Policy</th><th>Matched Directive</th></tr></thead><tbody>' + bots + '</tbody></table></div></section>' +
    '</div>' +
    '<div class="grid-2">' +
      '<section class="card"><div class="section-head"><h2>On-Page SEO &amp; JSON-LD Schema</h2><span class="badge ' + (report.seo.isNoindex ? 'badge-bad' : 'badge-good') + '">' + (report.seo.isNoindex ? 'NOINDEX DETECTED' : 'Indexable') + '</span></div>' +
        '<div class="kv-grid">' +
          '<div class="kv-box"><div class="kv-label">&lt;title&gt; (' + report.seo.titleLength + ' chars)</div><div class="kv-value">' + esc(report.seo.title || 'Missing') + '</div></div>' +
          '<div class="kv-box"><div class="kv-label">Meta Description (' + report.seo.descriptionLength + ' chars)</div><div class="kv-value">' + esc(report.seo.description || 'Missing') + '</div></div>' +
          '<div class="kv-box"><div class="kv-label">Canonical URL</div><div class="kv-value"><code>' + esc(report.seo.canonical || 'Missing') + '</code></div></div>' +
          '<div class="kv-box"><div class="kv-label">Primary &lt;h1&gt; (count: ' + report.seo.h1Count + ')</div><div class="kv-value">' + esc(report.seo.firstH1 || 'Missing') + '</div></div>' +
          '<div class="kv-box"><div class="kv-label">OpenGraph Preview</div><div class="kv-value">og:title: ' + (report.seo.ogTitle ? 'Set' : 'Missing') + ' &middot; og:image: ' + (report.seo.ogImage ? 'Set' : 'Missing') + '</div></div>' +
          '<div class="kv-box"><div class="kv-label">JSON-LD Schema (' + report.seo.jsonLdCount + ' valid)</div><div class="kv-value">' + esc(report.seo.jsonLdTypes.length ? report.seo.jsonLdTypes.join(', ') : 'None detected') + '</div></div>' +
        '</div></section>' +
      '<section class="card"><div class="section-head"><h2>Security Headers &amp; Edge Fingerprint</h2><span class="badge badge-muted">' + esc(report.security.techFingerprint.cfRay ? 'Cloudflare Edge Detected' : (report.security.techFingerprint.server || 'Origin Detected')) + '</span></div>' +
        '<div class="kv-grid" style="margin-bottom:14px"><div class="kv-box"><div class="kv-label">Server Header</div><div class="kv-value"><code>' + esc(report.security.techFingerprint.server || 'Hidden') + '</code></div></div>' +
        '<div class="kv-box"><div class="kv-label">X-Powered-By</div><div class="kv-value"><code>' + esc(report.security.techFingerprint.poweredBy || 'Hidden (Good)') + '</code></div></div></div>' +
        '<div class="table-wrap"><table><thead><tr><th>Header</th><th>Status</th><th>Value</th></tr></thead><tbody>' + secRows + '</tbody></table></div></section>' +
    '</div>';
  }

  // Bind SSR report controls on /report/:domain immediately
  bindReportInteractions(document.getElementById("ssr-report-root"));

  var form = document.getElementById("scan-form");
  if (!form) return;

  var input = document.getElementById("domain-input");
  var submitBtn = document.getElementById("scan-submit");
  var errorBox = document.getElementById("scan-error");
  var progressBox = document.getElementById("scan-progress");
  var resultsBox = document.getElementById("scan-results");
  var progressItems = progressBox ? progressBox.querySelectorAll("li") : [];
  var stepTimer = null;

  function setError(msg) {
    if (!errorBox) return;
    if (!msg) {
      errorBox.classList.add("hidden");
      errorBox.textContent = "";
    } else {
      errorBox.textContent = msg;
      errorBox.classList.remove("hidden");
    }
  }

  function startProgress() {
    if (!progressBox) return;
    progressBox.classList.remove("hidden");
    var idx = 0;
    progressItems.forEach(function(li, i) {
      li.className = i === 0 ? "active" : "";
    });
    clearInterval(stepTimer);
    stepTimer = setInterval(function() {
      if (idx < progressItems.length - 1) {
        progressItems[idx].className = "done";
        idx += 1;
        progressItems[idx].className = "active";
      }
    }, 650);
  }

  function stopProgress() {
    clearInterval(stepTimer);
    if (progressBox) progressBox.classList.add("hidden");
  }

  async function runScan(rawDomain, forceRefresh) {
    var trimmed = String(rawDomain || "").trim();
    if (!trimmed) {
      setError("Enter a public domain name like cloudflare.com or stripe.com.");
      return;
    }
    setError("");
    if (input) input.value = trimmed;
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Scanning Edge...";
    }
    startProgress();

    try {
      var endpoint = "/api/scan?domain=" + encodeURIComponent(trimmed) + (forceRefresh ? "&refresh=1" : "");
      var res = await fetch(endpoint, { headers: { Accept: "application/json" } });
      var payload = await res.json();
      if (!res.ok) {
        throw new Error(payload && payload.error ? payload.error : ("Scan failed (HTTP " + res.status + ")"));
      }
      if (resultsBox) {
        resultsBox.innerHTML = renderClientReport(payload);
        resultsBox.classList.remove("hidden");
        bindReportInteractions(resultsBox);
        resultsBox.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    } catch (err) {
      setError(err && err.message ? err.message : "Could not complete scan. Please try again.");
    } finally {
      stopProgress();
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = "Run Live Scan";
      }
    }
  }

  window.__siteLeakRunScan = runScan;

  form.addEventListener("submit", function(e) {
    e.preventDefault();
    runScan(input ? input.value : "", false);
  });

  document.querySelectorAll("[data-demo-domain]").forEach(function(btn) {
    btn.addEventListener("click", function() {
      runScan(btn.getAttribute("data-demo-domain") || "", false);
    });
  });

  // Auto-trigger when redirected from /report/:domain Force Fresh Re-scan
  var params = new URLSearchParams(window.location.search);
  var autoDomain = params.get("scan");
  if (autoDomain) {
    runScan(autoDomain, params.get("refresh") === "1");
  }
})();
</script>
`;

export function renderHomePage(
  siteName: string,
  siteOrigin: string,
  recentAudits: Array<{ domain: string; score: number; grade: string; critical: number; warning: number; scannedAt: string }> = []
): string {
  const body = `
  <section class="hero">
    <div class="eyebrow">100% Live Edge Audit &middot; Instant Fix Code Generator</div>
    <h1>Catch Hidden SEO, Redirect &amp; AI-Readiness Leaks in Seconds</h1>
    <p>Scan any public domain from Cloudflare's edge to uncover duplicate <code>www</code>/apex <code>200 OK</code> leaks, broken canonicals, AI-bot blocks, missing <code>/llms.txt</code>, and missing security headers — then copy-paste the exact fixes.</p>

    <form id="scan-form" class="scan-form" novalidate>
      <input id="domain-input" name="domain" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="Enter a domain (e.g. cloudflare.com or stripe.com)" aria-label="Target domain to scan" required>
      <button id="scan-submit" class="btn btn-primary" type="submit">Run Live Scan</button>
    </form>

    <div class="quick-demos" aria-label="Sample live scans">
      <span>Try a live demo:</span>
      <button type="button" class="demo-pill" data-demo-domain="cloudflare.com">cloudflare.com</button>
      <button type="button" class="demo-pill" data-demo-domain="stripe.com">stripe.com</button>
      <button type="button" class="demo-pill" data-demo-domain="wikipedia.org">wikipedia.org</button>
      <button type="button" class="demo-pill" data-demo-domain="example.com">example.com</button>
    </div>

    <div id="scan-error" class="alert alert-error hidden" role="alert"></div>

    <div id="scan-progress" class="progress-card hidden" aria-live="polite">
      <div class="progress-head">
        <span class="spinner" aria-hidden="true"></span>
        <span>Running parallel edge probes...</span>
      </div>
      <ul class="progress-steps">
        <li>1. Probing HTTP, HTTPS apex &amp; HTTPS www redirect chains...</li>
        <li>2. Auditing HTML title, canonical, OpenGraph &amp; JSON-LD schema...</li>
        <li>3. Checking /robots.txt, 6 AI crawlers &amp; /llms.txt spec...</li>
        <li>4. Auditing HSTS/CSP headers &amp; generating copy-paste fix code...</li>
      </ul>
    </div>
  </section>

  ${renderAdSlot("heroBanner")}

  <div id="scan-results" class="hidden" aria-live="polite"></div>

  ${recentAudits.length > 0 ? `
  <section class="card" style="margin-top:24px" aria-label="Recently audited websites">
    <div class="section-head">
      <div>
        <h2>Recently Audited Websites (Live Edge Directory)</h2>
        <p class="section-sub">Auto-refreshed public domain reports stored on Cloudflare Edge KV — click any domain to inspect full findings and generated fix code.</p>
      </div>
      <span class="badge badge-good">${recentAudits.length} Live Reports</span>
    </div>
    <div class="partner-grid">
      ${recentAudits
        .map((a) => {
          const t = scoreTone(a.score);
          return `<a class="partner-card" href="/report/${encodeURIComponent(a.domain)}" style="color:var(--text);text-decoration:none">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
              <strong style="font-size:0.95rem;word-break:break-all">${escapeHtml(a.domain)}</strong>
              <span class="badge badge-${t}">${escapeHtml(a.grade)} · ${a.score}/100</span>
            </div>
            <div style="font-size:0.8rem;color:var(--text-muted)">${a.critical} critical &middot; ${a.warning} warnings</div>
          </a>`;
        })
        .join("")}
    </div>
  </section>` : ""}

  <section class="feature-grid" aria-label="Audit capabilities">
    <article class="feature-card">
      <h3>Duplicate Host &amp; Redirect Leak Audit</h3>
      <p>Probes <code>http://</code>, <code>https://</code>, and <code>https://www.</code> in parallel with manual redirect tracing to catch dual <code>200 OK</code> hosts, 302 mistakes, and multi-hop chains.</p>
    </article>
    <article class="feature-card">
      <h3>AI Crawler &amp; /llms.txt Readiness</h3>
      <p>Parses RFC 9309 <code>robots.txt</code> rules for <code>GPTBot</code>, <code>OAI-SearchBot</code>, <code>ClaudeBot</code>, <code>PerplexityBot</code>, <code>Google-Extended</code>, and <code>CCBot</code>, plus validates <code>/llms.txt</code> against HTML soft-404s.</p>
    </article>
    <article class="feature-card">
      <h3>Instant Copy-Paste Fix Code Generator</h3>
      <p>Don't just read a warning list. Automatically generate ready-to-deploy <code>robots.txt</code>, pre-filled <code>llms.txt</code>, Cloudflare <code>_headers</code>, Redirect Rule expressions, and <code>&lt;head&gt;</code> tags.</p>
    </article>
  </section>

  <section class="card" style="margin-top:24px">
    <div class="section-head">
      <h2>Why These Leaks Quietly Drain Rankings &amp; AI Citations</h2>
    </div>
    <div class="grid-2">
      <div>
        <h3 style="margin-top:0;font-size:1rem">Both <code>www</code> and Apex Returning <code>200 OK</code></h3>
        <p class="section-sub">When both hostnames respond with 200 OK instead of a single 301 redirect, external links split across two origins and crawlers waste budget deduplicating identical pages.</p>
      </div>
      <div>
        <h3 style="margin-top:0;font-size:1rem">Silent AI-Bot Misconfiguration &amp; Missing <code>/llms.txt</code></h3>
        <p class="section-sub">Many sites unintentionally leave AI search bots unspecified or serve an HTML SPA fallback at <code>/llms.txt</code>, degrading citations in ChatGPT Search, Perplexity, and Claude.</p>
      </div>
    </div>
  </section>

  ${renderAdSlot("footerBanner")}
  ${CLIENT_INTERACTION_SCRIPT}
  `;

  return renderLayout(
    {
      title: `${siteName} — Live SEO, Redirect & AI-Readiness Leak Scanner`,
      description:
        "Free live edge scanner for HTTPS/www duplicate host leaks, on-page SEO, AI crawler policy (GPTBot, ClaudeBot, PerplexityBot), /llms.txt, and security headers — with instant copy-paste fix code.",
      canonicalUrl: `${siteOrigin}/`,
      robots: "index, follow",
      siteName,
      siteOrigin,
      activePath: "/",
      jsonLd: {
        "@context": "https://schema.org",
        "@type": "WebApplication",
        name: siteName,
        url: `${siteOrigin}/`,
        applicationCategory: "DeveloperApplication",
        operatingSystem: "Any",
        offers: {
          "@type": "Offer",
          price: "0",
          priceCurrency: "USD",
        },
        description:
          "Live Cloudflare Edge SEO, redirect, AI-crawler readiness, and security header scanner with instant copy-paste fix code generation.",
      },
    },
    body
  );
}

export function renderReportPage(
  report: ScanReport,
  siteName: string,
  siteOrigin: string,
  shouldIndex: boolean
): string {
  const notice = !shouldIndex
    ? `<div class="alert alert-info" style="max-width:none;margin-top:0">This live report is marked <code>noindex</code> until persisted as a verified cached report, preventing thin or failed scans from entering search indexes.</div>`
    : "";

  const body = `
  <div style="margin-bottom:14px">
    <a href="/">&larr; Scan another domain</a>
  </div>
  ${notice}
  <div id="ssr-report-root">
    ${renderReportMarkup(report, siteOrigin)}
  </div>
  ${CLIENT_INTERACTION_SCRIPT}
  `;

  return renderLayout(
    {
      title: `${report.domain} SEO, Redirect & AI-Readiness Report (Score ${report.scores.overall}/100) — ${siteName}`,
      description: `Live edge audit for ${report.domain}: overall score ${report.scores.overall}/100 (${report.scores.grade}), ${report.counts.critical} critical leaks, ${report.counts.warning} warnings, plus tailored copy-paste fixes.`,
      canonicalUrl: `${siteOrigin}/report/${encodeURIComponent(report.domain)}`,
      robots: shouldIndex ? "index, follow" : "noindex, nofollow",
      siteName,
      siteOrigin,
      activePath: "/report",
    },
    body
  );
}

export function renderAboutPage(siteName: string, siteOrigin: string): string {
  const body = `
  <article class="card prose">
    <h1>About ${escapeHtml(siteName)} &amp; Audit Methodology</h1>
    <p><strong>${escapeHtml(siteName)}</strong> is a lightweight, 100% edge-native diagnostic tool built on Cloudflare Workers. It checks the exact HTTP, HTML, robots, AI-crawler, and security signals that search engines and modern AI assistants encounter when requesting your public domain.</p>

    <h2>Four Parallel Edge Audits</h2>
    <ul>
      <li><strong>Redirects &amp; Canonical Host (25% weight):</strong> Probes <code>http://domain/</code>, <code>https://domain/</code>, and <code>https://www.domain/</code> with manual redirect tracing and a strict 6-second timeout to uncover missing HTTPS redirects, dual <code>200 OK</code> hosts, 302s, and multi-hop chains.</li>
      <li><strong>On-Page SEO &amp; Schema (30% weight):</strong> Parses <code>&lt;title&gt;</code>, meta description, canonical host alignment, <code>robots</code> / <code>X-Robots-Tag</code> directives, <code>&lt;h1&gt;</code> structure, OpenGraph tags, and JSON-LD structured data.</li>
      <li><strong>AI Crawler &amp; /llms.txt Readiness (25% weight):</strong> Parses <code>/robots.txt</code> per RFC 9309 for <code>GPTBot</code>, <code>OAI-SearchBot</code>, <code>ClaudeBot</code>, <code>PerplexityBot</code>, <code>Google-Extended</code>, and <code>CCBot</code>, verifies <code>Sitemap:</code> declarations, and validates <code>/llms.txt</code> against HTML soft-404 catch-alls.</li>
      <li><strong>Security &amp; Edge Headers (20% weight):</strong> Audits <code>Strict-Transport-Security</code>, <code>Content-Security-Policy</code>, <code>X-Content-Type-Options</code>, <code>X-Frame-Options</code>, <code>Referrer-Policy</code>, <code>Permissions-Policy</code>, <code>Cache-Control</code>, and exposed <code>X-Powered-By</code> headers.</li>
    </ul>

    <h2>Strict SSRF Safety Guarantees</h2>
    <p>Every user-supplied hostname and every intermediate HTTP redirect target passes through a strict validator that blocks raw IPv4/IPv6 addresses, private/reserved network ranges, <code>localhost</code>, <code>.local</code>/<code>.internal</code> hosts, embedded credentials, and non-standard ports. All response bodies are stream-bounded to protect edge stability.</p>
  </article>`;

  return renderLayout(
    {
      title: `Methodology & About — ${siteName}`,
      description: `Learn how ${siteName} audits redirects, SEO metadata, AI crawlers, /llms.txt, and security headers safely from Cloudflare's edge.`,
      canonicalUrl: `${siteOrigin}/about`,
      robots: "index, follow",
      siteName,
      siteOrigin,
      activePath: "/about",
    },
    body
  );
}

export function renderPrivacyPage(
  siteName: string,
  siteOrigin: string
): string {
  const body = `
  <article class="card prose">
    <h1>Privacy Policy</h1>
    <p>Last updated: December 2026</p>
    <p>${escapeHtml(siteName)} is designed to minimize data collection while delivering fast, reliable website diagnostics.</p>

    <h2>1. Information We Process</h2>
    <ul>
      <li><strong>Scanned Public Domains:</strong> When you submit a domain, our Worker fetches publicly accessible HTTP headers, homepage HTML metadata, <code>/robots.txt</code>, and <code>/llms.txt</code>. We do not authenticate into private accounts or scan behind logins.</li>
      <li><strong>Temporary Report Caching:</strong> When KV caching is enabled, completed scan reports for public domains may be cached briefly (default 30 minutes) to speed up repeat lookups and reduce duplicate requests to target servers.</li>
      <li><strong>Abuse Prevention &amp; Rate Limiting:</strong> Request IP addresses are used solely in ephemeral, short-lived rate-limit windows (60 seconds) to prevent automated abuse and protect target websites.</li>
    </ul>

    <h2>2. Cookies &amp; Third-Party Services</h2>
    <p>Core scanning functionality operates without tracking cookies or user accounts. If optional advertising partners (such as Google AdSense) are enabled in the future, they will be disclosed here and declared in <code>/ads.txt</code>.</p>

    <h2>3. Data Removal</h2>
    <p>To request removal of a cached public report or report abuse, reach out via our <a href="/contact">Contact page</a>.</p>
  </article>`;

  return renderLayout(
    {
      title: `Privacy Policy — ${siteName}`,
      description: `Privacy policy for ${siteName}, detailing ephemeral rate limiting, public domain scan caching, and zero-PII design.`,
      canonicalUrl: `${siteOrigin}/privacy-policy`,
      robots: "index, follow",
      siteName,
      siteOrigin,
      activePath: "/privacy-policy",
    },
    body
  );
}

export function renderTermsPage(siteName: string, siteOrigin: string): string {
  const body = `
  <article class="card prose">
    <h1>Terms of Service</h1>
    <p>Last updated: December 2026</p>
    <p>By using ${escapeHtml(siteName)}, you agree to the following terms:</p>
    <ul>
      <li><strong>Authorized Use Only:</strong> Use this scanner only to audit public websites you own, maintain, or have permission to evaluate for technical SEO and HTTP hygiene.</li>
      <li><strong>No Abuse or Automated Flooding:</strong> Do not attempt to bypass rate limits, probe private networks, or use ${escapeHtml(siteName)} as an anonymizing proxy.</li>
      <li><strong>Informational Output &amp; Generated Code:</strong> Audit scores and generated configuration snippets (<code>robots.txt</code>, <code>llms.txt</code>, <code>_headers</code>, Redirect Rules, and HTML tags) are provided "as is" without warranty. Review every rule (especially Content-Security-Policy and redirect expressions) in staging before deploying to production.</li>
    </ul>
  </article>`;

  return renderLayout(
    {
      title: `Terms of Service — ${siteName}`,
      description: `Acceptable use policy and terms of service for ${siteName}.`,
      canonicalUrl: `${siteOrigin}/terms`,
      robots: "index, follow",
      siteName,
      siteOrigin,
      activePath: "/terms",
    },
    body
  );
}

export function renderContactPage(
  siteName: string,
  siteOrigin: string
): string {
  const body = `
  <article class="card prose">
    <h1>Contact &amp; Support</h1>
    <p>Have a question about an audit check, want to request a new AI crawler signature, or need to report abuse of the scanner?</p>
    <ul>
      <li><strong>General Support &amp; Feature Requests:</strong> Open an issue or pull request on your deployment repository, or contact the site administrator at <code>support@${escapeHtml(new URL(siteOrigin).hostname)}</code>.</li>
      <li><strong>Security &amp; Abuse Reports:</strong> Email <code>abuse@${escapeHtml(new URL(siteOrigin).hostname)}</code> with the domain name and UTC timestamp so we can investigate promptly.</li>
    </ul>
    <p>Looking to verify our crawler User-Agent? ${escapeHtml(siteName)} identifies itself transparently as <code>SiteLeakScan/1.0</code> and only requests public root metadata endpoints (<code>/</code>, <code>/robots.txt</code>, and <code>/llms.txt</code>) on explicit user demand.</p>
  </article>`;

  return renderLayout(
    {
      title: `Contact — ${siteName}`,
      description: `Contact ${siteName} for technical support, AI-crawler updates, or abuse reports.`,
      canonicalUrl: `${siteOrigin}/contact`,
      robots: "index, follow",
      siteName,
      siteOrigin,
      activePath: "/contact",
    },
    body
  );
}

export function renderErrorPage(
  status: number,
  heading: string,
  message: string,
  siteName: string,
  siteOrigin: string,
  path: string
): string {
  const body = `
  <section class="card prose" style="text-align:center;padding:38px 24px">
    <span class="badge badge-bad" style="margin-bottom:12px">HTTP ${status}</span>
    <h1>${escapeHtml(heading)}</h1>
    <p>${escapeHtml(message)}</p>
    <div style="margin-top:20px">
      <a class="btn btn-primary" href="/">Return to Scanner</a>
    </div>
  </section>`;

  return renderLayout(
    {
      title: `${heading} — ${siteName}`,
      description: message,
      canonicalUrl: `${siteOrigin}${path}`,
      robots: "noindex, nofollow",
      siteName,
      siteOrigin,
      activePath: path,
    },
    body
  );
}
