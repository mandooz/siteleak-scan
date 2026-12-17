export interface AdSenseConfig {
  enabled: boolean;
  publisherId: string;
  slots: {
    heroBanner: string;
    reportMid: string;
    footerBanner: string;
  };
  adsTxtLine: string;
}

export interface AffiliatePartner {
  id: "cloudflare" | "hostinger" | "semrush";
  enabled: boolean;
  name: string;
  tagline: string;
  ctaLabel: string;
  url: string;
  relevantCategories: Array<"redirects" | "seo" | "ai" | "security">;
}

export interface MonetizationConfig {
  adsense: AdSenseConfig;
  affiliates: AffiliatePartner[];
}

/**
 * Monetization configuration.
 * All ad and affiliate slots are disabled by default so the app ships 100% clean
 * with zero broken scripts, placeholder boxes, or layout shift.
 * Flip `enabled: true` and insert verified IDs/URLs when ready to monetize.
 */
export const MONETIZATION_CONFIG: MonetizationConfig = {
  adsense: {
    enabled: false,
    publisherId: "",
    slots: {
      heroBanner: "",
      reportMid: "",
      footerBanner: "",
    },
    adsTxtLine: "",
  },
  affiliates: [
    {
      id: "cloudflare",
      enabled: false,
      name: "Cloudflare",
      tagline: "Enforce 301 apex redirects, HSTS, and edge security headers globally for free.",
      ctaLabel: "Configure Edge Rules",
      url: "https://www.cloudflare.com/",
      relevantCategories: ["redirects", "security"],
    },
    {
      id: "hostinger",
      enabled: false,
      name: "Hostinger",
      tagline: "Fast LiteSpeed hosting with built-in SSL and clean redirect management.",
      ctaLabel: "Explore Hosting Plans",
      url: "https://www.hostinger.com/",
      relevantCategories: ["redirects", "security"],
    },
    {
      id: "semrush",
      enabled: false,
      name: "Semrush",
      tagline: "Track keyword rankings, full-site crawl health, and AI search visibility over time.",
      ctaLabel: "Run Full Site Audit",
      url: "https://www.semrush.com/",
      relevantCategories: ["seo", "ai"],
    },
  ],
};

function escapeHtmlAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

export function renderAdSenseHeadScript(): string {
  const { enabled, publisherId } = MONETIZATION_CONFIG.adsense;
  if (!enabled || !publisherId) {
    return "";
  }
  const safePub = escapeHtmlAttr(publisherId);
  return `<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=${safePub}" crossorigin="anonymous"></script>`;
}

export function renderAdSlot(
  slotKey: keyof AdSenseConfig["slots"]
): string {
  const { enabled, publisherId, slots } = MONETIZATION_CONFIG.adsense;
  const slotId = slots[slotKey];
  if (!enabled || !publisherId || !slotId) {
    return "";
  }
  return [
    `<aside class="ad-slot" aria-label="Sponsored">`,
    `<ins class="adsbygoogle" style="display:block" data-ad-client="${escapeHtmlAttr(publisherId)}" data-ad-slot="${escapeHtmlAttr(slotId)}" data-ad-format="auto" data-full-width-responsive="true"></ins>`,
    `<script>(adsbygoogle = window.adsbygoogle || []).push({});</script>`,
    `</aside>`,
  ].join("");
}

export function renderAffiliateRecommendations(
  categories: ReadonlyArray<"redirects" | "seo" | "ai" | "security">
): string {
  const active = MONETIZATION_CONFIG.affiliates.filter(
    (partner) =>
      partner.enabled &&
      partner.url &&
      partner.relevantCategories.some((cat) => categories.includes(cat))
  );

  if (active.length === 0) {
    return "";
  }

  const cards = active
    .map(
      (partner) => `
      <div class="partner-card">
        <div>
          <div class="partner-kicker">Recommended Tool · Partner</div>
          <h3 class="partner-name">${escapeHtmlAttr(partner.name)}</h3>
          <p class="partner-copy">${escapeHtmlAttr(partner.tagline)}</p>
        </div>
        <a class="btn btn-secondary" href="${escapeHtmlAttr(partner.url)}" target="_blank" rel="sponsored noopener noreferrer">
          ${escapeHtmlAttr(partner.ctaLabel)} &rarr;
        </a>
      </div>`
    )
    .join("");

  return `<section class="card partner-section" aria-label="Recommended infrastructure tools">
    <div class="section-head">
      <h2>Recommended Infrastructure &amp; SEO Tools</h2>
      <span class="badge badge-muted">Affiliate Disclosure</span>
    </div>
    <div class="partner-grid">${cards}</div>
  </section>`;
}

export function renderAdsTxt(): string {
  const { enabled, adsTxtLine, publisherId } = MONETIZATION_CONFIG.adsense;
  if (!enabled) {
    return "# SiteLeakScan ads.txt\n# Direct ad network monetization is currently disabled.\n";
  }
  if (adsTxtLine.trim()) {
    return `${adsTxtLine.trim()}\n`;
  }
  if (publisherId.trim()) {
    const cleanId = publisherId.replace(/^ca-/, "").trim();
    return `google.com, ${cleanId}, DIRECT, f08c47fec0942fa0\n`;
  }
  return "# SiteLeakScan ads.txt\n";
}
