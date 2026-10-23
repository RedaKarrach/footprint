"""What the site itself gives away: what it runs on, the addresses and numbers
printed on it, the social accounts it links to, what robots.txt asks crawlers to
stay out of, the security headers it forgot, and how far back the Wayback
Machine has it.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urlparse

import phonenumbers

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.http import strip_tags, text_of
from footprint.target import Target

NAME = "website"
DESCRIPTION = "The site itself: stack, emails and numbers on it, social links, robots.txt, security headers, Wayback history"
OFFLINE = False
PIVOT = False

_META = re.compile(r'<meta[^>]+(?:name|property)=["\']([^"\']+)["\'][^>]+content=["\']([^"\']*)["\']', re.I)
_META_REV = re.compile(r'<meta[^>]+content=["\']([^"\']*)["\'][^>]+(?:name|property)=["\']([^"\']+)["\']', re.I)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_HREF = re.compile(r'href=["\']([^"\']+)["\']', re.I)
SOCIAL = {
    "facebook.com": "facebook",
    "instagram.com": "instagram",
    "twitter.com": "x",
    "x.com": "x",
    "linkedin.com": "linkedin",
    "youtube.com": "youtube",
    "github.com": "github",
    "tiktok.com": "tiktok",
    "t.me": "telegram",
    "wa.me": "whatsapp",
    "pinterest.com": "pinterest",
    "threads.net": "threads",
    "bsky.app": "bluesky",
    "mastodon.social": "mastodon",
    "medium.com": "medium",
    "discord.gg": "discord",
    "discord.com": "discord",
}
TECH = [
    ("wp-content", "WordPress"),
    ("wp-includes", "WordPress"),
    ("shopify", "Shopify"),
    ("cdn.shopify.com", "Shopify"),
    ("wix.com", "Wix"),
    ("squarespace", "Squarespace"),
    ("/_next/", "Next.js"),
    ("__nuxt", "Nuxt"),
    ("drupal", "Drupal"),
    ("joomla", "Joomla"),
    ("webflow", "Webflow"),
    ("hubspot", "HubSpot"),
    ("gtag(", "Google Analytics"),
    ("googletagmanager", "Google Tag Manager"),
    ("fbq(", "Meta Pixel"),
    ("hotjar", "Hotjar"),
    ("intercom", "Intercom"),
    ("crisp.chat", "Crisp"),
    ("tawk.to", "tawk.to"),
    ("recaptcha", "reCAPTCHA"),
    ("hcaptcha", "hCaptcha"),
    ("cloudflareinsights", "Cloudflare"),
    ("stripe.com", "Stripe"),
    ("paypal.com", "PayPal"),
    ("react", "React"),
    ("vue", "Vue"),
    ("angular", "Angular"),
    ("bootstrap", "Bootstrap"),
    ("tailwind", "Tailwind"),
    ("jquery", "jQuery"),
    ("laravel", "Laravel"),
    ("django", "Django"),
    ("rails", "Rails"),
    ("magento", "Magento"),
    ("prestashop", "PrestaShop"),
    ("woocommerce", "WooCommerce"),
    ("elementor", "Elementor"),
    ("ghost", "Ghost"),
    ("gatsby", "Gatsby"),
    ("svelte", "Svelte"),
    ("odoo", "Odoo"),
]
SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


_JUNK_EMAIL_DOMAINS = {"domain.com", "example.com", "example.org", "example.net", "email.com", "yourdomain.com", "yoursite.com", "sentry.io", "wixpress.com", "company.com", "mail.com", "test.com", "acme.com", "domain.tld", "yourcompany.com"}
_JUNK_EMAIL_LOCALS = {"you", "your", "name", "firstname", "user", "username", "email", "info@example", "someone", "example", "test", "hello@example"}
_JUNK_EMAIL_RE = re.compile(r"(@2x|@3x|\.(png|jpe?g|svg|gif|webp|js|css|woff2?|ttf))$|^[0-9a-f]{16,}@|@([0-9a-f]{8,}|sentry)", re.I)


def is_real_email(e: str) -> bool:
    """Drop template placeholders and asset filenames that look like addresses."""
    e = e.lower()
    if _JUNK_EMAIL_RE.search(e):
        return False
    local, _, dom = e.partition("@")
    if dom in _JUNK_EMAIL_DOMAINS or local in _JUNK_EMAIL_LOCALS:
        return False
    return "." in dom and len(dom) >= 4


def metas(html: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in _META.findall(html):
        out.setdefault(k.lower(), v)
    for v, k in _META_REV.findall(html):
        out.setdefault(k.lower(), v)
    return out


def tech_of(html: str, headers: dict[str, str]) -> list[str]:
    low = html.lower()
    found: list[str] = []
    for needle, label in TECH:
        if needle in low and label not in found:
            found.append(label)
    gen = metas(html).get("generator", "")
    if gen:
        found.insert(0, gen.split(" ")[0] if gen.lower().startswith(("wordpress", "drupal", "joomla")) else gen[:40])
    for h in ("server", "x-powered-by", "x-generator", "x-shopify-stage", "x-drupal-cache"):
        if h in headers and headers[h]:
            found.append(f"{h}: {headers[h][:40]}")
    if "cf-ray" in headers:
        found.append("behind Cloudflare")
    if "x-vercel-id" in headers:
        found.append("hosted on Vercel")
    if "x-nf-request-id" in headers:
        found.append("hosted on Netlify")
    if "x-github-request-id" in headers:
        found.append("GitHub Pages")
    seen: list[str] = []
    for f in found:
        if f not in seen:
            seen.append(f)
    return seen[:14]


def phones_in(text: str, country: str | None) -> list[str]:
    out: list[str] = []
    for region in (country, "US", "GB", "FR", "MA", "DE", "ES"):
        try:
            for m in phonenumbers.PhoneNumberMatcher(text, region):
                e = phonenumbers.format_number(m.number, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
                if e not in out:
                    out.append(e)
        except Exception:  # noqa: BLE001
            continue
        if out:
            break
    return out[:8]


async def wayback(domain: str, ctx: Context) -> tuple[str, str, str, str]:
    """(first timestamp, first url, last timestamp, last url) or empties."""
    first = last = ("", "")
    r, d = await ctx.http.get_json(f"https://archive.org/wayback/available?url={domain}&timestamp=19960101", source="Wayback")
    if r is not None and r.status_code == 200 and isinstance(d, dict):
        snap = (d.get("archived_snapshots") or {}).get("closest") or {}
        first = (snap.get("timestamp", "")[:8], snap.get("url", ""))
    r, d = await ctx.http.get_json(f"https://archive.org/wayback/available?url={domain}", source="Wayback")
    if r is not None and r.status_code == 200 and isinstance(d, dict):
        snap = (d.get("archived_snapshots") or {}).get("closest") or {}
        last = (snap.get("timestamp", "")[:8], snap.get("url", ""))
    return first[0], first[1], last[0], last[1]


def fmt_ts(ts: str) -> str:
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts


async def one(domain: str, target: Target, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    r = await ctx.http.get(f"https://{domain}", source="website")
    if r is None:
        r = await ctx.http.get(f"http://{domain}", source="website")
    rp = target.pivot_round
    if r is not None and r.status_code < 500:
        html = text_of(r, 1_500_000)
        headers = {k.lower(): v for k, v in r.headers.items()}
        m = metas(html)
        t = _TITLE.search(html)
        title = re.sub(r"\s+", " ", t.group(1)).strip()[:150] if t else ""
        desc = (m.get("description") or m.get("og:description") or "")[:200]
        final = str(r.url)
        out.append(Finding("website", "Front page", final, "website", Confidence.CONFIRMED, (title + (" / " + desc if desc else "")) or f"HTTP {r.status_code}", {"domain": domain, "title": title, "description": desc, "status": r.status_code, "final_url": final, "lang": m.get("og:locale", "")}, [], rp))
        tech = tech_of(html, headers)
        if tech:
            out.append(Finding("website", "Runs on", ", ".join(tech), "website", Confidence.CONFIRMED, "from markup, script URLs and response headers", {"domain": domain, "tech": tech}, [], rp))
        text = strip_tags(html)
        emails = sorted({e.lower() for e in _EMAIL.findall(html) if is_real_email(e)})
        for e in emails[:10]:
            out.append(Finding("email", "On the website", e, "website", Confidence.CONFIRMED, f"printed on {domain}", {"email": e, "domain": domain}, [Pivot("email", e, Confidence.STRONG)], rp))
        for p in phones_in(text, target.country):
            out.append(Finding("website", "Phone number on the site", p, "website", Confidence.CONFIRMED, f"printed on {domain}", {"domain": domain, "phone": p}, [], rp))
        socials: dict[str, str] = {}
        for href in _HREF.findall(html):
            host = urlparse(href).netloc.lower().removeprefix("www.")
            for dom, label in SOCIAL.items():
                if host == dom or host.endswith("." + dom):
                    socials.setdefault(label, href)
        if socials:
            pivots = []
            for label, href in socials.items():
                path = urlparse(href).path.strip("/")
                handle = path.split("/")[-1] if path and label in ("x", "instagram", "github", "tiktok", "telegram", "pinterest", "youtube", "threads", "medium") else ""
                handle = handle.lstrip("@")
                if handle and re.fullmatch(r"[A-Za-z0-9_.-]{2,39}", handle) and handle.lower() not in ("share", "intent", "sharer", "home", "login"):
                    pivots.append(Pivot("username", handle, Confidence.STRONG))
            out.append(Finding("website", "Social links", ", ".join(f"{k}: {v}" for k, v in socials.items())[:400], "website", Confidence.CONFIRMED, "accounts the site links to", {"domain": domain, "social": socials}, pivots, rp))
        missing = [label for h, label in SECURITY_HEADERS.items() if h not in headers]
        out.append(Finding("website", "Security headers", "all present" if not missing else "missing " + ", ".join(missing), "website", Confidence.INFO, "a rough read of how much care went into the site" if missing else "", {"domain": domain, "missing": missing}, [], rp))
        cookies = r.headers.get_list("set-cookie")
        names = [c.split("=", 1)[0] for c in cookies]
        if names:
            out.append(Finding("website", "Cookies set", ", ".join(names[:10]), "website", Confidence.INFO, "on the first visit, before any consent", {"domain": domain, "cookies": names}, [], rp))
    else:
        out.append(Finding("website", "Front page", f"https://{domain}", "website", Confidence.INFO, "not reachable" if r is None else f"HTTP {r.status_code}", {"domain": domain}, [], rp))

    robots = await ctx.http.get(f"https://{domain}/robots.txt", source="website")
    if robots is not None and robots.status_code == 200 and "disallow" in robots.text.lower()[:20000]:
        dis = [ln.split(":", 1)[1].strip() for ln in robots.text.splitlines() if ln.lower().startswith("disallow:") and ln.split(":", 1)[1].strip() not in ("", "/")]
        sitemaps = [ln.split(":", 1)[1].strip() for ln in robots.text.splitlines() if ln.lower().startswith("sitemap:")]
        if dis:
            out.append(Finding("website", "robots.txt asks crawlers to skip", ", ".join(dict.fromkeys(dis))[:300], "website", Confidence.CONFIRMED, f"{len(dis)} paths; what a site hides from search engines is often what is worth a look", {"domain": domain, "disallow": dis[:60], "sitemaps": sitemaps}, [], rp))
    f_ts, f_url, l_ts, l_url = await wayback(domain, ctx)
    if f_ts:
        out.append(Finding("website", "Wayback Machine", f_url, "Wayback", Confidence.CONFIRMED, f"first snapshot {fmt_ts(f_ts)}" + (f", latest {fmt_ts(l_ts)}" if l_ts else ""), {"domain": domain, "first": fmt_ts(f_ts), "last": fmt_ts(l_ts), "first_url": f_url, "last_url": l_url}, [], rp))
        out += await wayback_urls(domain, target, ctx)
    return out


_WB_INTERESTING = re.compile(r"\.(sql|bak|zip|tar|gz|env|log|xml|json|csv|xls|xlsx|pdf|conf|cfg|yml|yaml|git|pem|key)(\?|$)|/(admin|login|backup|dump|phpinfo|wp-config|config|\.env|\.git)", re.I)


async def wayback_urls(domain: str, target: Target, ctx: Context) -> list[Finding]:
    """The paths the Wayback Machine archived: old pages, forgotten files, admin corners."""
    r, data = await ctx.http.get_json(
        f"http://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&fl=original&collapse=urlkey&limit=800",
        source="Wayback",
    )
    if r is None or r.status_code != 200 or not isinstance(data, list) or len(data) < 2:
        return []
    urls = [row[0] for row in data[1:] if row]
    hot = sorted({u for u in urls if _WB_INTERESTING.search(u)})[:20]
    out = [Finding("website", "Archived URLs", f"https://web.archive.org/web/*/{domain}/*", "Wayback", Confidence.CONFIRMED, f"{len(urls)} distinct URLs archived; what a site used to expose is still readable here", {"domain": domain, "count": len(urls)}, [], target.pivot_round)]
    if hot:
        out.append(Finding("website", "Archived files worth a look", ", ".join(h.split(domain, 1)[-1][:50] for h in hot[:10]), "Wayback", Confidence.STRONG, "archived URLs that look like dumps, configs, backups or admin pages; open them through web.archive.org", {"domain": domain, "urls": hot}, [], target.pivot_round))
    return out


def applies(target: Target) -> bool:
    return bool(target.domains) and target.pivot_round == 0


async def run(target: Target, ctx: Context) -> list[Finding]:
    ctx.tick(NAME, 0, len(target.domains))
    results = await asyncio.gather(*(one(d.lower(), target, ctx) for d in target.domains))
    ctx.tick(NAME, len(target.domains), len(target.domains))
    return [f for group in results for f in group]
