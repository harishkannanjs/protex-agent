# DESIGN.md — Starlight-style Design System (Dark Fintech / Web3, Gold Accent)

> Purpose: follow this file literally to reproduce the look and feel of the Starlight marketing site (home, about, pricing, blog).
> Values are visual approximations from screenshots. Treat them as the source of truth for the clone.

---

## 1. Design Philosophy

- **Calm, premium, "financial OS" mood.** Deep blue-charcoal canvas, soft atmospheric glows, thin hairline borders, lots of empty space.
- **Elegant light serif display headlines** (large, airy, tightly tracked) paired with **bold geometric-sans section titles**. Hero and page titles are serif; feature/section titles are bold sans. Some headings mix both on two lines ("**BACKED BY WORLD-CLASS** / INVESTORS & BUILDERS").
- **One warm accent: amber/gold.** Used for the primary CTA (outlined, not filled), the "Request Access" nav link, check marks, "Apply →" links, and some card titles. Everything else is neutral grayscale.
- **Glow, not shadow.** Depth comes from blurred colored radial glows behind sections (teal, violet, brown/orange, blue) and from glassy translucent cards with 1px borders.
- **3D / rendered visuals.** Metal cards, chips, wallet cards, glowing token tiles and a galaxy image give the "starlight" feel. UI screenshots are dark and small-text.
- **Trust signals in the footer:** FDIC badge, legal disclaimer, and a green "All systems operational" status.

---

## 2. Color Tokens

### Neutrals
| Token | Hex | Usage |
|---|---|---|
| `--bg` | `#15161B` | Page background (slightly blue-charcoal) |
| `--bg-deep` | `#101116` | Footer / deepest areas |
| `--surface` | `#1B1C22` | Cards, accordion rows |
| `--surface-2` | `#22232A` | Hover, featured blog card, row zebra highlight |
| `--surface-row` | `#191A20` | Pricing table zebra (alternate) |
| `--border` | `rgba(255,255,255,0.08)` | Card/row/divider hairlines |
| `--border-strong` | `rgba(255,255,255,0.14)` | Hover borders, glass card edges |
| `--text` | `#FFFFFF` | Headlines, bold labels |
| `--text-body` | `#C9CAD1` | Paragraphs |
| `--text-secondary` | `#9A9BA4` | Nav links, descriptions, table labels |
| `--text-muted` | `#6B6C75` | Captions, legal text, roles under names |

### Accent
| Token | Hex | Usage |
|---|---|---|
| `--gold` | `#E8A64B` | CTA text/border, "Request Access", check marks, "Apply →", eyebrow highlights |
| `--gold-border` | `rgba(232,166,75,0.55)` | Outlined button border |
| `--gold-bg` | `rgba(232,166,75,0.10)` | Button / tag background |
| `--orange-title` | `#E0894A` | Bento-card titles (e.g. "Enterprise Grade Security") |
| `--cyan-title` | `#4FB8E8` | Some bento titles ("Integrate with 10,000+ Banks") |
| `--green` | `#2FBF71` | Status dot, careers count badge text |
| `--green-bg` | `rgba(47,191,113,0.18)` | Careers badge bg |

### Tag / category colors (blog)
- Product Releases: text `#E8A64B`, bg `rgba(232,166,75,0.12)`, border `rgba(232,166,75,0.5)`
- Life at Starlight: text `#E5646B`, bg `rgba(229,100,107,0.12)`, border `rgba(229,100,107,0.5)`
- Company News: text `#4FA8E8`, bg `rgba(79,168,232,0.12)`, border `rgba(79,168,232,0.5)`

### Value-card icon gradients (About page)
Intentional = orange `#F2A04A → #D9742B` · Direct = green `#5FC77E → #2F9D55` · Obsessive = blue `#5BB4F5 → #2E7FD6` · Empathetic = pink/coral `#F58A94 → #D9566A`. Icons are 24px rounded-square tiles (radius 6px) with a white glyph.

### Token tiles (home hero floating icons)
ETH `#3F5BE8` (purple-blue), USDT `#26A17B`-ish teal-green, USDC `#2775CA`, BTC `#F7931A`. Each is a ~44px rounded-square (radius 10px) glossy tile with a colored glow `box-shadow: 0 0 40px <color>66`.

### Atmospheric glows (apply as absolutely positioned blurred radial gradients)
- Home top: faint dark-blue/violet.
- About hero: teal-to-blue `radial-gradient(60% 50% at 50% 0%, rgba(60,140,150,0.45), transparent 70%)`.
- About values: reddish-brown `rgba(160,70,60,0.28)` behind the 2×2 cards.
- Pricing hero: galaxy/nebula photo (blue-violet with two soft gray orbs), faded at edges.
- FAQ: warm brown/orange `rgba(180,110,60,0.18)`.
- Blog hero: dusty mauve `rgba(140,80,100,0.30)` at top.
- Final CTA: grayscale metal card, blurred, with cool highlight.

---

## 3. Typography

### Families
- **Display serif (hero/page titles):** thin, high-contrast, elegant → `"Newsreader", "Cormorant Garamond", "Instrument Serif", "Playfair Display", Georgia, serif`, **weight 300–400**, letter-spacing `-0.02em`. (Original looks like a refined light display serif with ligatures; enable `font-feature-settings: "liga","dlig"`.)
- **Sans (UI, section titles, body):** geometric grotesk → `"Satoshi", "General Sans", "Plus Jakarta Sans", "Inter", system-ui, sans-serif`.
- **Mono:** not used.

### Scale (desktop)
| Role | Font / size / line | Weight | Tracking |
|---|---|---|---|
| Hero H1 ("The Financial OS for Web3 Teams") | serif 64–72px / 1.05, centered | 300 | -0.02em |
| Page H1 (About / Pricing) | serif 56–64px / 1.05 | 300 | -0.02em |
| Blog page title "Blog" | sans 40px / 1.1 | 700 | -0.01em |
| Feature section title ("Unified Crypto & Fiat Treasury", "Payments For Every Use Case") | sans 32–36px / 1.15 | 600–700 | -0.01em |
| Mixed heading line 1 ("BACKED BY WORLD-CLASS", "JOIN OUR") | sans 40–44px UPPERCASE | 800 | -0.02em |
| Mixed heading line 2 ("INVESTORS & BUILDERS", "GROWING TEAM") | serif 40–44px UPPERCASE | 300 | 0 |
| Eyebrow ("ABOUT", "PRICING") | sans 12–13px UPPERCASE | 700 | 0.08em, `--text-secondary` |
| Card title | sans 16–18px / 1.3 | 600 | 0 |
| Blog card title | sans 22–28px / 1.25 | 700 | 0 |
| Lead paragraph (under H1) | sans 16–18px / 1.6 | 400 | 0, `--text-body`, max-width 520px |
| Body | sans 14–15px / 1.7 | 400 | 0, `--text-body` |
| Table label | sans 14px | 400 | `--text-secondary` |
| Table value | sans 14px | 500 | `--text` |
| Caption / legal | sans 11–12px / 1.6 | 400 | `--text-muted` |
| Tag | sans 12px | 500 | 0 |

Mobile: hero 40px, page H1 36px, section titles 26px.

---

## 4. Layout & Spacing

- **Containers:** nav + footer ≈ 1100–1200px wide with 32px gutters (logo at far left, links at far right). Main content columns are narrower: feature cards ≈ 1040px, text blocks ≈ 480–520px, pricing rows ≈ 960px, blog list ≈ 960px, FAQ ≈ 960px.
- **Spacing scale:** 4, 8, 12, 16, 24, 32, 48, 64, 96, 128, 160.
- **Section padding:** 120–180px vertical between major sections; hero top padding ≈ 120px under the nav.
- **Radii:** buttons 4–6px (rectangular-ish), tags 4px, cards 16–20px, accordion rows 8px, avatars 999px, large feature cards 24px.
- **Borders:** 1px `--border`; feature cards use a gradient border (top-left lighter `rgba(255,255,255,0.16)` fading to `rgba(255,255,255,0.04)`).
- **Hairline dividers:** 1px `--border`, often fading out at both ends (`linear-gradient(90deg,transparent,rgba(255,255,255,.12),transparent)`).
- **Subtle background grid** on the home hero: 1px lines `rgba(255,255,255,0.035)` every 48px, masked with a radial fade.

---

## 5. Components

### 5.1 Navbar
- Height ~72px, transparent over the page (glow shows through). Optional 1px bottom border once scrolled.
- Left: logo mark (white rounded "eye/star" glyph, ~28px) + wordmark "starlight" (sans 20px/500, white, lowercase).
- Right (gap 36px, sans 14px): `About`, `Pricing`, `Careers` + small badge, `Blog`, `Sign In` in `--text-secondary` (hover white), and **`Request Access`** in `--gold` (no button chrome).
- Careers badge: 18×18px rounded 4px square, bg `--green-bg`, text `--green`, 11px/600 (shows a number, e.g. "5").
- Active page link: white.

### 5.2 Buttons
- **Primary (outlined gold):** height 40px, padding 0 20px, radius 4px, bg `--gold-bg` (`rgba(232,166,75,0.10)` → looks dark brown), border 1px `--gold-border`, text `--gold` 14px/500. Hover: bg `rgba(232,166,75,0.18)`, border `--gold`. Examples: "Sign up for early access", "See Open Positions".
- No filled-white or filled-gold buttons anywhere.
- Text link with arrow: `Apply →` in `--gold`, 13px, arrow 12px; hover underline.

### 5.3 Announcement pill (home hero)
Small pill centered above the H1: height 26px, padding 0 12px, radius 999px, bg `rgba(255,255,255,0.06)`, border 1px `--border`, 12px text `--text-secondary` — content: "Blog · Introducing Antares & Corporate Cards →" (the "Blog" part separated by a thin dot).

### 5.4 Floating token tiles (hero decoration)
Four glossy square tiles (ETH, Tether, USDC, BTC) absolutely positioned around the H1 (two left, two right), slightly rotated (-8° to 8°), each with matching colored blur glow. Hidden below 768px.

### 5.5 Product dashboard screenshot (hero)
- Centered below the hero text, ≈ 640–700px wide, radius 16px, border 1px `--border-strong`, bg `#14151A`.
- Contents: left sidebar with nav items, "Treasury" title in light serif, big balance `$297,924.80` (serif/sans 28px light), colored segmented bar (blue/orange/green/purple), "Monthly Summary" mini bar charts (blue and orange bars), transactions list.
- Surrounding glow: faint blue/violet. Fade the bottom edge into the background with `mask-image`.
- Under it: caption "Powering the next generation of builders" (12px `--text-muted`, centered) and a logo row (Highlight, merlin, HOLOGRAM, Artemis, Cabin) in gray `#8A8B94` at 70% opacity, 18–20px height, evenly spaced.

### 5.6 Big feature cards (Unified Crypto & Fiat Treasury / Instant Liquidity)
- Width ≈ 1040px, height ≈ 400–440px, radius 24px, bg `linear-gradient(135deg,#1C1D24,#14151A)`, gradient border, internal glow in a corner (blue for treasury, deep violet/blue for liquidity).
- Two columns: left text (padding 48px; title sans 32px/700; description 15px `--text-body`; optional "Replaces:" row with small gray logos "MERCURY", "coinbase", etc. at 11px letter-spaced), right 3D visual (stack of tilted glass wallet cards showing "Non-custodial Wallet 25.4 ETH" with a line chart; or a circuit-board chip with USDC → chip → USD).
- Bullet list (Instant Liquidity): items with 8px hollow circle bullets, 13px `--text-secondary`, gap 16px.

### 5.7 Payments 4-up cards
- Section title "Payments For Every Use Case" left-aligned at the content column, subtitle 15px `--text-body`.
- Row of 4 equal cards (≈ 240px each, gap 0–1px forming a single bordered strip with shared edges): radius 16px outer, internal vertical hairlines. Each card: visual on top (icon grid / glowing globe / check illustration / VISA card), then 14px/600 title with 14px icon prefix ("Wires & ACH", "Checks", "Cards", "On-chain"), then 12px `--text-secondary` description. Hover: bg `--surface-2`.

### 5.8 Bento grid ("A Few More Things You're Going To Love")
- 4-column grid with varying spans; tile radius 12–16px, bg `--surface` with 1px `--border`, padding 16–20px, height 120–200px, overflow hidden.
- Each tile = illustration (QuickBooks/Xero/Sage logos, security lock glow, balance chart, avatars with role chips, "$500 GAIN" ring, bank logos, VISA card, notification mock, Gnosis Safe cubes) + **colored title** (14–15px/600) at the bottom-left in `--orange-title` or `--cyan-title`.
- Titles: Enterprise Grade Security, Synchronize with Accounting Tools, Automated Payments, Custom Roles & Permissions, Robust Expense Management Solution, Automated Gain & Loss Calculations, Integrate with 10,000+ Banks, Unified On & Off-chain Contacts, Cards for Crypto & Fiat, Powerful Notifications, Compatible with Gnosis Safe.

### 5.9 FAQ accordion
- Layout: 2 columns. Left (≈ 280px): title "Frequently Asked Questions" / "Pricing FAQ" (sans 24–28px/700), then 14px `--text-body` "Have a question that is not answered? You can contact us at support@starlight.money." with the email underlined.
- Right: stacked rows, gap 8–12px; row height 52–56px, padding 0 20px, radius 8px, bg `rgba(255,255,255,0.04)` (a hint warm), border 1px `--border`. Question 14px/600 white; `+` icon (16px, `--text-secondary`) right-aligned; rotates to `×`/`−` when open and reveals answer (14px `--text-body`, padding 0 20px 20px).
- Warm brown radial glow behind the section.

### 5.10 Final CTA band
Two columns: left "Set Up In Minutes. Not Months." / "Ready for take-off?" (sans 36px/700, two lines), 15px `--text-body` "Get access to state of the art financial stack to operate in the crypto economy.", outlined-gold button. Right: 3 metallic dark "starlight" cards fanned/tilted with chip detail, heavy blur on rear cards, cool white-gray highlights; section has a faint top border highlight and radial glow.

### 5.11 About page
- **Hero:** teal glow at top; centered eyebrow "ABOUT"; serif H1 "Onboarding The Next Million Companies Into Crypto" (2 lines); 16px lead (max 380px); outlined-gold "See Open Positions".
- **Why we built Starlight:** narrow column (≈ 480px, centered), heading sans 18px/700, paragraphs 14px/1.8 `--text-body`, 24px paragraph gap.
- **Our Values:** centered title (sans 28px/700) + subtitle; 2×2 grid (≈ 440px wide total each row 2 cards, gap 8px) of glass cards: bg `rgba(255,255,255,0.03)`, border 1px `--border`, radius 8px, padding 20px; header = gradient icon tile + 15px/600 title; description 13px `--text-secondary`.
- **Investors:** mixed heading, 14px subtitle, two rows of grayscale logos (South Park Commons, a16z-style glyphs, Script, Brevan Howard, Paxos, SVAngel, Box Group, Shrug) at ~40px tall, `#9A9BA4`.
- **Angel/advisor grid:** 7 columns × 2 rows of 40px circular photos (colored duotone backgrounds), name 12px/700 white, role 10–11px `--text-muted`, centered.
- **Join our team:** grayscale photo banner (≈ 720px wide, radius 16px, laptop with plants) fading to bg at the bottom; mixed heading overlapping the fade; subtitle; job list.
- **Job list row:** max-width 460px, row height 52px, title 14px `--text-body` left, `Apply →` gold right, 1px bottom hairline. Roles: Brand Manager, Software Engineer, Senior Software Engineer, Social Media Marketer, General Application.

### 5.12 Pricing page
- **Hero:** left-aligned in a ≈ 600px column; eyebrow "PRICING"; serif H1 "Built to Empower."; 14px lead; outlined-gold button; a galaxy/nebula image with two blurred gray orbs behind, masked to fade.
- **Rate sections:** each is a 2-column row — left (≈ 200px): title sans 18px/700 with a 1px hairline beneath, 13px `--text-secondary` description; right (≈ 500px): table rows.
- **Rows:** height 44px, padding 0 12px, label left 14px `--text-secondary`, value right 14px white; every second row has bg `--surface-row` (`rgba(255,255,255,0.025)`) and radius 4px. Check variant uses a 14px gold check ✓.
- Sections: General ($0 rows), Accounts (checks), Payments ($0 / "Gas fees only" / "0.01%"), Limits ($100K / $200K / Unlimited), And so much more… (checks). 120–160px between sections.
- Followed by "Pricing FAQ" (see 5.9) and "Ready for take-off?" CTA.

### 5.13 Blog
- Page title "Blog" (sans 40px/700) left-aligned to the 960px column; mauve glow at top.
- **Category tabs:** `All`, `Company News`, `Life at Starlight`, `Product Releases`; 16px/500; inactive `--text-secondary`; active white with a 2px white underline 8px below, width = text.
- **Featured post card:** full-width (960px), radius 12px, border 1px `--border`, bg `--surface-2`; 2 columns (≈ 50/50): left padding 40px with tag, `›` chevron at top-right of the text half, title sans 28px/700, excerpt 16px `--text-body`, bottom row = 24px avatar + name (14px white) + `·` + date (14px `--text-secondary`); right = image panel (card render on dark gradient with serif "Corporate Cards" title and a "New" pill).
- Hairline divider (fading ends) between featured and grid.
- **Grid posts:** 2 columns (≈ 440px each, gap 24px). Card: radius 12px, border `--border`, bg `--surface`; image on top (≈ 220px tall, full-bleed); content padding 28px: tag + chevron row, title sans 22px/700 (2 lines), excerpt 16px `--text-body`, author row at bottom.
- Hover: border `--border-strong`, image scale 1.02, chevron shifts 2px right.
- Tags: see colors above; height 24px, padding 0 8px, radius 3px, 1px border.

### 5.14 Footer
- Border-top 1px `--border`, bg `--bg`. Padding 64px 0 48px.
- Left column: logo + wordmark; "© Starlight Tech LLC 2022" 12px `--text-muted`; FDIC wordmark (gray 32px) + "Banking services provided by Banking Partner; Member FDIC." 11px `--text-muted`; legal paragraph (11px / 1.6, `--text-muted`, max-width 440px): "Starlight is a financial technology company and is not a Money Service Business. All Deposit services are provided by partner banks, Members FDIC. All Crypto services are provided by Zero Hash (Seed CX Ltd.), a US Money Service Business. Crypto assets are not FDIC-insured products and may lose value. Only virtual cards are issued at this time. Physical cards will be made available at a later date."
- Right: 4 link columns, gap 56px. Column title sans 14px/700 white; links 14px `--text-secondary`, 16px row gap, hover white. External links get a ↗ glyph (12px).
  - **Product:** Join Waitlist ↗, Pricing, Changelog, Log In, Sign Up
  - **Company:** About, Careers [badge 5], Blog, Press Kit ↗, Contact Us ↗
  - **Resources:** Terms of Service, Privacy Policy, Legal, FAQ
  - **Follow us:** Twitter ↗, LinkedIn ↗, AngelList ↗
- Bottom-left: `●` 8px `--green` dot + "All systems operational" 13px `--text-secondary`.

---

## 6. Imagery & Iconography

- **Icons:** 16–20px, 1.5px stroke, rounded caps (Lucide/Phosphor style), inherit `--text-secondary`.
- **3D / render style:** dark glassy metal with cool white highlights; cards show a chip, "starlight" wordmark and masked card number "•••• 7894".
- **Photos:** grayscale or duotone, faded into bg with gradient masks; avatars circular.
- **Logos** (partners, investors, banks): monochrome gray, never colored (except in the bento accounting tiles: QuickBooks green, Xero blue, Sage green on white rounded squares).
- **Galaxy/nebula hero image** on pricing; teal aurora glow on about; keep them at low contrast so text stays legible.

---

## 7. Motion & Interaction

- Entry: fade-up 16px, 500ms `cubic-bezier(.2,.7,.2,1)`, stagger 80ms.
- Glows drift slowly (±20px, 12–20s ease-in-out infinite); floating token tiles bob ±6px over 5–7s with offset phases.
- Cards: 200ms border/background transition; image scale 1.02 on hover.
- Accordion: height animation 250ms, plus icon rotation 45° → 90°.
- Buttons: 150ms; gold glow on hover `0 0 24px rgba(232,166,75,.18)`.
- Respect `prefers-reduced-motion`.

---

## 8. Responsive

| Breakpoint | Behavior |
|---|---|
| ≥1200 | Full layout |
| 900–1199 | Containers shrink to 90%; bento 3-col |
| 600–899 | Nav collapses to hamburger (keep "Request Access" visible in gold); feature cards stack (text over visual); payments 2×2; bento 2-col; footer columns 2×2; pricing rows stack heading above table |
| <600 | Single column; hero 40px; token tiles hidden; blog featured card stacks; tabs scroll horizontally; investor logos 3-per-row; advisors 4-per-row |

---

## 9. CSS Starter Tokens

```css
:root{
  --bg:#15161b; --bg-deep:#101116; --surface:#1b1c22; --surface-2:#22232a; --surface-row:#191a20;
  --border:rgba(255,255,255,.08); --border-strong:rgba(255,255,255,.14);
  --text:#fff; --text-body:#c9cad1; --text-secondary:#9a9ba4; --text-muted:#6b6c75;
  --gold:#e8a64b; --gold-border:rgba(232,166,75,.55); --gold-bg:rgba(232,166,75,.10);
  --orange-title:#e0894a; --cyan-title:#4fb8e8; --green:#2fbf71; --green-bg:rgba(47,191,113,.18);
  --radius-sm:4px; --radius-md:8px; --radius-lg:16px; --radius-xl:24px; --radius-pill:999px;
  --font-display:"Newsreader","Cormorant Garamond","Instrument Serif",Georgia,serif;
  --font-sans:"Satoshi","General Sans","Plus Jakarta Sans","Inter",system-ui,sans-serif;
}
html{background:var(--bg);color:var(--text-body);font-family:var(--font-sans);-webkit-font-smoothing:antialiased;font-size:15px;line-height:1.7}
h1.display{font-family:var(--font-display);font-weight:300;letter-spacing:-.02em;line-height:1.05;font-size:clamp(40px,5.5vw,72px);color:#fff;font-feature-settings:"liga","dlig"}
h2{font-family:var(--font-sans);font-weight:700;letter-spacing:-.01em;color:#fff;font-size:clamp(26px,3vw,36px);line-height:1.15}
.eyebrow{font:700 12px var(--font-sans);letter-spacing:.08em;text-transform:uppercase;color:var(--text-secondary)}
.mixed-heading strong{font-weight:800;text-transform:uppercase}
.mixed-heading span{font-family:var(--font-display);font-weight:300;text-transform:uppercase;display:block}
.btn-gold{display:inline-flex;align-items:center;height:40px;padding:0 20px;border-radius:var(--radius-sm);
  background:var(--gold-bg);border:1px solid var(--gold-border);color:var(--gold);font:500 14px var(--font-sans);transition:.15s}
.btn-gold:hover{background:rgba(232,166,75,.18);border-color:var(--gold);box-shadow:0 0 24px rgba(232,166,75,.18)}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg)}
.glass{background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:var(--radius-md);backdrop-filter:blur(8px)}
.tag{display:inline-flex;align-items:center;height:24px;padding:0 8px;border-radius:3px;font:500 12px var(--font-sans);
  color:var(--c);background:color-mix(in srgb,var(--c) 12%,transparent);border:1px solid color-mix(in srgb,var(--c) 50%,transparent)}
.row{display:flex;justify-content:space-between;align-items:center;height:44px;padding:0 12px;border-radius:4px;color:var(--text-secondary)}
.row:nth-child(even){background:var(--surface-row)} .row b{color:#fff;font-weight:500}
.glow{position:absolute;inset:auto;pointer-events:none;filter:blur(80px);opacity:.6}
.bg-grid{background-image:linear-gradient(var(--border) 1px,transparent 1px),linear-gradient(90deg,var(--border) 1px,transparent 1px);
  background-size:48px 48px;mask-image:radial-gradient(60% 60% at 50% 30%,#000,transparent)}
```

---

## 10. Implementation Checklist

1. Background `#15161B` everywhere; add blurred colored glows behind each section (never flat black).
2. Page/hero titles in the light serif (weight 300); section/card titles in bold sans — never the reverse.
3. The only chromatic accent for UI chrome is gold; buttons are **outlined gold with a faint gold fill**, never solid.
4. Cards: 1px translucent borders, 16–24px radii, gradient or glassy fills; no drop shadows.
5. Pricing rows use zebra striping with 44px rows, right-aligned values, gold checks.
6. FAQ uses stacked rounded rows with `+` toggles and a two-column layout.
7. Footer must include logo, copyright, FDIC note, legal paragraph, 4 link columns, ↗ on external links, Careers count badge, and the green status dot.
8. Blog uses category tabs with white underline, a horizontal featured card, a 2-column grid, colored outlined tags, and author + date rows.
9. All partner/investor logos are monochrome gray.
10. Hide decorative glows/tiles on small screens if they hurt performance, but keep the dark gradient background.

---

## 11. Copy Reference (exact strings)

- Home hero: "The Financial OS for Web3 Teams" / "Finances built for the future. Meet the fastest, most secure, and compliant platform to manage your team's money and digital assets." / "Sign up for early access" / pill: "Blog · Introducing Antares & Corporate Cards →"
- Logo row caption: "Powering the next generation of builders"
- Treasury: "Unified Crypto & Fiat Treasury" / "An integrated, compliant, and secured custody solution for fiat and cryptocurrencies." / "Replaces:"
- Liquidity: "Instant Liquidity" / "Seamlessly convert your funds between fiat and crypto in a few seconds." Bullets: "Buy & sell crypto directly from liquidity providers and get the best prices" · "Automatic cost basis, gains, and losses calculations" · "No daily or weekly transaction limits"
- Payments: "Payments For Every Use Case" / "Starlight allows you to move money seamlessly from cold wallets, to hot wallets, to bank accounts — in minutes." Cards: Wires & ACH (Same/next day transfer to bank accounts) · Checks (Send and receive physical checks) · Cards (Spend your funds in the real world) · On-chain (Move your funds across chains in a few clicks)
- Bento: "A Few More Things You're Going To Love" / "Starlight is built from the ground up for organizations to operate in both crypto and fiat."
- FAQ (home): What is Starlight? · What do I need to apply for an account? · How fast is onboarding? · Who do you use for crypto custody? · Are my funds FDIC insured? · Can I use Starlight without the centralized services?
- CTA: "Set Up In Minutes. Not Months." / "Get access to state of the art financial stack to operate in the crypto economy." / "Sign up for early access"
- About: "ABOUT" / "Onboarding The Next Million Companies Into Crypto" / "We're on a mission to make crypto accessible for companies of all stages and industries." / "See Open Positions" / "Why we built Starlight" / "Our Values" ("These values are true to our heart, defining who we are as a team and the product that we ship.") — Intentional, Direct, Obsessive, Empathetic / "BACKED BY WORLD-CLASS INVESTORS & BUILDERS" / "JOIN OUR GROWING TEAM"
- Pricing: "PRICING" / "Built to Empower." / "At Starlight, we believe in elevating crypto as a payment method for teams and businesses. Everything free today will always remain free." / sections General, Accounts, Payments, Limits, "And so much more…" / "Pricing FAQ" / "Ready for take-off?"
- Blog: "Blog" · tabs All / Company News / Life at Starlight / Product Releases · posts: "Introducing Antares & Our New Corporate Cards" (Grey Nguyen · Nov 29, 2022) · "Discovering a Constellation: Meet Tiffany" (Marcella Plazas · Nov 14, 2022) · "Announcing Our $5M Seed Round" (Grey Nguyen · Apr 4, 2022)
- Footer: "© Starlight Tech LLC 2022" / "All systems operational"
