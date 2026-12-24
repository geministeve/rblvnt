# Hyperfunflation™ Coming-Soon Landing Page

Responsive coming-soon landing page for **Hyperfunflation™ Studio**, built from the approved **Dark Trevor** desktop blueprint and Google Drive source manifest (Lab Notes ticket `#236` / Method `#259`/`#260`).

## Structure

All site paths are strictly relative (`./styles.css`, `./app.js`, `./assets/...`), so this directory works identically either:

1. As a subpath under `rebelventures/rblvnt` (`https://rblvnt.com/hyperfunflation/`), or
2. Published directly as the root of a dedicated GitHub Pages repository (e.g., `rebelventures/hyperfunflation`) for a custom domain such as `hyperfunflation.com`.

Files:
- `index.html` — Semantic, accessible, SEO-ready HTML5 page for `https://hyperfunflation.com/` (canonical URL, Open Graph, Twitter Card, Schema.org JSON-LD `Organization` + `WebSite` + `ItemList`/`VideoGame` graph, skip link, top navigation `Games`, `Wallpapers`, `About Us`, `Connect`, neon hero artwork, 3 game showcase cards `Viper Island Slots™`, `Luxury Waitlist: Texas Hold’em™`, `Glitch’s Revenge: Blackjack™`, honest coming-soon `<dialog>` placeholders with no email signup, and studio footer).
- `styles.css` — Responsive dark-brick layout (`~35%` CSS black overlay + edge vignette), ambient neon light spill, pink/gold/cyan card framing, high-contrast typography, mobile single-column stacking, and `prefers-reduced-motion` support.
- `app.js` — Progressive-enhancement `<dialog>` controller for honest coming-soon previews with Escape/backdrop close and focus restoration.
- `favicon.svg` — Pure-vector neon favicon (`3.3 KB`, zero raster data) featuring the italic cyan-and-gold **H** extracted from the V2.1 Hyperfunflation™ logo.
- `robots.txt` & `sitemap.xml` — Search engine crawl directives and XML sitemap canonicalized to `https://hyperfunflation.com/`.
- `assets/*.svg` — Self-contained local production image derivatives (zero hotlinked Google Drive URLs, zero external CDNs, zero paid dependencies).

## Asset Provenance & Optimization

Original unedited source assets remain preserved in the approved Google Drive folder (`1ivLBEBZKWx8YWhKWi0S3gtCs4BKW8eZO`). Local production derivatives were generated from those originals:

| Production Asset | Source Original (Google Drive) | Derivative Spec |
|---|---|---|
| `assets/logo.svg` | `Hyperfunflation-logo-v2.jpeg` (`1qnacWWuPIihesDLmNs_bmqN3RZ-e14L-`) | Pure scalable vector SVG (`1466×501`, `23.7 KB`, zero raster data / zero white halos) rebuilt as smooth layered neon glass tubes (V2.1 refined stroke weight + dual-layer ambient glow; cyan/gold `HYPER` + 3 speed lines, hot-pink/cyan `FUNFLATION`, crisp vector `TM`; ticket `#270`) |
| `assets/coming-soon.svg` | `Hyperfunflation-Coming-Soon-Original.jpeg` (`1SVTMGoLVRL1Fba9sEuz2SCXPwF0aBQWH`) | 640×86 8-bit indexed RGBA PNG matte (uniform hollow neon glass tubes with white background & pastel fill cleanly stripped; bright white neon cores preserved; 22 KB), wrapped in UTF-8 SVG |
| `assets/brick-wall.svg` | `Hyperfunflation-Brick-Wall-Original.jpeg` (`103KUeiIneB0FKJSK8tVef2dDQCPCVgx1`) | 880×495 optimized JPEG (q40, 31 KB), darkened via CSS overlay (`--brick-overlay: rgba(0, 0, 0, 0.35)`), wrapped in UTF-8 SVG |
| `assets/viper-island-slots.svg` | `Viper-Island-Slots-Original.jpeg` (`1TPKSQqybnQx5dUcZu663R0UGMUCZwvTM`) | 540×304 optimized JPEG (q58, 32 KB), wrapped in UTF-8 SVG |
| `assets/luxury-waitlist-dark.svg` | `Luxury-Waitlist-Dark-Original.jpeg` (`1_05Uj5Z_po-U782ojKGe73mQn06Ud8HF`) | 560×315 optimized JPEG (q68, 33 KB, preferred Dark Trevor variant), wrapped in UTF-8 SVG |
| `assets/glitch-revenge-blackjack.svg` | `Glitch-Revenge-Blackjack.webp` (`1tbuG493grdMVF766NXVsMyfWUovDUtqG`) | 540×304 optimized JPEG (q58, 32 KB), wrapped in UTF-8 SVG |

> **Why UTF-8 SVG wrappers?** The `rblvnt-github` MCP `push_files` tool commits UTF-8 text blobs only. Wrapping the optimized PNG/JPEG/WebP derivatives inside standard `<svg><image href="data:..."/></svg>` containers preserves exact image fidelity without binary corruption while rendering natively in all modern browsers with zero build step.

## GitHub Pages Deployment & Porkbun Custom Domain DNS

Because `rebelventures/rblvnt` already binds its single GitHub Pages custom domain to `rblvnt.com` (via root `CNAME`):

- **Option A — Immediate subpath preview (no new repo):**
  After normal review and merge to `rebelventures/rblvnt:main`, the page publishes automatically at:
  `https://rblvnt.com/hyperfunflation/`

- **Option B — Dedicated custom domain (`hyperfunflation.com`):**
  1. Create a dedicated GitHub repository (e.g., `rebelventures/hyperfunflation`) and copy the contents of `hyperfunflation/` to its root (`index.html`, `styles.css`, `app.js`, `favicon.svg`, `robots.txt`, `sitemap.xml`, `assets/`).
     *(Optional social-preview upgrade once on a git-enabled repo: add a `1200×630` raster `og-card.jpg`, link it via `og:image` / `twitter:image`, and switch `twitter:card` to `summary_large_image`.)*
  2. Enable **Settings → Pages → Deploy from a branch** (`main` / `/(root)`). Verify the live default URL (`https://rebelventures.github.io/hyperfunflation/`).
  3. In **Porkbun DNS** for `hyperfunflation.com`, remove any default parking `ALIAS`/`A`/`CNAME` records for `@` and `www`, then configure:

| Type | Host | Answer / Target | TTL |
|---|---|---|---|
| `A` | *(blank / `@`)* | `185.199.108.153` | `600` |
| `A` | *(blank / `@`)* | `185.199.109.153` | `600` |
| `A` | *(blank / `@`)* | `185.199.110.153` | `600` |
| `A` | *(blank / `@`)* | `185.199.111.153` | `600` |
| `AAAA` | *(blank / `@`)* | `2606:50c0:8000::153` | `600` |
| `AAAA` | *(blank / `@`)* | `2606:50c0:8001::153` | `600` |
| `AAAA` | *(blank / `@`)* | `2606:50c0:8002::153` | `600` |
| `AAAA` | *(blank / `@`)* | `2606:50c0:8003::153` | `600` |
| `CNAME` | `www` | `rebelventures.github.io` | `600` |

  4. In the dedicated GitHub repo's **Settings → Pages → Custom domain**, enter `hyperfunflation.com`, click **Save**, wait for DNS check + TLS certificate provisioning, and enable **Enforce HTTPS**.
  5. Verify `https://hyperfunflation.com/` and `https://www.hyperfunflation.com/` return HTTP `200` over valid HTTPS before closing ticket `#236`.
