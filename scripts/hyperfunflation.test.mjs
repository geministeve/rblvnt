import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const read = rel => fs.readFileSync(new URL('../' + rel, import.meta.url), 'utf8')
const exists = rel => fs.existsSync(new URL('../' + rel, import.meta.url))

test('hyperfunflation landing page includes all required local production assets (#236)', () => {
  const assets = [
    'hyperfunflation/assets/logo.svg',
    'hyperfunflation/assets/coming-soon.svg',
    'hyperfunflation/assets/brick-wall.svg',
    'hyperfunflation/assets/viper-island-slots.svg',
    'hyperfunflation/assets/luxury-waitlist-dark.svg',
    'hyperfunflation/assets/glitch-revenge-blackjack.svg',
  ]
  for (const rel of assets) {
    assert.ok(exists(rel), `missing asset ${rel}`)
    const raw = read(rel)
    assert.ok(raw.startsWith('<svg ') && raw.includes('data:image/') && raw.endsWith('</svg>'), `invalid self-contained SVG: ${rel}`)
  }
})

test('hyperfunflation landing page has zero Drive hotlinks or third-party runtime asset URLs (#236)', () => {
  const html = read('hyperfunflation/index.html')
  assert.doesNotMatch(html, /drive\.google\.com/, 'index.html must not hotlink Google Drive')
  assert.doesNotMatch(html, /(?:src|href)="https?:\/\/(?!hyperfunflation\.com\/)/, 'index.html must not load third-party runtime assets')
  for (const rel of ['hyperfunflation/styles.css', 'hyperfunflation/app.js']) {
    const content = read(rel)
    assert.doesNotMatch(content, /drive\.google\.com/, `${rel} must not hotlink Google Drive`)
    assert.doesNotMatch(content, /https?:\/\//, `${rel} must not depend on third-party runtime URLs`)
  }
})

test('hyperfunflation landing page preserves reference order, TM marks, nav, footer, and no email signup (#236)', () => {
  const html = read('hyperfunflation/index.html')
  const js = read('hyperfunflation/app.js')
  for (const label of ['Games', 'Wallpapers', 'About Us', 'Connect']) {
    assert.ok(html.includes(`>${label}<`), `missing nav item ${label}`)
  }

  for (const m of html.matchAll(/href="#([^"]+)"/g)) {
    const id = m[1]
    assert.ok(html.includes(`id="${id}"`), `broken internal anchor #${id}`)
  }

  const viper = html.indexOf('Viper Island Slots&trade;')
  const luxury = html.indexOf('Luxury Waitlist: Texas Hold&rsquo;em&trade;')
  const glitch = html.indexOf('Glitch&rsquo;s Revenge: Blackjack&trade;')
  assert.ok(viper > 0 && luxury > viper && glitch > luxury, 'cards must appear in approved reference order with TM marks')

  assert.ok(js.includes('Viper Island Slots™'), 'dialog title missing TM for Viper Island Slots')
  assert.ok(js.includes('Luxury Waitlist: Texas Hold’em™'), 'dialog title missing TM for Luxury Waitlist')
  assert.ok(js.includes('Glitch’s Revenge: Blackjack™'), 'dialog title missing TM for Glitch’s Revenge')

  assert.match(html, /class="game-card__tag">Slots</)
  assert.match(html, /class="game-card__tag">Poker</)
  assert.match(html, /class="game-card__tag">Blackjack</)
  assert.match(html, /&copy;\s*2026 HYPERFUNFLATION&trade; STUDIO &bull; ALL RIGHTS RESERVED/)
  assert.doesNotMatch(html, /<form\b|type="email"/, 'no email signup in coming-soon placeholder')
})

test('hyperfunflation landing page includes SEO metadata, JSON-LD, robots.txt, and sitemap.xml for hyperfunflation.com (#236)', () => {
  const html = read('hyperfunflation/index.html')
  const robots = read('hyperfunflation/robots.txt')
  const sitemap = read('hyperfunflation/sitemap.xml')

  assert.match(html, /<link rel="canonical" href="https:\/\/hyperfunflation\.com\/">/)
  assert.match(html, /<meta name="robots" content="index, follow/)
  assert.match(html, /<meta property="og:url" content="https:\/\/hyperfunflation\.com\/">/)
  assert.match(html, /<meta property="og:title" content="[^"]+">/)
  assert.match(html, /<meta property="og:description" content="[^"]+">/)
  assert.match(html, /<meta name="twitter:card" content="summary">/)
  assert.match(html, /<meta name="twitter:title" content="[^"]+">/)

  const ldMatch = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)
  assert.ok(ldMatch, 'missing JSON-LD script')
  const ld = JSON.parse(ldMatch[1])
  assert.equal(ld['@context'], 'https://schema.org')
  assert.equal(ld['@graph'].length, 3)

  assert.match(robots, /Sitemap:\s*https:\/\/hyperfunflation\.com\/sitemap\.xml/)
  assert.match(sitemap, /<loc>https:\/\/hyperfunflation\.com\/<\/loc>/)
})

test('hyperfunflation landing page meets baseline accessibility and reduced-motion requirements (#236)', () => {
  const html = read('hyperfunflation/index.html')
  const css = read('hyperfunflation/styles.css')
  assert.match(html, /<html lang="en">/)
  assert.match(html, /<meta name="description" content="[^"]{20,}">/)
  assert.match(html, /class="skip-link"/)
  assert.match(html, /<header\b/)
  assert.match(html, /<main\b/)
  assert.match(html, /<footer\b/)
  assert.match(html, /<h1\b/)
  assert.match(html, /<dialog\b[^>]*aria-labelledby=/)
  assert.match(css, /prefers-reduced-motion/)
  assert.match(css, /@media\s*\(max-width:\s*860px\)/)
  assert.match(css, /overflow-x:\s*clip/)
})