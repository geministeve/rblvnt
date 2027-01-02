import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const read = rel => fs.readFileSync(new URL('../' + rel, import.meta.url), 'utf8');

const STANDARDIZED_HEADER_PAGES = [
  'index.html',
  'connections/index.html',
  'terminal/index.html',
  'bitcoin/index.html',
  'watch-setter.html',
  'agents/index.html',
  'community/index.html',
  'movies/index.html',
  'observatory/index.html',
  'risk/index.html',
  'store/index.html',
  'lab/index.html',
];

const CACHE_BUSTED_PAGES = [
  'index.html',
  'connections/index.html',
  'terminal/index.html',
  'watch-setter.html',
  'agents/index.html',
  'community/index.html',
  'movies/index.html',
  'observatory/index.html',
  'risk/index.html',
  'store/index.html',
  'lab/index.html',
];

const ALL_RBLVNT_HTML_PAGES = [
  ...STANDARDIZED_HEADER_PAGES,
  'astronomy.html',
  'field-tools.html',
  'toolbox/index.html',
  'turning/index.html',
];

test('wordmark.css adopts Strip Mall heavy tight lettering, circular brand-orange period, and Light/Dim/Dark contrast (#845)', () => {
  const css = read('wordmark.css');
  assert.match(css, /font\s*:\s*800\s+23px\/1\s+system-ui/);
  assert.match(css, /letter-spacing\s*:\s*-\.05em/);
  assert.match(css, /\.rv-mark\s*>\s*span[\s\S]*?border-radius\s*:\s*50%/);
  assert.match(css, /#ffaf56/i, 'must preserve original dark/dim brand orange #ffaf56');
  assert.match(css, /\[data-theme="light"\]\s+\.rv-mark\s*>\s*span[\s\S]*?#dc6b0d/i, 'must preserve light-theme orange #dc6b0d');
  assert.match(css, /\[data-rv-theme="auto"\]\s+\.rv-mark\s*>\s*span[\s\S]*?#dc6b0d/i, 'must support CSP-safe auto theme for Lab Notes');
  assert.doesNotMatch(css, /strip mall/i, 'THE STRIP MALL subtitle must stay exclusive to the sandbox');
});

test('favicon.svg and rblvnt-wordmark.svg use the compact bold r. / rblvnt. marks with round #ffaf56 period (#845)', () => {
  const fav = read('favicon.svg');
  assert.match(fav, /viewBox="0 0 64 64"/);
  assert.match(fav, /<circle\b[^>]*fill="#ffaf56"/i, 'favicon period must be a circular <circle> in brand orange #ffaf56');
  assert.doesNotMatch(fav, /d="M39 38h11v11H39z"/, 'old square period must be replaced');

  const wmSvg = read('rblvnt-wordmark.svg');
  assert.match(wmSvg, /font-weight="800"/);
  assert.match(wmSvg, /<circle\b[^>]*fill="#ffaf56"/i);
});

test('all standardized rblvnt.com pages load /wordmark.css, render .rv-mark, and exclude THE STRIP MALL subtitle (#845)', () => {
  for (const rel of STANDARDIZED_HEADER_PAGES) {
    const html = read(rel);
    assert.match(html, /href="\/wordmark\.css(?:\?v=2)?"/, `${rel} missing /wordmark.css`);
    assert.ok(
      html.includes('<b class="rv-mark">rblvnt<span aria-hidden="true">.</span></b>'),
      `${rel} missing standardized .rv-mark wordmark`
    );
    assert.doesNotMatch(html, /THE STRIP MALL/i, `${rel} must not include sandbox-exclusive subtitle`);
  }
  for (const rel of CACHE_BUSTED_PAGES) {
    const html = read(rel);
    assert.ok(html.includes('href="/wordmark.css?v=2"'), `${rel} missing /wordmark.css?v=2`);
    assert.ok(html.includes('href="/favicon.svg?v=3"'), `${rel} missing /favicon.svg?v=3`);
  }
});

test('all 16 rblvnt.com HTML pages link /favicon.svg and preserve home links, accessible names, KEY, and Toolbox (#845)', () => {
  for (const rel of ALL_RBLVNT_HTML_PAGES) {
    const html = read(rel);
    assert.match(html, /href="\/favicon\.svg(?:\?v=[23])?"/, `${rel} missing /favicon.svg`);
    assert.notEqual(html.charCodeAt(0), 0xFEFF, `${rel} must not have UTF-8 BOM`);
  }

  for (const rel of [
    'index.html',
    'connections/index.html',
    'terminal/index.html',
    'agents/index.html',
    'community/index.html',
    'movies/index.html',
    'observatory/index.html',
    'risk/index.html',
    'store/index.html',
  ]) {
    const html = read(rel);
    assert.match(
      html,
      /<a\b[^>]*href="\/"[^>]*aria-label="rblvnt home"[^>]*><b class="rv-mark">rblvnt<span aria-hidden="true">\.<\/span><\/b><\/a>/,
      `${rel} must preserve home link and accessible name`
    );
  }

  const lab = read('lab/index.html');
  assert.match(lab, /<html lang="en" data-rv-theme="auto">/);
  assert.match(lab, /aria-label="Back to rblvnt toolbox"><b class="rv-mark">rblvnt<span aria-hidden="true">\.<\/span><\/b>/);
  assert.doesNotMatch(lab, /<style\b/i, 'lab/index.html must remain CSP-clean with zero inline <style>');

  const home = read('index.html');
  assert.match(home, /<a href="#toolbox">Toolbox ↓<\/a><button type="button" id="key-trigger" class="key-button"/);
  assert.match(home, /<div class="brand-group"><a href="\/" class="brand" aria-label="rblvnt home"><b class="rv-mark">rblvnt<span aria-hidden="true">\.<\/span><\/b><\/a><span class="site-tagline">THE WAY FORWARD<\/span><\/div>/);
  assert.match(home, /@media\(max-width:860px\)\{\.site-tagline\{display:none\}\}/);
});
