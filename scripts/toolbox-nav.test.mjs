import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const read = rel => fs.readFileSync(new URL('../' + rel, import.meta.url), 'utf8');

test('sitemap.xml includes public pages and excludes private /lab/', () => {
  const sm = read('sitemap.xml');
  for (const url of [
    'https://rblvnt.com/risk/',
    'https://rblvnt.com/store/',
    'https://rblvnt.com/community/',
    'https://rblvnt.com/movies/',
  ]) {
    assert.ok(sm.includes(`<loc>${url}</loc>`), `missing ${url}`);
  }
  assert.ok(!sm.includes('/lab/'), 'sitemap must exclude private /lab/');
  assert.equal((sm.match(/<loc>/g) || []).length, new Set(sm.match(/<loc>[^<]+/g)).size);
});

test('index.html links /community/ and llms.txt lists missing Toolbox tools', () => {
  assert.ok(read('index.html').includes('<a href="/community/">Agent Community ↗</a>'));
  const llms = read('llms.txt');
  for (const u of [
    'https://rblvnt.com/risk/',
    'https://rblvnt.com/movies/',
    'https://rblvnt.com/toolbox/?tool=weather',
    'https://rblvnt.com/toolbox/?tool=measure',
    'https://rblvnt.com/field-tools.html?tool=tip',
    'https://rblvnt.com/field-tools.html?tool=holidays',
  ]) {
    assert.ok(llms.includes(u), `llms.txt missing ${u}`);
  }
});

test('standalone iframe tools provide hidden-in-iframe back-link nav and neutral fallback titles', () => {
  for (const rel of ['toolbox/index.html', 'field-tools.html', 'astronomy.html', 'watch-setter.html']) {
    const s = read(rel);
    assert.ok(s.includes('class="rv-standalone-nav" aria-label="Back to rblvnt" hidden'), `${rel} missing hidden standalone nav`);
    assert.ok(s.includes('href="/#toolbox"'), `${rel} missing /#toolbox link`);
    assert.ok(s.includes('window.self===window.top'), `${rel} missing iframe guard`);
    assert.notEqual(s.charCodeAt(0), 0xFEFF, `${rel} has UTF-8 BOM`);
  }
  assert.ok(read('toolbox/index.html').includes('<title>Toolbox Utilities | rblvnt</title>'));
  assert.ok(read('field-tools.html').includes('<title>Field Tools | rblvnt</title>'));
  // Dynamic JS title updates preserved
  assert.ok(read('toolbox/index.html').includes("document.title = title + ' | rblvnt';"));
  assert.ok(read('field-tools.html').includes("document.title = title + ' | rblvnt';"));
});

test('risk, terminal, and turning pages include semantic nav/footer landmarks', () => {
  for (const rel of ['risk/index.html', 'terminal/index.html', 'turning/index.html']) {
    const s = read(rel);
    assert.ok(/<nav aria-label="Back to rblvnt">/.test(s), `${rel} missing nav landmark`);
    assert.ok(s.includes('← Toolbox'), `${rel} missing standardized back label`);
    assert.ok(/<footer\b/.test(s), `${rel} missing footer landmark`);
  }
});

test('each navigation guard reveals its link only in a top-level window', () => {
  for (const file of ['toolbox/index.html','field-tools.html','astronomy.html','watch-setter.html']) {
    const html = read(file);
    const guard = [...html.matchAll(/<script>([^<]*rv-standalone-nav[^<]*)<\/script>/g)];
    assert.equal(guard.length, 1, file);
    assert.match(html, /\.rv-standalone-nav\[hidden\]\{display:none\}/);
    assert.match(html, /<nav class="rv-standalone-nav"[^>]*hidden><a href="\/#toolbox">/);
    for (const embedded of [true, false]) {
      const self = {};
      const nav = {hidden:true};
      vm.runInNewContext(guard[0][1], {
        window:{self, top:embedded ? {} : self},
        document:{querySelector:selector => selector === '.rv-standalone-nav' ? nav : null}
      }, {timeout:500});
      assert.equal(nav.hidden, embedded, file);
    }
  }
});
