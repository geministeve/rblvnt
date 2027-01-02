import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const STRIP_MALL_URL = 'https://rblvnt-strip-mall.rblvnt-strip-mall.workers.dev/';
const read = rel => fs.readFileSync(new URL('../' + rel, import.meta.url), 'utf8');

function extractKeyScript(html) {
  const match = html.match(/<script id="key-discovery-script">([\s\S]*?)<\/script>/);
  assert.ok(match, 'index.html missing #key-discovery-script');
  return match[1];
}

function createHarness(scriptSource) {
  let focused = null;
  let selected = false;
  const makeEl = id => {
    const listeners = new Map();
    return {
      id,
      value: '',
      textContent: '',
      open: false,
      focus() { focused = id; },
      select() { selected = true; },
      showModal() { this.open = true; },
      close() { this.open = false; },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      dispatch(type, event = {}) {
        const evt = {
          target: this,
          defaultPrevented: false,
          preventDefault() { this.defaultPrevented = true; },
          ...event,
        };
        for (const fn of listeners.get(type) || []) fn(evt);
        return evt;
      },
    };
  };

  const elements = Object.fromEntries(
    ['key-trigger', 'key-dialog', 'key-form', 'key-code', 'key-error', 'close-key', 'cancel-key']
      .map(id => [id, makeEl(id)])
  );

  const navigated = [];
  const openedWindows = [];
  const windowObj = {
    location: {
      assign(url) { navigated.push(url); },
    },
    open(...args) { openedWindows.push(args); },
  };

  vm.runInNewContext(scriptSource, {
    window: windowObj,
    document: {
      getElementById(id) { return elements[id] || null; },
    },
  }, { timeout: 500 });

  return {
    elements,
    navigated,
    openedWindows,
    get focused() { return focused; },
    get selected() { return selected; },
    resetSelected() { selected = false; },
  };
}

test('index.html places a discreet KEY button beside Toolbox on desktop and mobile', () => {
  const html = read('index.html');
  assert.match(
    html,
    /<header class="masthead">[\s\S]*?<nav>[\s\S]*?<a href="#toolbox">Toolbox ↓<\/a><button type="button" id="key-trigger" class="key-button" aria-haspopup="dialog" aria-controls="key-dialog" aria-label="Open key prompt">KEY<\/button>/
  );
  assert.doesNotMatch(html, /\.key-button\s*\{[^}]*display\s*:\s*none/i);
  assert.doesNotMatch(html, /#key-trigger\s*\{[^}]*display\s*:\s*none/i);
});

test('KEY dialog is keyboard- and mobile-accessible and contains no auth or admin credentials', () => {
  const html = read('index.html');
  const dialogMatch = html.match(/<dialog id="key-dialog"[\s\S]*?<\/dialog>/);
  assert.ok(dialogMatch, 'missing #key-dialog markup');
  const dialogHtml = dialogMatch[0];
  assert.match(dialogHtml, /<label[^>]+for="key-code"/);
  assert.match(dialogHtml, /id="key-code"[^>]*inputmode="numeric"/);
  assert.match(dialogHtml, /id="key-code"[^>]*autocomplete="off"/);
  assert.match(dialogHtml, /id="key-error"[^>]*role="alert"/);
  assert.match(dialogHtml, /id="cancel-key"[^>]*>Cancel<\/button>/);
  assert.match(dialogHtml, /id="close-key"[^>]*aria-label="Close key prompt"/);

  const script = extractKeyScript(html);
  assert.doesNotMatch(script, /localStorage|sessionStorage|document\.cookie|Authorization|Bearer|fetch\s*\(|admin/i);
});

test('sitemap.xml excludes Strip Mall and KEY discovery', () => {
  const sitemap = read('sitemap.xml');
  assert.doesNotMatch(sitemap, /strip-mall|workers\.dev|211/i);
});

test('entering 211 navigates to Strip Mall in the same tab', () => {
  const script = extractKeyScript(read('index.html'));
  for (const inputValue of ['211', ' 211 ']) {
    const h = createHarness(script);
    h.elements['key-trigger'].dispatch('click');
    assert.equal(h.elements['key-dialog'].open, true);
    assert.equal(h.focused, 'key-code');

    h.elements['key-code'].value = inputValue;
    const evt = h.elements['key-form'].dispatch('submit');
    assert.equal(evt.defaultPrevented, true);
    assert.equal(h.elements['key-dialog'].open, false);
    assert.deepEqual(h.navigated, [STRIP_MALL_URL]);
    assert.deepEqual(h.openedWindows, []);
    assert.equal(h.elements['key-code'].value, '');
    assert.equal(h.elements['key-error'].textContent, '');
  }
});

test('wrong or empty code stays on rblvnt.com and shows an alert message', () => {
  const script = extractKeyScript(read('index.html'));
  for (const badCode of ['', '   ', '210', '2110', 'abc']) {
    const h = createHarness(script);
    h.elements['key-trigger'].dispatch('click');
    h.elements['key-code'].value = badCode;
    h.resetSelected();

    const evt = h.elements['key-form'].dispatch('submit');
    assert.equal(evt.defaultPrevented, true);
    assert.deepEqual(h.navigated, []);
    assert.deepEqual(h.openedWindows, []);
    assert.equal(h.elements['key-dialog'].open, true);
    assert.equal(h.elements['key-error'].textContent, 'Unknown code.');
    assert.equal(h.focused, 'key-code');
    assert.equal(h.selected, true);
  }
});

test('cancel, close button, Escape, and backdrop click dismiss without navigating', () => {
  const script = extractKeyScript(read('index.html'));
  const dismissCases = [
    ['cancel button', h => h.elements['cancel-key'].dispatch('click')],
    ['close button', h => h.elements['close-key'].dispatch('click')],
    ['Escape cancel event', h => h.elements['key-dialog'].dispatch('cancel')],
    ['backdrop click', h => h.elements['key-dialog'].dispatch('click', { target: h.elements['key-dialog'] })],
  ];

  for (const [label, dismiss] of dismissCases) {
    const h = createHarness(script);
    h.elements['key-trigger'].dispatch('click');
    h.elements['key-code'].value = '999';
    h.elements['key-form'].dispatch('submit');
    assert.equal(h.elements['key-error'].textContent, 'Unknown code.', label);

    dismiss(h);
    assert.equal(h.elements['key-dialog'].open, false, label);
    assert.equal(h.elements['key-code'].value, '', label);
    assert.equal(h.elements['key-error'].textContent, '', label);
    assert.equal(h.focused, 'key-trigger', label);
    assert.deepEqual(h.navigated, [], label);
    assert.deepEqual(h.openedWindows, [], label);
  }
});
