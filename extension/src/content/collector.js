/* ============================================================================
 *  EveryJS v2.0.0  -  page collector (isolated world)
 *  ---------------------------------------------------------------------------
 *  Author     : 0xiconic
 *  Repository : https://github.com/0x1conic
 *  License    : MIT - Copyright (c) 2026 0xiconic
 *
 *  Capture every JavaScript file across every page you visit, then extract
 *  endpoints, live API calls, secrets and parameters. For authorised testing.
 * ==========================================================================*/
(function (root) {
  'use strict';

  var X = root.EJX;
  if (!X || !X.runtime || !X.runtime.id) { return; }

  var TAG = '__EVERYJS__';
  var seen = Object.create(null);     // per-document dedupe only
  var pending = [];
  var pendingApi = [];
  var flushTimer = null;
  var lastRoute = location.href;

  function pageUrl() { return location.href.split('#')[0]; }

  function abs(u) {
    try { return new URL(String(u), document.baseURI).href; } catch (e) { return null; }
  }

  function push(item) {
    if (!item || !item.url) { return; }
    if (!/^https?:/i.test(item.url)) { return; }
    var key = item.kind === 'inline' ? item.url : item.url;
    if (seen[key]) { return; }
    seen[key] = 1;
    pending.push(item);
    schedule();
  }

  function schedule() {
    if (flushTimer) { return; }
    flushTimer = setTimeout(flush, 350);
  }

  function flush() {
    flushTimer = null;
    if (pending.length) {
      var items = pending.splice(0, pending.length);
      // Chunk large batches so one message never gets unwieldy.
      for (var i = 0; i < items.length; i += 60) {
        send({ type: 'ej:files', pageUrl: pageUrl(), items: items.slice(i, i + 60) });
      }
    }
    if (pendingApi.length) {
      var calls = pendingApi.splice(0, pendingApi.length);
      send({ type: 'ej:apicall', pageUrl: pageUrl(), calls: calls });
    }
  }

  function send(msg) {
    try {
      var p = X.runtime.sendMessage(msg);
      if (p && typeof p.catch === 'function') { p.catch(function () {}); }
    } catch (e) { /* worker restarting */ }
  }

  /* ------------------------------------------------------- DOM scanning */

  function scanDom() {
    var i, el, nodes;

    nodes = document.querySelectorAll('script[src]');
    for (i = 0; i < nodes.length; i++) {
      var u = abs(nodes[i].getAttribute('src'));
      if (u) { push({ url: u, kind: 'external', via: 'dom' }); }
    }

    // Preload/prefetch hints reveal chunks the page has not executed yet.
    nodes = document.querySelectorAll('link[rel="modulepreload"],link[rel="preload"],link[rel="prefetch"]');
    for (i = 0; i < nodes.length; i++) {
      el = nodes[i];
      var as = (el.getAttribute('as') || '').toLowerCase();
      var rel = (el.getAttribute('rel') || '').toLowerCase();
      var href = abs(el.getAttribute('href'));
      if (!href) { continue; }
      if (rel === 'modulepreload' || as === 'script' || /\.m?js(\?|$)/i.test(href)) {
        push({ url: href, kind: 'external', via: 'preload' });
      }
    }

    // Service worker / worker registrations declared inline are picked up by
    // the inline scan below; registered workers come through webRequest.

    if (!EJ_SETTINGS.captureInline) { return; }

    nodes = document.querySelectorAll('script:not([src])');
    for (i = 0; i < nodes.length; i++) {
      el = nodes[i];
      var type = (el.getAttribute('type') || '').toLowerCase();
      if (type && !/javascript|module|ecmascript|^$/.test(type)) {
        // JSON-LD, templates and similar still matter for recon when they
        // carry config, so keep application/json but skip markup templates.
        if (type.indexOf('json') === -1) { continue; }
      }
      var body = el.textContent;
      if (!body || body.trim().length < 24) { continue; }
      // Key on content alone: rescans and SPA route changes must not create
      // duplicate records for a block we already captured.
      var vurl = pageUrl() + '#inline-' + simpleHash(body) + '-' + body.length;
      push({ url: vurl, kind: 'inline', via: 'dom', content: body });
    }
  }

  function simpleHash(s) {
    var h = 5381, i;
    for (i = 0; i < s.length; i++) { h = ((h << 5) + h + s.charCodeAt(i)) | 0; }
    return (h >>> 0).toString(36);
  }

  // Resources the browser already loaded - covers scripts that ran before the
  // extension attached, and anything webRequest missed.
  function scanPerformance() {
    if (!root.performance || !performance.getEntriesByType) { return; }
    var entries = performance.getEntriesByType('resource');
    for (var i = 0; i < entries.length; i++) {
      var e = entries[i];
      if (e.initiatorType === 'script' || /\.(?:m|c)?js(\?|#|$)/i.test(e.name) ||
          /\.js\.map(\?|#|$)/i.test(e.name)) {
        push({ url: e.name, kind: 'external', via: 'performance' });
      }
    }
  }

  /* --------------------------------------------------------- observers */

  function watchDom() {
    if (!root.MutationObserver) { return; }
    var mo = new MutationObserver(function (records) {
      for (var i = 0; i < records.length; i++) {
        var added = records[i].addedNodes;
        for (var j = 0; j < added.length; j++) {
          var n = added[j];
          if (!n || n.nodeType !== 1) { continue; }
          if (n.tagName === 'SCRIPT') {
            if (n.src) { push({ url: abs(n.src), kind: 'external', via: 'mutation' }); }
            else if (EJ_SETTINGS.captureInline && n.textContent && n.textContent.trim().length > 24) {
              push({
                url: pageUrl() + '#inline-' + simpleHash(n.textContent) + '-' + n.textContent.length,
                kind: 'inline', via: 'mutation', content: n.textContent
              });
            }
          } else if (n.querySelectorAll) {
            var inner = n.querySelectorAll('script[src]');
            for (var k = 0; k < inner.length; k++) {
              push({ url: abs(inner[k].src), kind: 'external', via: 'mutation' });
            }
          }
        }
      }
    });
    try {
      mo.observe(document.documentElement || document, { childList: true, subtree: true });
    } catch (e) { /* document gone */ }
  }

  /* ---------------------------------------------- page-world bridge */

  window.addEventListener('message', function (ev) {
    if (ev.source !== window) { return; }
    var d = ev.data;
    if (!d || d.__everyjs !== TAG) { return; }
    if (d.kind === 'api' && d.payload && d.payload.url) {
      pendingApi.push(d.payload);
      if (pendingApi.length > 40) { flush(); } else { schedule(); }
    } else if (d.kind === 'script' && d.payload && d.payload.url) {
      push({ url: d.payload.url, kind: 'external', via: 'hook' });
    } else if (d.kind === 'route' && d.payload && d.payload.url) {
      onRoute(d.payload.url);
    }
  }, false);

  function onRoute(url) {
    if (url === lastRoute) { return; }
    lastRoute = url;
    send({ type: 'ej:page', url: url, title: document.title });
    // Give the SPA a moment to inject its route chunks, then rescan.
    setTimeout(function () { scanDom(); scanPerformance(); }, 450);
    setTimeout(function () { scanDom(); scanPerformance(); }, 1800);
  }

  /* --------------------------------------------- MAIN-world injection */

  // Chrome/Firefox load hook.js declaratively (world: MAIN). If that is
  // unavailable on this engine, fall back to injecting a <script> tag.
  function ensureHook() {
    if (window.__everyjsHooked) { return; }
    try {
      var s = document.createElement('script');
      s.src = X.getURL('src/content/hook.js');
      s.async = false;
      s.onload = function () { s.remove(); };
      (document.head || document.documentElement).appendChild(s);
    } catch (e) { /* CSP blocked it; DOM + webRequest still work */ }
  }

  /* ------------------------------------------------------------- boot */

  var EJ_SETTINGS = { captureInline: true };

  function boot() {
    send({ type: 'ej:page', url: pageUrl(), title: document.title });
    scanDom();
    scanPerformance();
    watchDom();
    setTimeout(ensureHook, 0);
    [600, 1500, 4000, 9000].forEach(function (ms) {
      setTimeout(function () { scanDom(); scanPerformance(); }, ms);
    });
    window.addEventListener('load', function () {
      setTimeout(function () { scanDom(); scanPerformance(); flush(); }, 300);
    });
    window.addEventListener('pagehide', flush);
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'hidden') { flush(); }
    });
  }

  // Ask the worker whether inline capture is on, then start regardless.
  try {
    var p = X.runtime.sendMessage({ type: 'ej:current', url: location.href });
    if (p && typeof p.then === 'function') {
      p.then(function (r) {
        if (r && r.settings) { EJ_SETTINGS = r.settings; }
      }).catch(function () {}).then(boot);
    } else { boot(); }
  } catch (e) { boot(); }

  X.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
    if (!msg || msg.type !== 'ej:rescan') { return false; }
    seen = Object.create(null);
    scanDom(); scanPerformance(); flush();
    sendResponse({ ok: true });
    return true;
  });
})(typeof self !== 'undefined' ? self : this);
