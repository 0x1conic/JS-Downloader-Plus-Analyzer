/* ============================================================================
 *  EveryJS v2.0.0  -  background orchestrator
 *  ---------------------------------------------------------------------------
 *  Author     : 0xiconic
 *  Repository : https://github.com/0x1conic
 *  License    : MIT - Copyright (c) 2026 0xiconic
 *
 *  Capture every JavaScript file across every page you visit, then extract
 *  endpoints, live API calls, secrets and parameters. For authorised testing.
 * ==========================================================================*/
'use strict';

if (typeof importScripts === 'function' && typeof EJX === 'undefined') {
  importScripts(
    '/src/polyfill.js',
    '/src/core/patterns.js',
    '/src/core/analyzer.js',
    '/src/core/store.js'
  );
}

(function (root) {
  var X = root.EJX;
  var S = root.EJ_STORE;
  var A = root.EJ_ANALYZER;

  var JS_URL_RE = /\.(?:m|c)?jsx?(?:\?|#|$)/i;
  var MAP_URL_RE = /\.js\.map(?:\?|#|$)/i;

  var tabScope = Object.create(null);   // tabId -> { url, scope }
  var queue = [];
  var active = 0;
  var MAX_PARALLEL = 4;
  var badgeTimer = null;
  var ready = S.init();

  /* ------------------------------------------------------------- helpers */

  function isJsUrl(url) {
    if (!url) { return false; }
    var clean = url.split('#')[0];
    if (JS_URL_RE.test(clean)) { return true; }
    // Hashed bundles without an extension, e.g. /_next/static/chunks/abc123
    return /\/(?:_next|static|assets|build|dist|bundles?|chunks?)\/[^?]*$/i.test(clean) &&
           !/\.(?:css|png|jpe?g|gif|svg|webp|woff2?|ttf|ico|json|map|txt|html?)$/i.test(clean);
  }

  async function scopeForTab(tabId, fallbackUrl) {
    var mode = S.settings.scopeMode;
    if (mode === 'global') { return '_all'; }
    var known = tabScope[tabId];
    if (known && known.scope) { return known.scope; }
    if (tabId != null && tabId >= 0 && X.tabs) {
      try {
        var tab = await new Promise(function (res, rej) {
          X.tabs.get(tabId, function (t) {
            var e = X.runtime.lastError;
            if (e) { rej(new Error(e.message)); } else { res(t); }
          });
        });
        if (tab && tab.url) {
          var sc = S.scopeFor(tab.url, mode);
          // Only cache a real web scope. Caching a null (extension page,
          // about:blank, a tab mid-navigation) would pin this tab to the
          // wrong bucket for as long as it lives.
          if (sc) {
            tabScope[tabId] = { url: tab.url, scope: sc };
            return sc;
          }
        }
      } catch (e) { /* tab closed */ }
    }
    return fallbackUrl ? S.scopeFor(fallbackUrl, mode) : null;
  }

  /** Scope for a single request, preferring the document that triggered it. */
  async function scopeForRequest(details) {
    var mode = S.settings.scopeMode;
    if (mode === 'global') { return '_all'; }
    // initiator (Chromium) / documentUrl (Gecko) name the requesting document
    // and are authoritative per request, unlike any cached tab state.
    var origin = details.documentUrl || details.initiator || '';
    if (origin) {
      var sc = S.scopeFor(origin, mode);
      if (sc) { return sc; }
    }
    return scopeForTab(details.tabId, details.url);
  }

  function scheduleBadge(tabId) {
    if (!S.settings.badge) { return; }
    if (badgeTimer) { return; }
    badgeTimer = setTimeout(async function () {
      badgeTimer = null;
      var sc = await scopeForTab(tabId);
      if (!sc) { return; }
      var sum = S.summarise(sc);
      if (!sum) { return; }
      var n = sum.files;
      X.setBadge(tabId, n > 999 ? '999+' : String(n),
        sum.criticalSecrets > 0 ? '#FF3B5C' : '#2BE7D6');
    }, 400);
  }

  function broadcast(msg) { X.emit(msg); }

  var notifyTimer = null;
  function notifyUpdated(scope) {
    if (notifyTimer) { return; }
    notifyTimer = setTimeout(function () {
      notifyTimer = null;
      broadcast({ type: 'ej:updated', scope: scope });
    }, 700);
  }

  /* --------------------------------------------------------- fetch queue */

  function enqueue(scope, url, opts) {
    queue.push({ scope: scope, url: url, opts: opts || {} });
    pump();
  }

  function pump() {
    while (active < MAX_PARALLEL && queue.length) {
      var job = queue.shift();
      active++;
      processJob(job).catch(function () {}).then(function () {
        active--;
        if (queue.length) { pump(); }
      });
    }
  }

  async function processJob(job) {
    await ready;
    var sc = S.getScope(job.scope, false);
    if (!sc) { return; }
    var rec = sc.files[job.url];
    if (!rec || rec.fetched) { return; }
    if (!S.settings.storeBodies && rec.analyzed) { return; }

    var text = null, status = 0;
    try {
      var res = await fetch(job.url, {
        method: 'GET',
        credentials: 'include',
        cache: 'force-cache',
        redirect: 'follow'
      });
      status = res.status;
      if (!res.ok) {
        // force-cache can surface a stale error; retry once against network.
        res = await fetch(job.url, { method: 'GET', credentials: 'include', cache: 'no-cache' });
        status = res.status;
      }
      if (res.ok) {
        var buf = await res.arrayBuffer();
        if (buf.byteLength > S.settings.maxFileBytes) {
          rec.error = 'too large (' + Math.round(buf.byteLength / 1048576) + ' MB)';
          rec.size = buf.byteLength;
          rec.status = status;
          S.markDirty(job.scope);
          return;
        }
        text = new TextDecoder('utf-8', { fatal: false }).decode(buf);
      } else {
        rec.error = 'HTTP ' + status;
      }
    } catch (e) {
      rec.error = e && e.message ? e.message : 'fetch failed';
    }

    rec.status = status;
    if (text === null) { S.markDirty(job.scope); notifyUpdated(job.scope); return; }

    rec.size = text.length;
    rec.hash = S.hashString(text);
    rec.fetched = true;
    rec.error = null;
    await S.putBody(rec.hash, text);

    if (S.settings.autoAnalyze) { analyzeRecord(job.scope, rec, text); }
    S.markDirty(job.scope);
    notifyUpdated(job.scope);
  }

  function analyzeRecord(scope, rec, text) {
    var pageOrigin = '';
    try { pageOrigin = rec.pages && rec.pages[0] ? new URL(rec.pages[0]).origin : new URL(rec.url).origin; }
    catch (e) { pageOrigin = ''; }

    var res;
    try {
      res = A.analyze(text, {
        baseUrl: rec.url,
        pageOrigin: pageOrigin,
        maxBytes: S.settings.maxFileBytes
      });
    } catch (e) {
      rec.error = 'analysis failed: ' + e.message;
      return;
    }
    S.mergeAnalysis(scope, rec.url, res);

    if (S.settings.followSourceMaps && res.sourceMap && res.sourceMap.url) {
      var mrec = S.noteFile(scope, {
        url: res.sourceMap.url, kind: 'map', via: 'sourcemap',
        pageUrl: rec.pages && rec.pages[0]
      });
      if (mrec && !mrec.fetched) { enqueue(scope, res.sourceMap.url, {}); }
    }
    if (S.settings.probeChunks && res.chunks.length) {
      res.chunks.slice(0, 400).forEach(function (c) {
        if (!c.url) { return; }
        var sc = S.getScope(scope, false);
        if (sc && sc.files[c.url]) { return; }
        probeChunk(scope, c.url, rec.pages && rec.pages[0]);
      });
    }
  }

  async function probeChunk(scope, url, pageUrl) {
    try {
      var res = await fetch(url, { method: 'GET', credentials: 'include', cache: 'force-cache' });
      if (!res.ok) { return; }
      var ct = (res.headers.get('content-type') || '').toLowerCase();
      if (ct && ct.indexOf('javascript') === -1 && ct.indexOf('text/plain') === -1 &&
          ct.indexOf('ecmascript') === -1) { return; }
      var text = await res.text();
      if (!text || text.length < 16) { return; }
      if (/^\s*<(?:!doctype|html)/i.test(text)) { return; }   // SPA 404 fallback

      var rec = S.noteFile(scope, { url: url, kind: 'chunk', via: 'chunk-probe', pageUrl: pageUrl });
      if (!rec || rec.fetched) { return; }
      rec.status = res.status;
      rec.size = text.length;
      rec.hash = S.hashString(text);
      rec.fetched = true;
      await S.putBody(rec.hash, text);
      if (S.settings.autoAnalyze) { analyzeRecord(scope, rec, text); }
      var sc = S.getScope(scope, false);
      if (sc && sc.agg.chunks[url]) { sc.agg.chunks[url].probed = true; }
      S.markDirty(scope);
      notifyUpdated(scope);
    } catch (e) { /* chunk does not exist */ }
  }

  /* ------------------------------------------------------- webRequest tap */

  function onRequest(details) {
    if (!S.settings.capture) { return; }
    var url = details.url || '';
    if (!/^https?:/i.test(url)) { return; }

    var looksJs = details.type === 'script' || isJsUrl(url) || MAP_URL_RE.test(url);
    if (!looksJs) { return; }
    if (S.isExcluded(url)) { return; }

    if (details.type === 'main_frame' && details.tabId >= 0) { return; }

    ready.then(async function () {
      var scope = await scopeForRequest(details);
      if (!scope) { return; }
      if (!S.settings.captureThirdParty) {
        var h = '';
        try { h = new URL(url).hostname; } catch (e) { h = ''; }
        if (h && S.registrableDomain(h) !== scope && scope !== '_all') { return; }
      }
      var pageUrl = (tabScope[details.tabId] && tabScope[details.tabId].url) || details.documentUrl || '';
      var rec = S.noteFile(scope, {
        url: url,
        kind: MAP_URL_RE.test(url) ? 'map' : (details.type === 'script' ? 'external' : 'other'),
        via: 'webrequest',
        pageUrl: pageUrl
      });
      if (rec && !rec.fetched) { enqueue(scope, url, {}); }
      scheduleBadge(details.tabId);
      notifyUpdated(scope);
    });
  }

  function onMainFrame(details) {
    if (details.frameId !== 0 || details.tabId < 0) { return; }
    var scope = S.scopeFor(details.url, S.settings.scopeMode);
    tabScope[details.tabId] = { url: details.url, scope: scope };
    if (!S.settings.capture || !scope) { return; }
    ready.then(function () {
      S.notePage(scope, details.url, '');
      scheduleBadge(details.tabId);
    });
  }

  if (X.webRequest && X.webRequest.onBeforeRequest) {
    X.webRequest.onBeforeRequest.addListener(
      onRequest, { urls: ['http://*/*', 'https://*/*'] }, []);
    X.webRequest.onBeforeRequest.addListener(
      onMainFrame, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] }, []);
    if (X.webRequest.onCompleted) {
      X.webRequest.onCompleted.addListener(function (d) {
        if (d.statusCode && d.statusCode >= 400) { return; }
      }, { urls: ['http://*/*', 'https://*/*'], types: ['script'] }, []);
    }
  }

  if (X.tabs && X.tabs.onRemoved) {
    X.tabs.onRemoved.addListener(function (tabId) { delete tabScope[tabId]; });
  }
  if (X.tabs && X.tabs.onUpdated) {
    X.tabs.onUpdated.addListener(function (tabId, info, tab) {
      if (info.url || (info.status === 'loading' && tab && tab.url)) {
        var u = info.url || tab.url;
        tabScope[tabId] = { url: u, scope: S.scopeFor(u, S.settings.scopeMode) };
      }
      if (info.status === 'complete') { scheduleBadge(tabId); }
    });
  }

  /* --------------------------------------------------------- content msgs */

  async function handleMessage(msg, sender) {
    await ready;
    var mode = S.settings.scopeMode;
    var senderTabId = sender && sender.tab ? sender.tab.id : -1;
    var senderUrl = sender && sender.tab ? sender.tab.url : '';

    switch (msg.type) {

      case 'ej:page': {
        if (!S.settings.capture) { return { ok: false, reason: 'capture off' }; }
        var scope = S.scopeFor(msg.url || senderUrl, mode);
        if (!scope) { return { ok: false }; }
        if (senderTabId >= 0) { tabScope[senderTabId] = { url: msg.url || senderUrl, scope: scope }; }
        S.notePage(scope, msg.url || senderUrl, msg.title);
        scheduleBadge(senderTabId);
        return { ok: true, scope: scope };
      }

      case 'ej:files': {
        if (!S.settings.capture) { return { ok: false, reason: 'capture off' }; }
        var sc2 = S.scopeFor(msg.pageUrl || senderUrl, mode);
        if (!sc2) { return { ok: false }; }
        var added = 0;
        for (var i = 0; i < (msg.items || []).length; i++) {
          var it = msg.items[i];
          if (!it || !it.url) { continue; }
          if (S.isExcluded(it.url)) { continue; }
          var rec = S.noteFile(sc2, {
            url: it.url, kind: it.kind || 'external', via: it.via || 'dom', pageUrl: msg.pageUrl
          });
          if (!rec) { continue; }
          added++;
          if (it.content != null) {
            // Inline script: body arrives with the record, nothing to fetch.
            rec.fetched = true;
            rec.size = it.content.length;
            rec.hash = S.hashString(it.content);
            rec.status = 200;
            await S.putBody(rec.hash, it.content);
            if (S.settings.autoAnalyze && !rec.analyzed) { analyzeRecord(sc2, rec, it.content); }
          } else if (!rec.fetched) {
            enqueue(sc2, it.url, {});
          }
        }
        S.markDirty(sc2);
        scheduleBadge(senderTabId);
        notifyUpdated(sc2);
        return { ok: true, added: added, scope: sc2 };
      }

      case 'ej:apicall': {
        if (!S.settings.capture) { return { ok: false }; }
        var sc3 = S.scopeFor(msg.pageUrl || senderUrl, mode);
        if (!sc3) { return { ok: false }; }
        (msg.calls || []).forEach(function (c) {
          c.pageUrl = msg.pageUrl || senderUrl;
          S.noteApiCall(sc3, c);
        });
        notifyUpdated(sc3);
        return { ok: true };
      }

      /* ---------------- UI queries ---------------- */

      case 'ej:current': {
        var tabId = msg.tabId != null ? msg.tabId : senderTabId;
        var curScope = await scopeForTab(tabId, msg.url);
        return {
          ok: true,
          scope: curScope,
          summary: curScope ? S.summarise(curScope) : null,
          settings: S.settings,
          pending: queue.length + active
        };
      }

      case 'ej:scopes':
        return { ok: true, scopes: S.listScopes(), settings: S.settings };

      case 'ej:settings':
        if (msg.patch) { await S.saveSettings(msg.patch); broadcast({ type: 'ej:settings-changed' }); }
        return { ok: true, settings: S.settings };

      case 'ej:clear':
        await S.clearScope(msg.scope);
        broadcast({ type: 'ej:updated', scope: msg.scope });
        return { ok: true };

      case 'ej:refetch': {
        var scR = S.getScope(msg.scope, false);
        if (!scR) { return { ok: false }; }
        var n = 0;
        Object.keys(scR.files).forEach(function (u) {
          var r = scR.files[u];
          if (!r.fetched && r.kind !== 'inline') { enqueue(msg.scope, u, {}); n++; }
        });
        return { ok: true, queued: n };
      }

      case 'ej:reanalyze': {
        var scA = S.getScope(msg.scope, false);
        if (!scA) { return { ok: false }; }
        scA.agg.endpoints = {}; scA.agg.secrets = {}; scA.agg.sinks = {};
        scA.agg.interesting = {}; scA.agg.params = {}; scA.agg.chunks = {};
        var urls = Object.keys(scA.files), done = 0;
        for (var j = 0; j < urls.length; j++) {
          var r2 = scA.files[urls[j]];
          if (!r2.hash) { continue; }
          var body = await S.getBody(r2.hash);
          if (body == null) { continue; }
          analyzeRecord(msg.scope, r2, body);
          done++;
        }
        S.markDirty(msg.scope);
        await S.flush();
        broadcast({ type: 'ej:updated', scope: msg.scope });
        return { ok: true, analyzed: done };
      }

      case 'ej:probe': {
        var scP = S.getScope(msg.scope, false);
        if (!scP) { return { ok: false }; }
        var urls2 = Object.keys(scP.agg.chunks).filter(function (u) {
          return /^https?:/i.test(u) && !scP.files[u];
        }).slice(0, msg.limit || 500);
        urls2.forEach(function (u) { probeChunk(msg.scope, u, null); });
        return { ok: true, probing: urls2.length };
      }

      case 'ej:body':
        return { ok: true, body: await S.getBody(msg.hash) };

      case 'ej:flush':
        await S.flush();
        return { ok: true };

      case 'ej:open-dashboard': {
        var u = X.getURL('src/ui/dashboard.html') + (msg.query || '');
        if (X.tabs) { X.tabs.create({ url: u }); }
        return { ok: true };
      }

      default:
        return { ok: false, reason: 'unknown message ' + msg.type };
    }
  }

  X.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
    if (!msg || typeof msg.type !== 'string' || msg.type.indexOf('ej:') !== 0) { return false; }
    // Broadcasts we emit ourselves must not be answered.
    if (msg.type === 'ej:updated' || msg.type === 'ej:error' ||
        msg.type === 'ej:settings-changed') { return false; }
    handleMessage(msg, sender).then(sendResponse, function (err) {
      sendResponse({ ok: false, error: err && err.message ? err.message : String(err) });
    });
    return true;   // async response
  });

  /* ------------------------------------------------------------- menus */

  function installMenus() {
    if (!X.contextMenus) { return; }
    try {
      X.contextMenus.removeAll(function () {
        X.contextMenus.create({ id: 'ej-dashboard', title: 'EveryJS: open dashboard', contexts: ['action', 'page'] });
        X.contextMenus.create({ id: 'ej-export', title: 'EveryJS: export this site as ZIP', contexts: ['action', 'page'] });
        X.contextMenus.create({ id: 'ej-toggle', title: 'EveryJS: toggle capture', contexts: ['action'] });
      });
    } catch (e) { /* contexts unsupported on this engine */ }
  }

  X.runtime.onInstalled.addListener(function () {
    installMenus();
    ready.then(function () { S.saveSettings({}); });
  });
  if (X.runtime.onStartup) { X.runtime.onStartup.addListener(function () { ready; }); }

  if (X.contextMenus && X.contextMenus.onClicked) {
    X.contextMenus.onClicked.addListener(async function (info, tab) {
      await ready;
      var scope = tab ? await scopeForTab(tab.id, tab.url) : null;
      if (info.menuItemId === 'ej-dashboard') {
        X.tabs.create({ url: X.getURL('src/ui/dashboard.html') + (scope ? '?scope=' + encodeURIComponent(scope) : '') });
      } else if (info.menuItemId === 'ej-export') {
        X.tabs.create({ url: X.getURL('src/ui/dashboard.html') + '?scope=' + encodeURIComponent(scope || '') + '&action=export' });
      } else if (info.menuItemId === 'ej-toggle') {
        await S.saveSettings({ capture: !S.settings.capture });
        X.setBadge(tab && tab.id, S.settings.capture ? '' : 'off', '#FF3B5C');
        broadcast({ type: 'ej:settings-changed' });
      }
    });
  }


  // Attribution banner - EveryJS by 0xiconic, MIT.
  try {
    console.log(
      '%c EveryJS %c v2.0.0 %c by 0xiconic \u00b7 MIT ',
      'background:#2BE7D6;color:#060A14;font-weight:700;border-radius:3px 0 0 3px;padding:2px 6px',
      'background:#16203A;color:#7BFFB8;padding:2px 6px',
      'background:#0C1222;color:#8296B8;border-radius:0 3px 3px 0;padding:2px 6px'
    );
  } catch (e) { /* no console */ }

  // Persist before the worker is suspended.
  if (X.runtime.onSuspend) { X.runtime.onSuspend.addListener(function () { S.flush(); }); }
})(typeof self !== 'undefined' ? self : this);
