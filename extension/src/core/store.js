/* ============================================================================
 *  EveryJS v2.0.0  -  persistent capture store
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

  var K = {
    settings: 'ej:settings',
    scopeList: 'ej:scopes',
    meta: function (s) { return 'ej:s:' + s + ':meta'; },
    files: function (s) { return 'ej:s:' + s + ':files'; },
    agg: function (s) { return 'ej:s:' + s + ':agg'; },
    body: function (h) { return 'ej:body:' + h; }
  };

  // Multi-label public suffixes we must not treat as the registrable domain.
  var MULTI_TLD = [
    'co.uk','org.uk','ac.uk','gov.uk','me.uk','net.uk','sch.uk',
    'com.au','net.au','org.au','edu.au','gov.au','id.au',
    'co.nz','net.nz','org.nz','govt.nz','co.za','org.za','web.za',
    'com.br','net.br','org.br','gov.br','com.cn','net.cn','org.cn','gov.cn','edu.cn',
    'co.jp','or.jp','ne.jp','ac.jp','go.jp','co.kr','or.kr','co.in','net.in','org.in',
    'gov.in','ac.in','edu.in','firm.in','com.mx','com.ar','com.co','com.tr','com.tw',
    'com.hk','com.sg','com.my','com.ph','com.vn','com.pk','com.ua','com.pl','com.ru',
    'co.il','com.eg','com.sa','com.ng','co.ke','com.gh','com.np','com.bd','com.pe',
    'co.th','in.th','or.th','com.ec','com.uy','com.ve','com.do','com.pa','com.py'
  ];

  var DEFAULT_SETTINGS = {
    capture: true,                 // master switch
    scopeMode: 'domain',           // 'domain' | 'host' | 'global'
    autoAnalyze: true,
    captureInline: true,
    captureThirdParty: true,
    storeBodies: true,
    followSourceMaps: true,
    probeChunks: false,            // actively fetch predicted webpack chunks
    maxFileBytes: 12 * 1024 * 1024,
    maxTotalBytes: 600 * 1024 * 1024,
    badge: true,
    excludeHosts: [
      'www.google-analytics.com', 'www.googletagmanager.com', 'connect.facebook.net',
      'static.hotjar.com', 'cdn.segment.com', 'js.intercomcdn.com', 'browser.sentry-cdn.com',
      'snap.licdn.com', 'static.ads-twitter.com', 'bat.bing.com', 'cdn.amplitude.com'
    ],
    excludePatterns: []
  };

  /* --------------------------------------------------------------- scope */

  function registrableDomain(hostname) {
    if (!hostname) { return 'unknown'; }
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.indexOf(':') !== -1) { return hostname; }
    var parts = hostname.split('.').filter(Boolean);
    if (parts.length <= 2) { return hostname; }
    var lastTwo = parts.slice(-2).join('.');
    if (MULTI_TLD.indexOf(lastTwo) !== -1 && parts.length >= 3) { return parts.slice(-3).join('.'); }
    return lastTwo;
  }

  // Only real web origins get a scope. Without this guard a lookup that lands
  // on chrome-extension://, about:, file: or a browser page creates a bogus
  // scope and captures get filed under the extension's own id.
  function scopeFor(url, mode) {
    var u;
    try { u = new URL(url); } catch (e) { return null; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') { return null; }
    var host = u.hostname;
    if (!host) { return null; }
    if (mode === 'global') { return '_all'; }
    if (mode === 'host') { return host; }
    return registrableDomain(host);
  }

  /* -------------------------------------------------------------- hashing */

  // FNV-1a 64-bit (as two 32-bit halves) - fast, synchronous, collision-safe
  // enough to dedupe file bodies.
  function hashString(str) {
    var h1 = 0x811c9dc5, h2 = 0x01000193, i, c;
    for (i = 0; i < str.length; i++) {
      c = str.charCodeAt(i);
      h1 ^= c; h1 = (h1 * 0x01000193) >>> 0;
      h2 = ((h2 ^ c) * 0x85ebca6b) >>> 0;
      h2 = (h2 ^ (h2 >>> 13)) >>> 0;
    }
    return (h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0')) +
           '-' + str.length.toString(16);
  }

  /* ---------------------------------------------------------------- state */

  var settings = Object.assign({}, DEFAULT_SETTINGS);
  var scopes = Object.create(null);   // scopeId -> { meta, files:{url->rec}, agg }
  var dirty = Object.create(null);
  var bodyCache = Object.create(null);
  var storedBytes = 0;
  var capWarned = false;
  var flushTimer = null;
  var loadedPromise = null;

  function emptyAgg() {
    return {
      endpoints: {}, secrets: {}, sinks: {}, interesting: {},
      params: {}, chunks: {}, pages: {}, apiCalls: {}
    };
  }

  function emptyScope(id) {
    return {
      meta: { id: id, createdAt: Date.now(), updatedAt: Date.now(), bytes: 0, pageCount: 0 },
      files: Object.create(null),
      agg: emptyAgg()
    };
  }

  async function init() {
    if (loadedPromise) { return loadedPromise; }
    loadedPromise = (async function () {
      var got = await X.storageGet([K.settings, K.scopeList]);
      settings = Object.assign({}, DEFAULT_SETTINGS, got[K.settings] || {});
      var list = got[K.scopeList] || [];
      if (!list.length) { return; }
      var keys = [];
      list.forEach(function (id) { keys.push(K.meta(id), K.files(id), K.agg(id)); });
      var blob = await X.storageGet(keys);
      list.forEach(function (id) {
        var sc = emptyScope(id);
        if (blob[K.meta(id)]) { sc.meta = blob[K.meta(id)]; }
        var farr = blob[K.files(id)] || [];
        farr.forEach(function (rec) {
          sc.files[rec.url] = rec;
          if (rec.hash && rec.size) { storedBytes += rec.size; }
        });
        if (blob[K.agg(id)]) { sc.agg = Object.assign(emptyAgg(), blob[K.agg(id)]); }
        scopes[id] = sc;
      });
    })();
    return loadedPromise;
  }

  function getScope(id, create) {
    if (!id) { return null; }
    if (!scopes[id] && create !== false) {
      scopes[id] = emptyScope(id);
      dirty._list = true;
    }
    return scopes[id] || null;
  }

  function markDirty(id) {
    dirty[id] = true;
    scheduleFlush();
  }

  function scheduleFlush() {
    if (flushTimer) { return; }
    flushTimer = setTimeout(function () { flushTimer = null; flush(); }, 900);
  }

  async function flush() {
    var payload = {};
    var ids = Object.keys(dirty).filter(function (k) { return k !== '_list'; });
    ids.forEach(function (id) {
      var sc = scopes[id];
      if (!sc) { return; }
      sc.meta.updatedAt = Date.now();
      payload[K.meta(id)] = sc.meta;
      payload[K.files(id)] = Object.keys(sc.files).map(function (u) { return sc.files[u]; });
      payload[K.agg(id)] = sc.agg;
    });
    if (dirty._list || ids.length) { payload[K.scopeList] = Object.keys(scopes); }
    dirty = Object.create(null);
    if (!Object.keys(payload).length) { return; }
    try { await X.storageSet(payload); }
    catch (e) {
      // Quota or serialisation failure: surface it rather than failing silently.
      X.emit({ type: 'ej:error', text: 'Storage write failed: ' + e.message });
    }
  }

  /* ---------------------------------------------------------------- files */

  function isExcluded(url) {
    var host;
    try { host = new URL(url).hostname; } catch (e) { return false; }
    if (settings.excludeHosts.indexOf(host) !== -1) { return true; }
    for (var i = 0; i < settings.excludePatterns.length; i++) {
      var pat = settings.excludePatterns[i];
      if (!pat) { continue; }
      try { if (new RegExp(pat, 'i').test(url)) { return true; } } catch (e) { /* bad pattern */ }
    }
    return false;
  }

  /** Record that a JS resource exists. Idempotent. */
  function noteFile(scopeId, rec) {
    var sc = getScope(scopeId);
    if (!sc) { return null; }
    var existing = sc.files[rec.url];
    if (existing) {
      existing.lastSeen = Date.now();
      existing.hits = (existing.hits || 1) + 1;
      if (rec.pageUrl && existing.pages.indexOf(rec.pageUrl) === -1 && existing.pages.length < 25) {
        existing.pages.push(rec.pageUrl);
      }
      markDirty(scopeId);
      return existing;
    }
    var host = '';
    try { host = new URL(rec.url).hostname; } catch (e) { host = ''; }
    var created = {
      url: rec.url,
      host: host,
      kind: rec.kind || 'external',       // external | inline | worker | map | chunk
      via: rec.via || 'dom',              // dom | webrequest | hook | chunk-probe | sourcemap
      status: rec.status || 0,
      size: rec.size || 0,
      hash: rec.hash || null,
      firstSeen: Date.now(),
      lastSeen: Date.now(),
      hits: 1,
      pages: rec.pageUrl ? [rec.pageUrl] : [],
      fetched: false,
      analyzed: false,
      error: null,
      counts: { endpoints: 0, secrets: 0, sinks: 0, params: 0, chunks: 0 }
    };
    sc.files[rec.url] = created;
    markDirty(scopeId);
    return created;
  }

  async function putBody(hash, text) {
    if (!settings.storeBodies) { return; }
    if (storedBytes + text.length > settings.maxTotalBytes) {
      if (!capWarned) {
        capWarned = true;
        X.emit({
          type: 'ej:error',
          text: 'Storage cap reached (' + Math.round(settings.maxTotalBytes / 1048576) +
                ' MB). New file contents are no longer stored - raise the cap in Settings ' +
                'or clear a scope.'
        });
      }
      return;
    }
    storedBytes += text.length;
    bodyCache[hash] = text;
    var obj = {};
    obj[K.body(hash)] = text;
    try { await X.storageSet(obj); }
    catch (e) { X.emit({ type: 'ej:error', text: 'Could not store body: ' + e.message }); }
  }

  async function getBody(hash) {
    if (!hash) { return null; }
    if (bodyCache[hash] !== undefined) { return bodyCache[hash]; }
    var got = await X.storageGet([K.body(hash)]);
    var v = got[K.body(hash)];
    if (v !== undefined) { bodyCache[hash] = v; }
    return v === undefined ? null : v;
  }

  /* ------------------------------------------------------------ aggregate */

  function bump(bucket, key, extra) {
    if (!key) { return; }
    if (bucket[key]) {
      bucket[key].n++;
      if (extra && extra.file && bucket[key].files.length < 12 &&
          bucket[key].files.indexOf(extra.file) === -1) {
        bucket[key].files.push(extra.file);
      }
      return bucket[key];
    }
    bucket[key] = Object.assign({ n: 1, files: extra && extra.file ? [extra.file] : [] }, extra || {});
    delete bucket[key].file;
    return bucket[key];
  }

  function mergeAnalysis(scopeId, fileUrl, res) {
    var sc = getScope(scopeId);
    if (!sc || !res) { return; }
    var a = sc.agg;

    res.endpoints.forEach(function (e) {
      bump(a.endpoints, e.value, {
        file: fileUrl, absolute: e.absolute, host: e.host, external: e.external,
        tags: e.tags, interesting: e.interesting, method: e.method || null
      });
    });
    res.secrets.forEach(function (s) {
      bump(a.secrets, s.ruleId + '|' + s.value, {
        file: fileUrl, ruleId: s.ruleId, name: s.name, severity: s.severity,
        value: s.value, redacted: s.redacted, entropy: s.entropy,
        line: s.line, context: s.context, sample: !!s.sample
      });
    });
    res.sinks.forEach(function (s) {
      var b = bump(a.sinks, s.id, { file: fileUrl, name: s.name, severity: s.severity, total: 0 });
      b.total = (b.total || 0) + s.count;
    });
    res.interesting.forEach(function (s) {
      bump(a.interesting, s.id + '|' + s.value, {
        file: fileUrl, kind: s.id, name: s.name, severity: s.severity, value: s.value
      });
    });
    res.params.forEach(function (p) {
      var b = bump(a.params, p.name, { file: fileUrl, total: 0 });
      b.total = (b.total || 0) + p.count;
    });
    res.chunks.forEach(function (c) {
      bump(a.chunks, c.url || c.name, { file: fileUrl, name: c.name, via: c.via, probed: false });
    });

    var rec = sc.files[fileUrl];
    if (rec) {
      rec.analyzed = true;
      rec.counts = {
        endpoints: res.endpoints.length, secrets: res.secrets.length,
        sinks: res.sinks.length, params: res.params.length, chunks: res.chunks.length
      };
      rec.sourceMap = res.sourceMap ? (res.sourceMap.url || 'inline') : null;
      rec.minified = res.stats.minified;
    }
    markDirty(scopeId);
  }

  function notePage(scopeId, url, title) {
    var sc = getScope(scopeId);
    if (!sc || !url) { return; }
    var clean = url.split('#')[0];
    if (!sc.agg.pages[clean]) {
      sc.agg.pages[clean] = { n: 1, files: [], title: title || '', firstSeen: Date.now() };
      sc.meta.pageCount = Object.keys(sc.agg.pages).length;
    } else {
      sc.agg.pages[clean].n++;
      if (title) { sc.agg.pages[clean].title = title; }
    }
    markDirty(scopeId);
  }

  function noteApiCall(scopeId, call) {
    var sc = getScope(scopeId);
    if (!sc || !call || !call.url) { return; }
    var key = (call.method || 'GET') + ' ' + call.url.split('#')[0];
    bump(sc.agg.apiCalls, key, {
      file: call.pageUrl || '', method: call.method || 'GET', url: call.url,
      kind: call.kind || 'fetch', status: call.status || 0
    });
    markDirty(scopeId);
  }

  /* --------------------------------------------------------------- stats */

  function summarise(scopeId) {
    var sc = scopes[scopeId];
    if (!sc) { return null; }
    var files = Object.keys(sc.files);
    var fetched = 0, bytes = 0, crit = 0, i, rec;
    for (i = 0; i < files.length; i++) {
      rec = sc.files[files[i]];
      if (rec.fetched) { fetched++; }
      bytes += rec.size || 0;
    }
    var secretKeys = Object.keys(sc.agg.secrets);
    for (i = 0; i < secretKeys.length; i++) {
      var sv = sc.agg.secrets[secretKeys[i]];
      if ((sv.severity === 'critical' || sv.severity === 'high') && !sv.sample) { crit++; }
    }
    return {
      scope: scopeId,
      files: files.length,
      fetched: fetched,
      bytes: bytes,
      pages: Object.keys(sc.agg.pages).length,
      endpoints: Object.keys(sc.agg.endpoints).length,
      secrets: secretKeys.length,
      criticalSecrets: crit,
      apiCalls: Object.keys(sc.agg.apiCalls).length,
      params: Object.keys(sc.agg.params).length,
      chunks: Object.keys(sc.agg.chunks).length,
      updatedAt: sc.meta.updatedAt,
      createdAt: sc.meta.createdAt
    };
  }

  function listScopes() {
    return Object.keys(scopes).map(summarise).filter(Boolean)
      .sort(function (a, b) { return b.updatedAt - a.updatedAt; });
  }

  async function clearScope(id) {
    var sc = scopes[id];
    if (!sc) { return; }
    var hashes = Object.keys(sc.files).map(function (u) { return sc.files[u].hash; }).filter(Boolean);
    Object.keys(sc.files).forEach(function (u) {
      if (sc.files[u].hash && sc.files[u].size) { storedBytes = Math.max(0, storedBytes - sc.files[u].size); }
    });
    capWarned = false;
    delete scopes[id];
    delete dirty[id];
    var keys = [K.meta(id), K.files(id), K.agg(id)].concat(hashes.map(K.body));
    hashes.forEach(function (h) { delete bodyCache[h]; });
    await X.storageRemove(keys);
    await X.storageSet((function () { var o = {}; o[K.scopeList] = Object.keys(scopes); return o; })());
  }

  async function saveSettings(patch) {
    settings = Object.assign({}, settings, patch || {});
    var o = {}; o[K.settings] = settings;
    await X.storageSet(o);
    return settings;
  }

  // Readers (dashboard) re-pull from storage; the worker owns all writes.
  async function reload() {
    loadedPromise = null;
    scopes = Object.create(null);
    dirty = Object.create(null);
    await init();
  }

  root.EJ_STORE = {
    K: K,
    init: init,
    reload: reload,
    flush: flush,
    get settings() { return settings; },
    saveSettings: saveSettings,
    defaults: DEFAULT_SETTINGS,
    scopeFor: scopeFor,
    registrableDomain: registrableDomain,
    hashString: hashString,
    getScope: getScope,
    scopes: function () { return scopes; },
    listScopes: listScopes,
    summarise: summarise,
    noteFile: noteFile,
    notePage: notePage,
    noteApiCall: noteApiCall,
    mergeAnalysis: mergeAnalysis,
    putBody: putBody,
    getBody: getBody,
    isExcluded: isExcluded,
    clearScope: clearScope,
    markDirty: markDirty,
    storedBytes: function () { return storedBytes; }
  };
})(typeof self !== 'undefined' ? self : this);
