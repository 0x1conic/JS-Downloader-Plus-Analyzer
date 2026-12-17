/* ============================================================================
 *  EveryJS v2.0.0  -  static analysis engine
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

  var P = root.EJ_PATTERNS;

  var DEFAULTS = {
    maxBytes: 12 * 1024 * 1024,   // skip analysis above this
    maxPerRule: 400,              // cap matches per individual rule
    contextChars: 70,
    baseUrl: '',                  // URL of the JS file itself
    pageOrigin: '',               // origin of the page that loaded it
    findSecrets: true,
    findEndpoints: true,
    findSinks: true,
    findParams: true,
    findChunks: true
  };

  /* ------------------------------------------------------------ helpers */

  function buildLineIndex(src) {
    var idx = [0], i = -1;
    while ((i = src.indexOf('\n', i + 1)) !== -1) { idx.push(i + 1); }
    return idx;
  }

  function lineAt(lineIdx, pos) {
    var lo = 0, hi = lineIdx.length - 1, mid;
    while (lo < hi) {
      mid = (lo + hi + 1) >> 1;
      if (lineIdx[mid] <= pos) { lo = mid; } else { hi = mid - 1; }
    }
    return lo + 1;
  }

  function redact(v) {
    if (!v) { return ''; }
    if (v.length <= 12) { return v.slice(0, 2) + '*'.repeat(Math.max(1, v.length - 4)) + v.slice(-2); }
    return v.slice(0, 5) + '*'.repeat(10) + v.slice(-4) + ' (' + v.length + ')';
  }

  function contextAround(src, start, end, pad) {
    var a = Math.max(0, start - pad), b = Math.min(src.length, end + pad);
    return (a > 0 ? '…' : '') + src.slice(a, b).replace(/\s+/g, ' ') + (b < src.length ? '…' : '');
  }

  function eachMatch(src, rule, cap, fn) {
    var re = new RegExp(rule.re.source, rule.re.flags.indexOf('g') === -1 ? rule.re.flags + 'g' : rule.re.flags);
    var m, n = 0, guard = 0;
    while ((m = re.exec(src)) !== null) {
      if (m[0] === '') { re.lastIndex++; continue; }
      fn(m);
      if (++n >= cap) { break; }
      if (++guard > 200000) { break; }
    }
    return n;
  }

  /* ---------------------------------------------------------- endpoints */

  function normaliseEndpoint(raw, baseUrl, pageOrigin) {
    if (!raw) { return null; }
    var v = raw.trim().replace(/\\\//g, '/');
    if (!v || v.length < 2 || v.length > 500) { return null; }
    if (P.ENDPOINT_NOISE_RE.test(v)) { return null; }
    if (P.STATIC_EXT_RE.test(v)) { return null; }
    // Script and map URLs belong in the Files view, not the endpoint list.
    if (/\.(?:m|c)?jsx?(?:\.map)?(?:[?#].*)?$/i.test(v)) { return null; }
    // Reject MIME types, dates, version strings and similar slash-bearing noise.
    if (/^(?:application|text|image|audio|video|multipart|font)\//i.test(v)) { return null; }
    if (/^\/\d{1,4}$/.test(v)) { return null; }
    if (/^[\d/.:\s-]+$/.test(v)) { return null; }

    var abs = null;
    try {
      if (/^(?:https?|wss?):\/\//i.test(v)) { abs = new URL(v).href; }
      else if (v.indexOf('//') === 0) { abs = new URL((pageOrigin.split(':')[0] || 'https') + ':' + v).href; }
      else if (baseUrl) { abs = new URL(v, baseUrl).href; }
      else if (pageOrigin) { abs = new URL(v, pageOrigin).href; }
    } catch (e) { abs = null; }

    var host = '';
    try { if (abs) { host = new URL(abs).hostname; } } catch (e) { host = ''; }

    var low = v.toLowerCase();
    var tags = [];
    for (var i = 0; i < P.INTERESTING_KEYWORDS.length; i++) {
      var k = P.INTERESTING_KEYWORDS[i];
      if (low.indexOf(k) !== -1) { tags.push(k); }
    }
    return {
      value: v,
      absolute: abs,
      host: host,
      external: !!(host && pageOrigin && host !== safeHost(pageOrigin)),
      tags: tags.slice(0, 6),
      interesting: tags.length > 0
    };
  }

  function safeHost(u) {
    try { return new URL(u).hostname; } catch (e) { return ''; }
  }

  /* ------------------------------------------------------------ secrets */

  function secretIsReal(rule, value, context) {
    if (!value) { return false; }
    if (P.looksPlaceholder(value, !!rule.strong)) { return false; }
    if (P.looksLikeCode(value)) { return false; }
    // An email inside a credential URI is the username, already reported.
    if (rule.id === 'email' && /:\/\/[^\s]*$/.test(context.slice(0, context.length))) {
      if (/:\/\/\S*$/.test(context.split(value)[0] || '')) { return false; }
    }
    if (rule.entropy && P.shannon(value) < rule.entropy) { return false; }
    if (rule.ctx && !rule.ctx.test(context)) { return false; }

    // Generic rules fire a lot inside minified bundles; demand more.
    if (rule.id.indexOf('generic-') === 0) {
      if (/^[a-f0-9]{1,8}$/i.test(value)) { return false; }
      if (/^(?:[A-Za-z]+[-_])*[A-Za-z]+$/.test(value) && value.length < 24) { return false; }
      // CSS/class-name soup.
      if (/^[a-z]+(?:-[a-z0-9]+){2,}$/.test(value)) { return false; }
    }
    if (rule.id === 'jwt') {
      // A JWT whose payload will not base64-decode is almost always a sample.
      var parts = value.split('.');
      if (parts.length < 3 || parts[1].length < 8) { return false; }
    }
    if (rule.id === 'email') { return true; }
    return true;
  }

  /* --------------------------------------------------------------- main */

  function analyze(source, opts) {
    var o = Object.assign({}, DEFAULTS, opts || {});
    var out = {
      endpoints: [], secrets: [], sinks: [], interesting: [],
      params: [], chunks: [], sourceMap: null,
      stats: { bytes: 0, lines: 0, minified: false, skipped: false, truncated: false }
    };
    if (typeof source !== 'string' || !source) { return out; }

    out.stats.bytes = source.length;
    if (source.length > o.maxBytes) {
      out.stats.skipped = true;
      out.stats.truncated = true;
      source = source.slice(0, o.maxBytes);
    }

    var lineIdx = buildLineIndex(source);
    out.stats.lines = lineIdx.length;
    out.stats.minified = source.length / Math.max(1, lineIdx.length) > 400;

    var seenEp = Object.create(null);
    var seenSec = Object.create(null);
    var seenParam = Object.create(null);
    var seenChunk = Object.create(null);

    /* endpoints -------------------------------------------------------- */
    if (o.findEndpoints) {
      P.ENDPOINTS.forEach(function (rule) {
        eachMatch(source, rule, o.maxPerRule, function (m) {
          var raw = rule.group === 0 ? m[0] : m[rule.group];
          if (rule.id === 'graphql-op') { raw = '[' + m[1] + '] ' + m[2]; }
          var ep;
          if (rule.id === 'graphql-op') {
            ep = { value: raw, absolute: null, host: '', external: false, tags: ['graphql'], interesting: true };
          } else {
            ep = normaliseEndpoint(raw, o.baseUrl, o.pageOrigin);
          }
          if (!ep) { return; }
          var key = ep.value;
          if (seenEp[key]) {
            if (rule.id === 'xhr-open' || rule.id === 'axios-call') { seenEp[key].method = (m[1] || '').toUpperCase(); }
            return;
          }
          ep.source = rule.id;
          ep.line = lineAt(lineIdx, m.index);
          if (rule.id === 'xhr-open' || rule.id === 'axios-call') { ep.method = (m[1] || '').toUpperCase(); }
          else if (rule.id === 'fetch-call') { ep.method = 'GET?'; }
          seenEp[key] = ep;
          out.endpoints.push(ep);
        });
      });
    }

    /* secrets ---------------------------------------------------------- */
    if (o.findSecrets) {
      P.SECRETS.forEach(function (rule) {
        eachMatch(source, rule, 60, function (m) {
          var value = rule.group === 0 ? m[0] : m[rule.group];
          if (!value) { return; }
          var ctx = contextAround(source, m.index, m.index + m[0].length, o.contextChars);
          if (!secretIsReal(rule, value, ctx)) { return; }
          var key = rule.id + '|' + value;
          if (seenSec[key]) { return; }
          seenSec[key] = 1;
          var isSample = P.isSampleValue(value);
          out.secrets.push({
            ruleId: rule.id,
            name: rule.name,
            severity: isSample ? 'low' : rule.severity,
            sample: isSample,
            value: value,
            redacted: redact(value),
            entropy: Math.round(P.shannon(value) * 100) / 100,
            line: lineAt(lineIdx, m.index),
            context: ctx,
            keyName: rule.group === 2 ? m[1] : null
          });
        });
      });
    }

    /* sinks ------------------------------------------------------------ */
    if (o.findSinks) {
      P.SINKS.forEach(function (rule) {
        var count = eachMatch(source, rule, 200, function () {});
        if (count > 0) {
          out.sinks.push({ id: rule.id, name: rule.name, severity: rule.severity, count: count });
        }
      });
    }

    /* interesting strings ---------------------------------------------- */
    P.INTERESTING.forEach(function (rule) {
      var seen = Object.create(null);
      eachMatch(source, rule, 80, function (m) {
        var v = m[0].trim();
        if (v.length > 300) { v = v.slice(0, 300); }
        if (seen[v]) { return; }
        seen[v] = 1;
        out.interesting.push({
          id: rule.id, name: rule.name, severity: rule.severity,
          value: v, line: lineAt(lineIdx, m.index)
        });
      });
    });

    /* params ------------------------------------------------------------ */
    if (o.findParams) {
      P.PARAM_PATTERNS.forEach(function (rule) {
        if (rule.prettyOnly && out.stats.minified) { return; }
        eachMatch(source, rule, 1500, function (m) {
          var p = m[rule.group];
          if (!p || p.length < 2 || p.length > 42) { return; }
          if (/^(?:function|return|typeof|default|prototype|constructor|undefined)$/.test(p)) { return; }
          if (seenParam[p]) { seenParam[p].count++; return; }
          seenParam[p] = { name: p, count: 1, source: rule.id };
          out.params.push(seenParam[p]);
        });
      });
      out.endpoints.forEach(function (ep) {
        var q = ep.value.indexOf('?');
        if (q === -1) { return; }
        ep.value.slice(q + 1).split('&').forEach(function (pair) {
          var name = pair.split('=')[0];
          if (!name || name.length < 2 || name.length > 42) { return; }
          if (!/^[A-Za-z_][A-Za-z0-9_\-.\[\]]*$/.test(name)) { return; }
          if (seenParam[name]) { seenParam[name].count++; return; }
          seenParam[name] = { name: name, count: 1, source: 'endpoint-query' };
          out.params.push(seenParam[name]);
        });
      });
      out.params.sort(function (a, b) { return b.count - a.count; });
      out.params = out.params.slice(0, 600);
    }

    /* lazy chunks ------------------------------------------------------- */
    if (o.findChunks) {
      var publicPath = '';
      var pp = source.match(new RegExp(P.WEBPACK_PUBLIC_PATH_RE.source));
      if (pp) { publicPath = pp[1]; }

      function addChunk(name, how) {
        if (!name) { return; }
        name = name.replace(/^["']|["']$/g, '').trim();
        if (!name || name.length > 200) { return; }
        if (!/\.m?js$/i.test(name)) {
          if (/^p__/.test(name)) { name = name + '.async.js'; } else { return; }
        }
        var abs = null;
        try {
          var base = publicPath ? new URL(publicPath, o.baseUrl || o.pageOrigin).href : (o.baseUrl || o.pageOrigin);
          abs = new URL(name, base).href;
        } catch (e) { abs = null; }
        var key = abs || name;
        if (seenChunk[key]) { return; }
        seenChunk[key] = 1;
        out.chunks.push({ name: name, url: abs, via: how });
      }

      P.CHUNKS.forEach(function (rule) {
        eachMatch(source, rule, 500, function (m) {
          var v = m[rule.group];
          if (rule.id === 'vite-preload') {
            (v || '').split(',').forEach(function (s) { addChunk(s.trim().replace(/^["']|["']$/g, ''), rule.id); });
          } else {
            addChunk(v, rule.id);
          }
        });
      });

      // webpack id -> contenthash maps become predicted chunk URLs.
      var mapRe = new RegExp(P.WEBPACK_ID_HASH_MAP_RE.source, 'g');
      var entryRe = new RegExp(P.WEBPACK_ID_HASH_ENTRY_RE.source, 'g');
      var mm, maps = 0;
      while ((mm = mapRe.exec(source)) !== null && maps < 6) {
        maps++;
        var em, inner = mm[0], pairs = 0;
        entryRe.lastIndex = 0;
        while ((em = entryRe.exec(inner)) !== null && pairs < 2000) {
          pairs++;
          ['.async.js', '.chunk.js', '.js'].forEach(function (suf) {
            addChunk(em[1] + '.' + em[2] + suf, 'webpack-hash-map');
          });
        }
      }
      out.chunks = out.chunks.slice(0, 3000);
    }

    /* source map -------------------------------------------------------- */
    var sm = source.match(new RegExp(P.SOURCEMAP_RE.source));
    if (sm && sm[1]) {
      var smUrl = sm[1].trim();
      var smAbs = null;
      if (smUrl.indexOf('data:') !== 0) {
        try { smAbs = new URL(smUrl, o.baseUrl || o.pageOrigin).href; } catch (e) { smAbs = null; }
      }
      out.sourceMap = { raw: smUrl, url: smAbs, inline: smUrl.indexOf('data:') === 0 };
    }

    // `api-fragment` is a catch-all: discard hits already covered by a
    // longer, more specific endpoint from another rule.
    if (out.endpoints.length > 1) {
      var allValues = out.endpoints.map(function (e) { return e.value; });
      out.endpoints = out.endpoints.filter(function (e) {
        if (e.source !== 'api-fragment') { return true; }
        for (var i = 0; i < allValues.length; i++) {
          var other = allValues[i];
          if (other !== e.value && other.length > e.value.length &&
              other.indexOf(e.value) !== -1) { return false; }
        }
        return true;
      });
    }

    out.endpoints.sort(function (a, b) {
      if (a.interesting !== b.interesting) { return a.interesting ? -1 : 1; }
      return a.value.localeCompare(b.value);
    });
    // If a specific rule already named a value, drop the generic duplicate.
    if (out.secrets.length > 1) {
      var claimed = Object.create(null);
      out.secrets.forEach(function (x) {
        if (x.ruleId.indexOf('generic-') !== 0) { claimed[x.value] = 1; }
      });
      out.secrets = out.secrets.filter(function (x) {
        return x.ruleId.indexOf('generic-') !== 0 || !claimed[x.value];
      });
    }

    var sevRank = { critical: 0, high: 1, medium: 2, low: 3 };
    out.secrets.sort(function (a, b) { return (sevRank[a.severity] || 9) - (sevRank[b.severity] || 9); });

    return out;
  }

  /* ------------------------------------------------- source map unpacking */

  function unpackSourceMap(text) {
    var map;
    try { map = JSON.parse(text); } catch (e) { return []; }
    if (!map || !Array.isArray(map.sources)) { return []; }
    var contents = Array.isArray(map.sourcesContent) ? map.sourcesContent : [];
    var files = [];
    for (var i = 0; i < map.sources.length; i++) {
      var body = contents[i];
      if (typeof body !== 'string' || !body) { continue; }
      var name = String(map.sources[i] || ('source-' + i))
        .replace(/^webpack:\/\/\//, '')
        .replace(/^webpack:\/\//, '')
        .replace(/^\.\//, '')
        .replace(/[?#].*$/, '')
        .replace(/^(?:\.\.\/)+/, '')
        .replace(/[:*?"<>|]/g, '_');
      if (!name || name === '/') { name = 'source-' + i; }
      files.push({ path: name.replace(/^\/+/, ''), content: body });
    }
    return files;
  }

  root.EJ_ANALYZER = { analyze: analyze, unpackSourceMap: unpackSourceMap, redact: redact };
})(typeof self !== 'undefined' ? self : this);
