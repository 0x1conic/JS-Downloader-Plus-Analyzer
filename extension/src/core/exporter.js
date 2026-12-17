/* ============================================================================
 *  EveryJS v2.0.0  -  ZIP bundle and report builder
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

  var A = root.EJ_ANALYZER;
  var SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
  function rank(s) { return SEV_RANK[s] == null ? 9 : SEV_RANK[s]; }

  /** Map a captured file to a safe, collision-free path inside the archive. */
  function zipPath(rec, used) {
    var p;
    if (rec.kind === 'inline') {
      var host = 'inline';
      try { host = new URL(String(rec.url).split('#')[0]).hostname || host; } catch (e) { /* default */ }
      var frag = String(rec.url).split('#')[1] || 'script';
      p = 'inline/' + host + '/' + frag + '.js';
    } else {
      try {
        var u = new URL(rec.url);
        var pathname = u.pathname.replace(/^\/+/, '') || 'index.js';
        if (u.search) {
          pathname += '__' + u.search.slice(1).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 40);
        }
        p = 'js/' + u.hostname + '/' + pathname;
      } catch (e) {
        p = 'js/_unparsed/' + String(rec.url).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120);
      }
    }
    // Never let a target-controlled path escape its folder.
    p = p.replace(/\\/g, '/').split('/').map(function (seg) {
      if (seg === '..' || seg === '.') { return '_'; }
      return seg.replace(/[<>:"|?*\x00-\x1f]/g, '_');
    }).filter(function (s) { return s !== ''; }).join('/');
    if (!/\.(?:m|c)?jsx?(?:\.map)?$/i.test(p)) { p += '.js'; }
    if (p.length > 200) {
      p = p.slice(0, 190).replace(/\.[^./]*$/, '') + '.js';
    }
    if (!used) { return p; }
    var n = 1, cand = p;
    while (used[cand]) {
      cand = p.replace(/(\.[^./]+)$/, '_' + (n++) + '$1');
      if (n > 9999) { cand = p + '.' + Date.now(); break; }
    }
    used[cand] = 1;
    return cand;
  }

  function csvCell(v) { return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; }

  function secretsCsv(secrets) {
    var out = ['severity,rule,value,entropy,line,file,sample,context'];
    secrets.slice().sort(function (a, b) { return rank(a.severity) - rank(b.severity); })
      .forEach(function (r) {
        out.push([r.severity, r.name, r.value, r.entropy, r.line,
          (r.files && r.files[0]) || '', r.sample ? 'yes' : 'no', r.context]
          .map(csvCell).join(','));
      });
    return out.join('\n');
  }

  function readme(ctx, stats) {
    var s = ctx.summary || {};
    return 'EveryJS capture\n' +
      '===============\n' +
      'Tool    : EveryJS v' + (ctx.version || '2.0.0') + ' by 0xiconic\n' +
      'Scope   : ' + ctx.scope + '\n' +
      'Created : ' + new Date().toISOString() + '\n\n' +
      'Files packed     : ' + stats.packed + '\n' +
      'Bodies missing   : ' + stats.missing + '\n' +
      'Raw JS bytes     : ' + stats.bytes + '\n' +
      'Sources recovered: ' + stats.recovered + ' (from source maps)\n' +
      'Pages visited    : ' + (s.pages || 0) + '\n' +
      'Endpoints        : ' + (s.endpoints || 0) + '\n' +
      'Live API calls   : ' + (s.apiCalls || 0) + '\n' +
      'Secrets          : ' + (s.secrets || 0) + ' (' + (s.criticalSecrets || 0) + ' high-impact)\n' +
      'Parameters       : ' + (s.params || 0) + '\n' +
      'Predicted chunks : ' + (s.chunks || 0) + '\n\n' +
      'Layout\n' +
      '  js/<host>/...              raw JavaScript, mirroring the URL path\n' +
      '  inline/<host>/...          inline <script> blocks\n' +
      '  sources/<host>/...         original sources recovered from .js.map\n' +
      '  endpoints.txt              every endpoint found\n' +
      '  endpoints_interesting.txt  endpoints matching a recon keyword\n' +
      '  api_calls.txt              requests observed at runtime\n' +
      '  params.txt                 parameter wordlist for fuzzing\n' +
      '  secrets.csv                credential findings with context\n' +
      '  chunks_predicted.txt       lazy-chunk URLs derived from webpack maps\n' +
      '  dom_sinks.txt              dangerous sinks worth tracing\n' +
      '  report.json                everything above, machine readable\n' +
      '  _manifest.txt              zip path -> source URL\n\n' +
      'Verify every secret before reporting. Entropy filtering removes most\n' +
      'false positives but cannot remove all of them.\n';
  }

  /**
   * ctx = { scope, version, summary, files:[rec], agg:{...}, getBody(hash)->Promise<string|null> }
   * Returns { zip, stats }.
   */
  async function buildBundle(JSZipCtor, ctx, onProgress) {
    var zip = new JSZipCtor();
    var used = Object.create(null);
    var manifest = [];
    var stats = { packed: 0, missing: 0, bytes: 0, recovered: 0 };
    var maps = [];
    var files = ctx.files || [];
    var i, k;

    for (i = 0; i < files.length; i++) {
      var rec = files[i];
      if (onProgress) { onProgress('pack', i + 1, files.length); }
      if (!rec.hash) {
        stats.missing++;
        manifest.push('[no body] ' + rec.url + (rec.error ? '  (' + rec.error + ')' : ''));
        continue;
      }
      var body = await ctx.getBody(rec.hash);
      if (body == null) { stats.missing++; manifest.push('[evicted] ' + rec.url); continue; }
      var p = zipPath(rec, used);
      zip.file(p, body);
      stats.bytes += body.length;
      stats.packed++;
      manifest.push(p + '  <-  ' + rec.url);
      if (rec.kind === 'map' || /\.map(?:[?#]|$)/i.test(rec.url)) { maps.push({ rec: rec, body: body }); }
    }

    for (i = 0; i < maps.length; i++) {
      if (onProgress) { onProgress('map', i + 1, maps.length); }
      var srcs = A.unpackSourceMap(maps[i].body);
      var mhost = 'map';
      try { mhost = new URL(maps[i].rec.url).hostname || mhost; } catch (e) { /* default */ }
      for (k = 0; k < srcs.length; k++) {
        var sp = zipPath({ url: 'https://' + mhost + '/' + srcs[k].path, kind: 'external' }, null);
        sp = 'sources/' + sp.replace(/^js\//, '');
        if (used[sp]) { continue; }
        used[sp] = 1;
        zip.file(sp, srcs[k].content);
        stats.recovered++;
      }
    }

    var a = ctx.agg || {};
    var lists = {
      'endpoints.txt': (a.endpoints || []).map(function (e) { return e.value; }),
      'endpoints_interesting.txt': (a.endpoints || []).filter(function (e) { return e.interesting; })
        .map(function (e) { return e.value; }),
      'api_calls.txt': (a.apiCalls || []).map(function (c) { return c.method + ' ' + c.url; }),
      'params.txt': (a.params || []).map(function (p) { return p.name; }),
      'chunks_predicted.txt': (a.chunks || []).map(function (c) { return c.url; }),
      'pages.txt': (a.pages || []).slice(),
      'js_files.txt': files.map(function (f) { return f.url; }),
      'interesting.txt': (a.interesting || []).map(function (x) { return x.name + '\t' + x.value; }),
      'dom_sinks.txt': (a.sinks || []).map(function (x) {
        return x.severity + '\t' + x.name + '\t' + x.occurrences;
      })
    };
    Object.keys(lists).forEach(function (name) {
      zip.file(name, lists[name].slice().sort().join('\n'));
    });

    zip.file('secrets.csv', secretsCsv(a.secrets || []));
    zip.file('_manifest.txt', manifest.join('\n'));
    zip.file('report.json', JSON.stringify({
      tool: 'EveryJS v' + (ctx.version || '2.0.0'),
      author: '0xiconic',
      scope: ctx.scope,
      generated: new Date().toISOString(),
      summary: ctx.summary,
      stats: stats,
      files: files.map(function (r) {
        return { url: r.url, host: r.host, kind: r.kind, via: r.via, status: r.status,
          size: r.size, hash: r.hash, pages: r.pages, counts: r.counts, error: r.error };
      }),
      endpoints: a.endpoints || [],
      apiCalls: a.apiCalls || [],
      secrets: a.secrets || [],
      interesting: a.interesting || [],
      sinks: a.sinks || [],
      params: a.params || [],
      chunks: a.chunks || [],
      pages: a.pages || []
    }, null, 2));
    zip.file('README.txt', readme(ctx, stats));
    zip.file('LICENSE.txt',
      'EveryJS v' + (ctx.version || '2.0.0') + '\n' +
      'Author : 0xiconic\n' +
      'Source : https://github.com/0x1conic\n\n' +
      'MIT License - Copyright (c) 2026 0xiconic\n\n' +
      'Permission is hereby granted, free of charge, to any person obtaining a\n' +
      'copy of this software and associated documentation files (the "Software"),\n' +
      'to deal in the Software without restriction, including without limitation\n' +
      'the rights to use, copy, modify, merge, publish, distribute, sublicense,\n' +
      'and/or sell copies of the Software, and to permit persons to whom the\n' +
      'Software is furnished to do so, subject to the following conditions:\n\n' +
      'The above copyright notice and this permission notice shall be included\n' +
      'in all copies or substantial portions of the Software.\n\n' +
      'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS\n' +
      'OR IMPLIED. See the full MIT text for details.\n\n' +
      'This archive was produced by EveryJS. The captured material belongs to\n' +
      'the site it came from and is subject to that site\'s own terms and to the\n' +
      'scope of your testing authorisation.\n');

    return { zip: zip, stats: stats };
  }

  root.EJ_EXPORT = {
    zipPath: zipPath,
    secretsCsv: secretsCsv,
    buildBundle: buildBundle
  };
})(typeof self !== 'undefined' ? self : this);
