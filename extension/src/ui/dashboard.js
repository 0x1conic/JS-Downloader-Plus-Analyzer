/* ============================================================================
 *  EveryJS v2.0.0  -  analysis dashboard
 *  ---------------------------------------------------------------------------
 *  Author     : 0xiconic
 *  Repository : https://github.com/0x1conic
 *  License    : MIT - Copyright (c) 2026 0xiconic
 *
 *  Capture every JavaScript file across every page you visit, then extract
 *  endpoints, live API calls, secrets and parameters. For authorised testing.
 * ==========================================================================*/
(function () {
  'use strict';

  var X = window.EJX, S = window.EJ_STORE, A = window.EJ_ANALYZER;
  var $ = function (id) { return document.getElementById(id); };
  var params = new URLSearchParams(location.search);
  var view = params.get('view') || 'overview';
  var scopeId = params.get('scope') || '';
  var sortState = {};
  var busy = false;

  /* ----------------------------------------------------------- escaping */
  var ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) { return ESC[c]; });
  }
  function fmtBytes(b) {
    if (!b) { return '0 B'; }
    if (b < 1024) { return b + ' B'; }
    if (b < 1048576) { return (b / 1024).toFixed(1) + ' KB'; }
    if (b < 1073741824) { return (b / 1048576).toFixed(2) + ' MB'; }
    return (b / 1073741824).toFixed(2) + ' GB';
  }
  function ago(ts) {
    if (!ts) { return '-'; }
    var d = Math.floor((Date.now() - ts) / 1000);
    if (d < 60) { return d + 's ago'; }
    if (d < 3600) { return Math.floor(d / 60) + 'm ago'; }
    if (d < 86400) { return Math.floor(d / 3600) + 'h ago'; }
    return Math.floor(d / 86400) + 'd ago';
  }
  function shortUrl(u, n) {
    u = String(u || '');
    n = n || 70;
    if (u.length <= n) { return u; }
    return u.slice(0, Math.floor(n * 0.6)) + '\u2026' + u.slice(-Math.floor(n * 0.35));
  }

  function toast(msg, bad) {
    var t = document.createElement('div');
    t.className = 'toast' + (bad ? ' err' : '');
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(function () { t.remove(); }, bad ? 6000 : 3200);
  }
  function foot(msg) { $('footLeft').textContent = msg; }

  function ask(msg) {
    return new Promise(function (resolve) {
      try {
        var p = X.runtime.sendMessage(msg);
        if (p && typeof p.then === 'function') { p.then(resolve, function () { resolve(null); }); }
        else { resolve(null); }
      } catch (e) { resolve(null); }
    });
  }

  /* --------------------------------------------------------- data access */

  function scope() { return S.getScope(scopeId, false); }
  function agg() { var s = scope(); return s ? s.agg : null; }

  function rows(bucket) {
    if (!bucket) { return []; }
    return Object.keys(bucket).map(function (k) {
      var v = bucket[k];
      return Object.assign({ key: k }, v);
    });
  }

  function fileRows() {
    var s = scope();
    if (!s) { return []; }
    return Object.keys(s.files).map(function (u) { return s.files[u]; });
  }

  /* ------------------------------------------------------------- tables */

  function sortRows(id, list, def) {
    var st = sortState[id] || (sortState[id] = { col: def.col, dir: def.dir || -1 });
    var col = st.col, dir = st.dir;
    return list.slice().sort(function (a, b) {
      var x = a[col], y = b[col];
      if (typeof x === 'string' || typeof y === 'string') {
        return String(x == null ? '' : x).localeCompare(String(y == null ? '' : y)) * (dir === -1 ? -1 : 1);
      }
      return ((x || 0) - (y || 0)) * dir;
    });
  }

  // Severity-ordered tables still honour a clicked column header.
  function maybeSort(id, list, fallback) {
    if (sortState[id] && sortState[id].col) { return sortRows(id, list, sortState[id]); }
    return list.slice().sort(fallback);
  }

  function table(id, cols, list, renderRow) {
    var st = sortState[id] || { col: null, dir: -1 };
    var h = '<div class="tw"><table><thead><tr>';
    cols.forEach(function (c) {
      var mark = st.col === c.k ? (st.dir === -1 ? ' \u25BC' : ' \u25B2') : '';
      h += '<th data-sort="' + esc(id) + '" data-col="' + esc(c.k) + '"' +
           (c.w ? ' style="width:' + c.w + '"' : '') + '>' + esc(c.t) + mark + '</th>';
    });
    h += '</tr></thead><tbody>';
    if (!list.length) {
      h += '<tr><td colspan="' + cols.length + '"><div class="empty"><b>Nothing here yet</b>' +
           'Browse the target with capture on and this fills up.</div></td></tr>';
    } else {
      list.forEach(function (r, i) { h += renderRow(r, i); });
    }
    return h + '</tbody></table></div>';
  }

  function filterBar(extra) {
    return '<div class="d-bar">' +
      '<input class="inp" id="q" placeholder="Filter\u2026 (plain text or /regex/)" autocomplete="off">' +
      (extra || '') +
      '<button class="btn sm" id="btnCopy">Copy all</button>' +
      '<button class="btn sm" id="btnTxt">Save .txt</button>' +
      '</div>';
  }

  function matcher(q) {
    if (!q) { return function () { return true; }; }
    var m = q.match(/^\/(.*)\/([a-z]*)$/);
    if (m) {
      try {
        var re = new RegExp(m[1], m[2].indexOf('i') === -1 ? 'i' : m[2]);
        return function (s) { return re.test(s); };
      } catch (e) { /* fall through to substring */ }
    }
    var low = q.toLowerCase();
    return function (s) { return String(s).toLowerCase().indexOf(low) !== -1; };
  }

  /* -------------------------------------------------------------- views */

  var VIEWS = {};

  VIEWS.overview = function () {
    var s = scope();
    if (!s) { return emptyScope(); }
    var sum = S.summarise(scopeId);
    var secrets = rows(s.agg.secrets).filter(function (x) { return !x.sample; })
      .sort(function (a, b) { return rank(a.severity) - rank(b.severity); });
    var samples = Object.keys(s.agg.secrets).length - secrets.length;
    var files = fileRows().sort(function (a, b) { return b.lastSeen - a.lastSeen; }).slice(0, 10);

    var h = '<h2 class="pt">' + esc(scopeId) + '</h2>' +
      '<p class="ps">First seen ' + esc(ago(sum.createdAt)) + ' &middot; last activity ' +
      esc(ago(sum.updatedAt)) + '</p><div class="cards">' +
      card('ac', sum.files, 'JS files') +
      card('', sum.fetched, 'Downloaded') +
      card('', fmtBytes(sum.bytes), 'Total size') +
      card('ac', sum.endpoints, 'Endpoints') +
      card('', sum.apiCalls, 'Live API calls') +
      card(sum.criticalSecrets ? 'crit' : '', secrets.length, 'Secrets') +
      card('warn', sum.params, 'Parameters') +
      card('', sum.chunks, 'Lazy chunks') +
      card('', sum.pages, 'Pages seen') +
      '</div>';

    h += '<h2 class="pt">Top findings</h2><p class="ps">Highest-severity secrets' +
      (samples ? ' (' + samples + ' documentation sample(s) excluded)' : '') + '.</p>';
    h += table('ov-sec', [
      { t: 'Sev', k: 'severity', w: '70px' }, { t: 'Rule', k: 'name', w: '210px' },
      { t: 'Value', k: 'value' }, { t: 'File', k: 'files' }
    ], secrets.slice(0, 8), function (r) {
      return '<tr><td><span class="sev ' + esc(r.severity) + '">' + esc(r.severity) + '</span></td>' +
        '<td>' + esc(r.name) + '</td>' +
        '<td class="val">' + esc(r.redacted) + '</td>' +
        '<td class="val" title="' + esc(r.files[0] || '') + '">' + esc(shortUrl(r.files[0] || '-', 46)) + '</td></tr>';
    });

    h += '<h2 class="pt" style="margin-top:22px">Recent files</h2>';
    h += table('ov-files', [
      { t: 'URL', k: 'url' }, { t: 'Size', k: 'size', w: '90px' },
      { t: 'Findings', k: 'counts', w: '170px' }, { t: 'Seen', k: 'lastSeen', w: '90px' }
    ], files, function (r) {
      return '<tr><td class="val" title="' + esc(r.url) + '">' + esc(shortUrl(r.url, 80)) + '</td>' +
        '<td>' + esc(fmtBytes(r.size)) + '</td><td>' + countChips(r) + '</td>' +
        '<td>' + esc(ago(r.lastSeen)) + '</td></tr>';
    });
    return h;
  };

  function rank(sev) { return { critical: 0, high: 1, medium: 2, low: 3 }[sev] != null ? { critical: 0, high: 1, medium: 2, low: 3 }[sev] : 9; }
  function card(cls, n, l) {
    return '<div class="card ' + cls + '"><div class="n">' + esc(n) + '</div><div class="l">' + esc(l) + '</div></div>';
  }
  function countChips(r) {
    var c = r.counts || {};
    var out = '';
    if (c.endpoints) { out += '<span class="chip">' + c.endpoints + ' ep</span> '; }
    if (c.secrets) { out += '<span class="chip ac">' + c.secrets + ' sec</span> '; }
    if (c.params) { out += '<span class="chip">' + c.params + ' par</span> '; }
    return out || '<span style="color:var(--tx3)">-</span>';
  }
  function emptyScope() {
    return '<div class="empty"><b>No capture for this target yet</b>' +
      'Open a site with capture enabled, browse a few pages, then come back.</div>';
  }

  VIEWS.files = function (q) {
    var s = scope();
    if (!s) { return emptyScope(); }
    var mt = matcher(q);
    var failOnly = $('onlyFail') && $('onlyFail').checked;
    var list = sortRows('files', fileRows().filter(function (r) {
      if (failOnly && !r.error && r.fetched) { return false; }
      return mt(r.url);
    }), { col: 'size', dir: -1 });
    return '<h2 class="pt">JS files</h2><p class="ps">Everything captured for ' + esc(scopeId) +
      ', across every page visited. Persisted - navigation never clears it.</p>' +
      filterBar('<label class="chip" style="padding:6px 10px"><input type="checkbox" id="onlyFail"> failed only</label>') +
      table('files', [
        { t: 'URL', k: 'url' }, { t: 'Host', k: 'host', w: '170px' },
        { t: 'Via', k: 'via', w: '90px' }, { t: 'Status', k: 'status', w: '70px' },
        { t: 'Size', k: 'size', w: '90px' }, { t: 'Findings', k: 'analyzed', w: '160px' },
        { t: '', k: '_', w: '80px' }
      ], list, function (r) {
        return '<tr><td class="val" title="' + esc(r.url) + '">' + esc(shortUrl(r.url, 76)) +
          (r.error ? ' <span class="sev critical">' + esc(r.error) + '</span>' : '') +
          (r.sourceMap ? ' <span class="chip ac">map</span>' : '') + '</td>' +
          '<td class="val">' + esc(r.host || '-') + '</td>' +
          '<td><span class="chip">' + esc(r.via) + '</span></td>' +
          '<td>' + esc(r.status || '-') + '</td>' +
          '<td>' + esc(fmtBytes(r.size)) + '</td>' +
          '<td>' + countChips(r) + '</td>' +
          '<td><button class="btn sm" data-dl="' + esc(r.url) + '">save</button></td></tr>';
      });
  };

  VIEWS.endpoints = function (q) {
    var a = agg();
    if (!a) { return emptyScope(); }
    var mt = matcher(q);
    var only = $('onlyInteresting') && $('onlyInteresting').checked;
    var list = rows(a.endpoints).filter(function (r) {
      if (!mt(r.key)) { return false; }
      if (only && !r.interesting) { return false; }
      return true;
    });
    list = sortRows('endpoints', list, { col: 'key', dir: 1 });
    return '<h2 class="pt">Endpoints</h2><p class="ps">Paths and URLs extracted statically from every captured bundle. ' +
      esc(list.length) + ' shown.</p>' +
      filterBar('<label class="chip" style="padding:6px 10px"><input type="checkbox" id="onlyInteresting"> interesting only</label>') +
      table('endpoints', [
        { t: 'Endpoint', k: 'key' }, { t: 'Method', k: 'method', w: '80px' },
        { t: 'Host', k: 'host', w: '160px' }, { t: 'Tags', k: 'tags', w: '230px' },
        { t: 'Files', k: 'n', w: '60px' }
      ], list, function (r) {
        var tags = (r.tags || []).map(function (t) { return '<span class="chip ac">' + esc(t) + '</span>'; }).join(' ');
        return '<tr><td class="val" title="' + esc(r.absolute || r.key) + '">' + esc(shortUrl(r.key, 84)) + '</td>' +
          '<td>' + esc(r.method || '-') + '</td>' +
          '<td class="val">' + esc(r.host || '-') + '</td>' +
          '<td>' + tags + '</td><td>' + esc(r.n) + '</td></tr>';
      });
  };

  VIEWS.api = function (q) {
    var a = agg();
    if (!a) { return emptyScope(); }
    var mt = matcher(q);
    var list = sortRows('api', rows(a.apiCalls).filter(function (r) { return mt(r.key); }),
      { col: 'n', dir: -1 });
    return '<h2 class="pt">Live API calls</h2>' +
      '<p class="ps">Observed at runtime by hooking fetch, XHR, WebSocket and EventSource. ' +
      'These are real requests the app made, not guesses from source.</p>' +
      filterBar('') +
      table('api', [
        { t: 'Method', k: 'method', w: '80px' }, { t: 'URL', k: 'url' },
        { t: 'Kind', k: 'kind', w: '110px' }, { t: 'Count', k: 'n', w: '70px' }
      ], list, function (r) {
        return '<tr><td><span class="chip ac">' + esc(r.method) + '</span></td>' +
          '<td class="val" title="' + esc(r.url) + '">' + esc(shortUrl(r.url, 88)) + '</td>' +
          '<td><span class="chip">' + esc(r.kind) + '</span></td><td>' + esc(r.n) + '</td></tr>';
      });
  };

  VIEWS.secrets = function (q) {
    var a = agg();
    if (!a) { return emptyScope(); }
    var mt = matcher(q);
    var hide = !($('showSamples') && $('showSamples').checked);
    var list = rows(a.secrets).filter(function (r) {
      if (hide && r.sample) { return false; }
      return mt(r.name + ' ' + r.value + ' ' + (r.files[0] || ''));
    });
    list = maybeSort('secrets', list, function (x, y) { return rank(x.severity) - rank(y.severity); });

    return '<h2 class="pt">Secrets &amp; credentials</h2>' +
      '<p class="ps">' + esc(list.length) + ' finding(s). Values are redacted - click one to reveal. ' +
      'Always verify before reporting: entropy filtering cuts most noise but not all.</p>' +
      filterBar('<label class="chip" style="padding:6px 10px"><input type="checkbox" id="showSamples"> include samples</label>') +
      table('secrets', [
        { t: 'Sev', k: 'severity', w: '80px' }, { t: 'Rule', k: 'name', w: '210px' },
        { t: 'Value', k: 'value' }, { t: 'Where', k: 'files', w: '250px' }
      ], list, function (r) {
        return '<tr><td><span class="sev ' + esc(r.severity) + '">' + esc(r.severity) + '</span>' +
          (r.sample ? '<br><span class="chip">sample</span>' : '') + '</td>' +
          '<td>' + esc(r.name) + '<br><span class="chip">H ' + esc(r.entropy) + '</span></td>' +
          '<td><span class="val reveal" data-reveal="' + esc(r.value) + '">' + esc(r.redacted) + '</span>' +
          '<div class="ctx">' + esc(r.context) + '</div></td>' +
          '<td class="val" title="' + esc(r.files[0] || '') + '">' + esc(shortUrl(r.files[0] || '-', 40)) +
          '<br><span class="chip">line ' + esc(r.line) + '</span></td></tr>';
      });
  };

  VIEWS.interesting = function (q) {
    var a = agg();
    if (!a) { return emptyScope(); }
    var mt = matcher(q);
    var list = maybeSort('interesting',
      rows(a.interesting).filter(function (r) { return mt(r.value + ' ' + r.name); }),
      function (x, y) { return rank(x.severity) - rank(y.severity); });
    return '<h2 class="pt">Interesting strings</h2>' +
      '<p class="ps">Internal hosts, buckets, docs endpoints, debug flags and developer notes.</p>' +
      filterBar('') +
      table('interesting', [
        { t: 'Sev', k: 'severity', w: '80px' }, { t: 'Kind', k: 'name', w: '210px' },
        { t: 'Value', k: 'value' }, { t: 'File', k: 'files', w: '240px' }
      ], list, function (r) {
        return '<tr><td><span class="sev ' + esc(r.severity) + '">' + esc(r.severity) + '</span></td>' +
          '<td>' + esc(r.name) + '</td><td class="val">' + esc(shortUrl(r.value, 90)) + '</td>' +
          '<td class="val" title="' + esc(r.files[0] || '') + '">' + esc(shortUrl(r.files[0] || '-', 38)) + '</td></tr>';
      });
  };

  VIEWS.sinks = function (q) {
    var a = agg();
    if (!a) { return emptyScope(); }
    var mt = matcher(q);
    var list = sortRows('sinks', rows(a.sinks).filter(function (r) { return mt(r.name); }),
      { col: 'total', dir: -1 });
    return '<h2 class="pt">DOM sinks</h2>' +
      '<p class="ps">Dangerous patterns worth tracing back to a source. Counts are occurrences, not confirmed bugs.</p>' +
      filterBar('') +
      table('sinks', [
        { t: 'Sev', k: 'severity', w: '80px' }, { t: 'Sink', k: 'name', w: '280px' },
        { t: 'Occurrences', k: 'total', w: '120px' }, { t: 'Files', k: 'n', w: '80px' }
      ], list, function (r) {
        return '<tr><td><span class="sev ' + esc(r.severity) + '">' + esc(r.severity) + '</span></td>' +
          '<td class="mono">' + esc(r.name) + '</td><td>' + esc(r.total) + '</td><td>' + esc(r.n) + '</td></tr>';
      });
  };

  VIEWS.params = function (q) {
    var a = agg();
    if (!a) { return emptyScope(); }
    var mt = matcher(q);
    var list = sortRows('params', rows(a.params).filter(function (r) { return mt(r.key); }),
      { col: 'total', dir: -1 });
    return '<h2 class="pt">Parameters</h2>' +
      '<p class="ps">Names harvested from query strings, request bodies and FormData. Save as a wordlist for fuzzing.</p>' +
      filterBar('') +
      table('params', [
        { t: 'Parameter', k: 'key' }, { t: 'Occurrences', k: 'total', w: '130px' },
        { t: 'Files', k: 'n', w: '90px' }
      ], list, function (r) {
        return '<tr><td class="val">' + esc(r.key) + '</td><td>' + esc(r.total || r.n) + '</td>' +
          '<td>' + esc(r.n) + '</td></tr>';
      });
  };

  VIEWS.chunks = function (q) {
    var a = agg();
    if (!a) { return emptyScope(); }
    var s = scope();
    var mt = matcher(q);
    var list = sortRows('chunks', rows(a.chunks).filter(function (r) { return mt(r.key); }),
      { col: 'key', dir: 1 });
    return '<h2 class="pt">Lazy chunks</h2>' +
      '<p class="ps">Bundle URLs predicted from webpack/vite runtime maps - code paths you have not navigated to yet. ' +
      '"Probe chunks" fetches them; each probe is a real request to the target, so only run it in scope.</p>' +
      filterBar('') +
      table('chunks', [
        { t: 'Predicted URL', k: 'key' }, { t: 'Via', k: 'via', w: '170px' },
        { t: 'Fetched', k: 'probed', w: '100px' }
      ], list, function (r) {
        var got = s && s.files[r.key];
        return '<tr><td class="val" title="' + esc(r.key) + '">' + esc(shortUrl(r.key, 86)) + '</td>' +
          '<td><span class="chip">' + esc(r.via) + '</span></td>' +
          '<td>' + (got ? '<span class="chip ac">yes</span>' : '<span class="chip">no</span>') + '</td></tr>';
      });
  };

  VIEWS.pages = function (q) {
    var a = agg();
    if (!a) { return emptyScope(); }
    var mt = matcher(q);
    var list = sortRows('pages', rows(a.pages).filter(function (r) { return mt(r.key); }),
      { col: 'n', dir: -1 });
    return '<h2 class="pt">Pages visited</h2><p class="ps">Every URL in this scope that loaded with capture on.</p>' +
      filterBar('') +
      table('pages', [
        { t: 'URL', k: 'key' }, { t: 'Title', k: 'title', w: '260px' }, { t: 'Visits', k: 'n', w: '80px' }
      ], list, function (r) {
        return '<tr><td class="val">' + esc(shortUrl(r.key, 90)) + '</td>' +
          '<td>' + esc(r.title || '-') + '</td><td>' + esc(r.n) + '</td></tr>';
      });
  };

  VIEWS.settings = function () {
    var st = S.settings;
    function row(key, label, help, kind, opts) {
      var ctl;
      if (kind === 'bool') {
        ctl = '<label class="sw"><input type="checkbox" data-set="' + key + '"' +
          (st[key] ? ' checked' : '') + '><span></span></label>';
      } else if (kind === 'select') {
        ctl = '<select class="inp" data-set="' + key + '">' + opts.map(function (o) {
          return '<option value="' + esc(o[0]) + '"' + (st[key] === o[0] ? ' selected' : '') + '>' +
            esc(o[1]) + '</option>';
        }).join('') + '</select>';
      } else {
        ctl = '<input class="inp" type="number" data-set="' + key + '" value="' + esc(st[key]) + '">';
      }
      return '<label>' + esc(label) + '<small>' + esc(help) + '</small></label>' + ctl;
    }
    return '<h2 class="pt">Settings</h2><p class="ps">Saved instantly and applied to new captures.</p>' +
      '<div class="set"><h3>Capture</h3>' +
      row('capture', 'Capture enabled', 'Master switch for all collection.', 'bool') +
      row('scopeMode', 'Scope grouping', 'How captures are bucketed.', 'select',
        [['domain', 'Registrable domain (example.com)'], ['host', 'Exact host (app.example.com)'], ['global', 'Everything in one bucket']]) +
      row('captureInline', 'Inline scripts', 'Collect <script> blocks without a src.', 'bool') +
      row('captureThirdParty', 'Third-party scripts', 'Keep scripts served from other domains.', 'bool') +
      row('storeBodies', 'Store file contents', 'Required for ZIP export and re-analysis.', 'bool') +
      '</div>' +
      '<div class="set"><h3>Analysis</h3>' +
      row('autoAnalyze', 'Auto-analyze', 'Run extraction as each file arrives.', 'bool') +
      row('followSourceMaps', 'Follow source maps', 'Download .map files to recover original sources.', 'bool') +
      row('probeChunks', 'Auto-probe lazy chunks', 'Actively request predicted chunk URLs. Sends extra traffic to the target.', 'bool') +
      row('maxFileBytes', 'Max file size (bytes)', 'Files above this are listed but not stored.', 'num') +
      '</div>' +
      '<div class="set"><h3>Noise control</h3>' +
      '<label>Excluded hosts<small>One per line. Analytics and tag managers by default.</small></label><span></span>' +
      '<textarea class="inp" id="exHosts">' + esc((st.excludeHosts || []).join('\n')) + '</textarea>' +
      '<label>Excluded URL patterns<small>One regex per line, matched against the full URL.</small></label><span></span>' +
      '<textarea class="inp" id="exPatterns">' + esc((st.excludePatterns || []).join('\n')) + '</textarea>' +
      '<span></span><button class="btn" id="saveEx">Save lists</button>' +
      '</div>' +
      '<div class="set"><h3>Danger zone</h3>' +
      '<label>Delete this scope<small>Removes every captured file and finding for ' + esc(scopeId) + '.</small></label>' +
      '<button class="btn danger" id="wipe">Delete capture</button></div>';
  };

  VIEWS.about = function () {
    return '<h2 class="pt">EveryJS v2.0.0</h2>' +
      '<p class="ps">Built by <b>0xiconic</b> for bug bounty and appsec recon.</p>' +
      '<div class="set" style="grid-template-columns:1fr"><h3>How it works</h3>' +
      '<div style="line-height:1.75;font-size:12.5px;color:var(--tx2)">' +
      '<b style="color:var(--tx)">Capture never resets.</b> Files are keyed by target scope in extension storage, ' +
      'not in the page, so navigating, reloading or closing a tab keeps everything you have collected.<br><br>' +
      '<b style="color:var(--tx)">Three collectors run together:</b> a webRequest tap that sees every script the ' +
      'browser requests (including lazy chunks, workers and iframes), a DOM scanner with a MutationObserver for ' +
      'injected scripts, and a page-world hook on fetch / XHR / WebSocket / EventSource for live API calls.<br><br>' +
      '<b style="color:var(--tx)">Analysis</b> runs on every file: endpoint extraction, 70+ secret rules with ' +
      'Shannon-entropy and placeholder filtering, DOM sink detection, parameter harvesting, and webpack/vite ' +
      'chunk prediction from runtime hash maps.<br><br>' +
      '<b style="color:var(--tx)">Scope discipline:</b> probing lazy chunks sends real requests. Only enable it ' +
      'against targets you are authorised to test.</div></div>';
  };

  /* --------------------------------------------------------- data export */

  function exportLines(name) {
    var a = agg();
    if (!a) { return []; }
    switch (name) {
      case 'endpoints': return Object.keys(a.endpoints).sort();
      case 'api': return Object.keys(a.apiCalls).sort();
      case 'params': return Object.keys(a.params).sort();
      case 'chunks': return Object.keys(a.chunks).sort();
      case 'pages': return Object.keys(a.pages).sort();
      case 'files': return fileRows().map(function (r) { return r.url; }).sort();
      case 'interesting': return rows(a.interesting).map(function (r) { return r.name + '\t' + r.value; }).sort();
      case 'sinks': return rows(a.sinks).map(function (r) { return r.severity + '\t' + r.name + '\t' + r.total; });
      case 'secrets': return rows(a.secrets).map(function (r) {
        return r.severity + '\t' + r.name + '\t' + r.value + '\t' + (r.files[0] || '');
      });
      default: return [];
    }
  }

  function download(filename, content, mime) {
    var blob = content instanceof Blob ? content : new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  }

  async function exportZip() {
    if (busy) { return; }
    var s = scope();
    if (!s) { toast('Nothing captured for this scope.', true); return; }
    busy = true;
    var btn = $('btnExport');
    btn.disabled = true;
    try {
      var a = agg();
      var ctx = {
        scope: scopeId,
        version: '2.0.0',
        summary: S.summarise(scopeId),
        files: fileRows(),
        getBody: function (h) { return S.getBody(h); },
        agg: {
          endpoints: rows(a.endpoints).map(function (r) {
            return { value: r.key, absolute: r.absolute, host: r.host, method: r.method,
              tags: r.tags, interesting: !!r.interesting, files: r.files };
          }),
          apiCalls: rows(a.apiCalls).map(function (r) {
            return { method: r.method, url: r.url, kind: r.kind, count: r.n };
          }),
          secrets: rows(a.secrets).map(function (r) {
            return { severity: r.severity, ruleId: r.ruleId, name: r.name, value: r.value,
              entropy: r.entropy, line: r.line, sample: !!r.sample, files: r.files,
              context: r.context };
          }),
          interesting: rows(a.interesting).map(function (r) {
            return { kind: r.kind, name: r.name, severity: r.severity, value: r.value, files: r.files };
          }),
          sinks: rows(a.sinks).map(function (r) {
            return { id: r.key, name: r.name, severity: r.severity, occurrences: r.total, files: r.files };
          }),
          params: rows(a.params).map(function (r) { return { name: r.key, count: r.total, files: r.n }; }),
          chunks: rows(a.chunks).map(function (r) { return { url: r.key, via: r.via }; }),
          pages: Object.keys(a.pages)
        }
      };

      var built = await window.EJ_EXPORT.buildBundle(JSZip, ctx, function (phase, i, n) {
        foot((phase === 'map' ? 'Unpacking source map ' : 'Packing ') + i + '/' + n + '\u2026');
      });

      foot('Compressing\u2026');
      var blob = await built.zip.generateAsync(
        { type: 'blob', compression: 'DEFLATE', compressionOptions: { level: 6 } },
        function (meta) { foot('Compressing ' + meta.percent.toFixed(0) + '%'); });

      var stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      download(scopeId.replace(/[^A-Za-z0-9.-]/g, '_') + '_everyjs_' + stamp + '.zip', blob);
      toast('Exported ' + built.stats.packed + ' file(s)' +
        (built.stats.recovered ? ' + ' + built.stats.recovered + ' recovered source(s)' : '') +
        ', ' + fmtBytes(blob.size) + '.');
      foot('Export complete.');
    } catch (e) {
      toast('Export failed: ' + e.message, true);
      foot('Export failed.');
    } finally {
      busy = false;
      btn.disabled = false;
    }
  }

  /* --------------------------------------------------------------- shell */

  function setCounts() {
    var sum = scope() ? S.summarise(scopeId) : null;
    var map = {
      'c-files': sum ? sum.files : 0, 'c-pages': sum ? sum.pages : 0,
      'c-endpoints': sum ? sum.endpoints : 0, 'c-api': sum ? sum.apiCalls : 0,
      'c-params': sum ? sum.params : 0, 'c-chunks': sum ? sum.chunks : 0,
      'c-secrets': scope()
        ? rows(scope().agg.secrets).filter(function (r) { return !r.sample; }).length
        : 0,
      'c-interesting': scope() ? Object.keys(scope().agg.interesting).length : 0,
      'c-sinks': scope() ? Object.keys(scope().agg.sinks).length : 0
    };
    Object.keys(map).forEach(function (k) { if ($(k)) { $(k).textContent = map[k]; } });
    $('capState').textContent = S.settings.capture ? 'capture on' : 'capture paused';
    $('capState').className = 'chip' + (S.settings.capture ? ' ac' : '');
  }

  function render(keepQuery) {
    var q = keepQuery && $('q') ? $('q').value : '';
    var fn = VIEWS[view] || VIEWS.overview;
    $('body').innerHTML = fn(q);
    if ($('q')) { $('q').value = q; $('q').focus(); }
    Array.prototype.forEach.call(document.querySelectorAll('#nav a'), function (a) {
      a.classList.toggle('on', a.dataset.view === view);
    });
    setCounts();
    bindView();
  }

  function bindView() {
    var q = $('q');
    if (q) {
      var t = null;
      q.addEventListener('input', function () {
        clearTimeout(t);
        t = setTimeout(function () { render(true); }, 180);
      });
    }
    ['onlyInteresting', 'showSamples', 'onlyFail'].forEach(function (id) {
      if ($(id)) { $(id).addEventListener('change', function () { render(true); }); }
    });
    if ($('btnCopy')) {
      $('btnCopy').addEventListener('click', function () {
        var lines = exportLines(view);
        navigator.clipboard.writeText(lines.join('\n')).then(
          function () { toast('Copied ' + lines.length + ' line(s).'); },
          function () { toast('Clipboard blocked.', true); });
      });
    }
    if ($('btnTxt')) {
      $('btnTxt').addEventListener('click', function () {
        if (view === 'secrets') {
          download(scopeId + '_secrets.csv',
            window.EJ_EXPORT.secretsCsv(rows(agg().secrets)), 'text/csv');
          return;
        }
        var lines = exportLines(view);
        download(scopeId.replace(/[^A-Za-z0-9.-]/g, '_') + '_' + view + '.txt', lines.join('\n'));
      });
    }
    Array.prototype.forEach.call(document.querySelectorAll('[data-sort]'), function (th) {
      th.addEventListener('click', function () {
        var id = th.dataset.sort, col = th.dataset.col;
        var st = sortState[id] || (sortState[id] = { col: col, dir: -1 });
        if (st.col === col) { st.dir = -st.dir; } else { st.col = col; st.dir = -1; }
        render(true);
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-reveal]'), function (el) {
      el.addEventListener('click', function () {
        if (el.dataset.shown === '1') { return; }
        el.dataset.shown = '1';
        el.textContent = el.dataset.reveal;
        el.style.color = 'var(--crit)';
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-dl]'), function (b) {
      b.addEventListener('click', async function () {
        var s = scope();
        var rec = s && s.files[b.dataset.dl];
        if (!rec || !rec.hash) { toast('No stored body for that file.', true); return; }
        var body = await S.getBody(rec.hash);
        if (body == null) { toast('Body no longer in storage.', true); return; }
        var name = 'file.js';
        try { name = (new URL(rec.url).pathname.split('/').pop() || 'file') ; } catch (e) { /* default */ }
        if (!/\.(m|c)?js(\.map)?$/i.test(name)) { name += '.js'; }
        download(name, body, 'text/javascript');
      });
    });

    // Settings controls
    Array.prototype.forEach.call(document.querySelectorAll('[data-set]'), function (el) {
      el.addEventListener('change', async function () {
        var key = el.dataset.set;
        var val = el.type === 'checkbox' ? el.checked :
          (el.type === 'number' ? parseInt(el.value, 10) : el.value);
        var r = await ask({ type: 'ej:settings', patch: (function () { var o = {}; o[key] = val; return o; })() });
        if (r && r.settings) { await S.saveSettings(r.settings); }
        toast('Saved: ' + key);
        setCounts();
      });
    });
    if ($('saveEx')) {
      $('saveEx').addEventListener('click', async function () {
        var hosts = $('exHosts').value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean);
        var pats = $('exPatterns').value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean);
        var bad = pats.filter(function (p) { try { new RegExp(p); return false; } catch (e) { return true; } });
        if (bad.length) { toast('Invalid regex: ' + bad[0], true); return; }
        await ask({ type: 'ej:settings', patch: { excludeHosts: hosts, excludePatterns: pats } });
        toast('Exclusion lists saved.');
      });
    }
    if ($('wipe')) {
      $('wipe').addEventListener('click', async function () {
        if (this.dataset.armed !== '1') {
          this.dataset.armed = '1';
          this.textContent = 'Click again to delete';
          return;
        }
        await ask({ type: 'ej:clear', scope: scopeId });
        await S.reload();
        toast('Deleted capture for ' + scopeId);
        await loadScopes();
        render();
      });
    }
  }

  async function loadScopes() {
    await S.reload();
    var list = S.listScopes();
    var sel = $('scopeSel');
    sel.innerHTML = '';
    if (!list.length) {
      sel.innerHTML = '<option value="">no captures yet</option>';
      scopeId = '';
      return;
    }
    if (!scopeId || !list.some(function (s) { return s.scope === scopeId; })) {
      scopeId = list[0].scope;
    }
    list.forEach(function (s) {
      var o = document.createElement('option');
      o.value = s.scope;
      o.textContent = s.scope + '  (' + s.files + ' files, ' + s.endpoints + ' endpoints)';
      if (s.scope === scopeId) { o.selected = true; }
      sel.appendChild(o);
    });
  }

  /* ----------------------------------------------------------- bootstrap */

  Array.prototype.forEach.call(document.querySelectorAll('#nav a'), function (a) {
    a.addEventListener('click', function () { view = a.dataset.view; render(); });
  });
  $('scopeSel').addEventListener('change', function () { scopeId = this.value; render(); });
  $('btnRefresh').addEventListener('click', async function () {
    await ask({ type: 'ej:flush' });
    await loadScopes();
    render(true);
    foot('Refreshed ' + new Date().toLocaleTimeString());
  });
  $('btnExport').addEventListener('click', exportZip);
  $('btnReanalyze').addEventListener('click', async function () {
    if (!scopeId) { return; }
    foot('Re-analyzing\u2026');
    var r = await ask({ type: 'ej:reanalyze', scope: scopeId });
    await S.reload();
    render(true);
    toast(r && r.ok ? ('Re-analyzed ' + r.analyzed + ' file(s).') : 'Re-analysis failed.', !(r && r.ok));
    foot('ready');
  });
  $('btnProbe').addEventListener('click', async function () {
    if (!scopeId) { return; }
    if (this.dataset.armed !== '1') {
      this.dataset.armed = '1';
      this.textContent = 'Confirm: send requests';
      toast('Probing sends real requests to the target. Only continue if it is in scope.');
      var self = this;
      setTimeout(function () { self.dataset.armed = '0'; self.textContent = 'Probe chunks'; }, 6000);
      return;
    }
    this.dataset.armed = '0';
    this.textContent = 'Probe chunks';
    var r = await ask({ type: 'ej:probe', scope: scopeId, limit: 500 });
    toast(r && r.ok ? ('Probing ' + r.probing + ' predicted chunk(s)\u2026') : 'Nothing to probe.');
  });

  var liveTimer = null;
  X.runtime.onMessage.addListener(function (m) {
    if (!m || m.type !== 'ej:updated') { return; }
    if (liveTimer) { return; }
    liveTimer = setTimeout(async function () {
      liveTimer = null;
      if (busy) { return; }
      await S.reload();
      setCounts();
      if (view === 'overview') { render(true); }
    }, 1600);
  });


  // Attribution banner - EveryJS by 0xiconic, MIT.
  try {
    console.log(
      '%c EveryJS %c v2.0.0 %c by 0xiconic \u00b7 MIT ',
      'background:#2BE7D6;color:#060A14;font-weight:700;border-radius:3px 0 0 3px;padding:2px 6px',
      'background:#16203A;color:#7BFFB8;padding:2px 6px',
      'background:#0C1222;color:#8296B8;border-radius:0 3px 3px 0;padding:2px 6px'
    );
  } catch (e) { /* no console */ }

  (async function start() {
    await loadScopes();
    render();
    if (params.get('action') === 'export') { setTimeout(exportZip, 400); }
    foot('ready');
  })();
})();
