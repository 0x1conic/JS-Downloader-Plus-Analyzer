/* ============================================================================
 *  EveryJS v2.0.0  -  toolbar popup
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
  var X = window.EJX;
  var $ = function (id) { return document.getElementById(id); };
  var state = { scope: null, summary: null, settings: null, tabId: null };

  function fmtBytes(b) {
    if (!b) { return '0'; }
    if (b < 1024) { return b + 'B'; }
    if (b < 1048576) { return (b / 1024).toFixed(0) + 'K'; }
    if (b < 1073741824) { return (b / 1048576).toFixed(1) + 'M'; }
    return (b / 1073741824).toFixed(2) + 'G';
  }

  function say(msg, bad) {
    var el = $('status');
    el.textContent = msg || '';
    el.style.color = bad ? '#FF8FA3' : '';
  }

  function ask(msg) {
    return new Promise(function (resolve) {
      try {
        var p = X.runtime.sendMessage(msg);
        if (p && typeof p.then === 'function') {
          p.then(resolve, function () { resolve(null); });
        } else { resolve(null); }
      } catch (e) { resolve(null); }
    });
  }

  function render() {
    var s = state.summary;
    $('scope').textContent = state.scope || 'not a web page';
    $('mode').textContent = (state.settings && state.settings.scopeMode) || 'domain';
    $('capture').checked = !!(state.settings && state.settings.capture);

    $('n-files').textContent = s ? s.files : 0;
    $('n-endpoints').textContent = s ? s.endpoints : 0;
    $('n-secrets').textContent = s ? s.secrets : 0;
    $('n-api').textContent = s ? s.apiCalls : 0;
    $('n-pages').textContent = s ? s.pages : 0;
    $('n-size').textContent = s ? fmtBytes(s.bytes) : '0';

    var crit = s ? s.criticalSecrets : 0;
    $('n-secrets').className = 'n' + (crit > 0 ? ' crit' : '');
    $('alert').hidden = !crit;
    $('alert-n').textContent = crit;

    var none = !s || !s.files;
    $('export').disabled = none;
    $('clear').disabled = none;
  }

  async function refresh() {
    var tabs = await new Promise(function (r) {
      X.tabs.query({ active: true, currentWindow: true }, function (t) { r(t || []); });
    });
    var tab = tabs[0];
    state.tabId = tab ? tab.id : null;
    var res = await ask({ type: 'ej:current', tabId: state.tabId, url: tab && tab.url });
    if (!res || !res.ok) {
      say('Background worker not reachable. Reload the extension.', true);
      return;
    }
    state.scope = res.scope;
    state.summary = res.summary;
    state.settings = res.settings;
    $('pending').textContent = res.pending ? (res.pending + ' fetching\u2026') : 'idle';
    render();
  }

  function openDash(query) {
    var url = X.getURL('src/ui/dashboard.html') +
      '?scope=' + encodeURIComponent(state.scope || '') + (query || '');
    X.tabs.create({ url: url });
    window.close();
  }

  $('capture').addEventListener('change', async function () {
    var r = await ask({ type: 'ej:settings', patch: { capture: this.checked } });
    if (r && r.settings) { state.settings = r.settings; }
    say(this.checked ? 'Capture on.' : 'Capture paused.');
  });

  $('dash').addEventListener('click', function () { openDash(''); });
  $('export').addEventListener('click', function () { openDash('&action=export'); });

  $('rescan').addEventListener('click', function () {
    if (state.tabId == null) { return; }
    X.tabs.sendMessage(state.tabId, { type: 'ej:rescan' }, function () {
      void X.runtime.lastError;      // content script may not be injected here
      say('Rescan requested.');
      setTimeout(refresh, 700);
    });
  });

  $('fetch').addEventListener('click', async function () {
    if (!state.scope) { return; }
    var r = await ask({ type: 'ej:refetch', scope: state.scope });
    say(r && r.ok ? ('Queued ' + r.queued + ' file(s).') : 'Nothing to fetch.');
    setTimeout(refresh, 900);
  });

  $('clear').addEventListener('click', async function () {
    if (!state.scope) { return; }
    if (this.dataset.armed !== '1') {
      this.dataset.armed = '1';
      this.textContent = 'Click again to confirm';
      say('This erases every capture for ' + state.scope + '.', true);
      setTimeout(function () {
        var b = document.getElementById('clear');
        b.dataset.armed = '0'; b.textContent = 'Clear scope';
      }, 4000);
      return;
    }
    await ask({ type: 'ej:clear', scope: state.scope });
    this.dataset.armed = '0';
    this.textContent = 'Clear scope';
    say('Cleared ' + state.scope + '.');
    refresh();
  });

  X.runtime.onMessage.addListener(function (m) {
    if (m && (m.type === 'ej:updated' || m.type === 'ej:settings-changed')) { refresh(); }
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

  refresh();
  setInterval(refresh, 2500);
})();
