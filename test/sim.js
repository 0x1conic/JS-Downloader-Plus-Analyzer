/* Simulates the WebExtension environment and drives the real store code. */
const path = require('path');
const EXT = process.argv[2] || path.join(__dirname, "..", "extension");

const store = new Map();                       // persistent backing store
function mkChrome() {
  return {
    runtime: {
      id: 'test', lastError: null,
      getManifest: () => ({ version: '2.0.0' }),
      getURL: p => 'chrome-extension://test/' + p,
      sendMessage: () => {},
      onMessage: { addListener: () => {} },
      onInstalled: { addListener: () => {} }
    },
    storage: {
      local: {
        get(keys, cb) {
          const out = {};
          (Array.isArray(keys) ? keys : [keys]).forEach(k => {
            if (store.has(k)) out[k] = JSON.parse(store.get(k));
          });
          cb(out);
        },
        set(obj, cb) { for (const k in obj) store.set(k, JSON.stringify(obj[k])); cb && cb(); },
        remove(keys, cb) { (Array.isArray(keys) ? keys : [keys]).forEach(k => store.delete(k)); cb && cb(); }
      }
    },
    tabs: {}, action: { setBadgeText(){}, setBadgeBackgroundColor(){} }, contextMenus: {}
  };
}

// Fresh "browser session": wipe all in-memory module state, keep storage.
function freshSession() {
  for (const k of Object.keys(require.cache)) delete require.cache[k];
  global.self = global;
  delete global.EJX; delete global.EJ_STORE; delete global.EJ_PATTERNS; delete global.EJ_ANALYZER;
  global.chrome = mkChrome();
  global.browser = undefined;
  require(path.join(EXT, 'src/polyfill.js'));
  require(path.join(EXT, 'src/core/patterns.js'));
  require(path.join(EXT, 'src/core/analyzer.js'));
  require(path.join(EXT, 'src/core/store.js'));
  return global.EJ_STORE;
}

(async () => {
  let pass = 0, fail = 0;
  const ok = (name, cond, extra) => {
    if (cond) { pass++; console.log('  PASS  ' + name); }
    else { fail++; console.log('  FAIL  ' + name + (extra ? '  -> ' + extra : '')); }
  };

  console.log('\n--- 1. scope derivation -------------------------------------');
  let S = freshSession();
  await S.init();
  ok('app.shop.co.uk -> shop.co.uk',
     S.scopeFor('https://app.shop.co.uk/a', 'domain') === 'shop.co.uk',
     S.scopeFor('https://app.shop.co.uk/a', 'domain'));
  ok('a.b.example.com -> example.com',
     S.scopeFor('https://a.b.example.com/x', 'domain') === 'example.com');
  ok('host mode keeps subdomain',
     S.scopeFor('https://a.b.example.com/x', 'host') === 'a.b.example.com');
  ok('global mode buckets everything',
     S.scopeFor('https://anything.test/', 'global') === '_all');
  ok('raw IP preserved',
     S.scopeFor('https://10.0.0.5:8443/x', 'domain') === '10.0.0.5');

  console.log('\n--- 1b. non-web URLs never create a scope --------------------');
  // Regression: a lookup landing on an extension/browser page used to mint a
  // scope named after the extension id and misfile the target's captures.
  ok('chrome-extension:// rejected',
     S.scopeFor('chrome-extension://fpaafhdlefemhjeehmkdjfjpocakneah/src/ui/popup.html', 'domain') === null,
     String(S.scopeFor('chrome-extension://fpaafhdlefemhjeehmkdjfjpocakneah/x.html', 'domain')));
  ok('moz-extension:// rejected',
     S.scopeFor('moz-extension://abc-123/popup.html', 'domain') === null);
  ok('about:blank rejected',      S.scopeFor('about:blank', 'domain') === null);
  ok('chrome://extensions rejected', S.scopeFor('chrome://extensions', 'domain') === null);
  ok('file:// rejected',          S.scopeFor('file:///tmp/x.html', 'domain') === null);
  ok('data: URI rejected',        S.scopeFor('data:text/html,<p>x', 'domain') === null);
  ok('rejected even in global mode',
     S.scopeFor('chrome-extension://abc/popup.html', 'global') === null);
  ok('http still accepted',       S.scopeFor('http://a.test/x', 'domain') === 'a.test');
  ok('https still accepted',      S.scopeFor('https://a.test/x', 'domain') === 'a.test');

  console.log('\n--- 2. capture survives navigation --------------------------');
  // Page 1
  S.noteFile('example.com', { url: 'https://example.com/static/app.js', pageUrl: 'https://example.com/' });
  S.noteFile('example.com', { url: 'https://cdn.example.com/vendor.js', pageUrl: 'https://example.com/' });
  S.notePage('example.com', 'https://example.com/', 'Home');
  await S.flush();
  ok('page 1 recorded 2 files', S.summarise('example.com').files === 2);

  // Page 2 -- this is where the old extension lost everything.
  S.noteFile('example.com', { url: 'https://example.com/static/dash.js', pageUrl: 'https://example.com/dashboard' });
  S.notePage('example.com', 'https://example.com/dashboard', 'Dashboard');
  await S.flush();
  ok('after navigating, page 1 files are STILL present',
     S.summarise('example.com').files === 3, 'got ' + S.summarise('example.com').files);

  console.log('\n--- 3. capture survives worker restart ----------------------');
  S = freshSession();                        // simulates SW teardown + restart
  await S.init();
  const after = S.summarise('example.com');
  ok('all 3 files reloaded from storage', after && after.files === 3, after && after.files);
  ok('both pages reloaded', after && after.pages === 2, after && after.pages);

  console.log('\n--- 4. analysis merges across many files --------------------');
  const A = global.EJ_ANALYZER;
  const f1 = `fetch("/api/v1/users");const k="ghp_16C7e42F292c6912E7710c838347Ae178B4a";`;
  const f2 = `fetch("/api/v1/orders");axios.post("/api/v2/pay",d);el.innerHTML=x;`;
  S.mergeAnalysis('example.com', 'https://example.com/static/app.js',
    A.analyze(f1, { baseUrl: 'https://example.com/static/app.js', pageOrigin: 'https://example.com' }));
  S.mergeAnalysis('example.com', 'https://example.com/static/dash.js',
    A.analyze(f2, { baseUrl: 'https://example.com/static/dash.js', pageOrigin: 'https://example.com' }));
  await S.flush();
  const sum = S.summarise('example.com');
  ok('endpoints merged from both files', sum.endpoints >= 3, sum.endpoints);
  ok('secret counted', sum.secrets === 1, sum.secrets);
  ok('high-impact secret flagged', sum.criticalSecrets === 1, sum.criticalSecrets);

  console.log('\n--- 5. aggregate persists too -------------------------------');
  S = freshSession();
  await S.init();
  const sum2 = S.summarise('example.com');
  ok('endpoints survived restart', sum2.endpoints >= 3, sum2.endpoints);
  ok('secrets survived restart', sum2.secrets === 1, sum2.secrets);
  const sc = S.getScope('example.com', false);
  ok('DOM sink recorded', Object.keys(sc.agg.sinks).length >= 1);

  console.log('\n--- 6. body dedupe + retrieval ------------------------------');
  const body = 'console.log("x");'.repeat(50);
  const h = S.hashString(body);
  await S.putBody(h, body);
  ok('hash is stable', S.hashString(body) === h);
  ok('different content -> different hash', S.hashString(body + '!') !== h);
  S = freshSession(); await S.init();
  ok('body readable in a new session', (await S.getBody(h)) === body);

  console.log('\n--- 7. exclusion rules --------------------------------------');
  await S.saveSettings({ excludePatterns: ['/analytics/', 'hotjar'] });
  ok('default host excluded', S.isExcluded('https://www.google-analytics.com/ga.js'));
  ok('custom pattern excluded', S.isExcluded('https://x.test/analytics/track.js'));
  ok('normal file not excluded', !S.isExcluded('https://example.com/app.js'));

  console.log('\n--- 8. multi-scope isolation --------------------------------');
  S.noteFile('other.com', { url: 'https://other.com/x.js', pageUrl: 'https://other.com/' });
  await S.flush();
  ok('scopes stay separate',
     S.summarise('example.com').files === 3 && S.summarise('other.com').files === 1);
  ok('listScopes returns both', S.listScopes().length === 2);
  await S.clearScope('other.com');
  ok('clearing one scope leaves the other',
     S.listScopes().length === 1 && S.summarise('example.com').files === 3);

  console.log('\n=============================================================');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('=============================================================\n');
  process.exit(fail ? 1 : 0);
})();
