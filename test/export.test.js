/* EveryJS exporter tests - node test/export.test.js */
const path = require('path');
const EXT = path.join(__dirname, '..', 'extension');
global.self = global;
require(path.join(EXT, 'src/core/patterns.js'));
require(path.join(EXT, 'src/core/analyzer.js'));
require(path.join(EXT, 'src/core/exporter.js'));
const JSZip = require(path.join(EXT, 'src/lib/jszip.min.js'));
const E = global.EJ_EXPORT;

let pass = 0, fail = 0;
const ok = (n, c, e) => c ? (pass++, console.log('  PASS  ' + n))
                          : (fail++, console.log('  FAIL  ' + n + (e ? '  -> ' + e : '')));

console.log('\n--- zipPath safety -------------------------------------------');
ok('normal path mirrors URL',
   E.zipPath({ url: 'https://a.test/static/js/app.js', kind: 'external' }, null) === 'js/a.test/static/js/app.js',
   E.zipPath({ url: 'https://a.test/static/js/app.js', kind: 'external' }, null));
ok('query string folded into name',
   E.zipPath({ url: 'https://a.test/app.js?v=1.2', kind: 'external' }, null) === 'js/a.test/app.js__v_1.2.js',
   E.zipPath({ url: 'https://a.test/app.js?v=1.2', kind: 'external' }, null));
const trav = E.zipPath({ url: 'https://a.test/../../../etc/passwd.js', kind: 'external' }, null);
ok('path traversal neutralised', !trav.includes('..'), trav);
const nul = E.zipPath({ url: 'https://a.test/a\u0000b/c.js', kind: 'external' }, null);
ok('control chars stripped', !/\u0000/.test(nul), JSON.stringify(nul));
const used = {};
const p1 = E.zipPath({ url: 'https://a.test/x.js', kind: 'external' }, used);
const p2 = E.zipPath({ url: 'https://a.test/x.js', kind: 'external' }, used);
ok('collisions get a suffix', p1 !== p2, p1 + ' vs ' + p2);
ok('extensionless URL gets .js',
   /\.js$/.test(E.zipPath({ url: 'https://a.test/_next/static/chunks/abc123', kind: 'external' }, null)));
const longp = E.zipPath({ url: 'https://a.test/' + 'x'.repeat(400) + '.js', kind: 'external' }, null);
ok('very long path truncated', longp.length <= 200, longp.length);
ok('inline file routed to inline/',
   E.zipPath({ url: 'https://a.test/p#inline-abc-120', kind: 'inline' }, null) === 'inline/a.test/inline-abc-120.js',
   E.zipPath({ url: 'https://a.test/p#inline-abc-120', kind: 'inline' }, null));

console.log('\n--- CSV quoting ----------------------------------------------');
const csv = E.secretsCsv([{ severity: 'critical', name: 'X "quoted"', value: 'a,b', entropy: 4,
                            line: 3, files: ['https://a.test/f.js'], sample: false,
                            context: 'line1\nline2' }]);
ok('embedded quotes doubled', csv.includes('"X ""quoted"""'));
ok('commas stay inside a field', csv.includes('"a,b"'));
ok('header present', csv.split('\n')[0] === 'severity,rule,value,entropy,line,file,sample,context');

console.log('\n--- full bundle ----------------------------------------------');
const bodies = {
  h1: 'fetch("/api/v1/x");const K="ghp_16C7e42F292c6912E7710c838347Ae178B4a";',
  h2: 'console.log("inline");',
  h3: JSON.stringify({ version: 3, sources: ['webpack:///./src/secret.js'],
                       sourcesContent: ['const INTERNAL="https://internal.test/v1";'] })
};
const ctx = {
  scope: 'a.test', version: '2.0.0',
  summary: { files: 3, pages: 2, endpoints: 1, apiCalls: 1, secrets: 1, criticalSecrets: 1, params: 0, chunks: 0 },
  files: [
    { url: 'https://a.test/app.js', kind: 'external', hash: 'h1', size: 70, host: 'a.test', pages: [] },
    { url: 'https://a.test/p#inline-z-20', kind: 'inline', hash: 'h2', size: 22, host: 'a.test', pages: [] },
    { url: 'https://a.test/app.js.map', kind: 'map', hash: 'h3', size: 120, host: 'a.test', pages: [] },
    { url: 'https://a.test/gone.js', kind: 'external', hash: null, error: 'HTTP 404', pages: [] }
  ],
  getBody: async h => bodies[h] ?? null,
  agg: {
    endpoints: [{ value: '/api/v1/x', interesting: true, tags: ['api'], files: [] }],
    apiCalls: [{ method: 'GET', url: 'https://a.test/api/v1/x', kind: 'fetch', count: 1 }],
    secrets: [{ severity: 'critical', ruleId: 'github-pat', name: 'GitHub PAT',
                value: 'ghp_x', entropy: 4.1, line: 1, sample: false,
                files: ['https://a.test/app.js'], context: 'const K=...' }],
    interesting: [], sinks: [], params: [], chunks: [], pages: ['https://a.test/']
  }
};

(async () => {
  const { zip, stats } = await E.buildBundle(JSZip, ctx);
  ok('3 bodies packed', stats.packed === 3, stats.packed);
  ok('1 body missing counted', stats.missing === 1, stats.missing);
  ok('1 source recovered from map', stats.recovered === 1, stats.recovered);

  const names = Object.keys(zip.files).filter(n => !zip.files[n].dir);
  ok('js/a.test/app.js present', names.includes('js/a.test/app.js'));
  ok('inline file present', names.some(n => n.startsWith('inline/a.test/')));
  const srcName = names.find(n => n.startsWith('sources/'));
  ok('recovered source present', !!srcName, names.filter(n => n.startsWith('sources')).join());
  ['README.txt','report.json','endpoints.txt','secrets.csv','params.txt',
   'api_calls.txt','_manifest.txt','dom_sinks.txt'].forEach(f =>
    ok('report ' + f + ' present', names.includes(f)));

  const report = JSON.parse(await zip.file('report.json').async('string'));
  ok('report.json parses and names the tool', report.tool.startsWith('EveryJS'));
  ok('report.json records the scope', report.scope === 'a.test');
  ok('report.json carries findings', report.secrets.length === 1 && report.endpoints.length === 1);

  const man = await zip.file('_manifest.txt').async('string');
  ok('manifest flags the missing body', man.includes('[no body] https://a.test/gone.js'));
  const recovered = await zip.file(srcName).async('string');
  ok('recovered source has original code', recovered.includes('internal.test'), recovered);

  // Round-trip the real archive.
  const buf = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
  ok('zip generates non-empty bytes', buf.length > 300, buf.length);
  ok('zip has PK magic', buf[0] === 0x50 && buf[1] === 0x4b);
  const reread = await JSZip.loadAsync(buf);
  ok('zip re-opens cleanly',
     Object.keys(reread.files).filter(n => !reread.files[n].dir).length === names.length);
  ok('re-read content matches',
     (await reread.file('js/a.test/app.js').async('string')) === bodies.h1);

  console.log('\n=============================================================');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('=============================================================\n');
  process.exit(fail ? 1 : 0);
})();
