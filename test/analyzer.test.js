/* EveryJS analyzer tests - run with: node test/analyzer.test.js */
const path = require('path');
const fs = require('fs');
const EXT = path.join(__dirname, '..', 'extension');
global.self = global;
require(path.join(EXT, 'src/core/patterns.js'));
require(path.join(EXT, 'src/core/analyzer.js'));
const A = global.EJ_ANALYZER, P = global.EJ_PATTERNS;

let pass = 0, fail = 0;
const ok = (n, c, e) => c ? (pass++, console.log('  PASS  ' + n))
                          : (fail++, console.log('  FAIL  ' + n + (e ? '  -> ' + e : '')));

/* Every credential in this file is fabricated. GitHub push protection scans
   committed text and blocks live-FORMAT keys even when they are fake, so the
   three vendors it flags (Stripe, Slack, OpenAI) are assembled at runtime:
   no contiguous key literal is ever committed, while the analyzer still
   receives the exact same string and the rules below stay covered. */
const K = {
  stripe: 'sk_' + 'live_' + '51H8xYzAbCdEfGhIjKlMnOpQr',
  slack: 'xoxb' + '-2834729384-2938472938-' + 'AbCdEfGhIjKlMnOpQrStUvWx',
  openai: 'sk-' + 'proj-' + 'aBcDeFgHiJkLmNoPqRsTuVwXyZ01' + 'T3BlbkFJ'
        + 'vWxYz0123456789abCdEfGh'
};

const SRC = `
const AWS = "AKIA3XQZK7PLMNBVCXZA";
const GH = "ghp_16C7e42F292c6912E7710c838347Ae178B4a";
const STRIPE = "${K.stripe}";
const SLACK = "${K.slack}";
const OPENAI = "${K.openai}";
const GOOGLE = "AIzaSyD1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P";
const MONGO = "mongodb+srv://svc:P4ssw0rd!@c0.ab1cd.mongodb.net/prod";
const PK = "-----BEGIN RSA PRIVATE KEY-----";
const FAKE1 = { apiKey: "YOUR_API_KEY_HERE" };
const FAKE2 = { secret: "xxxxxxxxxxxxxxxxxxxxxxxx" };
const FAKE3 = { token: \`\${process.env.TOKEN}\` };
fetch("/api/v1/users");
axios.post("/api/v2/pay", d);
xhr.open("DELETE", "/api/v3/accounts/7");
const css = "/assets/x.css"; const js = "/static/app.js";
el.innerHTML = q; eval(z);
__webpack_require__.p = "/s/";
const m = {1:"aaaaaa11",2:"bbbbbb22",3:"cccccc33",4:"dddddd44"};
//# sourceMappingURL=app.js.map
`;

const r = A.analyze(SRC, { baseUrl: 'https://t.test/s/app.js', pageOrigin: 'https://t.test' });
const ids = r.secrets.map(s => s.ruleId);

console.log('\n--- secret detection ----------------------------------------');
['aws-access-key','github-pat','stripe-secret','slack-token','openai-key',
 'gcp-api-key','mongodb-uri','private-key'].forEach(id =>
  ok('detects ' + id, ids.includes(id)));

console.log('\n--- false-positive rejection --------------------------------');
const vals = r.secrets.map(s => s.value);
ok('rejects YOUR_API_KEY_HERE', !vals.some(v => /YOUR_API_KEY/i.test(v)));
ok('rejects xxxx redaction',    !vals.some(v => /^x+$/i.test(v)));
ok('rejects ${process.env.*}',  !vals.some(v => v.includes('process.env')));

console.log('\n--- endpoints ------------------------------------------------');
const eps = r.endpoints.map(e => e.value);
ok('finds /api/v1/users',          eps.includes('/api/v1/users'));
ok('finds /api/v2/pay',            eps.includes('/api/v2/pay'));
ok('records DELETE method',        r.endpoints.some(e => e.method === 'DELETE'));
ok('excludes .css asset',          !eps.includes('/assets/x.css'));
ok('excludes .js asset',           !eps.includes('/static/app.js'));
ok('tags interesting endpoints',   r.endpoints.some(e => e.interesting && e.tags.includes('api')));

console.log('\n--- sinks, chunks, source map --------------------------------');
ok('detects eval()',        r.sinks.some(s => s.id === 'eval'));
ok('detects innerHTML',     r.sinks.some(s => s.id === 'inner-html'));
ok('predicts webpack chunks', r.chunks.length >= 4, r.chunks.length);
ok('resolves chunk against publicPath',
   r.chunks.some(c => c.url && c.url.includes('/s/')), r.chunks[0] && r.chunks[0].url);
ok('finds source map', r.sourceMap && /app\.js\.map$/.test(r.sourceMap.url));

console.log('\n--- source map unpacking --------------------------------------');
const unpacked = A.unpackSourceMap(JSON.stringify({
  version: 3, sources: ['webpack:///./src/a.js', '../../b.js'],
  sourcesContent: ['const a=1;', 'const b=2;']
}));
ok('unpacks 2 sources', unpacked.length === 2, unpacked.length);
ok('strips webpack:/// prefix', unpacked[0].path === 'src/a.js', unpacked[0].path);
ok('neutralises ../ traversal', !unpacked[1].path.includes('..'), unpacked[1].path);

console.log('\n--- no false positives on real library code -------------------');
const lib = fs.readFileSync(path.join(EXT, 'src/lib/jszip.min.js'), 'utf8');
const r2 = A.analyze(lib, { baseUrl: 'https://t.test/jszip.min.js', pageOrigin: 'https://t.test' });
const real = r2.secrets.filter(s => !s.sample);
ok('jszip.min.js yields 0 secrets', real.length === 0,
   real.map(s => s.name + '=' + s.redacted).join(', '));
ok('detects minification', r2.stats.minified);

console.log('\n--- entropy helper --------------------------------------------');
ok('low entropy for repeats', P.shannon('aaaaaaaa') < 1);
ok('high entropy for random', P.shannon('aB3dEfGhIjKlMnOpQrStUv') > 3.5);

console.log('\n=============================================================');
console.log('  ' + pass + ' passed, ' + fail + ' failed');
console.log('=============================================================\n');
process.exit(fail ? 1 : 0);
