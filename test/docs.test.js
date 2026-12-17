/* ============================================================================
 *  EveryJS v2.0.0  -  documentation + layout checks
 *  ---------------------------------------------------------------------------
 *  Author : 0xiconic   |   License : MIT - Copyright (c) 2026 0xiconic
 *
 *  Keeps README.md honest: paths resolve, versions match the manifests, anchors
 *  exist, stated browser floors agree with what the manifests enforce, and the
 *  project layout is still the one the README describes.
 *
 *      node test/docs.test.js
 * ==========================================================================*/
'use strict';

const fs = require('fs');
const path = require('path');

// README and the test environment live at the repo root; the loadable
// extension is one folder down. A referenced path may legitimately be
// relative to either, so resolve against both.
const ROOT = path.join(__dirname, '..');
const EXT = path.join(ROOT, 'extension');
const R = p => fs.readFileSync(path.join(ROOT, p), 'utf8');
const exists = p => fs.existsSync(path.join(ROOT, p)) || fs.existsSync(path.join(EXT, p));

let pass = 0, fail = 0;
const ok = (n, c, e) => c ? (pass++, console.log('  PASS  ' + n))
                          : (fail++, console.log('  FAIL  ' + n + (e ? '  -> ' + e : '')));

const chromeMf = JSON.parse(fs.readFileSync(path.join(EXT, 'manifest.json'), 'utf8'));
const geckoMf = JSON.parse(fs.readFileSync(path.join(EXT, 'manifest.firefox.json'), 'utf8'));
const version = chromeMf.version;
const ffMin = geckoMf.browser_specific_settings.gecko.strict_min_version;
const chMin = chromeMf.minimum_chrome_version;

// Filenames that live inside an exported ZIP or belong to another tool.
const NOT_REPO_PATHS = new Set([
  'endpoints.txt', 'endpoints_interesting.txt', 'api_calls.txt', 'params.txt',
  'secrets.csv', 'chunks_predicted.txt', 'dom_sinks.txt', 'pages.txt',
  'js_files.txt', 'interesting.txt', 'report.json', '_manifest.txt',
  'README.txt', 'LICENSE.txt', 'js_endpoints.txt', 'results.json',
  'package.json', 'settings.json'
]);

// Produced by the builder, so absent in a fresh checkout.
const isBuildOutput = p => p.includes('dist/') || path.basename(p).startsWith('everyjs-');

const readme = R('README.md');

console.log('\n--- README.md references ---');

const paths = new Set();
for (const m of readme.matchAll(/`([a-zA-Z0-9_./-]+\.(?:js|json|xpi|zip|png|svg|md|sh|css|html))`/g)) paths.add(m[1]);
for (const m of readme.matchAll(/`(dist\/[a-z]+)`/g)) paths.add(m[1]);
for (const m of readme.matchAll(/\]\((?!http)([A-Za-z0-9_./-]+\.md)\)/g)) paths.add(m[1]);
for (const m of readme.matchAll(/<img src="([^"]+)"/g)) paths.add(m[1]);

for (const p of [...paths].sort()) {
  if (NOT_REPO_PATHS.has(p)) continue;
  if (isBuildOutput(p)) {
    ok('path (build output): ' + p, true);
    continue;
  }
  ok('path exists: ' + p, exists(p));
}

for (const m of new Set([...readme.matchAll(/everyjs-([0-9.]+)-/g)].map(x => x[1]))) {
  ok(`version in filename ${m} === manifest ${version}`, m === version);
}

const slug = s => s.replace(/[^a-zA-Z0-9 _-]/g, '').trim().toLowerCase().replace(/\s+/g, '-');
const heads = new Set([...readme.matchAll(/^#{1,6}\s+(.+?)\s*$/gm)].map(m => slug(m[1])));
for (const m of new Set([...readme.matchAll(/\]\(#([a-z0-9_-]+)\)/g)].map(x => x[1]))) {
  ok('anchor #' + m + ' resolves', heads.has(m), [...heads].join(' '));
}

for (const m of new Set([...readme.matchAll(/(?:node|bash)\s+(tools\/[a-z.]+)/g)].map(x => x[1]))) {
  ok('command target exists: ' + m, exists(m));
}

console.log('\n--- stated requirements match the manifests ---');
const ffMajor = ffMin.split('.')[0];
ok(`README states Firefox ${ffMajor}+`, readme.includes('Firefox ' + ffMajor));
ok(`README states Chrome ${chMin}+`, readme.includes(chMin));
ok('no stale "Firefox 115" claim', !readme.includes('115'));
ok('README names the manifest floor it enforces',
   readme.includes('strict_min_version') && readme.includes('minimum_chrome_version'));

console.log('\n--- advice is current ---');
ok('README flags Kiwi Browser as archived',
   !readme.includes('Kiwi') || /archived|unmaintained|Do not use Kiwi/i.test(readme));
ok('README names a maintained Android browser', /Edge Canary/.test(readme));

console.log('\n--- demo expectations match the verified run ---');
for (const n of ['5 JS', '18 endpoint', '6 live API', '7 secret']) {
  ok('README states "' + n + '"', readme.includes(n));
}

console.log('\n--- project layout is the one the README describes ---');
ok('README.md sits at the repo root', fs.existsSync(path.join(ROOT, 'README.md')));
ok('no README.md inside the extension folder', !fs.existsSync(path.join(EXT, 'README.md')));
ok('INSTALL.md is gone (merged into README)',
   !fs.existsSync(path.join(ROOT, 'INSTALL.md')) && !fs.existsSync(path.join(EXT, 'INSTALL.md')));
ok('README does not link a removed INSTALL.md', !/INSTALL\.md/.test(readme));
ok('test environment sits at the repo root', fs.existsSync(path.join(ROOT, 'test/site/index.html')));
ok('no test folder inside the extension folder', !fs.existsSync(path.join(EXT, 'test')));
ok('extension folder is loadable (has manifest.json)', fs.existsSync(path.join(EXT, 'manifest.json')));
ok('README tells you to load the extension folder',
   /Load unpacked/.test(readme) && /`extension`/.test(readme));

console.log('\n--- attribution present ---');
// The author's GitHub handle is 0x1conic, which is NOT the display name
// 0xiconic. Guessing one from the other produces a link to the wrong profile,
// so the README and both manifests must agree on the exact URL.
const home = chromeMf.homepage_url;
ok('manifests agree on homepage_url', home === geckoMf.homepage_url,
   home + ' vs ' + geckoMf.homepage_url);
ok('homepage_url uses the real handle 0x1conic',
   home === 'https://github.com/0x1conic', home);
ok('README links the same GitHub URL', readme.includes(home), home);
ok('no link to the guessed handle github.com/0xiconic',
   !readme.includes('github.com/0xiconic') && !home.includes('github.com/0xiconic'));
ok('README.md credits 0xiconic', readme.includes('0xiconic'));
ok('LICENSE credits 0xiconic', fs.readFileSync(path.join(EXT, 'LICENSE'), 'utf8').includes('0xiconic'));
ok('no personal identifiers in docs', !/bikram|rajan|bijaya|kumal|\/home\/[a-z]+\//i.test(readme));

console.log('\n' + '='.repeat(61));
console.log('  ' + pass + ' passed, ' + fail + ' failed');
console.log('='.repeat(61) + '\n');
process.exit(fail ? 1 : 0);
