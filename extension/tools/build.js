#!/usr/bin/env node
/* ============================================================================
 *  EveryJS v2.0.0  -  cross-platform builder
 *  ---------------------------------------------------------------------------
 *  Author  : 0xiconic   |   License : MIT - Copyright (c) 2026 0xiconic
 *
 *  Zero dependencies. Works on Windows, macOS and Linux with only Node 14+.
 *      node tools/build.js
 * ==========================================================================*/
'use strict';

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const DIST = path.join(ROOT, 'dist');
const JSZip = require(path.join(ROOT, 'src/lib/jszip.min.js'));

const PAYLOAD = [
  'src/polyfill.js',
  'src/core/patterns.js',
  'src/core/analyzer.js',
  'src/core/store.js',
  'src/core/exporter.js',
  'src/background/sw.js',
  'src/content/collector.js',
  'src/content/hook.js',
  'src/ui/popup.html',
  'src/ui/popup.js',
  'src/ui/dashboard.html',
  'src/ui/dashboard.js',
  'src/ui/ui.css',
  'src/lib/jszip.min.js',
  'icons/icon-16.png',
  'icons/icon-32.png',
  'icons/icon-48.png',
  'icons/icon-96.png',
  'icons/icon-128.png',
  'icons/icon.svg',
  'LICENSE'
];

const C = process.stdout.isTTY
  ? { d: '\x1b[2m', g: '\x1b[32m', r: '\x1b[31m', c: '\x1b[36m', b: '\x1b[1m', x: '\x1b[0m' }
  : { d: '', g: '', r: '', c: '', b: '', x: '' };

const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8')).version;
let failed = false;

function mkdirp(p) { fs.mkdirSync(p, { recursive: true }); }

function stage(target, manifestFile) {
  const out = path.join(DIST, target);
  mkdirp(out);
  let n = 0;
  for (const rel of PAYLOAD) {
    const src = path.join(ROOT, rel);
    if (!fs.existsSync(src)) { console.log(`  ${C.r}missing${C.x} ${rel}`); failed = true; continue; }
    const dst = path.join(out, rel);
    mkdirp(path.dirname(dst));
    fs.copyFileSync(src, dst);
    n++;
  }
  const manifestPath = path.join(ROOT, manifestFile);
  try {
    JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch (e) {
    console.log(`  ${C.r}invalid JSON${C.x} ${manifestFile}: ${e.message}`);
    failed = true;
    return null;
  }
  fs.copyFileSync(manifestPath, path.join(out, 'manifest.json'));
  console.log(`  ${C.g}staged${C.x} ${target.padEnd(8)} ${n + 1} files  ${C.d}dist/${target}${C.x}`);
  return out;
}

function syntaxCheck() {
  let bad = 0;
  for (const rel of PAYLOAD) {
    if (!rel.endsWith('.js') || rel.includes('jszip')) { continue; }
    try {
      execFileSync(process.execPath, ['--check', path.join(ROOT, rel)], { stdio: 'pipe' });
    } catch (e) {
      console.log(`  ${C.r}syntax error${C.x} ${rel}`);
      bad++; failed = true;
    }
  }
  if (!bad) { console.log(`  ${C.g}ok${C.x}     every script parses`); }
}

function addDir(zip, dir, base) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    const rel = path.posix.join(base, entry.name);
    if (entry.isDirectory()) { addDir(zip, abs, rel); }
    else { zip.file(rel, fs.readFileSync(abs)); }
  }
}

async function pack(dirPath, outName) {
  const zip = new JSZip();
  addDir(zip, dirPath, '');
  const buf = await zip.generateAsync({
    type: 'nodebuffer', compression: 'DEFLATE', compressionOptions: { level: 9 }
  });
  const dest = path.join(DIST, outName);
  fs.writeFileSync(dest, buf);
  console.log(`  ${C.g}packed${C.x} ${outName.padEnd(30)} ${(buf.length / 1024).toFixed(0)} KB`);
  return dest;
}

(async () => {
  console.log(`\n${C.b}${C.c}EveryJS${C.x} v${version}  ${C.d}by 0xiconic - MIT${C.x}\n`);

  console.log('staging');
  const chromeDir = stage('chrome', 'manifest.json');
  const firefoxDir = stage('firefox', 'manifest.firefox.json');

  console.log('\nchecking');
  syntaxCheck();

  console.log('\npackaging');
  if (chromeDir) { await pack(chromeDir, `everyjs-${version}-chrome.zip`); }
  if (firefoxDir) {
    await pack(firefoxDir, `everyjs-${version}-firefox.zip`);
    // Firefox installs from .xpi; it is an ordinary zip under a different name.
    fs.copyFileSync(
      path.join(DIST, `everyjs-${version}-firefox.zip`),
      path.join(DIST, `everyjs-${version}-firefox.xpi`)
    );
    console.log(`  ${C.g}packed${C.x} ${('everyjs-' + version + '-firefox.xpi').padEnd(30)} ${C.d}(same bytes, Firefox name)${C.x}`);
  }

  const abs = p => path.join(DIST, p);
  console.log(`
${C.b}Install${C.x}

${C.c}Chrome · Edge · Brave · Opera · Vivaldi${C.x}
  1. open  chrome://extensions    (edge://extensions, brave://extensions, opera://extensions)
  2. turn on  Developer mode
  3. click  Load unpacked
  4. pick  ${C.b}${abs('chrome')}${C.x}

${C.c}Firefox (desktop)${C.x}
  1. open  about:debugging#/runtime/this-firefox
  2. click  Load Temporary Add-on
  3. pick  ${C.b}${path.join(abs('firefox'), 'manifest.json')}${C.x}
  4. open  about:addons  ->  EveryJS  ->  Permissions  ->  allow access to all sites
     (without step 4 Firefox grants no host access and nothing is captured)

${C.c}Android${C.x}
  Edge Canary (or Quetta / Lemur / Yandex):
    menu -> Extensions -> Developer options -> install from file
    ${C.b}${abs('everyjs-' + version + '-chrome.zip')}${C.x}
  (Kiwi Browser was archived in January 2025 - do not use it)

${C.c}Safari (macOS)${C.x}
  xcrun safari-web-extension-converter ${abs('chrome')}

${C.d}Full guide: ${path.join(ROOT, '..', 'README.md')}${C.x}
`);

  if (failed) { console.log(`${C.r}build finished with problems${C.x}\n`); process.exit(1); }
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
