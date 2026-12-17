<div align="center">

<img src="extension/icons/icon-128.png" width="96" alt="EveryJS">

# EveryJS

**Capture every JavaScript file across every page you visit, then auto-extract
endpoints, live API calls, secrets and parameters.**

Browser extension for bug bounty and appsec recon.
Chrome · Edge · Brave · Opera · Vivaldi · Firefox · Safari · Android

by **[0xiconic](https://github.com/0x1conic)** · v2.0.0 · MIT

</div>

---

## Contents

- [Why v2 exists](#why-v2-exists)
- [What it finds](#what-it-finds)
- [Install](#install)
- [Checking it works](#checking-it-works)
- [Using it](#using-it)
- [How it works](#how-it-works)
- [Settings](#settings)
- [Troubleshooting](#troubleshooting)
- [Project layout](#project-layout)
- [Compared to crawl_hound](#compared-to-crawl_hound)
- [Scope and legal](#scope-and-legal)

---

## Why v2 exists

v1 kept its file list in a variable inside the content script. The content script
is destroyed on every navigation, so **the moment you clicked a link, everything
you had collected was gone.** You could only ever export the JavaScript of the
single page you were standing on.

v2 moves all state into the background store, keyed by target:

| | v1 | v2 |
|---|---|---|
| Survives navigation | ✗ wiped every page load | ✓ persisted per target |
| Survives tab close / browser restart | ✗ | ✓ |
| Sees lazy chunks, workers, iframes | ✗ DOM only | ✓ `webRequest` tap |
| Sees imperatively injected scripts | ✗ | ✓ MAIN-world hook |
| Live API calls (fetch/XHR/WS/SSE) | ✗ | ✓ |
| Endpoint extraction | ✗ | ✓ 14 extractors |
| Secret detection | ✗ | ✓ 71 rules + entropy filter |
| Source-map source recovery | ✗ | ✓ |
| Firefox | ✗ | ✓ |

Browse a target normally, ten pages or fifty, then hit export **once** and get
the whole site's JavaScript plus a full recon report.

---

## What it finds

**Attack surface**

- **Endpoints** from `fetch`, `axios`, `$.ajax`, `XHR.open`, router paths,
  template literals, GraphQL operations, `url`/`baseURL`/`endpoint` properties,
  absolute and WebSocket URLs. Tagged against 78 recon keywords (`admin`,
  `internal`, `debug`, `actuator`, `graphql`, …).
- **Live API calls** — real requests observed at runtime by hooking `fetch`,
  `XMLHttpRequest`, `WebSocket` and `EventSource`. Not guesses from source.
- **Parameters** harvested from query strings, request bodies, `FormData` and
  `URLSearchParams`. Exports as a fuzzing wordlist.
- **Lazy chunks** — bundle URLs reconstructed from webpack/Vite runtime
  `{id: contenthash}` maps and `__webpack_require__.p`. These are code paths you
  have *not* navigated to. Optionally probed.

**Findings**

- **Secrets, 71 rules.** AWS (key id, secret, session, MWS), GCP/Firebase,
  Azure (storage, SAS, AD), Alibaba, DigitalOcean, Cloudflare, Heroku ·
  GitHub (classic + fine-grained), GitLab, Bitbucket, npm, PyPI, Docker, CircleCI ·
  Stripe, Braintree, Square, Shopify, Razorpay, Adyen · Slack, Discord, Telegram,
  Twilio, SendGrid, Mailgun, Mailchimp, Postmark · OpenAI, Anthropic, HuggingFace,
  Replicate, Groq · Supabase, Algolia, Contentful, Sentry, Cloudinary, Mapbox ·
  private keys, JWTs, credential URIs, Mongo/Postgres/MySQL/Redis/Elastic DSNs,
  and entropy-gated generic key/password/secret rules.
- **DOM sinks** — `eval`, `new Function`, `innerHTML`, `document.write`,
  `insertAdjacentHTML`, string `setTimeout`, `postMessage("*")`, message
  listeners, `dangerouslySetInnerHTML`, `v-html`, `srcdoc`.
- **Interesting strings** — internal IPs and hostnames, S3/GCS/Azure buckets,
  Swagger/OpenAPI/GraphiQL paths, Spring Actuator endpoints, debug flags,
  `TODO`/`FIXME`/`INSECURE` notes, `.env`/`.pem` references.
- **Recovered sources** — if a bundle ships a `.js.map`, EveryJS downloads it and
  unpacks `sourcesContent` into a readable source tree: pre-minification code,
  original filenames, comments.

### False positives

Every secret rule runs through Shannon-entropy gating, a placeholder/token
denylist, and template-interpolation rejection. Values carrying documentation
markers (`EXAMPLE`, `YOUR_API_KEY`, long `XXXX` runs) are kept but demoted to
`low` and labelled **sample**, hidden by default. Flagged, not silently dropped.

> Baseline: 96 KB of real minified library code (`jszip.min.js`) → **0 secrets**.

Still verify before reporting. Filtering removes most noise, not all of it.

---

## Install

The loadable extension is the **`extension`** folder. Everything else in this
project — this README, the test environment — sits outside it, so the browser
never has to look at it.

### Fastest path, no build at all

Chromium browsers can load the extension folder directly. No Node, no build
step, nothing to install:

1. Open `chrome://extensions`
2. Turn on **Developer mode** (top right)
3. Click **Load unpacked**
4. Select the **`extension`** folder — the one containing `manifest.json`

That is the whole install. Skip to [Checking it works](#checking-it-works).

Build only when you want clean shippable bundles, a Firefox `.xpi`, or an
Android `.zip`.

### Building bundles (optional)

You need **Node.js 14 or newer**. Nothing else: no npm install, no bundler, no
dependencies. The builder itself runs on older Node; 14 is the floor only
because the test suite uses `??`.

```bash
cd extension
node tools/build.js
```

It produces everything and **prints the exact paths for your machine**:

```
extension/dist/
├── chrome/                      <- load this folder in Chromium browsers
├── firefox/                     <- load manifest.json from here in Firefox
├── everyjs-2.0.0-chrome.zip     <- for Android / sharing
├── everyjs-2.0.0-firefox.zip
└── everyjs-2.0.0-firefox.xpi    <- Firefox install file
```

> On Linux and macOS `bash tools/build.sh` does the same thing.
> On Windows run `node tools\build.js` in PowerShell or CMD.

### Chrome

Chrome **102 or newer** (`minimum_chrome_version` in the manifest).

1. Address bar → `chrome://extensions`
2. Toggle **Developer mode** (top right)
3. Click **Load unpacked**
4. Select `extension` (or `extension/dist/chrome` if you built bundles)
5. Pin it: puzzle icon → pin **EveryJS**

The hound icon appears in your toolbar.

### Edge · Brave · Opera · Vivaldi

Identical to Chrome, at `edge://extensions`, `brave://extensions`,
`opera://extensions` and `vivaldi://extensions`. In Edge the **Developer mode**
toggle is in the left sidebar rather than the top right.

### Firefox (desktop)

**Firefox 128 or newer is required.** EveryJS declares its page-world hook with
`world: "MAIN"`, which Mozilla shipped in Firefox 128. The manifest sets
`strict_min_version: 128.0`, so older builds refuse to install it.

Firefox needs **two** steps. People usually miss the second one and then think
the extension is broken.

**1. Load it**

1. Address bar → `about:debugging#/runtime/this-firefox`
2. Click **Load Temporary Add-on…**
3. Select `extension/dist/firefox/manifest.json` — the file, not the folder

**2. Grant site access (required)**

1. Address bar → `about:addons`
2. Click **EveryJS** → **Permissions** tab
3. Enable **Access your data for all websites**

Firefox MV3 does **not** grant host permissions at install time. Without step 2
EveryJS loads fine, shows no error, and captures **nothing**.

#### Making it survive a restart

A temporary add-on is removed when Firefox closes. For a permanent install, pick
one:

| Option | How |
|---|---|
| **Firefox Developer Edition / Nightly** | `about:config` → set `xpinstall.signatures.required` to `false`, then open `dist/everyjs-2.0.0-firefox.xpi` |
| **Self-sign via Mozilla** | `npx web-ext sign --api-key=… --api-secret=…` with an [addons.mozilla.org](https://addons.mozilla.org/developers/) account, then install the signed `.xpi` |
| **Firefox ESR with policy** | enterprise policy `ExtensionSettings` pointing at the `.xpi` |

Release Firefox will not install an unsigned `.xpi`. That is a Mozilla rule, not
something the extension can change.

### Android

Chrome for Android cannot run extensions, so you need a browser that can.

> **Do not use Kiwi Browser.** It used to be the standard recommendation, but the
> project was archived in January 2025 and receives no security updates. Its
> extension code was folded into Microsoft Edge, which is the maintained path now.

**Microsoft Edge Canary** *(recommended)* — inherited Kiwi's extension engine and
is actively maintained.

1. Copy `everyjs-2.0.0-chrome.zip` to your phone
2. Edge Canary → ⋮ → **Extensions** → **Developer options**
3. **Install from file** → pick the zip

Canary is a pre-release channel, so expect the occasional rough edge.

**Quetta / Lemur / Yandex** — Chromium forks that kept extension support. Same
flow: ⋮ → **Extensions** → enable developer mode → install from the same `.zip`.

**Firefox for Android** installs add-ons only from an **AMO collection**, so you
need a Mozilla-signed build first (see
[Making it survive a restart](#making-it-survive-a-restart)):

1. Sign the `.xpi` and add it to a collection on [addons.mozilla.org](https://addons.mozilla.org)
2. Firefox Nightly → Settings → **About Firefox Nightly** → tap the logo five
   times to unlock the debug menu
3. Settings → **Custom Add-on collection** → enter your AMO user ID and the
   collection name, then restart

This is the most work of the three. Edge Canary is the quickest route.

### Safari (macOS / iOS)

Safari needs the extension wrapped in an Xcode project, so you need macOS and
Xcode.

```bash
xcrun safari-web-extension-converter extension/dist/chrome
```

Then in Xcode: **Signing & Capabilities** → pick your team → **Run**. Enable it
in Safari → Settings → Extensions.

**Caveat:** Safari's `webRequest` support is limited, so that collector degrades.
The DOM scanner, MutationObserver, Performance API and page-world hook all still
work, so you still capture, just with slightly less coverage of background chunk
loads.

---

## Checking it works

1. Click the hound icon. The popup should show your current domain as the scope.
2. Make sure **capture** is toggled on.
3. Visit any JavaScript-heavy site. The badge count should climb.
4. Click **Dashboard**.

Or use the bundled test environment, which lives beside the extension folder:

```bash
cd test/site && python3 -m http.server 8731
```

Open `http://127.0.0.1:8731/`. It walks itself through three pages carrying
planted AWS, GitHub, Google/Firebase, Redis, MongoDB and generic API-key
credentials, a webpack chunk map, an imperatively injected script and a source
map.

The dashboard should show **5 JS files**, **18 endpoints**, **6 live API calls**
and **7 secrets**. (An eighth, a SendGrid key carrying documentation markers, is
detected but labelled *sample* and hidden by default — that is the
false-positive demotion working.)

> Every credential in these fixtures is fabricated. The vendors GitHub's push
> protection scans for are deliberately avoided in committed files, and the few
> live-format fixtures the unit tests need are assembled at runtime, so cloning
> or forking this repo never trips a secret scanner.

---

## Using it

1. Click the icon, confirm **capture is on**.
2. Browse the target. Log in. Click into every area you can reach; each route's
   lazy chunks get captured as they load.
3. Open the **Dashboard** and work through Endpoints → API calls → Secrets.
4. **Export ZIP** when done.

The popup badge shows the live file count and turns **red** when a high-impact
secret is found.

### Export layout

```
example.com_everyjs_2026-12-18T01-10-53.zip
├── js/<host>/...                 raw JS, mirroring the URL path
├── inline/<host>/...             inline <script> blocks
├── sources/<host>/...            originals recovered from .js.map
├── endpoints.txt
├── endpoints_interesting.txt     keyword-matched only
├── api_calls.txt                 runtime-observed requests
├── params.txt                    fuzzing wordlist
├── secrets.csv                   severity, value, entropy, file, line, context
├── chunks_predicted.txt
├── dom_sinks.txt
├── pages.txt · js_files.txt · interesting.txt
├── report.json                   everything, machine readable
├── _manifest.txt                 zip path -> source URL
├── README.txt
└── LICENSE.txt
```

Pipe straight into your workflow:

```bash
unzip -q example.com_everyjs_*.zip -d loot && cd loot
httpx -l endpoints_interesting.txt -sc -title
ffuf -w params.txt -u 'https://example.com/api/v1/user?FUZZ=1'
grep -ri 'internal\|staging' sources/
```

---

## How it works

```
   page world                 isolated world              background
┌────────────────┐        ┌──────────────────┐      ┌──────────────────┐
│ hook.js        │ post   │ collector.js     │ msg  │ sw.js            │
│ fetch/XHR/WS   │───────▶│ DOM + Mutation   │─────▶│ fetch · analyze  │
│ SSE · history  │ Message│ Performance API  │      │ merge · persist  │
│ appendChild    │        │ preload hints    │      └────────┬─────────┘
└────────────────┘        └──────────────────┘               │
                                                             ▼
          webRequest tap ─────────────────────────▶  chrome.storage.local
          (every script, worker, iframe, chunk)       keyed by target scope
                                                             │
                                          popup · dashboard ─┘ (readers)
```

Four independent collectors, so a script missed by one is caught by another:

| Collector | Catches |
|---|---|
| `webRequest` | every script the browser requests: chunks, workers, iframes, cross-origin |
| DOM + MutationObserver | `<script src>`, inline blocks, dynamically appended nodes |
| Performance API | scripts that loaded before the extension attached |
| MAIN-world hook | imperative `appendChild(script)`, plus live fetch/XHR/WS/SSE |

**Scope** groups captures by registrable domain (`app.shop.co.uk` → `shop.co.uk`,
using a multi-label public-suffix list). Switch to exact-host or a single global
bucket in Settings.

**Storage.** Metadata and findings are written debounced; file bodies are
deduplicated by content hash and stored once. The service worker can be torn down
at any moment, so nothing is held only in memory. Default cap 600 MB
(`unlimitedStorage`), configurable.

---

## Settings

| Setting | Default | Notes |
|---|---|---|
| Capture enabled | on | master switch |
| Scope grouping | registrable domain | or exact host / one global bucket |
| Inline scripts | on | `<script>` blocks without `src` |
| Third-party scripts | on | off = same-domain only |
| Store file contents | on | required for ZIP export and re-analysis |
| Auto-analyze | on | extract as each file arrives |
| Follow source maps | on | downloads `.js.map` |
| **Auto-probe lazy chunks** | **off** | **sends extra requests to the target** |
| Max file size | 12 MB | larger files listed, not stored |
| Excluded hosts | analytics/tag managers | editable |
| Excluded URL patterns | — | one regex per line |

---

## Troubleshooting

**Badge stays at 0**
- Firefox: you skipped the Permissions step. That is almost always it.
- Check capture is on in the popup.
- `chrome://`, `about:` and the Chrome Web Store are protected by the browser;
  no extension can read them. Test on a normal site.

**"Service worker (inactive)" in Chrome**
Normal. MV3 workers sleep and wake on demand. Nothing is lost, because all state
lives in storage, which is the whole point of v2.

**Nothing in the dashboard but the badge shows files**
Pick the right target in the scope dropdown (top left). Captures are grouped by
registrable domain.

**Export does nothing**
Your browser is blocking the download, or **Store file contents** is off in
Settings. That setting is required for ZIP export.

**Extension disappeared after restarting Firefox**
Temporary add-ons do not persist. See
[Making it survive a restart](#making-it-survive-a-restart).

**Capturing too much third-party noise**
Settings → turn off **Third-party scripts**, or add hosts and regexes to the
exclusion lists.

### Updating

Pull the new code, then rebuild if you use bundles:

```bash
cd extension && node tools/build.js
```

Then hit **Reload** on `chrome://extensions`, or re-load the temporary add-on in
Firefox. Captured data survives updates, because it lives in extension storage.

### Removing it

Remove the extension from your browser's extensions page. That deletes all
captured data with it. To clear one target but keep the extension, use
**Settings → Delete capture** in the dashboard.

---

## Project layout

```
.
├── README.md                     this file
├── .gitignore                    ignores extension/dist and macOS cruft
├── test/                         test environment, kept out of the extension
│   ├── analyzer.test.js          detection + false-positive suite
│   ├── export.test.js            ZIP integrity, path-traversal safety
│   ├── sim.js                    store persistence across simulated navigations
│   ├── docs.test.js              keeps this README honest
│   └── site/                     3-page local target with planted secrets
└── extension/                 <- load THIS folder in the browser
    ├── manifest.json             Chromium MV3
    ├── manifest.firefox.json     Firefox MV3
    ├── LICENSE
    ├── icons/
    ├── src/
    │   ├── polyfill.js           chrome.* / browser.* shim
    │   ├── core/patterns.js      all detection rules
    │   ├── core/analyzer.js      extraction engine
    │   ├── core/store.js         persistent scope-keyed store
    │   ├── core/exporter.js      ZIP + report builder
    │   ├── background/sw.js      webRequest tap, fetch queue, orchestration
    │   ├── content/collector.js  DOM scanner (isolated world)
    │   ├── content/hook.js       runtime hook (page world)
    │   └── ui/                   popup + dashboard
    └── tools/
        ├── build.js              zero-dependency builder (any OS)
        └── test.sh               runs the suite in ../test
```

The test environment deliberately lives **outside** `extension`, so "Load
unpacked" never sees planted credentials or test fixtures.

### Development

```bash
cd extension
node tools/build.js     # dist/chrome, dist/firefox, .zip + .xpi  (any OS)
bash tools/test.sh      # syntax + manifests + the full assertion suite
```

No bundler, no npm install, no dependencies. Plain ES5-compatible scripts.

The suite covers detection and false-positive behaviour, ZIP integrity and
path-traversal safety, store persistence across navigations and a simulated
service-worker restart, and the factual claims in this README.

*(The extension folder also still contains v1's `content.js`, `background.js`,
`popup.js`, `popup.html`, `test-page.html`, `verify-jszip.html`,
`create-icons.sh`, `FIXED.txt`, `SUMMARY.txt` and a root `jszip.min.js`. Nothing
references them and the builder does not ship them, so they are safe to delete.)*

---

## Compared to crawl_hound

[crawl_hound](https://github.com/w3rew0lf11/crawl_hound) is a Python BFS crawler.
It does not execute JavaScript, so it cannot see chunks loaded on interaction,
runtime API calls, or anything behind a login without replayed cookies.

EveryJS runs *inside* the browser session, so authenticated state, SPA routes and
dynamically-loaded code come for free. It ports crawl_hound's best ideas — the
webpack `{id:hash}` chunk-map prediction and the endpoint regex family — and adds
secret detection, runtime capture, source-map recovery and a UI.

The two complement each other: crawl_hound sweeps breadth without a browser,
EveryJS goes deep through one authenticated session. crawl_hound's
`js_endpoints.txt` and EveryJS's `endpoints.txt` concatenate cleanly.

---

## Scope and legal

EveryJS is a recon tool for **authorised testing only**: your own systems, or
targets covered by a bug bounty / VDP scope or a written engagement.

Passive collection only reads what the browser already fetched. Two features
generate *extra* traffic and are therefore opt-in or confirmed:

- **Auto-probe lazy chunks** — off by default.
- **Probe chunks** button — requires a second confirming click.

Captured data, including credentials, is stored unencrypted in local extension
storage. Clear a scope when you are done with it.

---

<div align="center">

**EveryJS** — MIT © 2026 **[0xiconic](https://github.com/0x1conic)**

For authorised security testing only.

</div>
