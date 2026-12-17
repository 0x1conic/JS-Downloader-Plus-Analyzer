/* ============================================================================
 *  EveryJS v2.0.0  -  cross-browser WebExtension shim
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

  var native = root.browser && root.browser.runtime ? root.browser : root.chrome;
  if (!native) { return; }

  // Firefox exposes promise-based browser.*; Chromium exposes callback-based
  // chrome.* (promise-based since MV3 for most APIs). Detect once.
  var usesPromises = !!(root.browser && root.browser.runtime && root.browser.runtime.getManifest);

  function promisify(fn, ctx) {
    return function () {
      var args = Array.prototype.slice.call(arguments);
      if (usesPromises) { return fn.apply(ctx, args); }
      return new Promise(function (resolve, reject) {
        args.push(function (res) {
          var err = native.runtime && native.runtime.lastError;
          if (err) { reject(new Error(err.message)); } else { resolve(res); }
        });
        try { fn.apply(ctx, args); } catch (e) { reject(e); }
      });
    };
  }

  var X = {
    raw: native,
    usesPromises: usesPromises,
    runtime: native.runtime,
    tabs: native.tabs,
    storage: native.storage,
    webRequest: native.webRequest,
    action: native.action || native.browserAction,
    contextMenus: native.contextMenus,
    downloads: native.downloads,
    scripting: native.scripting,
    windows: native.windows,
    alarms: native.alarms,
    permissions: native.permissions
  };

  // Promise wrappers used across the codebase.
  X.storageGet = native.storage ? promisify(native.storage.local.get, native.storage.local) : null;
  X.storageSet = native.storage ? promisify(native.storage.local.set, native.storage.local) : null;
  X.storageRemove = native.storage ? promisify(native.storage.local.remove, native.storage.local) : null;
  X.sendMessage = promisify(native.runtime.sendMessage, native.runtime);
  X.getURL = function (p) { return native.runtime.getURL(p); };

  X.tabsQuery = native.tabs ? promisify(native.tabs.query, native.tabs) : null;
  X.tabsSendMessage = native.tabs ? promisify(native.tabs.sendMessage, native.tabs) : null;
  X.tabsCreate = native.tabs ? promisify(native.tabs.create, native.tabs) : null;

  // Fire-and-forget message that never throws on "no receiver".
  X.emit = function (msg) {
    try {
      var r = native.runtime.sendMessage(msg);
      if (r && typeof r.catch === 'function') { r.catch(function () {}); }
    } catch (e) { /* no listener */ }
  };

  X.setBadge = function (tabId, text, color) {
    var a = X.action;
    if (!a) { return; }
    try {
      a.setBadgeText({ text: String(text || ''), tabId: tabId });
      if (a.setBadgeBackgroundColor) {
        a.setBadgeBackgroundColor({ color: color || '#2BE7D6', tabId: tabId });
      }
    } catch (e) { /* tab gone */ }
  };

  // Which engine are we on? Used for feature gating.
  X.engine = (function () {
    if (root.browser && root.browser.runtime && !root.chrome) { return 'gecko'; }
    if (typeof navigator !== 'undefined' && /Firefox/.test(navigator.userAgent)) { return 'gecko'; }
    if (typeof navigator !== 'undefined' && /Safari/.test(navigator.userAgent) && !/Chrome/.test(navigator.userAgent)) { return 'webkit'; }
    return 'chromium';
  })();

  root.EJX = X;
})(typeof self !== 'undefined' ? self : this);
