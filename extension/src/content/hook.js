/* ============================================================================
 *  EveryJS v2.0.0  -  runtime instrumentation (page world)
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
  if (window.__everyjsHooked) { return; }
  window.__everyjsHooked = true;

  var TAG = '__EVERYJS__';

  function report(kind, payload) {
    try {
      window.postMessage({ __everyjs: TAG, kind: kind, payload: payload }, '*');
    } catch (e) { /* non-cloneable payload */ }
  }

  function absolute(u) {
    try { return new URL(String(u), document.baseURI).href; } catch (e) { return String(u); }
  }

  /* ------------------------------------------------------------- fetch */
  try {
    var origFetch = window.fetch;
    if (typeof origFetch === 'function') {
      window.fetch = function (input, init) {
        var url, method = 'GET';
        try {
          if (typeof input === 'string') { url = input; }
          else if (input && typeof input === 'object') { url = input.url; method = input.method || method; }
          if (init && init.method) { method = init.method; }
          report('api', { url: absolute(url), method: String(method).toUpperCase(), kind: 'fetch' });
        } catch (e) { /* keep going */ }
        return origFetch.apply(this, arguments);
      };
      try {
        Object.defineProperty(window.fetch, 'name', { value: 'fetch', configurable: true });
        window.fetch.toString = function () { return 'function fetch() { [native code] }'; };
      } catch (e) { /* frozen */ }
    }
  } catch (e) { /* fetch unavailable */ }

  /* --------------------------------------------------------------- XHR */
  try {
    var XP = XMLHttpRequest.prototype;
    var origOpen = XP.open;
    var origSend = XP.send;
    XP.open = function (method, url) {
      try { this.__ejMethod = String(method || 'GET').toUpperCase(); this.__ejUrl = absolute(url); }
      catch (e) { /* ignore */ }
      return origOpen.apply(this, arguments);
    };
    XP.send = function () {
      var self = this;
      try {
        if (self.__ejUrl) {
          report('api', { url: self.__ejUrl, method: self.__ejMethod || 'GET', kind: 'xhr' });
          self.addEventListener('load', function () {
            report('api', { url: self.__ejUrl, method: self.__ejMethod || 'GET', kind: 'xhr', status: self.status });
          }, { once: true });
        }
      } catch (e) { /* ignore */ }
      return origSend.apply(this, arguments);
    };
  } catch (e) { /* XHR locked down */ }

  /* --------------------------------------------------------- WebSocket */
  try {
    var OrigWS = window.WebSocket;
    if (typeof OrigWS === 'function') {
      var WrappedWS = function (url, protocols) {
        try { report('api', { url: absolute(url), method: 'WS', kind: 'websocket' }); } catch (e) {}
        return protocols === undefined ? new OrigWS(url) : new OrigWS(url, protocols);
      };
      WrappedWS.prototype = OrigWS.prototype;
      ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach(function (k, i) {
        try { WrappedWS[k] = i; } catch (e) {}
      });
      window.WebSocket = WrappedWS;
    }
  } catch (e) { /* ignore */ }

  /* -------------------------------------------------- EventSource (SSE) */
  try {
    var OrigES = window.EventSource;
    if (typeof OrigES === 'function') {
      var WrappedES = function (url, cfg) {
        try { report('api', { url: absolute(url), method: 'SSE', kind: 'eventsource' }); } catch (e) {}
        return cfg === undefined ? new OrigES(url) : new OrigES(url, cfg);
      };
      WrappedES.prototype = OrigES.prototype;
      window.EventSource = WrappedES;
    }
  } catch (e) { /* ignore */ }

  /* ---------------------------------------------------- SPA navigation */
  try {
    ['pushState', 'replaceState'].forEach(function (fn) {
      var orig = history[fn];
      if (typeof orig !== 'function') { return; }
      history[fn] = function () {
        var r = orig.apply(this, arguments);
        try { report('route', { url: location.href }); } catch (e) {}
        return r;
      };
    });
    window.addEventListener('popstate', function () { report('route', { url: location.href }); });
    window.addEventListener('hashchange', function () { report('route', { url: location.href }); });
  } catch (e) { /* ignore */ }

  /* -------------------------------------- scripts injected imperatively */
  try {
    var origAppend = Element.prototype.appendChild;
    var origInsert = Element.prototype.insertBefore;
    function peek(node) {
      try {
        if (node && node.tagName === 'SCRIPT' && node.src) {
          report('script', { url: absolute(node.src) });
        }
      } catch (e) { /* ignore */ }
    }
    Element.prototype.appendChild = function (node) { peek(node); return origAppend.apply(this, arguments); };
    Element.prototype.insertBefore = function (node) { peek(node); return origInsert.apply(this, arguments); };
  } catch (e) { /* ignore */ }
})();
