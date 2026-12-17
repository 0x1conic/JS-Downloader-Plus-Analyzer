/* ============================================================================
 *  EveryJS v2.0.0  -  detection ruleset (secrets, endpoints, sinks)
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

  /* ---------------------------------------------------------------- utils */

  function shannon(str) {
    if (!str) { return 0; }
    var freq = Object.create(null), i, c, h = 0, p;
    for (i = 0; i < str.length; i++) {
      c = str[i];
      freq[c] = (freq[c] || 0) + 1;
    }
    for (c in freq) {
      p = freq[c] / str.length;
      h -= p * Math.log2(p);
    }
    return h;
  }

  // Values that look like secrets but are documentation / placeholders.
  var PLACEHOLDER_RE = /^(?:x+|y+|z+|a+|0+|1+|\.+|-+|_+)$/i;

  // Unambiguous sample markers - safe to match anywhere inside the value.
  var SAMPLE_MARKERS = [
    'example', 'placeholder', 'changeme', 'change_me', 'yourapikey', 'your_api_key',
    'your-api-key', 'yourkey', 'your_key', 'youraccount', 'your_token', 'api_key_here',
    'secret_here', 'token_here', 'notasecret', 'redacted', 'insertyour', 'enter_your',
    'lorem', 'ipsum', 'deadbeef', 'xxxxxxxx', 'aaaaaaaa', '00000000', '12345678',
    'replaceme', 'dummy', 'fakekey', 'test_key', 'sample_key'
  ];

  // Generic words - only count when they stand alone as a token, otherwise
  // they shred legitimate random strings (e.g. 'abcd' inside a live Stripe key).
  var PLACEHOLDER_TOKENS = [
    'your', 'yours', 'sample', 'test', 'testing', 'demo', 'dummy', 'insert',
    'replace', 'todo', 'fixme', 'xxx', 'xxxx', 'abcd', '1234', 'foobar', 'foo',
    'bar', 'baz', 'default', 'undefined', 'null', 'none', 'empty', 'false',
    'true', 'mykey', 'asdf', 'qwerty', 'password', 'secret', 'key', 'token'
  ];
  function splitTokens(v) {
    return v.replace(/([a-z0-9])([A-Z])/g, '$1 $2').split(/[^A-Za-z0-9]+/);
  }

  function looksPlaceholder(v, lenient) {
    if (!v) { return true; }
    var low = v.toLowerCase();
    if (PLACEHOLDER_RE.test(v)) { return true; }
    // Template interpolation / env lookups are never literal secrets.
    if (/\$\{|<%|\{\{|process\.env|import\.meta\.env|%[A-Z_]+%/.test(v)) { return true; }
    if (/^(.)\1+$/.test(v)) { return true; }
    // A long run of one character is a redaction, not a secret.
    if (!lenient && /(.)\1{7,}/.test(v)) { return true; }

    // `lenient` rules have an unforgeable prefix, so a documentation marker is
    // not grounds to hide them - isSampleValue() labels those instead.
    if (lenient) { return false; }

    var i;
    for (i = 0; i < SAMPLE_MARKERS.length; i++) {
      if (low.indexOf(SAMPLE_MARKERS[i]) !== -1) { return true; }
    }

    var parts = splitTokens(v).filter(Boolean).map(function (x) { return x.toLowerCase(); });
    for (i = 0; i < parts.length; i++) {
      if (PLACEHOLDER_TOKENS.indexOf(parts[i]) !== -1) { return true; }
    }
    return false;
  }

  // Does the value carry a documentation marker even though its shape is valid?
  function isSampleValue(v) {
    if (!v) { return false; }
    var low = v.toLowerCase();
    for (var i = 0; i < SAMPLE_MARKERS.length; i++) {
      if (low.indexOf(SAMPLE_MARKERS[i]) !== -1) { return true; }
    }
    return /(.)\1{7,}/.test(v);
  }

  // Minified identifier soup, hex colours, CSS, base64 images, etc.
  function looksLikeCode(v) {
    if (/^(?:#[0-9a-f]{3,8}|rgba?\(|url\(|data:)/i.test(v)) { return true; }
    if (/[;{}()\[\]<>]/.test(v) && !/^[A-Za-z0-9_\-+/=.:]+$/.test(v)) { return true; }
    return false;
  }

  /* -------------------------------------------------------------- secrets */
  /* severity: critical | high | medium | low
   * group   : capture group holding the raw secret (0 = whole match)
   * entropy : minimum Shannon entropy required of the captured value
   * ctx     : optional regex the surrounding ~80 chars must satisfy
   */
  var SECRETS = [
    /* --- cloud providers ------------------------------------------------ */
    { id: 'aws-access-key', strong: true, name: 'AWS Access Key ID', severity: 'critical', group: 0,
      re: /\b((?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA)[A-Z0-9]{16})\b/ },
    { id: 'aws-secret-key', strong: true, name: 'AWS Secret Access Key', severity: 'critical', group: 1, entropy: 4.2,
      re: /aws[_\-. ]?(?:secret|sec)?[_\-. ]?(?:access)?[_\-. ]?key[\"']?\s*[:=]\s*[\"']([A-Za-z0-9/+=]{40})[\"']/i },
    { id: 'aws-session-token', strong: true, name: 'AWS Session Token', severity: 'critical', group: 1, entropy: 4.5,
      re: /aws[_\-. ]?session[_\-. ]?token[\"']?\s*[:=]\s*[\"']([A-Za-z0-9/+=]{100,})[\"']/i },
    { id: 'aws-mws', strong: true, name: 'AWS MWS Auth Token', severity: 'high', group: 0,
      re: /amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i },
    { id: 'gcp-api-key', strong: true, name: 'Google API Key', severity: 'high', group: 0,
      re: /\bAIza[0-9A-Za-z\-_]{35}/ },
    { id: 'gcp-oauth-id', strong: true, name: 'Google OAuth Client ID', severity: 'medium', group: 0,
      re: /\b[0-9]+-[0-9a-z_]{20,}\.apps\.googleusercontent\.com\b/i },
    { id: 'gcp-oauth-secret', strong: true, name: 'Google OAuth Client Secret', severity: 'critical', group: 0,
      re: /\bGOCSPX-[A-Za-z0-9_\-]{28}\b/ },
    { id: 'gcp-service-account', strong: true, name: 'GCP Service Account Key', severity: 'critical', group: 0,
      re: /\"type\"\s*:\s*\"service_account\"/ },
    { id: 'azure-storage-conn', strong: true, name: 'Azure Storage Connection String', severity: 'critical', group: 0,
      re: /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{66,}/ },
    { id: 'azure-sas', strong: true, name: 'Azure SAS Token', severity: 'high', group: 0,
      re: /[?&]sig=[A-Za-z0-9%+/=]{40,}&?(?:se|sp|sv)=/ },
    { id: 'azure-ad-secret', name: 'Azure AD Client Secret', severity: 'critical', group: 1, entropy: 4.0,
      re: /(?:client[_\-]?secret)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9~._\-]{34,44})[\"']/i },
    { id: 'alibaba-key', strong: true, name: 'Alibaba Cloud AccessKey', severity: 'critical', group: 0,
      re: /\bLTAI[A-Za-z0-9]{12,20}\b/ },
    { id: 'heroku-key', strong: true, name: 'Heroku API Key', severity: 'high', group: 1,
      re: /heroku[_\-. ]?(?:api[_\-. ]?)?key[\"']?\s*[:=]\s*[\"']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[\"']/i },
    { id: 'digitalocean-token', strong: true, name: 'DigitalOcean Token', severity: 'critical', group: 0,
      re: /\bdo[pousr]_v1_[a-f0-9]{64}\b/ },
    { id: 'cloudflare-token', name: 'Cloudflare API Token', severity: 'high', group: 1, entropy: 4.0,
      re: /cloudflare[_\-. ]?(?:api[_\-. ]?)?(?:token|key)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-]{37,45})[\"']/i },

    /* --- source control / CI -------------------------------------------- */
    { id: 'github-pat', strong: true, name: 'GitHub Personal Access Token', severity: 'critical', group: 0,
      re: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/ },
    { id: 'github-fine-grained', strong: true, name: 'GitHub Fine-Grained PAT', severity: 'critical', group: 0,
      re: /\bgithub_pat_[A-Za-z0-9_]{80,}\b/ },
    { id: 'gitlab-pat', strong: true, name: 'GitLab Personal Access Token', severity: 'critical', group: 0,
      re: /\bglpat-[A-Za-z0-9_\-]{20,}\b/ },
    { id: 'gitlab-runner', strong: true, name: 'GitLab Runner Token', severity: 'high', group: 0,
      re: /\bGR1348941[A-Za-z0-9_\-]{20,}\b/ },
    { id: 'bitbucket-token', name: 'Bitbucket Token', severity: 'high', group: 1, entropy: 3.8,
      re: /bitbucket[_\-. ]?(?:client[_\-. ]?)?(?:secret|token)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-]{30,})[\"']/i },
    { id: 'npm-token', strong: true, name: 'npm Access Token', severity: 'critical', group: 0,
      re: /\bnpm_[A-Za-z0-9]{36}\b/ },
    { id: 'pypi-token', strong: true, name: 'PyPI Upload Token', severity: 'critical', group: 0,
      re: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b/ },
    { id: 'dockerhub-token', strong: true, name: 'Docker Hub Token', severity: 'high', group: 0,
      re: /\bdckr_pat_[A-Za-z0-9_\-]{20,}\b/ },
    { id: 'circleci-token', name: 'CircleCI Token', severity: 'high', group: 1, entropy: 3.5,
      re: /circle[_\-. ]?ci[_\-. ]?token[\"']?\s*[:=]\s*[\"']([a-f0-9]{40})[\"']/i },

    /* --- payments -------------------------------------------------------- */
    { id: 'stripe-secret', strong: true, name: 'Stripe Secret Key (LIVE)', severity: 'critical', group: 0,
      re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/ },
    { id: 'stripe-test', strong: true, name: 'Stripe Test Key', severity: 'low', group: 0,
      re: /\b(?:sk|rk)_test_[A-Za-z0-9]{20,}\b/ },
    { id: 'stripe-publishable', strong: true, name: 'Stripe Publishable Key', severity: 'low', group: 0,
      re: /\bpk_live_[A-Za-z0-9]{20,}\b/ },
    { id: 'paypal-braintree', strong: true, name: 'Braintree Access Token', severity: 'critical', group: 0,
      re: /\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b/ },
    { id: 'square-token', strong: true, name: 'Square Access Token', severity: 'critical', group: 0,
      re: /\b(?:sq0atp|sq0csp|EAAA)[A-Za-z0-9_\-]{22,}\b/ },
    { id: 'shopify-token', strong: true, name: 'Shopify Access Token', severity: 'critical', group: 0,
      re: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/ },
    { id: 'razorpay-key', strong: true, name: 'Razorpay Key', severity: 'high', group: 0,
      re: /\brzp_(?:live|test)_[A-Za-z0-9]{14,}\b/ },
    { id: 'adyen-key', strong: true, name: 'Adyen API Key', severity: 'critical', group: 0,
      re: /\bAQE[A-Za-z0-9+/=]{60,}\b/ },

    /* --- messaging / comms ---------------------------------------------- */
    { id: 'slack-token', strong: true, name: 'Slack Token', severity: 'critical', group: 0,
      re: /\bxox[abprs]-(?:[0-9A-Za-z]{10,48}-?){2,}\b/ },
    { id: 'slack-webhook', strong: true, name: 'Slack Webhook URL', severity: 'high', group: 0,
      re: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]{8,}\/B[A-Za-z0-9_]{8,}\/[A-Za-z0-9_]{24}/ },
    { id: 'discord-bot', strong: true, name: 'Discord Bot Token', severity: 'critical', group: 0,
      re: /\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}\b/ },
    { id: 'discord-webhook', strong: true, name: 'Discord Webhook', severity: 'high', group: 0,
      re: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,21}\/[A-Za-z0-9_\-]{60,}/ },
    { id: 'telegram-bot', strong: true, name: 'Telegram Bot Token', severity: 'high', group: 0,
      re: /\b\d{8,12}:AA[A-Za-z0-9_\-]{32,35}\b/ },
    { id: 'twilio-sid', strong: true, name: 'Twilio Account SID', severity: 'medium', group: 0,
      re: /\bAC[a-f0-9]{32}\b/ },
    { id: 'twilio-key', strong: true, name: 'Twilio API Key', severity: 'critical', group: 0,
      re: /\bSK[a-f0-9]{32}\b/ },
    { id: 'sendgrid-key', strong: true, name: 'SendGrid API Key', severity: 'critical', group: 0,
      re: /\bSG\.[A-Za-z0-9_\-]{20,24}\.[A-Za-z0-9_\-]{39,43}\b/ },
    { id: 'mailgun-key', strong: true, name: 'Mailgun API Key', severity: 'critical', group: 0,
      re: /\bkey-[0-9a-f]{32}\b/ },
    { id: 'mailchimp-key', strong: true, name: 'Mailchimp API Key', severity: 'high', group: 0,
      re: /\b[0-9a-f]{32}-us\d{1,2}\b/ },
    { id: 'postmark-token', strong: true, name: 'Postmark Server Token', severity: 'high', group: 1,
      re: /postmark[_\-. ]?(?:server[_\-. ]?)?token[\"']?\s*[:=]\s*[\"']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[\"']/i },

    /* --- AI / LLM providers --------------------------------------------- */
    { id: 'openai-key', strong: true, name: 'OpenAI API Key', severity: 'critical', group: 0,
      re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}T3BlbkFJ[A-Za-z0-9_\-]{16,}/ },
    { id: 'anthropic-key', strong: true, name: 'Anthropic API Key', severity: 'critical', group: 0,
      re: /\bsk-ant-(?:api\d{2}|sid\d{2})-[A-Za-z0-9_\-]{80,}\b/ },
    { id: 'huggingface-token', strong: true, name: 'HuggingFace Token', severity: 'high', group: 0,
      re: /\bhf_[A-Za-z0-9]{34,}\b/ },
    { id: 'replicate-token', strong: true, name: 'Replicate API Token', severity: 'high', group: 0,
      re: /\br8_[A-Za-z0-9]{37,}\b/ },
    { id: 'groq-key', strong: true, name: 'Groq API Key', severity: 'high', group: 0,
      re: /\bgsk_[A-Za-z0-9]{40,}\b/ },

    /* --- backend-as-a-service ------------------------------------------- */
    { id: 'firebase-api-key', strong: true, name: 'Firebase Web API Key', severity: 'medium', group: 1,
      re: /apiKey[\"']?\s*:\s*[\"'](AIza[0-9A-Za-z\-_]{35})[\"']/ },
    { id: 'firebase-db-url', strong: true, name: 'Firebase Realtime DB URL', severity: 'medium', group: 0,
      re: /https:\/\/[a-z0-9-]+(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)/i },
    { id: 'firebase-messaging', name: 'Firebase Messaging Sender ID', severity: 'low', group: 1,
      re: /messagingSenderId[\"']?\s*:\s*[\"'](\d{9,16})[\"']/ },
    { id: 'supabase-service-key', strong: true, name: 'Supabase Service Role JWT', severity: 'critical', group: 0,
      re: /eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]*?c2VydmljZV9yb2xl[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]{20,}/ },
    { id: 'supabase-url', strong: true, name: 'Supabase Project URL', severity: 'low', group: 0,
      re: /https:\/\/[a-z0-9]{20}\.supabase\.(?:co|in)/ },
    { id: 'algolia-admin-key', name: 'Algolia Admin API Key', severity: 'critical', group: 1, entropy: 3.5,
      re: /algolia[_\-. ]?(?:admin[_\-. ]?)?(?:api[_\-. ]?)?key[\"']?\s*[:=]\s*[\"']([a-f0-9]{32})[\"']/i },
    { id: 'contentful-token', name: 'Contentful Delivery Token', severity: 'medium', group: 1, entropy: 4.0,
      re: /contentful[_\-. ]?(?:access[_\-. ]?)?token[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-]{40,})[\"']/i },
    { id: 'sentry-dsn', strong: true, name: 'Sentry DSN', severity: 'low', group: 0,
      re: /https:\/\/[0-9a-f]{32}@(?:[a-z0-9.\-]+\.)?(?:ingest\.)?sentry\.io\/\d+/i },
    { id: 'cloudinary-url', strong: true, name: 'Cloudinary Credentials URL', severity: 'critical', group: 0,
      re: /cloudinary:\/\/[0-9]{10,}:[A-Za-z0-9_\-]{20,}@[a-z0-9_\-]+/ },

    /* --- maps / analytics ------------------------------------------------ */
    { id: 'mapbox-secret', strong: true, name: 'Mapbox Secret Token', severity: 'high', group: 0,
      re: /\bsk\.eyJ1Ijoi[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b/ },
    { id: 'recaptcha-secret', name: 'reCAPTCHA Secret Key', severity: 'high', group: 1,
      re: /recaptcha[_\-. ]?secret(?:[_\-. ]?key)?[\"']?\s*[:=]\s*[\"'](6[A-Za-z0-9_\-]{38,})[\"']/i },

    /* --- generic credentials --------------------------------------------- */
    { id: 'private-key', strong: true, name: 'Private Key Block', severity: 'critical', group: 0,
      re: /-----BEGIN(?:\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED))?\s+PRIVATE KEY(?:\s+BLOCK)?-----/ },
    { id: 'jwt', strong: true, name: 'JSON Web Token', severity: 'medium', group: 0,
      re: /\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{10,}/ },
    { id: 'basic-auth-url', strong: true, name: 'Credentials In URL', severity: 'critical', group: 0,
      re: /\b(?:https?|ftp|ssh|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/[^\/\s:@\"']{1,64}:[^\/\s:@\"']{3,64}@[^\s\/\"'<>]+/ },
    { id: 'authorization-header', name: 'Hardcoded Authorization Header', severity: 'high', group: 1, entropy: 3.3,
      re: /[\"']?authorization[\"']?\s*[:=]\s*[\"'](?:Bearer|Basic|Token)\s+([A-Za-z0-9_\-+/=.]{16,})[\"']/i },
    { id: 'generic-api-key', name: 'Generic API Key', severity: 'high', group: 2, entropy: 3.6,
      re: /\b((?:api|app|access|client|auth|private|secret|encryption|signing)[_\-]?(?:key|token|secret|password|pwd|credential)s?)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=.~]{16,120})[\"']/i },
    { id: 'generic-password', name: 'Hardcoded Password', severity: 'high', group: 2, entropy: 2.8,
      re: /\b(passwd|password|pwd|passphrase|db[_\-]?pass)[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,64})[\"']/i },
    { id: 'generic-secret', name: 'Generic Secret', severity: 'high', group: 2, entropy: 3.6,
      re: /\b(secret|token|session[_\-]?key|jwt[_\-]?secret|cookie[_\-]?secret)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=.~]{16,120})[\"']/i },

    /* --- datastores ------------------------------------------------------ */
    { id: 'mongodb-uri', strong: true, name: 'MongoDB Connection URI', severity: 'critical', group: 0,
      re: /mongodb(?:\+srv)?:\/\/[^\s\"'<>]{10,}/ },
    { id: 'postgres-uri', strong: true, name: 'PostgreSQL Connection URI', severity: 'critical', group: 0,
      re: /postgres(?:ql)?:\/\/[^\s\"'<>]{10,}/ },
    { id: 'mysql-uri', strong: true, name: 'MySQL Connection URI', severity: 'critical', group: 0,
      re: /mysql:\/\/[^\s\"'<>]{10,}/ },
    { id: 'redis-uri', strong: true, name: 'Redis Connection URI', severity: 'high', group: 0,
      re: /redis(?:s)?:\/\/[^\s\"'<>]{8,}/ },
    { id: 'elastic-url', strong: true, name: 'Elasticsearch With Credentials', severity: 'critical', group: 0,
      re: /https?:\/\/[^\s:@\"']+:[^\s:@\"']+@[^\s\"'<>]*(?:elastic|es)[^\s\"'<>]*:\d{2,5}/i }
  ];

  /* ------------------------------------------------------------ endpoints */

  var ENDPOINTS = [
    { id: 'absolute-url', group: 0, re: /\bhttps?:\/\/[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}/ },
    { id: 'websocket-url', group: 0, re: /\bwss?:\/\/[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}/ },
    { id: 'quoted-path', group: 1, re: /[\"'`](\/(?!\/)[A-Za-z0-9_\-./%{}:$]{1,180})[\"'`]/ },
    { id: 'relative-path', group: 1, re: /[\"'`](\.\.?\/[A-Za-z0-9_\-./%]{2,180})[\"'`]/ },
    { id: 'fetch-call', group: 1, re: /\bfetch\(\s*[\"'`]([^\"'`]{1,300})[\"'`]/ },
    { id: 'axios-call', group: 2, re: /\baxios\s*\.\s*(get|post|put|patch|delete|head|options|request)\s*\(\s*[\"'`]([^\"'`]{1,300})[\"'`]/i },
    { id: 'axios-config', group: 1, re: /\baxios\s*\(\s*\{[^}]{0,200}?url\s*:\s*[\"'`]([^\"'`]{1,300})[\"'`]/i },
    { id: 'jquery-ajax', group: 1, re: /\$\s*\.\s*(?:ajax|get|post|getJSON|load)\s*\(\s*\{?\s*(?:url\s*:\s*)?[\"'`]([^\"'`]{1,300})[\"'`]/ },
    { id: 'xhr-open', group: 2, re: /\.open\s*\(\s*[\"'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"'`]\s*,\s*[\"'`]([^\"'`]{1,300})[\"'`]/i },
    { id: 'url-property', group: 2, re: /\b(url|uri|href|baseURL|baseUrl|basePath|apiUrl|apiURL|apiBase|endpoint|endPoint|path|action|src)\s*:\s*[\"'`]([^\"'`\s]{3,300})[\"'`]/ },
    { id: 'template-url', group: 1, re: /`([^`\n]{0,120}\$\{[^}`]{1,80}\}[^`\n]{0,120}\/[^`\n]{0,120})`/ },
    { id: 'router-path', group: 1, re: /\bpath\s*:\s*[\"'`](\/[^\"'`]{0,180})[\"'`]/ },
    { id: 'graphql-op', group: 2, re: /\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{2,60})\s*[({]/ },
    { id: 'api-fragment', group: 0, re: /\b(?:\/|\\\/)(?:api|rest|graphql|gql|v\d{1,2}|internal|admin|private|_next\/data|wp-json)(?:\/[A-Za-z0-9_\-.{}:%]+){0,8}/ }
  ];

  // Static assets we never want in the endpoint list.
  var STATIC_EXT_RE = /\.(?:css|scss|less|png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|woff2?|ttf|eot|otf|mp[34]|m4[av]|ogg|wav|flac|webm|avi|mov|mkv|pdf|zip|t?gz|rar|7z|bz2|xz|exe|dmg|apk|ipa|deb|rpm|docx?|xlsx?|pptx?|csv|md|yml|yaml|lock)(?:[?#].*)?$/i;

  // Things that pass the path regex but are not endpoints.
  var ENDPOINT_NOISE_RE = new RegExp([
    '^/+$',
    '^/[*+?^$|\\\\]',                 // regex literals that start with /
    '^//',                            // protocol-relative handled separately
    '^/\\s*$',
    '^/(?:[A-Za-z]:)?$',
    '^/n$|^/t$|^/r$',                 // escape fragments
    '^/(?:0|1|true|false|null)$'
  ].join('|'));

  var INTERESTING_KEYWORDS = [
    'admin', 'api', 'auth', 'login', 'logout', 'register', 'signup', 'signin',
    'token', 'oauth', 'sso', 'saml', 'jwt', 'session', 'password', 'passwd',
    'reset', 'forgot', 'verify', 'otp', '2fa', 'mfa',
    'user', 'users', 'account', 'profile', 'me', 'whoami',
    'upload', 'download', 'file', 'import', 'export', 'backup', 'dump',
    'debug', 'test', 'dev', 'staging', 'internal', 'private', 'secret',
    'config', 'settings', 'env', 'graphql', 'gql', 'rpc', 'soap',
    'payment', 'billing', 'invoice', 'order', 'checkout', 'subscription',
    'delete', 'remove', 'drop', 'execute', 'exec', 'eval', 'proxy', 'redirect',
    'callback', 'webhook', 'console', 'manage', 'dashboard', 'actuator',
    'swagger', 'openapi', 'v1', 'v2', 'v3', 'beta', 'legacy', 'health', 'metrics'
  ];

  /* ---------------------------------------------------- webpack / chunks */

  var CHUNKS = [
    { id: 'dynamic-import', group: 1, re: /\bimport\(\s*[\"']([^\"']+\.m?js)[\"']\s*\)/ },
    { id: 'webpack-public-path', group: 1, re: /__webpack_require__\.p\s*\+\s*[\"']([^\"']+\.js)[\"']/ },
    { id: 'async-chunk', group: 1, re: /[\"']([A-Za-z0-9_\-./]+\.async\.js)[\"']/ },
    { id: 'umi-chunk', group: 1, re: /[\"'](p__[A-Za-z0-9_]+)[\"']/ },
    { id: 'script-src-concat', group: 1, re: /\bsrc\s*=\s*[^;]{0,80}?[\"']([A-Za-z0-9_\-./]+\.(?:chunk|async)\.js)[\"']/ },
    { id: 'vite-preload', group: 1, re: /__vitePreload\([^,]+,\s*\[([^\]]+)\]/ }
  ];

  // Maps of {chunkId: "contenthash"} emitted by webpack's runtime.
  var WEBPACK_ID_HASH_MAP_RE = /\{(?:\s*[\"']?[0-9]{1,6}[\"']?\s*:\s*[\"'][0-9a-f]{6,32}[\"']\s*,?\s*){3,}\}/;
  var WEBPACK_ID_HASH_ENTRY_RE = /[\"']?([0-9]{1,6})[\"']?\s*:\s*[\"']([0-9a-f]{6,32})[\"']/;
  var WEBPACK_PUBLIC_PATH_RE = /__webpack_require__\.p\s*=\s*[\"']([^\"']*)[\"']/;

  // Framework bundles: lots of noise, rarely app-specific endpoints.
  var FRAMEWORK_RE = /^(?:vendors?|runtime|umi|polyfills?|react(?:-dom)?|redux|moment|antd|lodash|core-js|regenerator|webpack|rolldown|jquery|angular|vue|svelte|three|chart|d3|bootstrap|tailwind|zone|rxjs|babel|es\d{4})[-._]/i;

  var SOURCEMAP_RE = /\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/;

  /* ------------------------------------------------------------- dom sinks */

  var SINKS = [
    { id: 'eval', name: 'eval()', severity: 'high', re: /\beval\s*\(/ },
    { id: 'function-ctor', name: 'new Function()', severity: 'high', re: /\bnew\s+Function\s*\(/ },
    { id: 'inner-html', name: 'innerHTML assignment', severity: 'medium', re: /\.innerHTML\s*=/ },
    { id: 'outer-html', name: 'outerHTML assignment', severity: 'medium', re: /\.outerHTML\s*=/ },
    { id: 'insert-adjacent', name: 'insertAdjacentHTML()', severity: 'medium', re: /\.insertAdjacentHTML\s*\(/ },
    { id: 'document-write', name: 'document.write()', severity: 'medium', re: /document\s*\.\s*write(?:ln)?\s*\(/ },
    { id: 'settimeout-string', name: 'setTimeout with string', severity: 'high', re: /set(?:Timeout|Interval)\s*\(\s*[\"'`]/ },
    { id: 'location-assign', name: 'location assignment', severity: 'medium', re: /(?:window\.)?location\s*(?:\.\s*(?:href|replace|assign)\s*)?=/ },
    { id: 'postmessage-send', name: 'postMessage("*")', severity: 'medium', re: /\.postMessage\s*\([^,)]{1,120},\s*[\"'`]\*[\"'`]\s*\)/ },
    { id: 'postmessage-listener', name: 'message listener', severity: 'medium', re: /addEventListener\s*\(\s*[\"'`]message[\"'`]/ },
    { id: 'dangerously-set', name: 'dangerouslySetInnerHTML', severity: 'medium', re: /dangerouslySetInnerHTML/ },
    { id: 'v-html', name: 'Vue v-html', severity: 'medium', re: /v-html\s*[=:]/ },
    { id: 'jquery-html', name: 'jQuery .html()', severity: 'medium', re: /\$\([^)]{0,80}\)\s*\.\s*html\s*\(/ },
    { id: 'srcdoc', name: 'iframe srcdoc', severity: 'medium', re: /\.srcdoc\s*=/ },
    { id: 'wasm-eval', name: 'WebAssembly instantiate', severity: 'low', re: /WebAssembly\s*\.\s*(?:instantiate|compile)/ },
    { id: 'local-storage-token', name: 'Token in localStorage', severity: 'low', re: /localStorage\s*\.\s*(?:set|get)Item\s*\(\s*[\"'`][^\"'`]*(?:token|jwt|auth|secret|session)/i }
  ];

  /* -------------------------------------------------------- interesting */

  var INTERESTING = [
    { id: 'internal-ip', name: 'Internal IP address', severity: 'medium',
      re: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.0\.0\.1)\b/ },
    { id: 'internal-host', name: 'Internal hostname', severity: 'medium',
      re: /\b[a-z0-9\-]+\.(?:internal|local|localdomain|intranet|corp|lan|test|localhost)\b/i },
    { id: 's3-bucket', name: 'S3 bucket URL', severity: 'medium',
      re: /\b[a-z0-9.\-]{3,63}\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com|s3:\/\/[a-z0-9.\-]{3,63}/i },
    { id: 'gcs-bucket', name: 'GCS bucket URL', severity: 'medium',
      re: /\bstorage\.googleapis\.com\/[a-z0-9._\-]{3,63}|gs:\/\/[a-z0-9._\-]{3,63}/i },
    { id: 'azure-blob', name: 'Azure blob URL', severity: 'medium',
      re: /\b[a-z0-9]{3,24}\.blob\.core\.windows\.net\b/i },
    { id: 'swagger', name: 'API documentation path', severity: 'medium',
      re: /\/(?:swagger(?:-ui)?(?:\.json|\.yaml)?|openapi\.(?:json|yaml)|api-docs|redoc|graphiql|playground)\b/i },
    { id: 'actuator', name: 'Spring Actuator endpoint', severity: 'high',
      re: /\/actuator\/(?:env|health|heapdump|mappings|beans|configprops|threaddump|loggers)/i },
    { id: 'debug-flag', name: 'Debug flag enabled', severity: 'low',
      re: /\b(?:debug|devMode|isDev|verbose|testMode)\s*[:=]\s*(?:!0|true)\b/ },
    { id: 'todo-comment', name: 'TODO/FIXME/HACK note', severity: 'low',
      re: /\/\/\s*(?:TODO|FIXME|HACK|XXX|BUG|INSECURE|TEMP)\b[^\n]{0,160}/ },
    { id: 'email', name: 'Email address', severity: 'low',
      re: /\b[A-Za-z0-9._%+\-]{2,64}@(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24}\b/ },
    { id: 'env-file', name: 'Env/config file reference', severity: 'medium',
      re: /[\"'`][^\"'`]{0,60}\.(?:env(?:\.[a-z]+)?|pem|key|p12|pfx|keystore|htpasswd)[\"'`]/i }
  ];

  /* ---------------------------------------------------------------- params */

  // Request-body / query parameter names worth fuzzing.
  var PARAM_PATTERNS = [
    { id: 'query-string', group: 1, re: /[?&]([A-Za-z_][A-Za-z0-9_\-.\[\]]{1,40})=/ },
    { id: 'body-key', group: 1, re: /[\"']([A-Za-z_][A-Za-z0-9_]{2,40})[\"']\s*:\s*(?:[a-zA-Z_$][\w$]*|[\"'`])/ },
    { id: 'formdata-append', group: 1, re: /\.append\s*\(\s*[\"']([A-Za-z_][A-Za-z0-9_\-.\[\]]{1,40})[\"']/ },
    { id: 'searchparams-set', group: 1, re: /searchParams\s*\.\s*(?:set|append|get)\s*\(\s*[\"']([A-Za-z_][A-Za-z0-9_\-.\[\]]{1,40})[\"']/ },
    { id: 'body-key-unquoted', group: 1, prettyOnly: true, re: /(?:^|[{,]\s*)([a-z_][a-zA-Z0-9_]{2,40})\s*:\s*(?![:=])/m }
  ];

  /* --------------------------------------------------------------- export */

  root.EJ_PATTERNS = {
    SECRETS: SECRETS,
    ENDPOINTS: ENDPOINTS,
    CHUNKS: CHUNKS,
    SINKS: SINKS,
    INTERESTING: INTERESTING,
    PARAM_PATTERNS: PARAM_PATTERNS,
    INTERESTING_KEYWORDS: INTERESTING_KEYWORDS,
    STATIC_EXT_RE: STATIC_EXT_RE,
    ENDPOINT_NOISE_RE: ENDPOINT_NOISE_RE,
    FRAMEWORK_RE: FRAMEWORK_RE,
    SOURCEMAP_RE: SOURCEMAP_RE,
    WEBPACK_ID_HASH_MAP_RE: WEBPACK_ID_HASH_MAP_RE,
    WEBPACK_ID_HASH_ENTRY_RE: WEBPACK_ID_HASH_ENTRY_RE,
    WEBPACK_PUBLIC_PATH_RE: WEBPACK_PUBLIC_PATH_RE,
    shannon: shannon,
    looksPlaceholder: looksPlaceholder,
    isSampleValue: isSampleValue,
    looksLikeCode: looksLikeCode
  };
})(typeof self !== 'undefined' ? self : this);
