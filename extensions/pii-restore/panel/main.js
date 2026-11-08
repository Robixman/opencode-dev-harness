/* PII Restore — per-session restored view (lookup-only).
 *
 * Classic IIFE, no dependencies, no build step. Speaks to the host over the
 * openchamber.sdk postMessage wire (channel "openchamber.sdk", envelope v:1)
 * and reaches the PII plugin loopback only through this extension's own
 * service (serviceRequest POST /restore with the exact tokens found below).
 *
 * Lookup-only: the panel sends token strings and gets raw values back. There
 * is no list/enumerate UI and no enforcement UI here.
 *
 * What you see here is a restore VIEW. It never writes to the host chat
 * transcript; since HARNESS_PII_RESTORE_OUTPUT is on by default, model output
 * is already restored before it is persisted and this view is a recovery path
 * for older transcripts or tokens the plugin could not resolve.
 *
 * No persistence of raw values beyond the view: resolved values live in
 * memory only, Clear drops them, and the page never stores them (no storage
 * calls, no file writes). See README for the full contract.
 */
(function () {
  'use strict';

  var CHANNEL = 'openchamber.sdk';
  var WIRE_VERSION = 1;
  var REQUEST_TIMEOUT_MS = 20000;
  var BUILD = '0.1.1';

  // Minted tokens: uppercase TYPE (underscores allowed) + '_' + 12 uppercase
  // hex (e.g. EMAIL_9F2AC41BD07E, CREDIT_CARD_ABCDEF123456). The plugin never
  // mints lowercase hex, and legacy digits-only placeholders (EMP_00123) have
  // no vault entry, so they stay unscanned.
  var TOKEN_RE = /\b[A-Z][A-Z0-9_]{0,40}_[0-9A-F]{12}\b/g;
  // Legacy markers from older deployments: no vault entry exists behind them
  // (the block policy was abolished 2026-11-08, nothing mints them anymore);
  // they render as explicitly non-restorable chips.
  var BLOCKED_RE = /\[(IP_BLOCKED|SECRET_BLOCKED)\]/g;
  var MAX_TOKENS_PER_CALL = 200;
  var INPUT_LIMIT = 200000;

  var nextId = 0;
  var pending = {};
  var readyListeners = [];
  var lastReady = null;
  var hostConnected = false;

  function isUsableMessage(data) {
    return (
      data !== null &&
      typeof data === 'object' &&
      data.channel === CHANNEL &&
      data.v === WIRE_VERSION &&
      typeof data.type === 'string'
    );
  }

  function sendToHost(message) {
    if (typeof window === 'undefined' || window.parent === window) return false;
    try {
      window.parent.postMessage(message, '*');
      return true;
    } catch (err) {
      return false;
    }
  }

  function hostRequest(type, payload, timeoutMs) {
    return new Promise(function (resolve, reject) {
      if (typeof window === 'undefined' || window.parent === window) {
        reject({ code: 'HOST_UNAVAILABLE', message: 'This panel is not inside OpenChamber.' });
        return;
      }
      nextId += 1;
      var id = 'pr-' + nextId;
      var timer = setTimeout(function () {
        delete pending[id];
        reject({ code: 'HOST_TIMEOUT', message: 'The host did not answer within 20 seconds.' });
      }, timeoutMs || REQUEST_TIMEOUT_MS);
      pending[id] = {
        resolve: function (result) {
          clearTimeout(timer);
          resolve(result);
        },
        reject: function (err) {
          clearTimeout(timer);
          reject(err);
        },
      };
      sendToHost({ channel: CHANNEL, v: WIRE_VERSION, type: type, id: id, payload: payload });
    });
  }

  function onHostMessage(event) {
    if (event.source !== window.parent) return;
    var data = event.data;
    if (!isUsableMessage(data)) return;
    if (data.type === 'ready') {
      hostConnected = true;
      lastReady = data.payload || null;
      applyTheme(lastReady && lastReady.theme);
      for (var i = 0; i < readyListeners.length; i += 1) {
        try {
          readyListeners[i](lastReady);
        } catch (listenerErr) {
          if (typeof console !== 'undefined' && console.error) console.error(listenerErr);
        }
      }
      return;
    }
    if (data.type === 'result' && typeof data.id === 'string' && pending[data.id]) {
      var waiter = pending[data.id];
      delete pending[data.id];
      if (data.ok) {
        waiter.resolve(data.payload);
      } else {
        waiter.reject({ code: data.code || 'HOST_REJECTED', message: data.error || 'The host refused the request.' });
      }
    }
  }

  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('message', onHostMessage);
  }

  function onReady(listener) {
    readyListeners.push(listener);
    if (lastReady) {
      try {
        listener(lastReady);
      } catch (err) {
        if (typeof console !== 'undefined' && console.error) console.error(err);
      }
    }
  }

  var TOKEN_VARS = [
    ['--oc-bg', 'background'],
    ['--oc-elevated', 'elevated'],
    ['--oc-fg', 'foreground'],
    ['--oc-muted', 'muted'],
    ['--oc-border', 'border'],
    ['--oc-primary', 'primary'],
    ['--oc-primary-fg', 'primaryForeground'],
    ['--oc-muted-surface', 'mutedSurface'],
    ['--oc-error', 'error'],
    ['--oc-warning', 'warning'],
    ['--oc-success', 'success'],
    ['--oc-info', 'info'],
    ['--oc-focus', 'focus'],
    ['--oc-font', 'font'],
    ['--oc-mono', 'mono'],
    ['--oc-radius', 'radius'],
  ];

  function applyTheme(theme) {
    if (!theme || !theme.tokens) return;
    var root = document.documentElement;
    try {
      root.style.colorScheme = theme.mode === 'dark' ? 'dark' : 'light';
    } catch (err) {}
    for (var i = 0; i < TOKEN_VARS.length; i += 1) {
      var name = TOKEN_VARS[i][0];
      var key = TOKEN_VARS[i][1];
      if (typeof theme.tokens[key] === 'string' && theme.tokens[key]) {
        try {
          root.style.setProperty(name, theme.tokens[key]);
        } catch (err) {}
      }
    }
    try {
      root.setAttribute('data-oc-theme', theme.mode === 'dark' ? 'dark' : 'light');
    } catch (err) {}
  }

  /* ------------------------------------------------------------------ *
   * State: idle | resolving | resolved | error.
   * resolvedValues maps token -> raw string for this view only (memory).
   * ------------------------------------------------------------------ */

  var state = {
    phase: 'idle', // idle | resolving | resolved | error
    error: null, // { title, body }
    tokens: [], // unique tokens found in the input, in order
    blocked: [], // BLOCKED markers found in the input
    truncated: false, // token list capped at MAX_TOKENS_PER_CALL
    resolvedValues: {}, // token -> raw value (this view only, never stored)
    unknownTokens: [], // tokens the service could not map
    serviceBlocked: [], // tokens the service refused to map
    input: '',
  };

  var root = document.getElementById('root');

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function uniq(list) {
    var seen = {};
    var out = [];
    for (var i = 0; i < list.length; i += 1) {
      if (!seen[list[i]]) {
        seen[list[i]] = true;
        out.push(list[i]);
      }
    }
    return out;
  }

  function scanInput(text) {
    TOKEN_RE.lastIndex = 0;
    BLOCKED_RE.lastIndex = 0;
    var tokens = [];
    var m;
    while ((m = TOKEN_RE.exec(text)) !== null) {
      tokens.push(m[0]);
      if (tokens.length > 4000) break;
    }
    var blocked = [];
    while ((m = BLOCKED_RE.exec(text)) !== null) {
      blocked.push(m[1]);
    }
    var unique = uniq(tokens);
    return {
      tokens: unique.slice(0, MAX_TOKENS_PER_CALL),
      truncated: unique.length > MAX_TOKENS_PER_CALL,
      blocked: uniq(blocked),
    };
  }

  function friendlyError(err, status) {
    var code = err && err.code ? err.code : 'UNKNOWN';
    if (typeof status === 'number' && status !== 0) {
      if (status === 401 || status === 403) {
        return {
          title: 'Restore refused: bad secret',
          body: 'The plugin rejected the shared secret. The install needs its secret re-issued (entrypoint env), then try again.',
        };
      }
      if (status === 502 || status === 503 || status === 504) {
        return {
          title: 'Restore sidecar is down',
          body: 'The PII plugin loopback (127.0.0.1:7331) did not answer. Start or repair the sidecar, then try again.',
        };
      }
      if (status === 400) {
        return {
          title: 'Restore refused the request',
          body: (err && err.message ? String(err.message) : '') || 'The token list was rejected. Paste the message exactly as the transcript shows it.',
        };
      }
      return {
        title: 'Restore failed (HTTP ' + status + ')',
        body: (err && err.message ? String(err.message) : '') || 'The service answered with an error. Try again.',
      };
    }
    switch (code) {
      case 'HOST_UNAVAILABLE':
        return { title: 'Not connected', body: 'Open this panel from the OpenChamber rail to restore redacted text.' };
      case 'HOST_TIMEOUT':
        return { title: 'The host timed out', body: 'The host did not answer in time. Try again, or reload the panel.' };
      case 'NO_SERVICE':
        return { title: 'Restore service is not running', body: 'Allow the local service for this extension under Settings, then try again.' };
      case 'SERVICE_FAILED':
        return { title: 'Restore service failed', body: 'The extension service crashed or never became ready. Reopen the panel to restart it.' };
      case 'REQUEST_FAILED':
        return { title: 'Restore sidecar is down', body: 'The request reached the service but no usable answer came back. The sidecar (127.0.0.1:7331) may be down.' };
      case 'NOT_GRANTED':
        return { title: 'Not approved', body: 'This extension needs its requested capabilities approved under Settings, then try again.' };
      default:
        return { title: 'Restore failed', body: (err && err.message ? String(err.message) : String(err || 'Something went wrong.')) };
    }
  }

  function serviceRestore(tokens) {
    return hostRequest('service-request', {
      method: 'POST',
      path: '/restore',
      body: JSON.stringify({ tokens: tokens }),
    }).then(function (payload) {
      var status = payload && typeof payload.status === 'number' ? payload.status : 0;
      var raw = payload ? payload.body : '';
      var parsed = null;
      if (typeof raw === 'string' && raw) {
        try {
          parsed = JSON.parse(raw);
        } catch (err) {
          parsed = null;
        }
      } else if (raw && typeof raw === 'object') {
        parsed = raw;
      }
      if (status !== 200 || !parsed || typeof parsed !== 'object') {
        var message = parsed && typeof parsed.error === 'string' ? parsed.error : '';
        throw { code: 'RESTORE_HTTP_' + (status || 'UNKNOWN'), status: status, message: message };
      }
      var restored =
        parsed.restored && typeof parsed.restored === 'object' && !Array.isArray(parsed.restored)
          ? parsed.restored
          : null;
      var proposed =
        parsed.values && typeof parsed.values === 'object' && !Array.isArray(parsed.values)
          ? parsed.values
          : null;
      var values = restored || proposed || {};
      var unknown = Array.isArray(parsed.unknown) ? parsed.unknown.filter(function (t) { return typeof t === 'string'; }) : [];
      var blocked = Array.isArray(parsed.blocked) ? parsed.blocked.filter(function (t) { return typeof t === 'string'; }) : [];
      // Anything the service did not map counts as unknown, so every token
      // ends up either restored or visibly unrestored.
      var known = {};
      Object.keys(values).forEach(function (k) { known[k] = true; });
      unknown.forEach(function (t) { known[t] = true; });
      blocked.forEach(function (t) { known[t] = true; });
      tokens.forEach(function (t) {
        if (!known[t]) unknown.push(t);
      });
      return { values: values, unknown: uniq(unknown), blocked: uniq(blocked) };
    });
  }

  function writeClipboard(text) {
    return hostRequest('clipboard-write', { text: text }).catch(function () {
      if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard.writeText(text);
      }
      throw { code: 'COPY_FAILED', message: 'Copy is unavailable.' };
    });
  }

  function toast(kind, message) {
    if (!hostConnected) return Promise.resolve();
    return hostRequest('toast', { kind: kind, message: String(message).slice(0, 300) }).catch(function () {});
  }

  /* ------------------------------------------------------------------ *
   * Rendering.
   * ------------------------------------------------------------------ */

  var refs = {};

  function renderStatus() {
    refs.statusRow.textContent = '';
    var dot = el('span', 'dot');
    dot.setAttribute('data-state', state.phase);
    dot.setAttribute('aria-hidden', 'true');
    refs.statusRow.appendChild(dot);
    var label = el('span', null, statusText());
    refs.statusRow.appendChild(label);
    if (state.phase === 'resolving') {
      var spin = el('span', 'spinner');
      spin.setAttribute('aria-hidden', 'true');
      refs.statusRow.appendChild(spin);
    }
  }

  function statusText() {
    switch (state.phase) {
      case 'idle':
        return state.tokens.length > 0
          ? 'Idle — ' + state.tokens.length + ' token' + (state.tokens.length === 1 ? '' : 's') + ' found, nothing sent yet.'
          : 'Idle — paste redacted text to find its tokens.';
      case 'resolving':
        return 'Resolving ' + state.tokens.length + ' token' + (state.tokens.length === 1 ? '' : 's') + '…';
      case 'resolved':
        return 'Resolved — view only, the transcript is unchanged.';
      case 'error':
        return 'Error — nothing was restored.';
      default:
        return '';
    }
  }

  function renderNotice() {
    refs.noticeBox.textContent = '';
    if (state.phase === 'error' && state.error) {
      var banner = el('div', 'banner');
      banner.setAttribute('data-tone', 'error');
      banner.setAttribute('role', 'alert');
      banner.appendChild(el('strong', null, state.error.title));
      banner.appendChild(el('div', 'banner-body', state.error.body));
      refs.noticeBox.appendChild(banner);
      return;
    }
    if (state.truncated) {
      var warn = el('div', 'banner');
      warn.setAttribute('data-tone', 'warning');
      warn.appendChild(el('strong', null, 'Many tokens — resolving the first ' + MAX_TOKENS_PER_CALL + '.'));
      warn.appendChild(el('div', 'banner-body', 'Split the message and resolve the rest separately.'));
      refs.noticeBox.appendChild(warn);
    }
  }

  function buildRestoredFragment(text, values, unknownMap, blockedMap) {
    var frag = document.createDocumentFragment();
    var cursor = 0;
    var pattern = /\b[A-Z][A-Z0-9_]{0,40}_[0-9A-F]{12}\b|\[(IP_BLOCKED|SECRET_BLOCKED)\]/g;
    var m;
    while ((m = pattern.exec(text)) !== null) {
      if (m.index > cursor) {
        frag.appendChild(document.createTextNode(text.slice(cursor, m.index)));
      }
      var hit = m[0];
      if (hit.charAt(0) === '[') {
        var chip = el('span', 'blocked', hit + ' — cannot be restored');
        chip.title = 'This marker has no stored value by design.';
        frag.appendChild(chip);
      } else if (Object.prototype.hasOwnProperty.call(values, hit)) {
        var good = el('span', 'tok', String(values[hit]));
        good.title = 'Restored from ' + hit + ' (view only).';
        frag.appendChild(good);
      } else {
        var missing = el('span', 'tok', hit);
        missing.setAttribute('data-missing', 'true');
        var reason = blockedMap[hit] ? 'the vault refused it' : 'unknown token';
        missing.title = 'Not restored (' + reason + ').';
        frag.appendChild(missing);
      }
      cursor = m.index + hit.length;
    }
    if (cursor < text.length) {
      frag.appendChild(document.createTextNode(text.slice(cursor)));
    }
    return frag;
  }

  // Plain-text twin of the rendered view, for the Copy button.
  function buildRestoredText(text, values) {
    return text.replace(/\b[A-Z][A-Z0-9_]{0,40}_[0-9A-F]{12}\b/g, function (hit) {
      return Object.prototype.hasOwnProperty.call(values, hit) ? String(values[hit]) : hit;
    });
  }

  function renderResult() {
    refs.resultBox.textContent = '';
    if (state.phase !== 'resolved') return;
    var pre = el('pre', 'restored');
    pre.setAttribute('tabindex', '0');
    pre.setAttribute('aria-label', 'Restored view. The host transcript is unchanged.');
    var unknownMap = {};
    state.unknownTokens.forEach(function (t) { unknownMap[t] = true; });
    var blockedMap = {};
    state.serviceBlocked.forEach(function (t) { blockedMap[t] = true; });
    pre.appendChild(buildRestoredFragment(state.input, state.resolvedValues, unknownMap, blockedMap));
    refs.resultBox.appendChild(pre);

    if (state.unknownTokens.length > 0 || state.serviceBlocked.length > 0 || state.blocked.length > 0) {
      var legend = el('div', 'legend');
      if (state.unknownTokens.length > 0) {
        legend.appendChild(el('span', null, '◌ ' + state.unknownTokens.length + ' unknown token' + (state.unknownTokens.length === 1 ? '' : 's') + ' left as-is.'));
      }
      if (state.serviceBlocked.length > 0) {
        legend.appendChild(el('span', null, '⊘ ' + state.serviceBlocked.length + ' refused by the vault.'));
      }
      if (state.blocked.length > 0) {
        legend.appendChild(el('span', null, '■ ' + state.blocked.length + ' marker' + (state.blocked.length === 1 ? '' : 's') + ' (' + state.blocked.join(', ') + ') cannot be restored by design.'));
      }
      refs.resultBox.appendChild(legend);
    }
    refs.copyBtn.disabled = false;
  }

  function render() {
    renderStatus();
    renderNotice();
    renderResult();
    refs.resolveBtn.disabled = state.phase === 'resolving' || state.tokens.length === 0;
    refs.clearBtn.disabled = state.phase === 'resolving' || (state.input === '' && state.phase !== 'resolved' && state.phase !== 'error');
    if (state.phase !== 'resolved') {
      refs.copyBtn.disabled = true;
    }
  }

  function setPhase(phase, error) {
    state.phase = phase;
    state.error = error || null;
    render();
  }

  function onInput() {
    // Clearing the box drops any resolved values from memory immediately.
    var text = refs.input.value || '';
    if (text.length > INPUT_LIMIT) {
      text = text.slice(0, INPUT_LIMIT);
      refs.input.value = text;
    }
    state.input = text;
    var scan = scanInput(text);
    state.tokens = scan.tokens;
    state.blocked = scan.blocked;
    state.truncated = scan.truncated;
    if (state.phase === 'resolved' || state.phase === 'error') {
      state.phase = 'idle';
      state.error = null;
      state.resolvedValues = {};
      state.unknownTokens = [];
      state.serviceBlocked = [];
    }
    render();
  }

  function onResolve() {
    if (state.phase === 'resolving') return;
    var scan = scanInput(refs.input.value || '');
    state.input = refs.input.value || '';
    state.tokens = scan.tokens;
    state.blocked = scan.blocked;
    state.truncated = scan.truncated;
    state.resolvedValues = {};
    state.unknownTokens = [];
    state.serviceBlocked = [];
    if (state.tokens.length === 0) {
      setPhase('error', {
        title: 'No tokens found',
        body: state.blocked.length > 0
          ? 'This text holds only ' + state.blocked.join(', ') + ' markers, which have no stored value and cannot be restored.'
          : 'Paste the message exactly as the transcript shows it (tokens look like TYPE_ followed by 12 hex characters).',
      });
      return;
    }
    setPhase('resolving');
    serviceRestore(state.tokens).then(
      function (answer) {
        var clean = {};
        Object.keys(answer.values || {}).forEach(function (tok) {
          if (state.tokens.indexOf(tok) !== -1) clean[tok] = String(answer.values[tok]);
        });
        state.resolvedValues = clean;
        state.unknownTokens = (answer.unknown || []).filter(function (t) { return state.tokens.indexOf(t) !== -1; });
        state.serviceBlocked = (answer.blocked || []).filter(function (t) { return state.tokens.indexOf(t) !== -1; });
        setPhase('resolved');
      },
      function (err) {
        var status = err && typeof err.status === 'number' ? err.status : 0;
        setPhase('error', friendlyError(err, status));
      }
    );
  }

  function onCopy() {
    if (state.phase !== 'resolved') return;
    var text = buildRestoredText(state.input, state.resolvedValues);
    refs.copyBtn.disabled = true;
    writeClipboard(text).then(
      function () {
        refs.copyBtn.disabled = false;
        toast('success', 'Restored view copied.');
      },
      function () {
        refs.copyBtn.disabled = false;
        toast('error', 'Copy failed in this host.');
      }
    );
  }

  function onClear() {
    // Drop everything, including resolved raw values.
    refs.input.value = '';
    state.input = '';
    state.tokens = [];
    state.blocked = [];
    state.truncated = false;
    state.resolvedValues = {};
    state.unknownTokens = [];
    state.serviceBlocked = [];
    setPhase('idle');
    try {
      refs.input.focus();
    } catch (err) {}
  }

  function build() {
    while (root.firstChild) root.removeChild(root.firstChild);
    var wrap = el('div', 'wrap');

    var hero = el('div', 'hero');
    var mark = el('div', 'hero-mark');
    mark.innerHTML = '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M1.5 8s2.4-4 6.5-4 6.5 4 6.5 4-2.4 4-6.5 4S1.5 8 1.5 8Z"/><circle cx="8" cy="8" r="1.8"/></svg>';
    hero.appendChild(mark);
    var heroText = el('div');
    heroText.appendChild(el('p', 'eyebrow', 'Session restore'));
    heroText.appendChild(el('h1', null, 'PII Restore'));
    heroText.appendChild(el('p', null, 'Reveal the original text behind redaction tokens — for this session only.'));
    hero.appendChild(heroText);
    wrap.appendChild(hero);

    var flag = el('div', 'view-flag');
    flag.appendChild(el('strong', null, 'Restore view.'));
    var flagNote = el('span', null, 'The host transcript is never modified here. What you resolve stays in this view.');
    flag.appendChild(flagNote);
    wrap.appendChild(flag);

    var inputCard = el('div', 'card');
    inputCard.appendChild(el('h2', 'card-title', 'Redacted message'));
    var field = el('label', 'field');
    field.appendChild(el('span', 'field-name', 'Paste token-bearing text'));
    var input = el('textarea');
    input.setAttribute('placeholder', 'Paste the redacted message here, exactly as the transcript shows it…');
    input.setAttribute('aria-label', 'Redacted message text');
    input.setAttribute('spellcheck', 'false');
    field.appendChild(input);
    inputCard.appendChild(field);
    inputCard.appendChild(el('p', 'card-sub', 'Only pasted text is scanned. Nothing is read from the transcript on its own.'));
    var actions = el('div', 'row');
    var resolveBtn = el('button', 'btn btn-primary', 'Reveal originals');
    resolveBtn.type = 'button';
    var clearBtn = el('button', 'btn btn-ghost', 'Clear');
    clearBtn.type = 'button';
    actions.appendChild(resolveBtn);
    actions.appendChild(clearBtn);
    inputCard.appendChild(actions);
    wrap.appendChild(inputCard);

    var statusCard = el('div', 'card');
    var statusRow = el('div', 'status');
    statusRow.setAttribute('role', 'status');
    statusCard.appendChild(statusRow);
    var noticeBox = el('div');
    statusCard.appendChild(noticeBox);
    var resultBox = el('div');
    statusCard.appendChild(resultBox);
    var copyRow = el('div', 'row');
    var copyBtn = el('button', 'btn btn-ghost btn-sm', 'Copy restored view');
    copyBtn.type = 'button';
    copyBtn.disabled = true;
    copyRow.appendChild(copyBtn);
    statusCard.appendChild(copyRow);
    wrap.appendChild(statusCard);

    var noteCard = el('div', 'card');
    noteCard.appendChild(el('h2', 'card-title', 'Good to know'));
    var notes = el('div', 'card-sub');
    notes.textContent =
      'Lookup-only: tokens are sent, raw values come back — there is no token browser. ' +
      'Legacy [IP_BLOCKED]/[SECRET_BLOCKED] markers from older builds have no stored value and cannot be restored; ' +
      'the current plugin never produces them (all detections tokenize). ' +
      'Resolved text lives in this view only; Clear drops it from memory.';
    noteCard.appendChild(notes);
    var buildLine = el('div', 'card-sub mono', 'pii-restore ' + BUILD);
    noteCard.appendChild(buildLine);
    wrap.appendChild(noteCard);

    root.appendChild(wrap);

    refs.input = input;
    refs.resolveBtn = resolveBtn;
    refs.clearBtn = clearBtn;
    refs.copyBtn = copyBtn;
    refs.statusRow = statusRow;
    refs.noticeBox = noticeBox;
    refs.resultBox = resultBox;

    input.addEventListener('input', onInput);
    resolveBtn.addEventListener('click', onResolve);
    clearBtn.addEventListener('click', onClear);
    copyBtn.addEventListener('click', onCopy);

    onReady(function () {
      render();
    });
    render();
  }

  if (typeof console !== 'undefined' && console.info) {
    console.info('[pii-restore] panel build ' + BUILD);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', build);
  } else {
    build();
  }
})();
