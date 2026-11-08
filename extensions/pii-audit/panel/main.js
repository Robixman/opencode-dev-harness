/* PII Audit Log — metadata browser with an opt-in reveal switch (lookup-only).
 *
 * Classic IIFE, no dependencies, no build step. Speaks to the host over the
 * openchamber.sdk postMessage wire (channel "openchamber.sdk", envelope v:1)
 * and reaches the audit file only through this extension's own service:
 * serviceRequest POST /audit (filters + paging, metadata rows only, never
 * raw values) and POST /restore (exact visible-page tokens, batched).
 *
 * Masking guarantee: the Value column renders "••••••" unless the reveal
 * switch is ON and this service returned a raw value for that token. Block
 * rows ("— blocked" chip) mint no token and are never sent to /restore.
 * Revealed values live in memory only: switching OFF, Clear, page/filter
 * changes, hiding the page, or unloading drops the token -> raw map and
 * re-renders masked. The panel never file-reads, never file-writes, and
 * never logs raw values. See README for the full contract.
 */
(function () {
  'use strict';

  var CHANNEL = 'openchamber.sdk';
  var WIRE_VERSION = 1;
  var REQUEST_TIMEOUT_MS = 20000;
  var BUILD = '0.1.1';
  var SEARCH_DEBOUNCE_MS = 300;
  var MAX_RESTORE_BATCH = 200;

  var STATIC_TYPES = [
    'CREDIT_CARD', 'CRYPTO', 'DATE', 'EMAIL', 'EMAIL_ADDRESS', 'EMPLOYEE_ID',
    'IBAN_CODE', 'IP_ADDRESS', 'LOCATION', 'ORDER', 'ORG', 'PERSON',
    'PHONE_NUMBER', 'SECRET', 'SITE', 'SKU', 'TENANT', 'BIN', 'SHIFT', 'URL',
  ];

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
      var id = 'pa-' + nextId;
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

  function noteSessionHint(payload) {
    if (!payload || typeof payload !== 'object') return;
    var candidates = [];
    if (payload.session && typeof payload.session === 'object') candidates.push(payload.session);
    if (payload.currentSession && typeof payload.currentSession === 'object') candidates.push(payload.currentSession);
    candidates.push(payload);
    for (var i = 0; i < candidates.length; i += 1) {
      var cand = candidates[i];
      var id = cand.sessionId || cand.session_id || cand.id || null;
      var name = cand.sessionName || cand.session_name || cand.name || cand.title || null;
      if (typeof id === 'string' && id && typeof name === 'string' && name) {
        state.sessionNames[id] = name;
      }
      if (typeof id === 'string' && id && !state.currentSessionId) {
        state.currentSessionId = id;
      }
    }
  }

  function onHostMessage(event) {
    if (event.source !== window.parent) return;
    var data = event.data;
    if (!isUsableMessage(data)) return;
    if (data.type === 'ready') {
      hostConnected = true;
      lastReady = data.payload || null;
      applyTheme(lastReady && lastReady.theme);
      noteSessionHint(lastReady);
      for (var i = 0; i < readyListeners.length; i += 1) {
        try {
          readyListeners[i](lastReady);
        } catch (listenerErr) {
          if (typeof console !== 'undefined' && console.error) console.error(listenerErr);
        }
      }
      return;
    }
    // Any host message may carry the current session; pick up id -> name
    // hints opportunistically so the current session can show its name.
    if (data.type === 'session' || (data.payload && typeof data.payload === 'object')) {
      noteSessionHint(data.payload);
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
   * State: idle | loading | ready | error.
   * values maps token -> raw string for this view only (memory, masked
   * everywhere else). Anything that changes what is on screen drops it.
   * ------------------------------------------------------------------ */

  var state = {
    phase: 'idle', // idle | loading | ready | error
    error: null, // { title, body }
    restoreWarning: null, // { title, body } — metadata stays visible
    filters: { search: '', types: [], session: 'all', decision: 'all', dateFrom: null, dateTo: null, quick: 'all' },
    page: 1,
    pageSize: 50,
    total: 0,
    pages: 1,
    rows: [],
    knownTypes: [],
    knownSessions: [],
    reveal: false,
    restoring: false,
    values: {}, // token -> raw (this view only, never stored)
    expanded: {}, // rowKey -> true
    currentSessionId: null,
    sessionNames: {}, // session_id -> name (current session only)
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

  function shortSession(id) {
    if (typeof id !== 'string' || !id) return '—';
    if (id.length <= 12) return id;
    return id.slice(0, 10) + '…';
  }

  function sessionLabel(id) {
    if (typeof id !== 'string' || !id) return '—';
    var name = state.sessionNames[id];
    if (name) return name + ' (' + shortSession(id) + ')';
    return shortSession(id);
  }

  function rowKey(row, index) {
    return String(row.ts) + '|' + String(row.token) + '|' + index;
  }

  function isBlockRow(row) {
    return row.decision === 'block' || row.decision === 'shadow_block' || !row.token;
  }

  function friendlyError(err, status) {
    var code = err && err.code ? err.code : 'UNKNOWN';
    if (typeof status === 'number' && status !== 0) {
      if (status === 401 || status === 403) {
        return {
          title: 'Not approved',
          body: 'This extension needs its requested capabilities approved under Settings, then try again.',
        };
      }
      if (status === 502 || status === 503 || status === 504) {
        return {
          title: 'Audit service is down',
          body: 'The extension service crashed or never became ready. Reopen the panel to restart it.',
        };
      }
      return {
        title: 'Audit query failed (HTTP ' + status + ')',
        body: (err && err.message ? String(err.message) : '') || 'The service answered with an error. Try again.',
      };
    }
    switch (code) {
      case 'HOST_UNAVAILABLE':
        return { title: 'Not connected', body: 'Open this panel from the OpenChamber rail to browse the audit log.' };
      case 'HOST_TIMEOUT':
        return { title: 'The host timed out', body: 'The host did not answer in time. Try again, or reload the panel.' };
      case 'NO_SERVICE':
        return { title: 'Audit service is not running', body: 'Allow the local service for this extension under Settings, then try again.' };
      case 'SERVICE_FAILED':
        return { title: 'Audit service failed', body: 'The extension service crashed or never became ready. Reopen the panel to restart it.' };
      case 'REQUEST_FAILED':
        return { title: 'Audit service is down', body: 'The request reached the service but no usable answer came back.' };
      case 'NOT_GRANTED':
        return { title: 'Not approved', body: 'This extension needs its requested capabilities approved under Settings, then try again.' };
      default:
        return { title: 'Audit query failed', body: (err && err.message ? String(err.message) : String(err || 'Something went wrong.')) };
    }
  }

  function serviceAudit() {
    var filters = {
      types: state.filters.types.slice(),
      sessions: state.filters.session === 'all' ? [] : [state.filters.session],
      decision: state.filters.decision,
      dateFrom: state.filters.dateFrom,
      dateTo: state.filters.dateTo,
      search: state.filters.search,
    };
    return hostRequest('service-request', {
      method: 'POST',
      path: '/audit',
      body: JSON.stringify({ filters: filters, page: state.page, pageSize: state.pageSize }),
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
      if (status !== 200 || !parsed || typeof parsed !== 'object' || !Array.isArray(parsed.rows)) {
        var message = parsed && typeof parsed.error === 'string' ? parsed.error : '';
        throw { code: 'AUDIT_HTTP_' + (status || 'UNKNOWN'), status: status, message: message };
      }
      return {
        total: typeof parsed.total === 'number' ? parsed.total : parsed.rows.length,
        rows: parsed.rows,
        page: typeof parsed.page === 'number' ? parsed.page : state.page,
        pages: typeof parsed.pages === 'number' ? parsed.pages : 1,
      };
    });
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
      var legacy =
        parsed.values && typeof parsed.values === 'object' && !Array.isArray(parsed.values)
          ? parsed.values
          : null;
      return restored || legacy || {};
    });
  }

  function toast(kind, message) {
    if (!hostConnected) return Promise.resolve();
    return hostRequest('toast', { kind: kind, message: String(message).slice(0, 300) }).catch(function () {});
  }

  // Drop every revealed raw value and re-render masked. Toasts only when
  // something was actually held, so background refetches stay quiet.
  function dropValues(reason) {
    var held = Object.keys(state.values).length;
    state.values = {};
    state.reveal = false;
    state.restoring = false;
    render();
    if (held > 0 && reason) {
      toast('info', 'Revealed values dropped — ' + reason);
    }
  }

  function refreshKnownFacets(rows) {
    var types = state.knownTypes.slice();
    var sessions = state.knownSessions.slice();
    rows.forEach(function (row) {
      if (typeof row.entity_type === 'string' && row.entity_type) types.push(row.entity_type);
      if (typeof row.session_id === 'string' && row.session_id) sessions.push(row.session_id);
    });
    state.knownTypes = uniq(types).sort();
    state.knownSessions = uniq(sessions).sort();
  }

  function fetchAudit() {
    state.phase = 'loading';
    state.error = null;
    state.restoreWarning = null;
    render();
    serviceAudit().then(
      function (answer) {
        state.total = answer.total;
        state.rows = answer.rows;
        state.page = answer.page;
        state.pages = answer.pages;
        state.expanded = {};
        refreshKnownFacets(answer.rows);
        state.phase = 'ready';
        render();
        // New rows on screen: any previously revealed values no longer apply.
        if (Object.keys(state.values).length > 0) dropValues('the listing changed.');
      },
      function (err) {
        var status = err && typeof err.status === 'number' ? err.status : 0;
        state.phase = 'error';
        state.error = friendlyError(err, status);
        render();
      }
    );
  }

  function visibleRestorableTokens() {
    var tokens = [];
    state.rows.forEach(function (row) {
      if (!isBlockRow(row) && typeof row.token === 'string' && row.token) tokens.push(row.token);
    });
    return uniq(tokens).slice(0, MAX_RESTORE_BATCH);
  }

  function onRevealToggle() {
    if (state.restoring) return;
    if (state.reveal) {
      dropValues('reveal switched off.');
      return;
    }
    var tokens = visibleRestorableTokens();
    if (tokens.length === 0) {
      toast('info', 'Nothing restorable on this page — block rows mint no token.');
      return;
    }
    state.reveal = true;
    state.restoring = true;
    state.restoreWarning = null;
    render();
    serviceRestore(tokens).then(
      function (values) {
        var clean = {};
        tokens.forEach(function (tok) {
          if (Object.prototype.hasOwnProperty.call(values, tok)) clean[tok] = String(values[tok]);
        });
        state.values = clean;
        state.restoring = false;
        render();
      },
      function (err) {
        state.values = {};
        state.reveal = false;
        state.restoring = false;
        var status = err && typeof err.status === 'number' ? err.status : 0;
        if (status === 502 || status === 503 || status === 504) {
          state.restoreWarning = {
            title: 'Restore sidecar is down',
            body: 'The PII plugin loopback (127.0.0.1:7331) did not answer or refused the secret. Metadata stays browsable; values stay masked.',
          };
        } else {
          state.restoreWarning = {
            title: 'Reveal failed',
            body: (err && err.message ? String(err.message) : 'The restore call failed.') + ' Metadata stays browsable; values stay masked.',
          };
        }
        render();
      }
    );
  }

  function onClear() {
    state.filters = { search: '', types: [], session: 'all', decision: 'all', dateFrom: null, dateTo: null, quick: 'all' };
    state.page = 1;
    dropValues('cleared.');
    if (refs.searchInput) refs.searchInput.value = '';
    fetchAudit();
    toast('info', 'Filters cleared.');
  }

  /* ------------------------------------------------------------------ *
   * Rendering.
   * ------------------------------------------------------------------ */

  var refs = {};

  function renderStatus() {
    refs.statusRow.textContent = '';
    var dot = el('span', 'dot');
    var dotState = state.phase === 'loading' ? 'resolving' : state.phase === 'ready' ? 'resolved' : state.phase;
    if (dotState !== 'idle' && dotState !== 'resolving' && dotState !== 'resolved') dotState = 'error';
    if (state.phase === 'idle') dotState = 'idle';
    dot.setAttribute('data-state', dotState);
    dot.setAttribute('aria-hidden', 'true');
    refs.statusRow.appendChild(dot);
    refs.statusRow.appendChild(el('span', null, statusText()));
    if (state.phase === 'loading' || state.restoring) {
      var spin = el('span', 'spinner');
      spin.setAttribute('aria-hidden', 'true');
      refs.statusRow.appendChild(spin);
    }
  }

  function statusText() {
    switch (state.phase) {
      case 'idle':
        return 'Idle — set filters and Refresh to browse the audit log.';
      case 'loading':
        return 'Loading audit entries…';
      case 'ready':
        return state.total === 0
          ? 'Ready — no entries match these filters.'
          : 'Ready — ' + state.total + ' entr' + (state.total === 1 ? 'y' : 'ies') + ', newest first.';
      case 'error':
        return 'Error — nothing was loaded.';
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
    if (state.restoreWarning) {
      var warn = el('div', 'banner');
      warn.setAttribute('data-tone', 'warning');
      warn.setAttribute('role', 'alert');
      warn.appendChild(el('strong', null, state.restoreWarning.title));
      warn.appendChild(el('div', 'banner-body', state.restoreWarning.body));
      refs.noticeBox.appendChild(warn);
    }
  }

  function typeOptions() {
    return uniq(STATIC_TYPES.concat(state.knownTypes)).sort();
  }

  function renderTypeMulti() {
    var box = refs.typePop;
    box.textContent = '';
    var opts = typeOptions();
    if (opts.length === 0) {
      box.appendChild(el('div', 'multi-empty', 'No types seen yet.'));
    } else {
      opts.forEach(function (t) {
        var lab = el('label', 'multi-opt');
        var check = document.createElement('input');
        check.type = 'checkbox';
        check.value = t;
        check.checked = state.filters.types.indexOf(t) !== -1;
        check.setAttribute('aria-label', t);
        check.addEventListener('change', function () {
          var cur = state.filters.types.slice();
          if (check.checked) {
            if (cur.indexOf(t) === -1) cur.push(t);
          } else {
            cur = cur.filter(function (x) { return x !== t; });
          }
          state.filters.types = cur;
          updateTypeSummary();
          state.page = 1;
          dropValuesSilent();
          fetchAudit();
        });
        lab.appendChild(check);
        var txt = el('span', 'mono', t);
        lab.appendChild(txt);
        box.appendChild(lab);
      });
    }
    updateTypeSummary();
  }

  function updateTypeSummary() {
    if (!refs.typeToggle) return;
    var n = state.filters.types.length;
    refs.typeToggle.textContent = n === 0 ? 'All types' : n + ' type' + (n === 1 ? '' : 's');
    refs.typeToggle.setAttribute('aria-expanded', refs.typePop.hidden ? 'false' : 'true');
  }

  function dropValuesSilent() {
    state.values = {};
    state.reveal = false;
    state.restoring = false;
  }

  function renderSessionOptions() {
    var sel = refs.sessionSelect;
    var cur = state.filters.session;
    while (sel.firstChild) sel.removeChild(sel.firstChild);
    var all = el('option', null, 'All sessions');
    all.value = 'all';
    sel.appendChild(all);
    var ids = state.knownSessions.slice();
    if (state.currentSessionId && ids.indexOf(state.currentSessionId) === -1) {
      ids.unshift(state.currentSessionId);
    }
    ids.forEach(function (id) {
      var opt = el('option', null, sessionLabel(id));
      opt.value = id;
      opt.title = id;
      sel.appendChild(opt);
    });
    var has = cur === 'all' || ids.indexOf(cur) !== -1;
    sel.value = has ? cur : 'all';
    if (!has) state.filters.session = 'all';
  }

  function renderFilters() {
    renderTypeMulti();
    renderSessionOptions();
    // Decision segmented.
    var segs = refs.decisionSeg.querySelectorAll('button');
    for (var i = 0; i < segs.length; i += 1) {
      segs[i].setAttribute('aria-pressed', segs[i].getAttribute('data-decision') === state.filters.decision ? 'true' : 'false');
    }
    // Quick range.
    var quicks = refs.quickRow.querySelectorAll('button');
    for (var j = 0; j < quicks.length; j += 1) {
      quicks[j].setAttribute('aria-pressed', quicks[j].getAttribute('data-quick') === state.filters.quick ? 'true' : 'false');
    }
    refs.countLine.textContent =
      state.phase === 'ready' || state.phase === 'loading'
        ? state.total + ' matching ' + (state.total === 1 ? 'entry' : 'entries')
        : 'No query yet — press Refresh.';
  }

  function cellValue(row) {
    if (isBlockRow(row)) {
      var chip = el('span', 'chip', '— blocked');
      chip.setAttribute('data-tone', 'block');
      chip.title = 'Blocked entries mint no token and are never sent for restore.';
      return chip;
    }
    var tok = row.token;
    if (state.reveal && !state.restoring && Object.prototype.hasOwnProperty.call(state.values, tok)) {
      var raw = el('span', null, String(state.values[tok]));
      raw.title = 'Revealed from ' + tok + ' (view only).';
      return raw;
    }
    var masked = el('span', 'masked', '••••••');
    masked.title = Object.prototype.hasOwnProperty.call(state.values, tok)
      ? 'Revealed value pending.'
      : 'Masked. Switch reveal ON to resolve this page.';
    return masked;
  }

  function detailText(row) {
    var parts = [
      'direction: ' + (row.direction === 'restore' ? 'restore' : 'mint'),
      'decision: ' + String(row.decision),
      'rule: ' + String(row.rule),
      'seam: ' + String(row.seam),
      'recognizer: ' + String(row.recognizer),
      'score: ' + String(row.score),
      'value_hmac: ' + String(row.value_hmac),
    ];
    return parts.join('  ·  ');
  }

  function renderTable() {
    refs.tableBox.textContent = '';
    if (state.phase === 'loading' && state.rows.length === 0) {
      refs.tableBox.appendChild(el('p', 'card-sub', 'Loading…'));
      return;
    }
    if (state.phase !== 'ready' && state.phase !== 'loading') return;
    if (state.rows.length === 0 && state.phase === 'ready') {
      refs.tableBox.appendChild(el('p', 'card-sub', 'No entries match these filters. Widen the date range or clear the search.'));
      return;
    }
    var scroll = el('div', 'table-scroll');
    var table = el('table', 'audit');
    var head = el('tr');
    ['Time', 'Token', 'Type', 'Value', 'Session', ''].forEach(function (h) {
      head.appendChild(el('th', null, h));
    });
    var thead = document.createElement('thead');
    thead.appendChild(head);
    table.appendChild(thead);
    var tbody = document.createElement('tbody');
    state.rows.forEach(function (row, index) {
      var tr = document.createElement('tr');
      var when = typeof row.ts === 'number' ? new Date(row.ts).toLocaleString() : '—';
      tr.appendChild(el('td', null, when));
      var tokCell = el('td', 'token', typeof row.token === 'string' && row.token ? row.token : '—');
      if (typeof row.token === 'string' && row.token) tokCell.title = row.token;
      tr.appendChild(tokCell);
      var typeCell = el('td');
      typeCell.appendChild(el('span', 'chip', String(row.entity_type || '—')));
      typeCell.firstChild.setAttribute('data-tone', 'type');
      // Restore rows keep the mint row's decision/token, so direction is the
      // only visible difference: flag them with a chip (absent = mint).
      if (row.direction === 'restore') {
        var dirChip = el('span', 'chip', 'restore');
        dirChip.setAttribute('data-tone', 'restore');
        dirChip.title = 'A token turned back into its raw value at an output boundary.';
        typeCell.appendChild(dirChip);
      }
      tr.appendChild(typeCell);
      var valCell = el('td', 'value');
      valCell.appendChild(cellValue(row));
      tr.appendChild(valCell);
      var sessCell = el('td', null, sessionLabel(row.session_id));
      sessCell.title = String(row.session_id || '');
      tr.appendChild(sessCell);
      var expCell = el('td');
      var key = rowKey(row, index);
      var btn = el('button', 'expander', state.expanded[key] ? '▾' : '›');
      btn.type = 'button';
      btn.setAttribute('aria-label', 'Show audit detail');
      btn.setAttribute('aria-expanded', state.expanded[key] ? 'true' : 'false');
      (function (k) {
        btn.addEventListener('click', function () {
          if (state.expanded[k]) delete state.expanded[k];
          else state.expanded[k] = true;
          render();
        });
      })(key);
      expCell.appendChild(btn);
      tr.appendChild(expCell);
      tbody.appendChild(tr);
      if (state.expanded[key]) {
        var dtr = document.createElement('tr');
        dtr.className = 'detail';
        var dtd = document.createElement('td');
        dtd.setAttribute('colspan', '6');
        dtd.textContent = detailText(row);
        dtr.appendChild(dtd);
        tbody.appendChild(dtr);
      }
    });
    table.appendChild(tbody);
    scroll.appendChild(table);
    refs.tableBox.appendChild(scroll);
  }

  function renderToolbar() {
    refs.resultCount.textContent =
      state.phase === 'ready'
        ? state.total + ' matching ' + (state.total === 1 ? 'entry' : 'entries') + ' · page ' + state.page + ' of ' + state.pages
        : state.phase === 'loading'
          ? 'Loading…'
          : 'No results yet.';
    refs.revealSwitch.setAttribute('aria-checked', state.reveal ? 'true' : 'false');
    refs.revealSwitch.disabled = state.restoring || state.phase !== 'ready';
    refs.clearBtn.disabled = state.restoring;
    var prev = state.page > 1 && state.phase === 'ready';
    var next = state.page < state.pages && state.phase === 'ready';
    refs.prevBtn.disabled = !prev;
    refs.nextBtn.disabled = !next;
    refs.pageLabel.textContent = state.page + ' / ' + state.pages;
    refs.sizeSelect.value = String(state.pageSize);
  }

  function render() {
    renderStatus();
    renderNotice();
    renderFilters();
    renderTable();
    renderToolbar();
  }

  /* ------------------------------------------------------------------ *
   * Build.
   * ------------------------------------------------------------------ */

  var searchTimer = null;

  function closeTypePop() {
    if (refs.typePop) refs.typePop.hidden = true;
    updateTypeSummary();
  }

  function build() {
    while (root.firstChild) root.removeChild(root.firstChild);
    var wrap = el('div', 'wrap');

    var hero = el('div', 'hero');
    var mark = el('div', 'hero-mark');
    mark.innerHTML = '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M8 1.5 14 4.5v4c0 3.5-2.5 5.4-6 6-3.5-.6-6-2.5-6-6v-4L8 1.5Z"/><path d="M5.5 8l1.8 1.8L10.8 6"/></svg>';
    hero.appendChild(mark);
    var heroText = el('div');
    heroText.appendChild(el('p', 'eyebrow', 'Audit trail'));
    heroText.appendChild(el('h1', null, 'PII Audit Log'));
    heroText.appendChild(el('p', null, 'Newest-first metadata from the redaction journal — raw values never leave the vault.'));
    hero.appendChild(heroText);
    wrap.appendChild(hero);

    var flag = el('div', 'view-flag');
    flag.appendChild(el('strong', null, 'Masked by default.'));
    flag.appendChild(el('span', null, 'Values stay “••••••” until you switch reveal ON for the visible page.'));
    wrap.appendChild(flag);

    // Filters card.
    var filters = el('div', 'card');
    filters.appendChild(el('h2', 'card-title', 'Filters'));
    var searchField = el('label', 'field');
    searchField.appendChild(el('span', 'field-name', 'Search'));
    var searchInput = el('input');
    searchInput.type = 'search';
    searchInput.setAttribute('placeholder', 'Token, type, session, recognizer…');
    searchInput.setAttribute('aria-label', 'Search audit entries');
    searchInput.value = state.filters.search;
    searchField.appendChild(searchInput);
    filters.appendChild(searchField);

    var grid = el('div', 'grid2');
    var typeField = el('div', 'field');
    typeField.appendChild(el('span', 'field-name', 'Entity types'));
    var multiWrap = el('div', 'multi-wrap');
    var typeToggle = el('button', 'btn btn-ghost btn-sm', 'All types');
    typeToggle.type = 'button';
    typeToggle.setAttribute('aria-haspopup', 'true');
    typeToggle.setAttribute('aria-expanded', 'false');
    var typePop = el('div', 'multi-pop');
    typePop.hidden = true;
    typePop.setAttribute('role', 'group');
    typePop.setAttribute('aria-label', 'Entity type options');
    multiWrap.appendChild(typeToggle);
    multiWrap.appendChild(typePop);
    typeField.appendChild(multiWrap);
    grid.appendChild(typeField);

    var sessField = el('label', 'field');
    sessField.appendChild(el('span', 'field-name', 'Session'));
    var sessionSelect = el('select');
    sessionSelect.setAttribute('aria-label', 'Filter by session');
    sessField.appendChild(sessionSelect);
    grid.appendChild(sessField);
    filters.appendChild(grid);

    var decField = el('div', 'field');
    decField.appendChild(el('span', 'field-name', 'Decision / direction'));
    var decisionSeg = el('div', 'row');
    // All / Mint / Restore / Block. Server semantics: mint = mint-direction
    // tokenize-family rows; restore = direction "restore"; block = block and
    // shadow_block rows (always mint-direction).
    [['all', 'All'], ['mint', 'Mint'], ['restore', 'Restore'], ['block', 'Block']].forEach(function (pair) {
      var b = el('button', 'btn btn-ghost btn-sm', pair[1]);
      b.type = 'button';
      b.setAttribute('data-decision', pair[0]);
      b.setAttribute('aria-pressed', pair[0] === state.filters.decision ? 'true' : 'false');
      b.addEventListener('click', function () {
        if (state.filters.decision === pair[0]) return;
        state.filters.decision = pair[0];
        state.page = 1;
        dropValuesSilent();
        fetchAudit();
      });
      decisionSeg.appendChild(b);
    });
    decField.appendChild(decisionSeg);
    filters.appendChild(decField);

    var dateField = el('div', 'field');
    dateField.appendChild(el('span', 'field-name', 'Date range'));
    var dateGrid = el('div', 'grid2');
    var fromInput = el('input');
    fromInput.type = 'datetime-local';
    fromInput.setAttribute('aria-label', 'From date');
    var toInput = el('input');
    toInput.type = 'datetime-local';
    toInput.setAttribute('aria-label', 'To date');
    dateGrid.appendChild(fromInput);
    dateGrid.appendChild(toInput);
    dateField.appendChild(dateGrid);
    var quickRow = el('div', 'row');
    [['24h', 'Last 24h'], ['7d', 'Last 7d'], ['all', 'All time']].forEach(function (pair) {
      var b = el('button', 'btn btn-ghost btn-sm', pair[1]);
      b.type = 'button';
      b.setAttribute('data-quick', pair[0]);
      b.setAttribute('aria-pressed', pair[0] === state.filters.quick ? 'true' : 'false');
      b.addEventListener('click', function () {
        var now = Date.now();
        state.filters.quick = pair[0];
        if (pair[0] === '24h') {
          state.filters.dateFrom = now - 24 * 3600 * 1000;
          state.filters.dateTo = null;
        } else if (pair[0] === '7d') {
          state.filters.dateFrom = now - 7 * 24 * 3600 * 1000;
          state.filters.dateTo = null;
        } else {
          state.filters.dateFrom = null;
          state.filters.dateTo = null;
        }
        fromInput.value = '';
        toInput.value = '';
        state.page = 1;
        dropValuesSilent();
        fetchAudit();
      });
      quickRow.appendChild(b);
    });
    dateField.appendChild(quickRow);
    filters.appendChild(dateField);

    var countRow = el('div', 'row');
    var countLine = el('span', 'count-line', 'No query yet — press Refresh.');
    countRow.appendChild(countLine);
    var spacer = el('span');
    spacer.style.flex = '1 1 auto';
    countRow.appendChild(spacer);
    var refreshBtn = el('button', 'btn btn-primary btn-sm', 'Refresh');
    refreshBtn.type = 'button';
    countRow.appendChild(refreshBtn);
    filters.appendChild(countRow);
    wrap.appendChild(filters);

    // Toolbar card.
    var toolbar = el('div', 'card');
    var toolRow = el('div', 'row');
    var resultCount = el('span', 'count-line', 'No results yet.');
    toolRow.appendChild(resultCount);
    var tspacer = el('span');
    tspacer.style.flex = '1 1 auto';
    toolRow.appendChild(tspacer);
    var switchLabel = el('span', 'switch-label', 'Reveal values');
    switchLabel.id = 'pa-reveal-label';
    toolRow.appendChild(switchLabel);
    var revealSwitch = el('button', 'switch');
    revealSwitch.type = 'button';
    revealSwitch.setAttribute('role', 'switch');
    revealSwitch.setAttribute('aria-checked', 'false');
    revealSwitch.setAttribute('aria-labelledby', 'pa-reveal-label');
    toolRow.appendChild(revealSwitch);
    toolbar.appendChild(toolRow);
    var toolRow2 = el('div', 'row');
    var clearBtn = el('button', 'btn btn-ghost btn-sm', 'Clear');
    clearBtn.type = 'button';
    var refreshBtn2 = el('button', 'btn btn-ghost btn-sm', 'Refresh');
    refreshBtn2.type = 'button';
    toolRow2.appendChild(clearBtn);
    toolRow2.appendChild(refreshBtn2);
    toolRow2.appendChild(el('span', 'card-sub', 'Reveal resolves only the visible page (≤200) and drops on hide.'));
    toolbar.appendChild(toolRow2);
    wrap.appendChild(toolbar);

    // Results card.
    var results = el('div', 'card');
    results.appendChild(el('h2', 'card-title', 'Entries'));
    var statusRow = el('div', 'status');
    statusRow.setAttribute('role', 'status');
    results.appendChild(statusRow);
    var noticeBox = el('div');
    results.appendChild(noticeBox);
    var tableBox = el('div');
    results.appendChild(tableBox);
    var pager = el('div', 'pager');
    var prevBtn = el('button', 'btn btn-ghost btn-sm', '‹');
    prevBtn.type = 'button';
    prevBtn.setAttribute('aria-label', 'Previous page');
    var pageLabel = el('span', 'mono', '1 / 1');
    var nextBtn = el('button', 'btn btn-ghost btn-sm', '›');
    nextBtn.type = 'button';
    nextBtn.setAttribute('aria-label', 'Next page');
    var sizeSelect = el('select');
    sizeSelect.setAttribute('aria-label', 'Rows per page');
    ['50', '100', '200'].forEach(function (n) {
      var opt = el('option', null, n + ' / page');
      opt.value = n;
      sizeSelect.appendChild(opt);
    });
    sizeSelect.value = String(state.pageSize);
    pager.appendChild(prevBtn);
    pager.appendChild(pageLabel);
    pager.appendChild(nextBtn);
    pager.appendChild(sizeSelect);
    results.appendChild(pager);
    wrap.appendChild(results);

    var noteCard = el('div', 'card');
    noteCard.appendChild(el('h2', 'card-title', 'Good to know'));
    var notes = el('div', 'card-sub');
    notes.textContent =
      'Lookup-only: the Value column is masked until reveal is switched on, and block rows (“— blocked”) mint no token so they are never sent for restore. ' +
      'Reveal batches at most 200 tokens for the visible page. ' +
      'If restore is unavailable (not approved, service down, sidecar unreachable), the metadata above stays browsable and values stay masked. ' +
      'Session names resolve for the current session only; older rows show a truncated id.';
    noteCard.appendChild(notes);
    noteCard.appendChild(el('div', 'card-sub mono', 'pii-audit ' + BUILD));
    wrap.appendChild(noteCard);

    root.appendChild(wrap);

    refs.searchInput = searchInput;
    refs.typeToggle = typeToggle;
    refs.typePop = typePop;
    refs.sessionSelect = sessionSelect;
    refs.decisionSeg = decisionSeg;
    refs.quickRow = quickRow;
    refs.countLine = countLine;
    refs.refreshBtn = refreshBtn;
    refs.refreshBtn2 = refreshBtn2;
    refs.resultCount = resultCount;
    refs.revealSwitch = revealSwitch;
    refs.clearBtn = clearBtn;
    refs.statusRow = statusRow;
    refs.noticeBox = noticeBox;
    refs.tableBox = tableBox;
    refs.prevBtn = prevBtn;
    refs.nextBtn = nextBtn;
    refs.pageLabel = pageLabel;
    refs.sizeSelect = sizeSelect;

    searchInput.addEventListener('input', function () {
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(function () {
        state.filters.search = searchInput.value || '';
        state.page = 1;
        dropValuesSilent();
        fetchAudit();
      }, SEARCH_DEBOUNCE_MS);
    });

    typeToggle.addEventListener('click', function (e) {
      try {
        if (e && e.stopPropagation) e.stopPropagation();
      } catch (err) {}
      typePop.hidden = !typePop.hidden;
      updateTypeSummary();
    });
    document.addEventListener('click', function (e) {
      if (!typePop.hidden && !multiWrap.contains(e.target)) closeTypePop();
    });
    document.addEventListener('keydown', function (e) {
      if (e && e.key === 'Escape') closeTypePop();
    });

    sessionSelect.addEventListener('change', function () {
      state.filters.session = sessionSelect.value || 'all';
      state.page = 1;
      dropValuesSilent();
      fetchAudit();
    });

    fromInput.addEventListener('change', function () {
      state.filters.quick = 'all';
      state.filters.dateFrom = fromInput.value ? new Date(fromInput.value).getTime() : null;
      state.page = 1;
      dropValuesSilent();
      fetchAudit();
    });
    toInput.addEventListener('change', function () {
      state.filters.quick = 'all';
      state.filters.dateTo = toInput.value ? new Date(toInput.value).getTime() : null;
      state.page = 1;
      dropValuesSilent();
      fetchAudit();
    });

    refreshBtn.addEventListener('click', fetchAudit);
    refreshBtn2.addEventListener('click', fetchAudit);

    revealSwitch.addEventListener('click', onRevealToggle);
    clearBtn.addEventListener('click', onClear);

    prevBtn.addEventListener('click', function () {
      if (state.page <= 1) return;
      state.page -= 1;
      dropValues('the page changed.');
      fetchAudit();
    });
    nextBtn.addEventListener('click', function () {
      if (state.page >= state.pages) return;
      state.page += 1;
      dropValues('the page changed.');
      fetchAudit();
    });
    sizeSelect.addEventListener('change', function () {
      state.pageSize = Number(sizeSelect.value) || 50;
      state.page = 1;
      dropValuesSilent();
      fetchAudit();
    });

    document.addEventListener('visibilitychange', function () {
      if (document.hidden) dropValues('the page was hidden.');
    });
    window.addEventListener('pagehide', function () {
      state.values = {};
      state.reveal = false;
    });
    window.addEventListener('beforeunload', function () {
      state.values = {};
      state.reveal = false;
    });

    onReady(function () {
      render();
    });
    render();
    // First paint asks for page one so the log is visible immediately.
    fetchAudit();
  }

  if (typeof console !== 'undefined' && console.info) {
    console.info('[pii-audit] panel build ' + BUILD);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', build);
  } else {
    build();
  }
})();
