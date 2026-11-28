/* Preset Switcher — omo-slim preset panel.
 * Classic IIFE, no dependencies, no network. Talks to the host over the
 * openchamber.sdk postMessage wire (channel "openchamber.sdk", envelope v:1).
 */
(function () {
  'use strict';

  var CHANNEL = 'openchamber.sdk';
  var WIRE_VERSION = 1;
  var REQUEST_TIMEOUT_MS = 20000;
  var FILE_CHAR_LIMIT = 2000000;

  var PRESET_JSON = '~/.config/opencode/oh-my-opencode-slim.json';
  var PRESET_JSONC = '~/.config/opencode/oh-my-opencode-slim.jsonc';
  var RELOAD_TRIGGER = '~/.config/openchamber/preset-switcher-reload-requested';

  var NAME_RE = /^[A-Za-z0-9-_]+$/;
  var VARIANT_SUGGESTIONS = ['low', 'medium', 'high', 'max', 'thinking'];
  var LIST_FIELDS = ['skills', 'mcps'];
  var STATIC_MCP_DEFAULTS = ['*', 'context7', 'gh_grep', '!context7', '!gh_grep'];
  var OPENCODE_JSON = '~/.config/opencode/opencode.json';
  var MODELS_SNAPSHOT = '~/.config/openchamber/preset-switcher-models.json';
  var SKILL_DIRS = ['.opencode/skills', '.agents/skills', '~/.config/opencode/skills', '~/.agents/skills', '~/.claude/skills'];
  var SKILLS_INSTALLED_SOURCES = '~/.config/openchamber/skills-installed-sources.json';
  var OPT_CAP = 300;
  var BUILD = '1.7.0';
  var CUSTOM_VALUE = '__ps_custom__';
  // Preseeded = shipped by the image (installer presets + seed-file presets).
  // The entrypoint publishes the live list to PRESEEDED_MARKER; this constant
  // is only the fail-open fallback for when that marker is missing (e.g. a
  // live-mounted panel running on an older image), so it must list every name
  // the current seed ships.
  var PRESEEDED_MARKER = '~/.config/openchamber/preset-switcher-preseeded.json';
  var PRESEEDED_FALLBACK = ['openai', 'opencode-go', 'default-go', 'my-preset-glm-skills'];

  /* ------------------------------------------------------------------ *
   * Minimal host client (dependency-free connectHost equivalent).
   * ------------------------------------------------------------------ */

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
      var id = 'ps-' + nextId;
      var timer = setTimeout(function () {
        delete pending[id];
        reject({ code: 'HOST_TIMEOUT', message: 'The host did not answer within 20 seconds.' });
      }, timeoutMs || REQUEST_TIMEOUT_MS);
      pending[id] = {
        resolve: function (payloadResult) {
          clearTimeout(timer);
          resolve(payloadResult);
        },
        reject: function (err) {
          clearTimeout(timer);
          reject(err);
        },
      };
      sendToHost({ channel: CHANNEL, v: WIRE_VERSION, type: type, id: id, payload: payload });
    });
  }

  function friendlyError(err) {
    var code = err && err.code ? err.code : 'UNKNOWN';
    var detail = err && err.message ? String(err.message) : String(err || 'Something went wrong.');
    switch (code) {
      case 'HOST_UNAVAILABLE':
        return 'Panel preview: not connected to OpenChamber. Open this panel from the rail to manage live files.';
      case 'HOST_TIMEOUT':
        return 'The host did not answer in time. Try again, or reload the panel.';
      case 'NOT_GRANTED':
        return 'OpenChamber has not approved file access for this extension. Enable Filesystem access under Settings, then retry.';
      case 'NOT_FOUND':
        return 'File not found.';
      case 'FILE_TOO_LARGE':
        return 'That file is over the 2 MB limit and cannot be opened here.';
      case 'BAD_PATH':
        return 'That path is outside what this extension may read. Check the manifest filesystem list.';
      case 'NO_DIRECTORY':
        return 'No project is open, so relative paths cannot be resolved.';
      case 'DENIED':
        return 'The system refused access to that file. Check its permissions.';
      case 'UNSUPPORTED':
        return 'This host version cannot do that. Update OpenChamber and retry.';
      default:
        return detail;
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

  function onReady(listener) {
    readyListeners.push(listener);
    if (lastReady) {
      try {
        listener(lastReady);
      } catch (err) {
        if (typeof console !== 'undefined' && console.error) console.error(err);
      }
    }
    return function () {
      var at = readyListeners.indexOf(listener);
      if (at !== -1) readyListeners.splice(at, 1);
    };
  }

  function readFile(path) {
    return hostRequest('file-read', { path: path }).then(function (payload) {
      if (!payload || typeof payload.content !== 'string') throw { code: 'HOST_REJECTED', message: 'The host returned no file content.' };
      return payload.content;
    });
  }

  function writeFile(path, content) {
    if (typeof content !== 'string') throw { code: 'HOST_REJECTED', message: 'Nothing to write.' };
    if (content.length > FILE_CHAR_LIMIT) throw { code: 'FILE_TOO_LARGE', message: 'Content is over 2,000,000 characters.' };
    return hostRequest('file-write', { path: path, content: content }).then(function () {});
  }

  function listDir(path) {
    return hostRequest('file-list', { path: path }).then(function (payload) {
      if (!payload || !Array.isArray(payload.entries)) return [];
      return payload.entries;
    });
  }

  function toast(kind, message) {
    if (!hostConnected) return Promise.resolve();
    return hostRequest('toast', { kind: kind, message: String(message).slice(0, 500) }).catch(function () {});
  }

  /* ------------------------------------------------------------------ *
   * Theme: mirror host tokens onto the document root.
   * ------------------------------------------------------------------ */

  var TOKEN_VARS = [
    ['--oc-bg', 'background'],
    ['--oc-elevated', 'elevated'],
    ['--oc-fg', 'foreground'],
    ['--oc-muted', 'muted'],
    ['--oc-subtle', 'subtle'],
    ['--oc-border', 'border'],
    ['--oc-hover', 'hover'],
    ['--oc-selection', 'selection'],
    ['--oc-focus', 'focus'],
    ['--oc-primary', 'primary'],
    ['--oc-muted-surface', 'mutedSurface'],
    ['--oc-elevated-fg', 'elevatedForeground'],
    ['--oc-active', 'active'],
    ['--oc-selection-fg', 'selectionForeground'],
    ['--oc-primary-fg', 'primaryForeground'],
    ['--oc-primary-text', 'primaryText'],
    ['--oc-success-text', 'successText'],
    ['--oc-warning-text', 'warningText'],
    ['--oc-error-text', 'errorText'],
    ['--oc-info-text', 'infoText'],
    ['--oc-success', 'success'],
    ['--oc-warning', 'warning'],
    ['--oc-error', 'error'],
    ['--oc-info', 'info'],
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
    if (typeof theme.tokens.font === 'string' && theme.tokens.font) {
      try {
        root.style.setProperty('font-family', theme.tokens.font);
      } catch (err) {}
    }
    try {
      root.setAttribute('data-oc-theme', theme.mode === 'dark' ? 'dark' : 'light');
    } catch (err) {}
  }

  /* ------------------------------------------------------------------ *
   * State.
   * ------------------------------------------------------------------ */

  var state = {
    phase: 'loading', // loading | ready | error | demo
    filePath: null,
    doc: null,
    selected: null,
    edit: false,
    draft: null, // { seatName: seatObject } copy of the selected preset
    newSeats: [], // names added in this edit session, in order
    removedSeats: {}, // names removed in this edit session
    dirty: false,
    notice: null, // { tone, title, body }
    applyArmed: false,
    applyStatus: '',
    applyTone: '',
    busy: false,
    saveAsName: '',
    saveAsError: '',
    saveError: '',
    preseeded: PRESEEDED_FALLBACK.slice(), // replaced by the entrypoint marker when readable
    deleteArmed: false,
    deleteError: '',
    openSeats: {},
    demo: false,
    opts: { models: [], variants: ['low', 'medium', 'high', 'max', 'thinking'], skills: ['*'], mcps: ['*'] },
  };

  /* ------------------------------------------------------------------ *
   * Small DOM + data helpers. Never log file content or secrets.
   * ------------------------------------------------------------------ */

  var root = document.getElementById('root');

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function esc(text) {
    return String(text === undefined || text === null ? '' : text);
  }

  function deepClone(value) {
    return JSON.parse(JSON.stringify(value));
  }

  function isPlainObject(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
  }

  function stripJsonComments(text) {
    var out = '';
    var i = 0;
    var inString = false;
    var quote = '';
    var escaped = false;
    while (i < text.length) {
      var ch = text[i];
      var next = text[i + 1];
      if (inString) {
        out += ch;
        if (escaped) {
          escaped = false;
        } else if (ch === '\\') {
          escaped = true;
        } else if (ch === quote) {
          inString = false;
        }
        i += 1;
        continue;
      }
      if (ch === '"' || ch === "'") {
        inString = true;
        quote = ch;
        out += ch;
        i += 1;
        continue;
      }
      if (ch === '/' && next === '/') {
        while (i < text.length && text[i] !== '\n') i += 1;
        continue;
      }
      if (ch === '/' && next === '*') {
        i += 2;
        while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1;
        i += 2;
        continue;
      }
      out += ch;
      i += 1;
    }
    return out;
  }

  function presetNames(doc) {
    if (!doc || !isPlainObject(doc.presets)) return [];
    return Object.keys(doc.presets);
  }

  function isPreseededPreset(name) {
    var list = state.preseeded && state.preseeded.length ? state.preseeded : PRESEEDED_FALLBACK;
    return list.indexOf(String(name)) !== -1;
  }

  // How many other presets extend `name` (flat form or wrapped `agents`
  // form); overriding a base silently changes them too, so the Save card
  // reports the count instead of gating.
  function extendsCount(name) {
    if (!state.doc || !isPlainObject(state.doc.presets)) return 0;
    var n = 0;
    Object.keys(state.doc.presets).forEach(function (k) {
      if (k === String(name)) return;
      var p = state.doc.presets[k];
      if (!isPlainObject(p)) return;
      if (p.extends === String(name)) n += 1;
      else if (isPlainObject(p.agents) && p.agents.extends === String(name)) n += 1;
    });
    return n;
  }

  // Why this preset cannot be deleted right now, or null when allowed.
  // Preseeded presets are restored by the entrypoint on every start, so
  // deleting one would only seem to work; the active preset needs another
  // preset applied first so the active pointer never moves on delete.
  function deleteBlockReason() {
    if (!state.doc || !state.selected) return { disabled: true, hint: '' };
    if (isPreseededPreset(state.selected)) {
      return { disabled: true, hint: 'Preseeded presets can’t be deleted — they ship with the image.' };
    }
    if (state.doc.preset === state.selected) {
      return { disabled: true, hint: 'Apply another preset first.' };
    }
    return null;
  }

  function modelShort(text) {
    var t = String(text || '').trim();
    if (!t) return 'no model';
    if (t.charAt(0) === '[') {
      try {
        var arr = JSON.parse(t);
        if (Array.isArray(arr) && arr.length > 0) {
          var first = typeof arr[0] === 'string' ? arr[0] : (arr[0] && arr[0].id ? arr[0].id : JSON.stringify(arr[0]));
          return arr.length > 1 ? first + ' +' + (arr.length - 1) : first;
        }
      } catch (err) {}
    }
    return t.length > 42 ? t.slice(0, 41) + '…' : t;
  }

  function isSeatOpen(name, index) {
    if (state.openSeats && Object.prototype.hasOwnProperty.call(state.openSeats, name)) {
      return !!state.openSeats[name];
    }
    return index === 0;
  }

  function hasMarketplaceDirectives(value) {
    return (
      isPlainObject(value) &&
      (value.agents !== undefined || value.agents_add !== undefined || value.agents_remove !== undefined)
    );
  }

  // Seats of one preset, accepting both the flat form
  // ({ orchestrator: {...}, extends: 'base' }) and the structured form
  // ({ agents: { orchestrator: {...} }, extends: 'base' }).
  function presetSeatMap(preset) {
    if (!isPlainObject(preset)) return { seats: {}, parent: undefined };
    var parent = typeof preset.extends === 'string' && preset.extends ? preset.extends : undefined;
    var raw = isPlainObject(preset.agents) ? preset.agents : preset;
    var seats = {};
    Object.keys(raw).forEach(function (key) {
      if (key === 'extends') return;
      if (key === 'marketplace' && hasMarketplaceDirectives(raw[key])) return;
      if (key === 'agents' && isPlainObject(preset.agents)) return;
      if (isPlainObject(raw[key])) seats[key] = raw[key];
    });
    return { seats: seats, parent: parent };
  }

  function seatEntries(preset) {
    var map = presetSeatMap(preset);
    return Object.keys(map.seats).map(function (key) {
      return { name: key, seat: map.seats[key] };
    });
  }

  // Walk one preset plus its extends ancestors (cycle-safe). Calls visit
  // with each seat object found along the chain.
  function eachSeatInChain(presets, startName, visit) {
    var seen = {};
    var name = startName;
    var hops = 0;
    while (typeof name === 'string' && name && !seen[name] && hops < 100) {
      seen[name] = true;
      hops += 1;
      var preset = isPlainObject(presets) ? presets[name] : undefined;
      if (!isPlainObject(preset)) return;
      var map = presetSeatMap(preset);
      Object.keys(map.seats).forEach(function (seatName) {
        visit(map.seats[seatName]);
      });
      name = map.parent;
    }
  }

  function formatModel(model) {
    if (typeof model === 'string') return model;
    if (Array.isArray(model)) {
      return model
        .map(function (item) {
          if (typeof item === 'string') return item;
          if (isPlainObject(item) && typeof item.id === 'string') {
            return item.variant ? item.id + ' (' + item.variant + ')' : item.id;
          }
          try {
            return JSON.stringify(item);
          } catch (err) {
            return String(item);
          }
        })
        .join('  /  ');
    }
    if (model === undefined || model === null) return '—';
    try {
      return JSON.stringify(model);
    } catch (err) {
      return String(model);
    }
  }

  function variantLevel(variant) {
    var v = String(variant === undefined || variant === null ? '' : variant).toLowerCase();
    if (VARIANT_SUGGESTIONS.indexOf(v) !== -1) return v;
    return 'custom';
  }

  function parseCsv(text) {
    return String(text || '')
      .split(',')
      .map(function (part) {
        return part.trim();
      })
      .filter(function (part) {
        return part.length > 0;
      });
  }

  function parseModelInput(text) {
    var trimmed = String(text || '').trim();
    if (!trimmed) return { ok: false, error: 'Model cannot be empty.' };
    if (trimmed.charAt(0) === '[') {
      var parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        return { ok: false, error: 'Model JSON does not parse: ' + (err && err.message ? err.message : err) };
      }
      if (!Array.isArray(parsed) || parsed.length === 0) {
        return { ok: false, error: 'Model JSON must be a non-empty array of model ids.' };
      }
      for (var i = 0; i < parsed.length; i += 1) {
        var item = parsed[i];
        if (typeof item === 'string' && item.trim()) continue;
        if (isPlainObject(item) && typeof item.id === 'string' && item.id.trim()) continue;
        return { ok: false, error: 'Entry ' + (i + 1) + ' must be a model id string or {"id": ...}.' };
      }
      return { ok: true, value: parsed };
    }
    if (trimmed.charAt(0) === '{') {
      return { ok: false, error: 'Model must be a plain id string or an array, not an object.' };
    }
    return { ok: true, value: trimmed };
  }

  function listToInput(value) {
    if (Array.isArray(value)) return value.join(', ');
    if (typeof value === 'string') return value;
    return '';
  }

  /* ------------------------------------------------------------------ *
   * Edit-mode dropdown sources. Everything is best-effort: a missing or
   * unapproved source is silently skipped and the panel keeps working
   * with whatever options are available. File contents are never logged.
   * ------------------------------------------------------------------ */

  function uniqSorted(values, cap) {
    var seen = {};
    var out = [];
    var limit = cap || OPT_CAP;
    values.forEach(function (value) {
      if (typeof value !== 'string') return;
      var v = value.trim();
      if (!v || seen[v]) return;
      seen[v] = true;
      if (out.length < limit) out.push(v);
    });
    out.sort();
    return out;
  }

  function starFirst(sortedUnique) {
    var rest = sortedUnique.filter(function (v) {
      return v !== '*';
    });
    rest.unshift('*');
    return rest;
  }

  // Union of every model id used by any preset seat in the open file
  // (flat and { agents: {} } forms, following extends chains).
  function collectDocModels(doc) {
    var out = [];
    try {
      if (doc && isPlainObject(doc.presets)) {
        Object.keys(doc.presets).forEach(function (pname) {
          eachSeatInChain(doc.presets, pname, function (seat) {
            pushSeatModels(out, seat);
          });
        });
      }
    } catch (err) {}
    return out;
  }

  function pushSeatModels(out, seat) {
    var m = seat.model;
    if (typeof m === 'string') {
      if (m.trim()) out.push(m.trim());
    } else if (Array.isArray(m)) {
      m.forEach(function (item) {
        if (typeof item === 'string') {
          if (item.trim()) out.push(item.trim());
        } else if (isPlainObject(item) && typeof item.id === 'string' && item.id.trim()) {
          out.push(item.id.trim());
        }
      });
    }
  }

  function collectDocVariants(doc) {
    var out = [];
    try {
      if (doc && isPlainObject(doc.presets)) {
        Object.keys(doc.presets).forEach(function (pname) {
          eachSeatInChain(doc.presets, pname, function (seat) {
            if (typeof seat.variant === 'string' && seat.variant.trim()) out.push(seat.variant.trim());
          });
        });
      }
    } catch (err) {}
    return out;
  }

  function collectDocListField(doc, fields) {
    var out = [];
    try {
      if (doc && isPlainObject(doc.presets)) {
        Object.keys(doc.presets).forEach(function (pname) {
          eachSeatInChain(doc.presets, pname, function (seat) {
            fields.forEach(function (field) {
              var v = seat[field];
              if (Array.isArray(v)) {
                v.forEach(function (s) {
                  if (typeof s === 'string' && s.trim()) out.push(s.trim());
                });
              } else if (typeof v === 'string' && v.trim()) {
                // Tolerate comma-separated strings should a file use them.
                v.split(',').forEach(function (part) {
                  if (part.trim()) out.push(part.trim());
                });
              }
            });
          });
        });
      }
    } catch (err) {}
    return out;
  }

  // Model ids referenced by ~/.config/opencode/opencode.json:
  // providers.<prov>.models.<id>, { providerID, model } objects,
  // and plain "model": "provider/id" strings.
  function modelsFromOpencodeConfig(cfg) {
    var out = [];
    try {
      if (cfg && isPlainObject(cfg.providers)) {
        Object.keys(cfg.providers).forEach(function (prov) {
          var p = cfg.providers[prov];
          if (isPlainObject(p) && isPlainObject(p.models)) {
            Object.keys(p.models).forEach(function (id) {
              if (id) out.push(prov + '/' + id);
            });
          }
        });
      }
    } catch (err) {}
    try {
      var stack = [cfg];
      var steps = 0;
      while (stack.length > 0 && steps < 5000) {
        steps += 1;
        var node = stack.pop();
        if (Array.isArray(node)) {
          for (var i = 0; i < node.length; i += 1) {
            if (node[i] && typeof node[i] === 'object') stack.push(node[i]);
          }
        } else if (isPlainObject(node)) {
          if (typeof node.providerID === 'string' && typeof node.model === 'string' && node.model) {
            out.push(node.providerID + '/' + node.model);
          }
          Object.keys(node).forEach(function (key) {
            var v = node[key];
            if (key === 'model' && typeof v === 'string' && v.indexOf('/') !== -1) {
              if (v.trim()) out.push(v.trim());
            } else if (v && typeof v === 'object') {
              stack.push(v);
            }
          });
        }
      }
    } catch (err) {}
    return out;
  }

  // MCP server names declared in ~/.config/opencode/opencode.json.
  // Native v2 shape: { mcp: { servers: { <name>: {...} }, timeout } }.
  // Legacy flat shape: { mcp: { <name>: {...} } }. Reserved keys
  // ("servers", "timeout") are never suggested as server names.
  function mcpsFromOpencodeConfig(cfg) {
    var out = [];
    try {
      if (cfg && isPlainObject(cfg.mcp)) {
        if (isPlainObject(cfg.mcp.servers)) {
          Object.keys(cfg.mcp.servers).forEach(function (name) {
            if (name) out.push(name);
          });
        } else {
          Object.keys(cfg.mcp).forEach(function (name) {
            if (!name || name === 'servers' || name === 'timeout') return;
            out.push(name);
          });
        }
      }
    } catch (err) {}
    return out;
  }

  // Top-level "disabled_mcps" from oh-my-opencode-slim.json. These are
  // known server names the user turned off — kept as plain names so a
  // seat can re-enable one.
  function collectDocDisabledMcps(doc) {
    var out = [];
    try {
      var v = doc && doc.disabled_mcps;
      if (Array.isArray(v)) {
        v.forEach(function (name) {
          if (typeof name === 'string' && name.trim()) out.push(name.trim());
        });
      } else if (typeof v === 'string' && v.trim()) {
        v.split(',').forEach(function (part) {
          if (part.trim()) out.push(part.trim());
        });
      }
    } catch (err) {}
    return out;
  }

  // Skill names recorded by OpenChamber installs:
  // { version: 1, entries: [{ skillName, ... }, ...] }.
  function skillNamesFromInstalledSourcesText(content) {
    var names = [];
    try {
      var obj = typeof content === 'string' ? JSON.parse(content) : content;
      if (obj && Array.isArray(obj.entries)) {
        obj.entries.forEach(function (entry) {
          if (entry && typeof entry.skillName === 'string' && entry.skillName.trim()) {
            names.push(entry.skillName.trim());
          }
        });
      }
    } catch (err) {}
    return names;
  }

  // Rebuild suggestion unions. Skills stay installed-only: previously
  // enriched values plus names already assigned in the preset file.
  // Additive only: previously enriched values are kept so one thin source
  // can never clear the others.
  function syncOptionsFromDoc() {
    var docModels = collectDocModels(state.doc);
    if (docModels.length > 0 || state.opts.models.length === 0) {
      state.opts.models = uniqSorted(state.opts.models.concat(docModels));
    }
    var docVariants = collectDocVariants(state.doc);
    state.opts.variants = uniqSorted(VARIANT_SUGGESTIONS.concat(state.opts.variants || []).concat(docVariants));
    if (state.opts.variants.length === 0) state.opts.variants = VARIANT_SUGGESTIONS.slice();
    var docSkills = collectDocListField(state.doc, ['skills', 'skills_add', 'skills_remove']);
    state.opts.skills = starFirst(uniqSorted((state.opts.skills || ['*']).concat(docSkills)));
    var docMcps = collectDocListField(state.doc, ['mcps']);
    var docDisabledMcps = collectDocDisabledMcps(state.doc);
    state.opts.mcps = starFirst(uniqSorted(STATIC_MCP_DEFAULTS.concat(state.opts.mcps || []).concat(docMcps).concat(docDisabledMcps)));
  }

  // Merge the open draft's own current values into the shared unions, so a
  // seat opened for editing always offers its own values alongside every
  // other preset's values (never replaces the shared list).
  function ensureDraftValuesInOpts() {
    if (!state.draft) return;
    try {
      var models = [];
      var variants = [];
      var skills = [];
      var mcps = [];
      Object.keys(state.draft).forEach(function (name) {
        var seat = state.draft[name];
        if (!seat) return;
        var parsed = parseModelInput(seat._modelText || '');
        if (parsed.ok) {
          if (typeof parsed.value === 'string') models.push(parsed.value);
          else if (Array.isArray(parsed.value)) pushSeatModels(models, { model: parsed.value });
        } else if (typeof seat._modelText === 'string' && seat._modelText.trim()) {
          models.push(seat._modelText.trim());
        }
        if (typeof seat._variantText === 'string' && seat._variantText.trim()) variants.push(seat._variantText.trim());
        ['_skills', '_skills_add', '_skills_remove'].forEach(function (key) {
          if (typeof seat[key] === 'string' && seat[key].trim()) {
            parseCsv(seat[key]).forEach(function (part) { skills.push(part); });
          }
        });
        if (typeof seat._mcps === 'string' && seat._mcps.trim()) {
          parseCsv(seat._mcps).forEach(function (part) { mcps.push(part); });
        }
        ['_mcps_add', '_mcps_remove'].forEach(function (key) {
          if (typeof seat[key] === 'string' && seat[key].trim()) {
            parseCsv(seat[key]).forEach(function (part) { mcps.push(part.charAt(0) === '!' ? part.slice(1).trim() : part); });
          }
        });
      });
      if (models.length > 0) state.opts.models = uniqSorted(state.opts.models.concat(models));
      if (variants.length > 0) state.opts.variants = uniqSorted((state.opts.variants || []).concat(variants));
      if (skills.length > 0) state.opts.skills = starFirst(uniqSorted(state.opts.skills.concat(skills)));
      if (mcps.length > 0) state.opts.mcps = starFirst(uniqSorted(state.opts.mcps.concat(mcps)));
    } catch (err) {}
  }

  function mergeSkillNames(names) {
    if (!names || names.length === 0) return;
    state.opts.skills = starFirst(uniqSorted(state.opts.skills.concat(names)));
  }

  // Skill-dir entries arrive as { name, kind } objects on current hosts;
  // older shapes may be plain strings. Never throws, never clears.
  function skillNamesFromEntries(entries) {
    var names = [];
    try {
      (entries || []).forEach(function (entry) {
        if (typeof entry === 'string') {
          var s = entry.trim();
          if (!s || s.charAt(0) === '.') return;
          if (s.slice(-3) === '.md') s = s.slice(0, -3);
          if (s) names.push(s);
          return;
        }
        if (!entry || typeof entry.name !== 'string' || !entry.name) return;
        if (entry.name.charAt(0) === '.') return;
        if (entry.kind === 'directory' || entry.kind === undefined || entry.kind === null) {
          names.push(entry.name);
        } else if (entry.kind === 'file' && entry.name.slice(-3) === '.md') {
          names.push(entry.name.slice(0, -3));
        }
        if (names.length >= OPT_CAP) return;
      });
    } catch (err) {}
    return names;
  }

  // Best-effort enrichment from live files. Never rejects, never clears,
  // never re-renders (datalists are patched in place so edit focus is
  // preserved). Each source merges into the union on its own.
  // Model ids from the host-side catalog snapshot:
  // ["providerID/modelID", ...] and/or [{ providerID, model | modelID | id }].
  // Also tolerates wrapped shapes defensively: { models: [...] } / { data: [...] }.
  // Strings only, trimmed, deduped, sorted, capped at OPT_CAP. Never throws.
  function modelsFromSnapshotContent(content) {
    var out = [];
    try {
      var obj = typeof content === 'string' ? JSON.parse(content) : content;
      var list = null;
      if (Array.isArray(obj)) list = obj;
      else if (obj && typeof obj === 'object') {
        if (Array.isArray(obj.models)) list = obj.models;
        else if (Array.isArray(obj.data)) list = obj.data;
      }
      if (!list) return [];
      list.forEach(function (item) {
        if (typeof item === 'string') {
          var s = item.trim();
          if (s) out.push(s);
          return;
        }
        if (!isPlainObject(item)) return;
        var provider = typeof item.providerID === 'string' ? item.providerID.trim() :
          (typeof item.provider === 'string' ? item.provider.trim() : '');
        var modelId = '';
        if (typeof item.model === 'string') modelId = item.model.trim();
        else if (typeof item.modelID === 'string') modelId = item.modelID.trim();
        else if (typeof item.id === 'string') modelId = item.id.trim();
        if (!modelId) return;
        if (modelId.indexOf('/') !== -1) out.push(modelId);
        else out.push(provider ? provider + '/' + modelId : modelId);
      });
    } catch (err) {}
    return uniqSorted(out);
  }

  function enrichOptions() {
    if (!hostConnected || state.demo) return;
    // Host-side catalog snapshot (missing/stale is fine): always fail-open.
    readFile(MODELS_SNAPSHOT)
      .then(function (content) {
        if (!content || content.length > FILE_CHAR_LIMIT) return;
        var snapshotModels = modelsFromSnapshotContent(content);
        if (snapshotModels.length === 0) return;
        state.opts.models = uniqSorted(state.opts.models.concat(snapshotModels));
        updateDatalists();
        refreshAllMultiPops();
      })
      .catch(function () {});
    readFile(OPENCODE_JSON)
      .then(function (content) {
        if (!content || content.length > FILE_CHAR_LIMIT) return;
        var cfg;
        try {
          cfg = JSON.parse(stripJsonComments(content));
        } catch (err) {
          return;
        }
        var extraModels = modelsFromOpencodeConfig(cfg);
        var extraMcps = mcpsFromOpencodeConfig(cfg);
        if (extraModels.length > 0) {
          state.opts.models = uniqSorted(state.opts.models.concat(extraModels));
        }
        if (extraMcps.length > 0) {
          state.opts.mcps = starFirst(uniqSorted(state.opts.mcps.concat(extraMcps)));
        }
        updateDatalists();
      })
      .catch(function () {});
    SKILL_DIRS.forEach(function (dir) {
      listDir(dir)
        .then(function (entries) {
          var names = skillNamesFromEntries(entries);
          if (names.length > 0) {
            mergeSkillNames(names);
            updateDatalists();
          }
        })
        .catch(function () {});
    });
    readFile(SKILLS_INSTALLED_SOURCES)
      .then(function (content) {
        if (!content || content.length > FILE_CHAR_LIMIT) return;
        var names = skillNamesFromInstalledSourcesText(content);
        if (names.length > 0) {
          mergeSkillNames(names);
          updateDatalists();
        }
      })
      .catch(function () {});
  }

  // Installed skills = '*' plus every installed name, or just '*' while no
  // installed source has resolved yet.
  function installedSkillsEmpty() {
    if (!state.opts.skills) return true;
    for (var i = 0; i < state.opts.skills.length; i += 1) {
      if (state.opts.skills[i] !== '*') return false;
    }
    return true;
  }

  function sanitizeSeatId(name) {
    var s = String(name === undefined || name === null ? '' : name).replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 80);
    return s || 'seat';
  }

  function removeDatalistId(seatName) {
    return 'ps-skill-remove-' + sanitizeSeatId(seatName);
  }

  function removeHintId(seatName) {
    return 'ps-remove-hint-' + sanitizeSeatId(seatName);
  }

  function mcpRemoveDatalistId(seatName) {
    return 'ps-mcp-remove-' + sanitizeSeatId(seatName);
  }

  function mcpRemoveHintId(seatName) {
    return 'ps-mcp-remove-hint-' + sanitizeSeatId(seatName);
  }

  function skillsAddValues(seat) {
    var out = [];
    try {
      if (seat && typeof seat._skills_add === 'string' && seat._skills_add.trim()) {
        parseCsv(seat._skills_add).forEach(function (part) { if (part) out.push(part); });
      } else if (seat && Array.isArray(seat.skills_add)) {
        seat.skills_add.forEach(function (s) { if (typeof s === 'string' && s.trim()) out.push(s.trim()); });
      }
    } catch (err) {}
    return out;
  }

  function seatSkillsHasStar(seat) {
    try {
      if (seat && typeof seat._skills === 'string') {
        var parts = parseCsv(seat._skills);
        for (var i = 0; i < parts.length; i += 1) {
          if (parts[i] === '*') return true;
        }
        return false;
      }
      if (seat && Array.isArray(seat.skills)) {
        for (var j = 0; j < seat.skills.length; j += 1) {
          if (typeof seat.skills[j] === 'string' && seat.skills[j].trim() === '*') return true;
        }
      } else if (seat && typeof seat.skills === 'string' && seat.skills.trim()) {
        var sp = seat.skills.split(',');
        for (var k = 0; k < sp.length; k += 1) {
          if (sp[k].trim() === '*') return true;
        }
      }
    } catch (err) {}
    return false;
  }

  function mcpAddValues(seat) {
    var out = [];
    try {
      if (seat && typeof seat._mcps_add === 'string' && seat._mcps_add.trim()) {
        parseCsv(seat._mcps_add).forEach(function (part) { if (part) out.push(part); });
      } else if (seat && Array.isArray(seat.mcps_add)) {
        seat.mcps_add.forEach(function (s) { if (typeof s === 'string' && s.trim()) out.push(s.trim()); });
      }
    } catch (err) {}
    return out;
  }

  function mcpBaseValues(seat) {
    var out = [];
    try {
      if (seat && typeof seat._mcps === 'string' && seat._mcps.trim()) {
        parseCsv(seat._mcps).forEach(function (part) { if (part) out.push(part); });
      } else if (seat && typeof seat._mcps === 'string' && seat.hasOwnProperty && seat.hasOwnProperty('_mcps')) {
        return out;
      } else if (seat && Array.isArray(seat.mcps)) {
        seat.mcps.forEach(function (s) { if (typeof s === 'string' && s.trim()) out.push(s.trim()); });
      } else if (seat && typeof seat.mcps === 'string' && seat.mcps.trim()) {
        seat.mcps.split(',').forEach(function (part) { if (part.trim()) out.push(part.trim()); });
      }
    } catch (err) {}
    return out;
  }

  function seatMcpHasStar(seat) {
    try {
      if (seat && typeof seat._mcps === 'string') {
        var parts = parseCsv(seat._mcps);
        for (var i = 0; i < parts.length; i += 1) {
          if (parts[i] === '*') return true;
        }
        return false;
      }
      if (seat && Array.isArray(seat.mcps)) {
        for (var j = 0; j < seat.mcps.length; j += 1) {
          if (typeof seat.mcps[j] === 'string' && seat.mcps[j].trim() === '*') return true;
        }
      } else if (seat && typeof seat.mcps === 'string' && seat.mcps.trim()) {
        var sp = seat.mcps.split(',');
        for (var k = 0; k < sp.length; k += 1) {
          if (sp[k].trim() === '*') return true;
        }
      }
    } catch (err) {}
    return false;
  }

  // This seat's own currently-assigned skills: its Skills plus Skills-to-add
  // values (draft text in edit mode, arrays otherwise). When the seat's
  // Skills field holds "*", the remove list expands to the full
  // installed-skills union (state.opts.skills minus "*" and "!" entries)
  // plus the seat's skills_add values, deduped and sorted.
  function seatOwnSkillNames(seat) {
    var hasStar = seatSkillsHasStar(seat);
    if (hasStar) {
      var adds = skillsAddValues(seat);
      var union = [];
      try {
        (state.opts.skills || []).forEach(function (v) {
          if (typeof v !== 'string') return;
          var t = v.trim();
          if (!t || t === '*' || t.charAt(0) === '!') return;
          union.push(t);
        });
      } catch (err) {}
      adds.forEach(function (a) {
        if (typeof a !== 'string') return;
        var t = a.trim();
        if (!t || t === '*') return;
        union.push(t);
      });
      return uniqSorted(union);
    }
    var vals = [];
    try {
      if (seat && typeof seat._skills === 'string' && seat._skills.trim()) {
        parseCsv(seat._skills).forEach(function (part) { vals.push(part); });
      } else if (seat && Array.isArray(seat.skills)) {
        seat.skills.forEach(function (s) { if (typeof s === 'string' && s.trim()) vals.push(s.trim()); });
      }
      if (seat && typeof seat._skills_add === 'string' && seat._skills_add.trim()) {
        parseCsv(seat._skills_add).forEach(function (part) { vals.push(part); });
      } else if (seat && Array.isArray(seat.skills_add)) {
        seat.skills_add.forEach(function (s) { if (typeof s === 'string' && s.trim()) vals.push(s.trim()); });
      }
    } catch (err) {}
    var uniq = uniqSorted(vals);
    var restHasStar = uniq.indexOf('*') !== -1;
    var rest = uniq.filter(function (v) { return v !== '*'; });
    if (restHasStar) rest.unshift('*');
    return rest;
  }

  // MCP mirror of seatOwnSkillNames: seat's own effective MCPs, expanding
  // "*" to the available-MCP union (state.opts.mcps minus "*" and "!"
  // entries) plus the seat's MCPs-to-add values.
  function seatOwnMcpNames(seat) {
    var hasStar = seatMcpHasStar(seat);
    if (hasStar) {
      var adds = mcpAddValues(seat);
      var union = [];
      try {
        (state.opts.mcps || []).forEach(function (v) {
          if (typeof v !== 'string') return;
          var t = v.trim();
          if (!t || t === '*' || t.charAt(0) === '!') return;
          union.push(t);
        });
      } catch (err) {}
      adds.forEach(function (a) {
        if (typeof a !== 'string') return;
        var t = a.trim();
        if (!t || t === '*') return;
        if (t.charAt(0) === '!' && t.length > 1) t = t.slice(1).trim();
        if (!t) return;
        union.push(t);
      });
      return uniqSorted(union);
    }
    var vals = [];
    mcpBaseValues(seat).forEach(function (v) {
      if (v === '*' || (typeof v === 'string' && v.charAt(0) === '!')) return;
      vals.push(v);
    });
    mcpAddValues(seat).forEach(function (v) {
      var t = typeof v === 'string' ? v.trim() : '';
      if (!t || t === '*') return;
      if (t.charAt(0) === '!' && t.length > 1) t = t.slice(1).trim();
      if (t) vals.push(t);
    });
    var uniq = uniqSorted(vals);
    return uniq;
  }

  function seatRemoveHintText(own, expanded) {
    if (expanded) {
      if (!own || own.length === 0) return "Resolves '*' to 0 installed skills — type a name.";
      return "Resolves '*' to " + own.length + " installed skills: " + own.join(', ') + '. Comma-separated.';
    }
    if (!own || own.length === 0) return 'This seat has no assigned skills to remove.';
    return "Only this seat's skills: " + own.join(', ') + '. Comma-separated.';
  }

  function mcpRemoveHintText(own, expanded) {
    if (expanded) {
      if (!own || own.length === 0) return "Resolves '*' to 0 available MCPs — type a name.";
      return "Resolves '*' to " + own.length + " available MCPs: " + own.join(', ') + '. Comma-separated.';
    }
    if (!own || own.length === 0) return 'This seat has no assigned MCPs to remove.';
    return "Only this seat's MCPs: " + own.join(', ') + '. Comma-separated.';
  }

  function installedSkillHintText(kind) {
    if (installedSkillsEmpty()) return 'No installed skills found \u2014 type a name.';
    if (kind === 'skills_add') return 'Optional. Comma-separated. Clear the field to see all suggestions.';
    return 'Comma-separated. * keeps all, !name drops one. Clear the field to see all suggestions.';
  }

  /* ------------------------------------------------------------------ *
   * Checkbox multi-select dropdowns for the six comma fields. Each field
   * keeps its free-text input (custom / ! entries still typed by hand)
   * beside a toggle button that opens a checkbox list. Checking boxes
   * accumulates into the draft comma value immediately; opening the list
   * re-parses the text so hand-typed names show as checked.
   * ------------------------------------------------------------------ */

  var openMulti = null;
  var multiDocBound = false;

  function closeAllMultis() {
    try {
      var pops = document.querySelectorAll('[data-ps-multi-pop], [data-ps-single-pop]');
      for (var i = 0; i < pops.length; i += 1) {
        pops[i].hidden = true;
      }
      var toggles = document.querySelectorAll('[data-ps-multi-toggle], [data-ps-single-toggle]');
      for (var j = 0; j < toggles.length; j += 1) {
        toggles[j].setAttribute('aria-expanded', 'false');
      }
    } catch (err) {}
    openMulti = null;
  }

  function ensureMultiDocListeners() {
    if (multiDocBound) return;
    multiDocBound = true;
    try {
      document.addEventListener('click', function (e) {
        if (!openMulti) return;
        try {
          if (openMulti.wrap && openMulti.wrap.contains(e.target)) return;
        } catch (err) {}
        closeAllMultis();
      });
      document.addEventListener('keydown', function (e) {
        if (e && e.key === 'Escape' && openMulti) {
          var prev = openMulti;
          closeAllMultis();
          // Return focus to the toggle when Escape was pressed from inside
          // the open popover, so keyboard users do not lose their place.
          try {
            if (
              prev.toggle && prev.toggle.focus &&
              document.activeElement && prev.wrap && prev.wrap.contains(document.activeElement)
            ) {
              prev.toggle.focus();
            }
          } catch (err) {}
        }
      });
    } catch (err) {}
  }

  function multiSummary(text) {
    var parts = parseCsv(text || '');
    if (parts.length === 0) return 'None';
    if (parts.length === 1) return parts[0];
    return parts.length + ' selected';
  }

  function updateMultiSummary(toggle, text) {
    if (!toggle) return;
    var label = multiSummary(text);
    while (toggle.firstChild) toggle.removeChild(toggle.firstChild);
    var span = document.createElement('span');
    span.textContent = label;
    span.className = 'ps-multi-label';
    toggle.appendChild(span);
    var caret = document.createElement('span');
    caret.className = 'caret';
    caret.setAttribute('aria-hidden', 'true');
    toggle.appendChild(caret);
    toggle.title = label === 'None' ? 'Choose…' : String(text || label);
  }

  // Option union per comma field: installed-only skills, available MCPs,
  // or this seat's own effective list for the per-seat remove fields.
  function getMultiOptions(seatName, fieldKey) {
    try {
      if (fieldKey === '_skills' || fieldKey === '_skills_add') {
        return (state.opts.skills || []).slice();
      }
      if (fieldKey === '_mcps' || fieldKey === '_mcps_add') {
        return (state.opts.mcps || []).slice();
      }
      var seat = state.draft ? state.draft[seatName] : null;
      if (!seat) return [];
      if (fieldKey === '_skills_remove') return seatOwnSkillNames(seat);
      if (fieldKey === '_mcps_remove') return seatOwnMcpNames(seat);
    } catch (err) {}
    return [];
  }

  function multiEmptyText(seatName, fieldKey, own, expanded) {
    if (fieldKey === '_skills' || fieldKey === '_skills_add') {
      var kind = fieldKey === '_skills_add' ? 'skills_add' : 'skills';
      return installedSkillHintText(kind);
    }
    if (fieldKey === '_skills_remove') {
      if (installedSkillsEmpty() && seatSkillsHasStar(state.draft ? state.draft[seatName] : null)) {
        return 'No installed skills found \u2014 type a name.';
      }
      return seatRemoveHintText(own || [], !!expanded);
    }
    if (fieldKey === '_mcps_remove') {
      return mcpRemoveHintText(own || [], !!expanded);
    }
    return 'No options \u2014 type a name.';
  }

  function refreshMultiSummaries(seatName) {
    try {
      var toggles = document.querySelectorAll('[data-ps-multi-toggle]');
      for (var i = 0; i < toggles.length; i += 1) {
        var t = toggles[i];
        if (t.getAttribute('data-seat') !== seatName) continue;
        var key = t.getAttribute('data-ps-multi-toggle');
        var inp = null;
        try {
          var fields = document.querySelectorAll('[data-ps-field="' + key + '"]');
          for (var k = 0; k < fields.length; k += 1) {
            if (fields[k].getAttribute('data-seat') === seatName) {
              inp = fields[k];
              break;
            }
          }
        } catch (err) {}
        updateMultiSummary(t, inp ? inp.value : '');
      }
    } catch (err) {}
  }

  function rebuildMultiPop(pop) {
    if (!pop || typeof pop._psRebuild !== 'function') return;
    try {
      pop._psRebuild();
    } catch (err) {}
  }

  function refreshMultiPop(seatName, fieldKey) {
    try {
      var pops = document.querySelectorAll('[data-ps-multi-pop="' + fieldKey + '"]');
      for (var i = 0; i < pops.length; i += 1) {
        if (pops[i].getAttribute('data-seat') !== seatName) continue;
        rebuildMultiPop(pops[i]);
      }
    } catch (err) {}
  }

  function refreshAllMultiPops() {
    try {
      var pops = document.querySelectorAll('[data-ps-multi-pop], [data-ps-single-pop]');
      for (var i = 0; i < pops.length; i += 1) {
        rebuildMultiPop(pops[i]);
      }
    } catch (err) {}
  }

  // Build the toggle + checkbox popover for one comma field. The text
  // input stays as the source of truth; boxes read and write it.
  function createMultiSelect(seatName, fieldKey, textInput, afterChange) {
    ensureMultiDocListeners();
    var wrap = document.createElement('div');
    wrap.className = 'ps-multi-wrap';
    var toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'btn btn-ghost btn-sm ps-multi-toggle';
    toggle.setAttribute('data-ps-multi-toggle', fieldKey);
    toggle.setAttribute('data-seat', seatName);
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('aria-haspopup', 'true');
    toggle.setAttribute('aria-label', 'Choose values for ' + fieldKey + ' in seat ' + seatName);
    updateMultiSummary(toggle, textInput ? textInput.value : '');
    var pop = document.createElement('div');
    pop.className = 'ps-multi-pop';
    pop.hidden = true;
    pop.setAttribute('data-ps-multi-pop', fieldKey);
    pop.setAttribute('data-seat', seatName);
    pop.setAttribute('role', 'group');
    pop.setAttribute('aria-label', fieldKey + ' options for ' + seatName);

    function currentSet() {
      var set = {};
      try {
        parseCsv(textInput ? textInput.value : '').forEach(function (p) {
          set[p] = true;
        });
      } catch (err) {}
      return set;
    }

    function rebuild() {
      while (pop.firstChild) pop.removeChild(pop.firstChild);
      var seat = state.draft ? state.draft[seatName] : null;
      var opts = getMultiOptions(seatName, fieldKey);
      var set = currentSet();
      var expanded = false;
      var own = opts;
      if (fieldKey === '_skills_remove') {
        expanded = seatSkillsHasStar(seat);
        own = opts;
      } else if (fieldKey === '_mcps_remove') {
        expanded = seatMcpHasStar(seat);
        own = opts;
      }
      // Installed-only skills: surface the empty-union hint inside the
      // list even though "*" is always present as an option.
      if ((fieldKey === '_skills' || fieldKey === '_skills_add') && installedSkillsEmpty()) {
        var emptyTop = document.createElement('div');
        emptyTop.className = 'ps-multi-empty';
        emptyTop.textContent = 'No installed skills found \u2014 type a name.';
        pop.appendChild(emptyTop);
      }
      if (!opts || opts.length === 0) {
        var empty = document.createElement('div');
        empty.className = 'ps-multi-empty';
        empty.textContent = multiEmptyText(seatName, fieldKey, own, expanded);
        pop.appendChild(empty);
      } else {
        opts.forEach(function (v) {
          var lab = document.createElement('label');
          lab.className = 'ps-multi-opt';
          var box = document.createElement('input');
          box.type = 'checkbox';
          box.value = v;
          box.checked = !!set[v];
          box.setAttribute('data-ps-multi-check', fieldKey);
          box.setAttribute('data-seat', seatName);
          box.setAttribute('aria-label', v + ' for ' + seatName);
          box.addEventListener('change', function () {
            var cur = state.draft ? state.draft[seatName] : null;
            if (!cur) return;
            var parts = parseCsv(cur[fieldKey] || '');
            if (box.checked) {
              if (parts.indexOf(v) === -1) parts.push(v);
            } else {
              parts = parts.filter(function (p) { return p !== v; });
            }
            var nextText = parts.join(', ');
            cur[fieldKey] = nextText;
            if (textInput) textInput.value = nextText;
            updateMultiSummary(toggle, nextText);
            touchDraft();
            // Live-refresh the dependent per-seat remove UI so "*" expansion
            // and hints track base/add edits, then repaint sibling summaries.
            try {
              if (typeof afterChange === 'function') afterChange(nextText);
            } catch (err) {}
            refreshMultiSummaries(seatName);
          });
          lab.appendChild(box);
          var txt = document.createElement('span');
          txt.textContent = v;
          txt.title = v;
          lab.appendChild(txt);
          pop.appendChild(lab);
        });
      }
      updateMultiSummary(toggle, textInput ? textInput.value : '');
    }

    pop._psRebuild = rebuild;
    rebuild();

    toggle.addEventListener('click', function (e) {
      try {
        if (e && e.stopPropagation) e.stopPropagation();
      } catch (err) {}
      var wasOpen = !pop.hidden;
      closeAllMultis();
      if (wasOpen) return;
      rebuild();
      pop.hidden = false;
      toggle.setAttribute('aria-expanded', 'true');
      openMulti = { wrap: wrap, pop: pop, toggle: toggle };
    });

    if (textInput) {
      textInput.addEventListener('input', function () {
        updateMultiSummary(toggle, textInput.value);
      });
      textInput.addEventListener('focus', function () {
        // Keep an open list in sync while typing is not required; checks
        // re-sync on next open. Just refresh the summary live.
        updateMultiSummary(toggle, textInput.value);
      });
    }

    wrap.appendChild(toggle);
    wrap.appendChild(pop);
    return { wrap: wrap, toggle: toggle, pop: pop, rebuild: rebuild };
  }

  // Single-value dropdown (Model, Effort) as an in-panel scrollable popover.
  // Native <select> popups open outside the narrow rail panel and get cut off
  // by the sticky apply bar with no usable scroll, so these mirror the
  // .ps-multi-pop pattern instead: an absolutely positioned list capped at
  // ~190px with its own scroll, flipping upward when the seat sits near the
  // bottom of the viewport. Option buttons truncate with ellipsis (full value
  // in the title tooltip). Shares the multi-select outside-click / Escape
  // handling via openMulti + closeAllMultis.
  //
  // opts: { label, placeholder, customText, unionFn, currentFn, isCustomFn,
  //         onPick(value), onCustom() }
  function createSingleSelect(seatName, fieldKey, opts) {
    ensureMultiDocListeners();
    var wrap = document.createElement('div');
    wrap.className = 'ps-single-wrap';
    var toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'btn btn-ghost ps-single-toggle';
    toggle.setAttribute('data-ps-single-toggle', fieldKey);
    toggle.setAttribute('data-ps-field', fieldKey + '-select');
    toggle.setAttribute('data-seat', seatName);
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('aria-haspopup', 'listbox');
    var labelSpan = document.createElement('span');
    labelSpan.className = 'ps-single-label';
    toggle.appendChild(labelSpan);
    var caret = document.createElement('span');
    caret.className = 'caret';
    caret.setAttribute('aria-hidden', 'true');
    toggle.appendChild(caret);
    var pop = document.createElement('div');
    pop.className = 'ps-single-pop';
    pop.hidden = true;
    pop.setAttribute('data-ps-single-pop', fieldKey);
    pop.setAttribute('data-seat', seatName);
    pop.setAttribute('role', 'listbox');
    pop.setAttribute('aria-label', opts.label + ' options for ' + seatName);

    function paintToggle() {
      var current = '';
      var custom = false;
      try {
        current = opts.currentFn() || '';
      } catch (err) {}
      try {
        custom = !!opts.isCustomFn();
      } catch (err) {}
      var shown = current || opts.placeholder;
      labelSpan.textContent = shown;
      toggle.title = current || shown;
      toggle.setAttribute('data-placeholder', !current && !custom ? 'true' : 'false');
      toggle.setAttribute('aria-label', opts.label + ' for ' + seatName + (current ? ': ' + current : ''));
    }

    function focusSibling(fromBtn, dir) {
      try {
        var items = [];
        for (var i = 0; i < pop.children.length; i += 1) {
          var child = pop.children[i];
          if (child && child.tagName === 'BUTTON') items.push(child);
        }
        var at = items.indexOf(fromBtn);
        var next = dir > 0 ? items[at + 1] : items[at - 1];
        if (next && next.focus) next.focus();
      } catch (err) {}
    }

    function bindPopKeys(btn) {
      btn.addEventListener('keydown', function (e) {
        if (!e) return;
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          try {
            if (e.preventDefault) e.preventDefault();
          } catch (err) {}
          focusSibling(btn, e.key === 'ArrowDown' ? 1 : -1);
        } else if (e.key === 'Escape') {
          try {
            if (e.stopPropagation) e.stopPropagation();
          } catch (err) {}
          closeAllMultis();
          try {
            toggle.focus();
          } catch (err2) {}
        }
      });
    }

    function rebuild() {
      while (pop.firstChild) pop.removeChild(pop.firstChild);
      var union = [];
      try {
        union = opts.unionFn() || [];
      } catch (err) {
        union = [];
      }
      var current = '';
      var custom = false;
      try {
        current = opts.currentFn() || '';
      } catch (err) {}
      try {
        custom = !!opts.isCustomFn();
      } catch (err) {}
      if (!union || union.length === 0) {
        var empty = document.createElement('div');
        empty.className = 'ps-single-empty';
        empty.textContent = 'No options — choose (custom…) to type a value.';
        pop.appendChild(empty);
      } else {
        union.forEach(function (v) {
          var btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'ps-single-opt';
          btn.setAttribute('role', 'option');
          btn.setAttribute('data-seat', seatName);
          btn.setAttribute('aria-selected', !custom && v === current ? 'true' : 'false');
          btn.title = v;
          var txt = document.createElement('span');
          txt.className = 'opt-text';
          txt.textContent = v;
          btn.appendChild(txt);
          if (!custom && v === current) {
            var tick = document.createElement('span');
            tick.className = 'opt-tick';
            tick.textContent = '✓';
            tick.setAttribute('aria-hidden', 'true');
            btn.appendChild(tick);
          }
          btn.addEventListener(
            'click',
            (function (val) {
              return function () {
                closeAllMultis();
                try {
                  opts.onPick(val);
                } catch (err) {}
                paintToggle();
              };
            })(v)
          );
          bindPopKeys(btn);
          pop.appendChild(btn);
        });
      }
      var customBtn = document.createElement('button');
      customBtn.type = 'button';
      customBtn.className = 'ps-single-opt';
      customBtn.setAttribute('role', 'option');
      customBtn.setAttribute('data-custom', 'true');
      customBtn.setAttribute('data-seat', seatName);
      customBtn.setAttribute('aria-selected', custom ? 'true' : 'false');
      customBtn.title = opts.customText;
      var customTxt = document.createElement('span');
      customTxt.className = 'opt-text';
      customTxt.textContent = opts.customText;
      customBtn.appendChild(customTxt);
      customBtn.addEventListener('click', function () {
        closeAllMultis();
        try {
          opts.onCustom();
        } catch (err) {}
        paintToggle();
      });
      bindPopKeys(customBtn);
      pop.appendChild(customBtn);
      paintToggle();
    }

    pop._psRebuild = rebuild;
    rebuild();

    toggle.addEventListener('click', function (e) {
      try {
        if (e && e.stopPropagation) e.stopPropagation();
      } catch (err) {}
      var wasOpen = !pop.hidden;
      closeAllMultis();
      if (wasOpen) return;
      rebuild();
      pop.hidden = false;
      toggle.setAttribute('aria-expanded', 'true');
      // Seats near the bottom have no room below (the sticky apply bar
      // overlaps a downward list), so open upward instead.
      try {
        if (pop.classList && pop.classList.remove) pop.classList.remove('open-up');
        var rect = wrap.getBoundingClientRect ? wrap.getBoundingClientRect() : null;
        var vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
        if (rect) {
          var count = pop.children ? pop.children.length : 0;
          var need = Math.min(190, 44 + count * 26);
          var below = vh - rect.bottom;
          if (below < need && rect.top > below) {
            if (pop.classList && pop.classList.add) pop.classList.add('open-up');
          }
        }
      } catch (err) {}
      openMulti = { wrap: wrap, pop: pop, toggle: toggle };
    });

    toggle.addEventListener('keydown', function (e) {
      if (e && e.key === 'ArrowDown' && pop.hidden) {
        try {
          if (e.preventDefault) e.preventDefault();
        } catch (err) {}
        toggle.click();
        try {
          var first = pop.children && pop.children.length > 0 ? pop.children[0] : null;
          if (first && first.focus) first.focus();
        } catch (err2) {}
      }
    });

    wrap.appendChild(toggle);
    wrap.appendChild(pop);
    return { wrap: wrap, toggle: toggle, pop: pop, rebuild: rebuild, repaint: paintToggle };
  }

  function refreshSeatRemoveUI(seatName) {
    try {
      var seat = state.draft ? state.draft[seatName] : null;
      if (!seat) return;
      var skillExpanded = seatSkillsHasStar(seat);
      var own = seatOwnSkillNames(seat);
      setDatalist(removeDatalistId(seatName), own);
      var hint = document.getElementById(removeHintId(seatName));
      if (hint) hint.textContent = seatRemoveHintText(own, skillExpanded);
      var mcpExpanded = seatMcpHasStar(seat);
      var ownMcp = seatOwnMcpNames(seat);
      setDatalist(mcpRemoveDatalistId(seatName), ownMcp);
      var mcpHint = document.getElementById(mcpRemoveHintId(seatName));
      if (mcpHint) mcpHint.textContent = mcpRemoveHintText(ownMcp, mcpExpanded);
      refreshMultiPop(seatName, '_skills_remove');
      refreshMultiPop(seatName, '_mcps_remove');
      refreshMultiSummaries(seatName);
    } catch (err) {}
  }

  // Fold the three MCP edit fields back into the single `mcps` array:
  // base names + "*" preserved, adds appended as plain names (dropping any
  // matching "!name"), removes appended as "!name" (dropping the matching
  // plain name so no contradictory pair is written).
  function foldMcpFields(baseText, addText, removeText) {
    var base = typeof baseText === 'string' ? parseCsv(baseText) : [];
    var adds = typeof addText === 'string' ? parseCsv(addText) : [];
    var rems = typeof removeText === 'string' ? parseCsv(removeText) : [];
    var hasStar = false;
    var basePlains = [];
    var seenBase = {};
    base.forEach(function (v) {
      var t = String(v === undefined || v === null ? '' : v).trim();
      if (!t) return;
      if (t === '*') {
        hasStar = true;
        return;
      }
      if (t.charAt(0) === '!' && t.length > 1) {
        rems.push(t.slice(1).trim());
        return;
      }
      if (!seenBase[t]) {
        seenBase[t] = true;
        basePlains.push(t);
      }
    });
    var addPlains = [];
    var seenAdd = {};
    adds.forEach(function (v) {
      var t = String(v === undefined || v === null ? '' : v).trim();
      if (!t || t === '*') return;
      if (t.charAt(0) === '!' && t.length > 1) t = t.slice(1).trim();
      if (!t || seenAdd[t]) return;
      seenAdd[t] = true;
      addPlains.push(t);
    });
    var remPlains = [];
    var seenRem = {};
    rems.forEach(function (v) {
      var t = String(v === undefined || v === null ? '' : v).trim();
      if (!t || t === '*') return;
      if (t.charAt(0) === '!' && t.length > 1) t = t.slice(1).trim();
      if (!t || seenRem[t]) return;
      seenRem[t] = true;
      remPlains.push(t);
    });
    var addSet = {};
    addPlains.forEach(function (n) { addSet[n] = true; });
    var remSet = {};
    remPlains.forEach(function (n) { remSet[n] = true; });
    Object.keys(addSet).forEach(function (n) {
      if (remSet[n]) delete remSet[n];
    });
    var finalPlains = [];
    var seenFinal = {};
    basePlains.concat(addPlains).forEach(function (n) {
      if (remSet[n]) return;
      if (!seenFinal[n]) {
        seenFinal[n] = true;
        finalPlains.push(n);
      }
    });
    finalPlains.sort();
    var finalRems = Object.keys(remSet).sort();
    var out = [];
    if (hasStar) out.push('*');
    finalPlains.forEach(function (n) { out.push(n); });
    finalRems.forEach(function (n) { out.push('!' + n); });
    return out;
  }

  function setDatalist(id, values) {
    var dl = document.getElementById(id);
    if (!dl) return;
    while (dl.firstChild) dl.removeChild(dl.firstChild);
    values.forEach(function (v) {
      var o = document.createElement('option');
      o.value = v;
      dl.appendChild(o);
    });
  }

  function updateDatalists() {
    setDatalist('ps-variant-options', (state.opts.variants && state.opts.variants.length > 0) ? state.opts.variants : VARIANT_SUGGESTIONS.slice());
    setDatalist('ps-model-options', state.opts.models);
    setDatalist('ps-skill-options', state.opts.skills);
    setDatalist('ps-mcp-options', state.opts.mcps);
    try {
      var hints = document.querySelectorAll('[data-ps-installed-hint]');
      for (var hi = 0; hi < hints.length; hi += 1) {
        var kind = hints[hi].getAttribute('data-ps-installed-hint');
        hints[hi].textContent = installedSkillHintText(kind);
      }
    } catch (err) {}
    try {
      if (state.draft) {
        Object.keys(state.draft).forEach(function (seatName) {
          refreshSeatRemoveUI(seatName);
        });
      }
      refreshAllMultiPops();
    } catch (err) {}
  }

  function buildDatalists(wrap) {
    ['ps-variant-options', 'ps-model-options', 'ps-skill-options', 'ps-mcp-options'].forEach(function (id) {
      var dl = document.createElement('datalist');
      dl.id = id;
      wrap.appendChild(dl);
    });
    updateDatalists();
  }

  function markDirty() {
    state.dirty = true;
    state.applyArmed = false;
    render();
  }

  // Flag unsaved typing without re-rendering, so inputs keep focus.
  function touchDraft() {
    state.dirty = true;
    state.applyArmed = false;
    state.saveError = '';
    refreshDirtyUI();
  }

  function refreshDirtyUI() {
    var saveBtn = document.getElementById('ps-saveas');
    if (saveBtn) saveBtn.disabled = state.busy || !state.dirty;
    // Same live-enable for the in-place Save button; it renders once per
    // render, so typing must reach it without a re-render too.
    var saveInPlace = document.getElementById('ps-save');
    if (saveInPlace) saveInPlace.disabled = state.busy || !state.dirty;
    var applyBtn = document.getElementById('ps-apply');
    if (applyBtn && !state.busy) applyBtn.textContent = 'Apply';
    state.applyStatus = '';
    state.applyTone = '';
    var status = document.getElementById('ps-apply-status');
    if (status) {
      status.removeAttribute('data-tone');
      status.textContent = defaultApplyStatus();
    }
  }

  function defaultApplyStatus() {
    if (!state.doc || !state.selected) return '';
    if (state.doc.preset === state.selected) return 'This preset is already active.';
    return 'Applies the selected preset and requests a reload.';
  }

  function currentSeats() {
    if (!state.doc || !state.selected) return [];
    if (state.edit && state.draft) {
      return Object.keys(state.draft).map(function (name) {
        return { name: name, seat: state.draft[name] };
      });
    }
    var preset = state.doc.presets[state.selected];
    return seatEntries(preset);
  }

  /* ------------------------------------------------------------------ *
   * Loading, applying, saving.
   * ------------------------------------------------------------------ */

  function setNotice(tone, title, body) {
    state.notice = tone ? { tone: tone, title: title, body: body || '' } : null;
  }

  function demoDoc() {
    return {
      preset: 'default-go',
      presets: {
        'default-go': {
          orchestrator: { model: 'opencode-go/muse-spark-1.3-contributor', variant: 'high', skills: ['*'], mcps: ['*', '!context7'] },
          explorer: {
            model: ['opencode/deepseek-v4.1-flash-free', { id: 'opencode-go/deepseek-v4.1-flash', variant: 'low' }],
            variant: 'low',
            skills: [],
            mcps: ['context7'],
          },
          designer: { model: 'opencode-go/muse-spark-1.3-contributor', variant: 'high', skills: [] },
        },
        'night-shift': {
          orchestrator: { model: 'opencode-go/glm-5.2', variant: 'max', skills: ['simplify'], mcps: [] },
          observer: { model: 'opencode-go/beam-free', variant: 'low', skills: [] },
        },
      },
    };
  }

  function enterDemo(reason) {
    state.demo = true;
    state.phase = 'ready';
    state.filePath = PRESET_JSON + ' (preview)';
    state.doc = demoDoc();
    state.selected = state.doc.preset;
    state.edit = false;
    state.draft = null;
    state.newSeats = [];
    state.removedSeats = {};
    state.openSeats = {};
    state.dirty = false;
    state.deleteArmed = false;
    state.deleteError = '';
    syncOptionsFromDoc();
    setNotice('info', 'Preview mode', reason || 'Open this panel inside OpenChamber to manage the live file.');
    state.applyStatus = '';
    render();
  }

  // Preseeded-preset provenance, published by the entrypoint. Fail-open:
  // any error or malformed marker keeps the fallback list.
  function loadPreseeded() {
    return readFile(PRESEEDED_MARKER)
      .then(function (content) {
        if (!content || content.length > FILE_CHAR_LIMIT) return;
        var parsed;
        try {
          parsed = JSON.parse(content);
        } catch (err) {
          return;
        }
        if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.names)) return;
        var names = parsed.names.filter(function (n) {
          return typeof n === 'string' && n;
        });
        if (names.length > 0) state.preseeded = names;
      })
      .catch(function () {});
  }

  function load() {
    state.phase = 'loading';
    state.notice = null;
    state.applyStatus = '';
    state.deleteArmed = false;
    state.deleteError = '';
    render();
    // Provenance first, so gating never renders against a stale fallback.
    loadPreseeded().then(function () {
      readFile(PRESET_JSON)
        .then(function (content) {
          finishLoad(PRESET_JSON, content, false);
        })
        .catch(function (err) {
          if (err && (err.code === 'HOST_UNAVAILABLE' || err.code === 'HOST_TIMEOUT')) {
            enterDemo(friendlyError(err));
            return;
          }
          if (err && err.code === 'NOT_FOUND') {
            readFile(PRESET_JSONC)
              .then(function (content) {
                finishLoad(PRESET_JSONC, content, true);
              })
              .catch(function (inner) {
                if (inner && inner.code === 'NOT_FOUND') {
                  state.phase = 'error';
                  setNotice('warning', 'No preset file yet', 'Looked for ' + PRESET_JSON + ' and ' + PRESET_JSONC + '. Create one, then reopen this panel.');
                  render();
                  return;
                }
                if (inner && (inner.code === 'HOST_UNAVAILABLE' || inner.code === 'HOST_TIMEOUT')) {
                  enterDemo(friendlyError(inner));
                  return;
                }
                state.phase = 'error';
                setNotice('error', 'Could not read the preset file', friendlyError(inner));
                render();
              });
            return;
          }
          state.phase = 'error';
          setNotice('error', 'Could not read the preset file', friendlyError(err));
          render();
        });
    });
  }

  function finishLoad(path, content, isJsonc) {
    if (content.length > FILE_CHAR_LIMIT) {
      state.phase = 'error';
      setNotice('error', 'Preset file is too large', 'The file is over the 2 MB limit and cannot be opened here.');
      render();
      return;
    }
    var text = isJsonc ? stripJsonComments(content) : content;
    var parsed;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      state.phase = 'error';
      setNotice('error', 'Preset file is not valid JSON', (err && err.message ? err.message : String(err)) + ' — fix ' + path + ' and reopen the panel.');
      render();
      return;
    }
    if (!isPlainObject(parsed) || !isPlainObject(parsed.presets)) {
      state.phase = 'error';
      setNotice('error', 'No presets found', path + ' needs a top-level "presets" object mapping names to agent seats.');
      render();
      return;
    }
    var names = Object.keys(parsed.presets);
    if (names.length === 0) {
      state.phase = 'error';
      state.filePath = path;
      state.doc = parsed;
      state.selected = null;
      setNotice('warning', 'Preset file is empty', path + ' has a "presets" object but no presets yet.');
      syncOptionsFromDoc();
      render();
      return;
    }
    state.phase = 'ready';
    state.demo = false;
    state.filePath = path;
    state.doc = parsed;
    state.selected = typeof parsed.preset === 'string' && parsed.presets[parsed.preset] ? parsed.preset : names[0];
    state.edit = false;
    state.draft = null;
    state.newSeats = [];
    state.removedSeats = {};
    state.openSeats = {};
    state.dirty = false;
    state.applyArmed = false;
    state.deleteArmed = false;
    state.deleteError = '';
    state.saveAsError = '';
    state.saveError = '';
    syncOptionsFromDoc();
    enrichOptions();
    if (typeof parsed.preset !== 'string' || !parsed.presets[parsed.preset]) {
      setNotice('warning', 'No active preset set', 'The file has no top-level "preset" match. Apply below to choose one.');
    } else {
      setNotice(null);
    }
    state.applyStatus = '';
    render();
  }

  function serializeDoc(doc) {
    return JSON.stringify(doc, null, 2) + '\n';
  }

  function collectDraftErrors() {
    var errors = [];
    if (!state.draft) return ['Nothing to save.'];
    var names = Object.keys(state.draft);
    if (names.length === 0) errors.push('The preset needs at least one agent seat.');
    names.forEach(function (name) {
      var seat = state.draft[name];
      var parsed = parseModelInput(seat._modelText);
      if (!parsed.ok) errors.push(name + ': ' + parsed.error);
      if (!String(seat._variantText || '').trim()) errors.push(name + ': effort level cannot be empty.');
    });
    return errors;
  }

  function buildPresetFromDraft() {
    var preset = {};
    var structured = false;
    try {
      var current = state.doc && state.selected && isPlainObject(state.doc.presets) ? state.doc.presets[state.selected] : null;
      structured = !!(current && isPlainObject(current.agents));
    } catch (err) {}
    Object.keys(state.draft).forEach(function (name) {
      var seat = state.draft[name];
      var parsed = parseModelInput(seat._modelText);
      var out = {};
      var keys = Object.keys(seat);
      keys.forEach(function (key) {
        if (key.charAt(0) === '_') return;
        if (key === 'model' || key === 'variant') return;
        out[key] = deepClone(seat[key]);
      });
      out.model = parsed.ok ? parsed.value : String(seat._modelText || '').trim();
      out.variant = String(seat._variantText || '').trim();
      ['skills', 'skills_add', 'skills_remove'].forEach(function (field) {
        var inputKey = '_' + field;
        if (typeof seat[inputKey] === 'string') {
          out[field] = parseCsv(seat[inputKey]);
        }
      });
      if (typeof seat._mcps === 'string' || typeof seat._mcps_add === 'string' || typeof seat._mcps_remove === 'string') {
        out.mcps = foldMcpFields(seat._mcps, seat._mcps_add, seat._mcps_remove);
      }
      if (typeof seat.extends === 'string') out.extends = seat.extends;
      preset[name] = out;
    });
    var base = {};
    if (state.selected && isPlainObject(state.doc.presets[state.selected]) && typeof state.doc.presets[state.selected].extends === 'string') {
      base.extends = state.doc.presets[state.selected].extends;
    }
    var ordered = {};
    if (base.extends) ordered.extends = base.extends;
    Object.keys(preset).forEach(function (name) {
      ordered[name] = preset[name];
    });
    if (structured) {
      var wrapped = { agents: ordered };
      // Preserve a marketplace activation block when the source used one.
      try {
        var src = state.doc && state.selected && isPlainObject(state.doc.presets) ? state.doc.presets[state.selected] : null;
        if (src && src.marketplace !== undefined) wrapped.marketplace = deepClone(src.marketplace);
      } catch (err) {}
      return wrapped;
    }
    return ordered;
  }

  function saveAs() {
    state.saveAsError = '';
    var name = String(state.saveAsName || '').trim();
    if (!name) {
      state.saveAsError = 'Give the new preset a name first.';
      render();
      return;
    }
    if (!NAME_RE.test(name)) {
      state.saveAsError = 'Names may only use letters, digits, dashes and underscores.';
      render();
      return;
    }
    if (state.doc.presets[name]) {
      state.saveAsError = '“' + name + '” already exists. Pick a fresh name, or use Save to overwrite your own presets.';
      render();
      return;
    }
    var errors = collectDraftErrors();
    if (errors.length > 0) {
      state.saveAsError = errors[0];
      // Open the first seat mentioned in the error so the problem is visible.
      try {
        var m = /^([^:]+):/.exec(errors[0] || '');
        if (m && m[1] && state.draft && state.draft[m[1]]) state.openSeats[m[1]] = true;
      } catch (err) {}
      render();
      return;
    }
    var next = deepClone(state.doc);
    if (!isPlainObject(next.presets)) next.presets = {};
    next.presets[name] = buildPresetFromDraft();
    var payload = serializeDoc(next);
    if (state.demo) {
      state.doc = next;
      state.selected = name;
      state.edit = false;
      state.draft = null;
      state.newSeats = [];
      state.removedSeats = {};
      state.openSeats = {};
      state.dirty = false;
      state.applyArmed = false;
      state.deleteArmed = false;
      state.deleteError = '';
      state.saveAsName = '';
      syncOptionsFromDoc();
      setNotice('success', 'Preview saved', '“' + name + '” was added in this preview only. Nothing was written to disk.');
      toast('success', 'Preview: preset “' + name + '” staged.');
      render();
      return;
    }
    state.busy = true;
    render();
    writeFile(state.filePath || PRESET_JSON, payload)
      .then(function () {
        state.busy = false;
        state.doc = next;
        if (state.filePath === PRESET_JSONC) state.filePath = PRESET_JSONC;
        state.selected = name;
        state.edit = false;
        state.draft = null;
        state.newSeats = [];
        state.removedSeats = {};
        state.openSeats = {};
        state.dirty = false;
        state.applyArmed = false;
        state.deleteArmed = false;
        state.deleteError = '';
        state.saveAsName = '';
        syncOptionsFromDoc();
        setNotice('success', 'Preset saved', '“' + name + '” is now in ' + state.filePath + '. Apply it below to make it active.');
        toast('success', 'Preset “' + name + '” saved.');
        render();
      })
      .catch(function (err) {
        state.busy = false;
        state.saveAsError = friendlyError(err);
        render();
      });
  }

  // In-place save, offered for user-made presets only: preseeded ones are the
  // image's contract (the entrypoint restores missing ones on every start),
  // so they can only be copied via Save as. Overriding the active preset
  // also requests a reload, exactly like Apply; a non-active override does
  // not, since the file is only read when OpenCode starts or reloads.
  function saveInPlace() {
    state.saveError = '';
    if (!state.draft || !state.selected) return;
    if (isPreseededPreset(state.selected)) {
      state.saveError = '“' + state.selected + '” comes with the image — save a copy under a new name below.';
      render();
      return;
    }
    var errors = collectDraftErrors();
    if (errors.length > 0) {
      state.saveError = errors[0];
      try {
        var m = /^([^:]+):/.exec(errors[0] || '');
        if (m && m[1] && state.draft && state.draft[m[1]]) state.openSeats[m[1]] = true;
      } catch (err) {}
      render();
      return;
    }
    var name = state.selected;
    var next = deepClone(state.doc);
    if (!isPlainObject(next.presets)) next.presets = {};
    next.presets[name] = buildPresetFromDraft();
    var active = next.preset === name;
    var payload = serializeDoc(next);
    if (state.demo) {
      state.doc = next;
      state.edit = false;
      state.draft = null;
      state.newSeats = [];
      state.removedSeats = {};
      state.openSeats = {};
      state.dirty = false;
      state.applyArmed = false;
      state.deleteArmed = false;
      state.deleteError = '';
      syncOptionsFromDoc();
      setNotice('success', 'Preview saved', '“' + name + '” was updated in this preview only. Nothing was written to disk.');
      toast('success', 'Preview: preset “' + name + '” saved.');
      render();
      return;
    }
    state.busy = true;
    render();
    writeFile(state.filePath || PRESET_JSON, payload)
      .then(function () {
        if (!active) return null;
        var trigger = JSON.stringify({ at: new Date().toISOString(), preset: name }) + '\n';
        return writeFile(RELOAD_TRIGGER, trigger);
      })
      .then(function () {
        state.busy = false;
        state.doc = next;
        state.edit = false;
        state.draft = null;
        state.newSeats = [];
        state.removedSeats = {};
        state.openSeats = {};
        state.dirty = false;
        state.applyArmed = false;
        state.deleteArmed = false;
        state.deleteError = '';
        state.saveAsName = '';
        state.saveAsError = '';
        syncOptionsFromDoc();
        state.applyStatus = active
          ? '“' + name + '” saved. Reload requested — OpenChamber picks it up shortly.'
          : '“' + name + '” saved. Apply it below to make its seats live.';
        state.applyTone = 'success';
        setNotice(null);
        toast('success', 'Preset “' + name + '” saved.');
        render();
      })
      .catch(function (err) {
        state.busy = false;
        state.saveError = friendlyError(err);
        render();
      });
  }

  function requestDelete() {
    var block = deleteBlockReason();
    if (block) {
      state.deleteError = block.hint;
      state.deleteArmed = false;
      render();
      return;
    }
    if (!state.deleteArmed) {
      state.deleteArmed = true;
      state.deleteError = '';
      render();
      return;
    }
    performDelete();
  }

  // Delete never moves the active pointer: deleting the active preset is
  // blocked above, so the pointer file and reload trigger stay untouched.
  function performDelete() {
    var target = state.selected;
    var block = deleteBlockReason();
    if (block) {
      state.deleteError = block.hint || 'That preset can’t be deleted right now.';
      state.deleteArmed = false;
      render();
      return;
    }
    if (!state.doc || !state.doc.presets || !state.doc.presets[target]) {
      state.deleteError = 'That preset is already gone.';
      state.deleteArmed = false;
      render();
      return;
    }
    var next = deepClone(state.doc);
    delete next.presets[target];
    var remaining = Object.keys(next.presets);
    var fallback = null;
    if (remaining.length > 0) {
      fallback = (next.preset && next.presets[next.preset]) ? next.preset : remaining[0];
    }
    if (state.demo) {
      state.doc = next;
      state.selected = fallback;
      state.edit = false;
      state.draft = null;
      state.newSeats = [];
      state.removedSeats = {};
      state.openSeats = {};
      state.dirty = false;
      state.applyArmed = false;
      state.deleteArmed = false;
      state.deleteError = '';
      state.saveAsName = '';
      state.saveAsError = '';
      syncOptionsFromDoc();
      setNotice('success', 'Preview deleted', '“' + target + '” was removed in this preview only.');
      toast('success', 'Preview: preset “' + target + '” deleted.');
      render();
      return;
    }
    var payload = serializeDoc(next);
    state.busy = true;
    render();
    writeFile(state.filePath || PRESET_JSON, payload)
      .then(function () {
        state.busy = false;
        state.doc = next;
        state.selected = fallback;
        state.edit = false;
        state.draft = null;
        state.newSeats = [];
        state.removedSeats = {};
        state.openSeats = {};
        state.dirty = false;
        state.applyArmed = false;
        state.deleteArmed = false;
        state.deleteError = '';
        state.saveAsName = '';
        state.saveAsError = '';
        syncOptionsFromDoc();
        setNotice('success', 'Preset deleted', '“' + target + '” was removed from ' + state.filePath + '.');
        toast('success', 'Preset “' + target + '” deleted.');
        render();
      })
      .catch(function (err) {
        state.busy = false;
        state.deleteArmed = false;
        state.deleteError = friendlyError(err);
        render();
      });
  }

  function applyPreset() {
    if (!state.doc || !state.selected) return;
    if (state.edit && state.dirty && !state.applyArmed) {
      state.applyArmed = true;
      state.applyStatus = 'You have unsaved edits. Apply again to discard them and activate the saved “' + state.selected + '”.';
      state.applyTone = 'error';
      render();
      return;
    }
    state.applyArmed = false;
    state.applyTone = '';
    if (state.demo) {
      state.doc.preset = state.selected;
      state.edit = false;
      state.draft = null;
      state.newSeats = [];
      state.removedSeats = {};
      state.openSeats = {};
      state.dirty = false;
      state.deleteArmed = false;
      state.deleteError = '';
      state.applyStatus = 'Preview: “' + state.selected + '” would now be active, and a reload requested.';
      state.applyTone = 'success';
      toast('success', 'Preview: applied “' + state.selected + '”.');
      render();
      return;
    }
    var next = deepClone(state.doc);
    next.preset = state.selected;
    var payload = serializeDoc(next);
    var target = state.filePath || PRESET_JSON;
    state.busy = true;
    state.applyStatus = 'Applying “' + state.selected + '”…';
    render();
    writeFile(target, payload)
      .then(function () {
        var trigger = JSON.stringify({ at: new Date().toISOString(), preset: state.selected }) + '\n';
        return writeFile(RELOAD_TRIGGER, trigger);
      })
      .then(function () {
        state.busy = false;
        state.doc = next;
        state.edit = false;
        state.draft = null;
        state.newSeats = [];
        state.removedSeats = {};
        state.openSeats = {};
        state.dirty = false;
        state.deleteArmed = false;
        state.deleteError = '';
        state.applyStatus = '“' + state.selected + '” is active. Reload requested — OpenChamber picks it up shortly.';
        state.applyTone = 'success';
        setNotice(null);
        toast('success', 'Applied preset “' + state.selected + '”. Reload requested.');
        render();
      })
      .catch(function (err) {
        state.busy = false;
        state.applyStatus = friendlyError(err);
        state.applyTone = 'error';
        render();
      });
  }

  /* ------------------------------------------------------------------ *
   * Rendering.
   * ------------------------------------------------------------------ */

  function clearRoot() {
    while (root.firstChild) root.removeChild(root.firstChild);
  }

  function renderToastStack(wrap) {
    var stack = el('div', 'toast-stack');
    stack.setAttribute('aria-live', 'polite');
    if (state.notice) {
      var banner = el('div', 'banner');
      banner.setAttribute('data-tone', state.notice.tone);
      banner.setAttribute('role', 'status');
      var top = el('div', 'banner-top');
      var title = el('strong', null, state.notice.title);
      top.appendChild(title);
      var close = el('button', 'banner-close', '×');
      close.type = 'button';
      close.setAttribute('aria-label', 'Dismiss: ' + state.notice.title);
      close.addEventListener('click', function () {
        setNotice(null);
        render();
      });
      top.appendChild(close);
      banner.appendChild(top);
      if (state.notice.body) banner.appendChild(el('div', 'banner-body', state.notice.body));
      stack.appendChild(banner);
    }
    wrap.appendChild(stack);
  }

  function renderHeader(wrap) {
    var hero = el('div', 'hero');
    var mark = el('div', 'hero-mark');
    mark.innerHTML =
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">' +
      '<line x1="4" y1="7" x2="20" y2="7"></line><circle cx="9" cy="7" r="2.2" fill="var(--oc-primary, #4f46e5)" stroke="currentColor"></circle>' +
      '<line x1="4" y1="12" x2="20" y2="12"></line><circle cx="15" cy="12" r="2.2" fill="var(--oc-primary, #4f46e5)" stroke="currentColor"></circle>' +
      '<line x1="4" y1="17" x2="20" y2="17"></line><circle cx="7" cy="17" r="2.2" fill="var(--oc-primary, #4f46e5)" stroke="currentColor"></circle>' +
      '</svg>';
    hero.appendChild(mark);
    var text = el('div', 'grow');
    var eyebrow = el('p', 'eyebrow', 'oh-my-opencode-slim');
    text.appendChild(eyebrow);
    text.appendChild(el('h1', null, 'Preset Switcher'));
    text.appendChild(el('p', null, 'Pick the active agent lineup, inspect every seat, and save or overwrite your own presets.'));
    hero.appendChild(text);
    wrap.appendChild(hero);
  }

  function renderPresetCard(wrap) {
    var card = el('section', 'card tight');
    var head = el('div', 'card-head');
    head.appendChild(el('h2', 'card-title', 'Preset'));
    var actions = el('div', 'head-actions');
    var delBtn = el('button', 'btn btn-danger-ghost btn-sm', state.deleteArmed ? 'Confirm delete' : 'Delete');
    delBtn.type = 'button';
    delBtn.id = 'ps-delete';
    var block = deleteBlockReason();
    var namesForDelete = presetNames(state.doc);
    if (state.phase === 'loading' || state.busy || namesForDelete.length === 0 || !state.selected) {
      delBtn.disabled = true;
      if (!delBtn.title) delBtn.title = 'Nothing to delete yet.';
    } else if (block) {
      delBtn.disabled = true;
      delBtn.title = block.hint;
      delBtn.setAttribute('aria-disabled', 'true');
    } else {
      delBtn.disabled = false;
      delBtn.title = state.deleteArmed ? 'Click again to permanently delete “' + state.selected + '”.' : 'Delete “' + state.selected + '”.';
    }
    delBtn.addEventListener('click', function () {
      requestDelete();
    });
    actions.appendChild(delBtn);
    var reload = el('button', 'btn btn-ghost btn-sm', 'Reload file');
    reload.type = 'button';
    reload.disabled = state.busy || state.demo;
    reload.addEventListener('click', function () {
      load();
    });
    actions.appendChild(reload);
    head.appendChild(actions);
    card.appendChild(head);

    if (state.phase === 'loading') {
      var loading = el('div', 'row');
      loading.appendChild(el('span', 'spinner'));
      loading.appendChild(el('span', 'card-sub', 'Reading the preset file…'));
      card.appendChild(loading);
      wrap.appendChild(card);
      return;
    }

    var names = presetNames(state.doc);
    if (names.length === 0) {
      card.appendChild(el('p', 'empty-note', 'No presets to choose yet.'));
      wrap.appendChild(card);
      return;
    }

    var grid = el('div', 'preset-grid');
    var label = el('label', 'field');
    label.appendChild(el('span', 'field-name', 'Available presets'));
    var select = el('select');
    select.id = 'ps-preset-select';
    select.disabled = state.busy;
    names.forEach(function (name) {
      var opt = document.createElement('option');
      opt.value = name;
      opt.textContent = name + (state.doc && state.doc.preset === name ? '  (active)' : '');
      if (name === state.selected) opt.selected = true;
      select.appendChild(opt);
    });
    select.addEventListener('change', function () {
      state.selected = select.value;
      state.edit = false;
      state.draft = null;
      state.newSeats = [];
      state.removedSeats = {};
      state.openSeats = {};
      state.dirty = false;
      state.applyArmed = false;
      state.deleteArmed = false;
      state.deleteError = '';
      state.applyStatus = '';
      state.applyTone = '';
      state.saveAsName = '';
      state.saveAsError = '';
      state.saveError = '';
      render();
    });
    label.appendChild(select);
    grid.appendChild(label);

    var meta = el('div', 'preset-meta');
    if (state.doc && state.doc.preset === state.selected) {
      var pill = el('span', 'pill');
      var dot = el('span', 'dot');
      pill.appendChild(dot);
      pill.appendChild(el('span', null, 'active'));
      meta.appendChild(pill);
    } else if (state.doc && state.doc.preset) {
      var off = el('span', 'pill neutral', 'active: ' + state.doc.preset);
      meta.appendChild(off);
    }
    var seats = currentSeats();
    meta.appendChild(el('span', 'count', seats.length + (seats.length === 1 ? ' seat' : ' seats')));
    if (state.filePath) {
      var fp = el('div', 'fileline', state.filePath);
      fp.title = state.filePath;
      meta.appendChild(fp);
    }
    grid.appendChild(meta);
    if (state.deleteArmed && !block) {
      var armHint = el('div', 'delete-hint', 'Click Delete again to permanently remove “' + state.selected + '”. Switching presets cancels this.');
      armHint.id = 'ps-delete-hint';
      armHint.setAttribute('data-tone', 'info');
      grid.appendChild(armHint);
    } else if (block && block.hint && state.selected) {
      var blockHint = el('div', 'delete-hint', block.hint);
      blockHint.id = 'ps-delete-hint';
      grid.appendChild(blockHint);
    } else if (state.deleteArmed && block && block.hint) {
      var armBlockHint = el('div', 'delete-hint', block.hint);
      armBlockHint.id = 'ps-delete-hint';
      grid.appendChild(armBlockHint);
    }
    if (state.deleteError) {
      var delErr = el('div', 'delete-hint', state.deleteError);
      delErr.id = 'ps-delete-error';
      delErr.setAttribute('data-tone', 'error');
      grid.appendChild(delErr);
    }
    card.appendChild(grid);
    wrap.appendChild(card);
  }

  function seatListChips(values) {
    var box = el('div', 'chips');
    var arr = Array.isArray(values)
      ? values
      : (typeof values === 'string' && values.trim()
        ? values.split(',').map(function (p) { return p.trim(); }).filter(function (p) { return p.length > 0; })
        : []);
    if (!arr || arr.length === 0) {
      box.appendChild(el('span', 'empty-note', 'none'));
      return box;
    }
    arr.forEach(function (value) {
      if (typeof value !== 'string') return;
      var chip = el('span', 'chip', esc(value));
      if (value === '*') chip.className += ' wild';
      else if (value.charAt(0) === '!') chip.className += ' neg';
      chip.title = value;
      box.appendChild(chip);
    });
    return box;
  }

  function renderSeatView(card, entry) {
    var top = el('div', 'seat-top');
    top.appendChild(el('span', 'seat-name grow', entry.name));
    var badge = el('span', 'variant', esc(entry.seat.variant === undefined ? '—' : String(entry.seat.variant)));
    badge.setAttribute('data-level', variantLevel(entry.seat.variant));
    top.appendChild(badge);
    card.appendChild(top);

    var model = el('p', 'seat-model', formatModel(entry.seat.model));
    model.title = formatModel(entry.seat.model);
    card.appendChild(model);

    if (typeof entry.seat.extends === 'string' && entry.seat.extends) {
      card.appendChild(el('div', 'seat-meta', 'extends ' + entry.seat.extends));
    }

    var details = document.createElement('details');
    details.className = 'more';
    var summary = document.createElement('summary');
    summary.textContent = 'Skills & MCPs';
    details.appendChild(summary);
    var kv = el('div', 'kv');
    kv.appendChild(el('div', 'kv-label', 'Skills'));
    kv.appendChild(seatListChips(entry.seat.skills));
    if (entry.seat.skills_add !== undefined || entry.seat.skills_remove !== undefined) {
      if (entry.seat.skills_add !== undefined) {
        kv.appendChild(el('div', 'kv-label', 'Skills to add'));
        kv.appendChild(seatListChips(entry.seat.skills_add));
      }
      if (entry.seat.skills_remove !== undefined) {
        kv.appendChild(el('div', 'kv-label', 'Skills to remove'));
        kv.appendChild(seatListChips(entry.seat.skills_remove));
      }
    }
    kv.appendChild(el('div', 'kv-label', 'MCPs'));
    kv.appendChild(seatListChips(entry.seat.mcps));
    var rawLabel = el('div', 'kv-label', 'Raw seat JSON');
    kv.appendChild(rawLabel);
    var raw = el('pre', 'raw mono');
    try {
      var shown = deepClone(entry.seat);
      raw.textContent = JSON.stringify(shown, null, 2);
    } catch (err) {
      raw.textContent = String(err && err.message ? err.message : err);
    }
    kv.appendChild(raw);
    details.appendChild(kv);
    card.appendChild(details);
  }

  function bindDraftInput(node, seatName, key) {
    node.addEventListener('input', function () {
      if (state.draft && state.draft[seatName]) {
        state.draft[seatName][key] = node.value;
        touchDraft();
      }
    });
  }

  function renderSeatEdit(card, entry, index) {
    var seat = entry.seat;
    var open = isSeatOpen(entry.name, index || 0);
    card.setAttribute('data-seat', entry.name);
    var top = el('div', 'seat-top');

    var toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'seat-toggle grow';
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    toggle.setAttribute('aria-label', (open ? 'Collapse seat ' : 'Expand seat ') + entry.name);
    toggle.title = open ? 'Collapse' : 'Expand';
    var chev = el('span', 'chev');
    chev.setAttribute('aria-hidden', 'true');
    toggle.appendChild(chev);
    toggle.appendChild(el('span', 'seat-name', entry.name));
    var short = el('span', 'seat-short', modelShort(seat._modelText || ''));
    short.title = String(seat._modelText || '');
    short.setAttribute('data-ps-seat-short', entry.name);
    toggle.appendChild(short);
    var badge = el('span', 'variant', esc(seat._variantText || '—'));
    badge.setAttribute('data-level', variantLevel(seat._variantText));
    badge.setAttribute('data-ps-seat-badge', entry.name);
    toggle.appendChild(badge);
    top.appendChild(toggle);
    var remove = el('button', 'btn btn-danger-ghost btn-sm', 'Remove');
    remove.type = 'button';
    remove.setAttribute('aria-label', 'Remove seat ' + entry.name);
    remove.addEventListener('click', function () {
      delete state.draft[entry.name];
      var at = state.newSeats.indexOf(entry.name);
      if (at !== -1) state.newSeats.splice(at, 1);
      else state.removedSeats[entry.name] = true;
      try { delete state.openSeats[entry.name]; } catch (err) {}
      markDirty();
    });
    top.appendChild(remove);
    card.appendChild(top);

    var body = el('div', 'seat-body');
    body.setAttribute('data-ps-seat-body', entry.name);
    if (!open) body.hidden = true;
    toggle.addEventListener('click', function () {
      var nowOpen = body.hidden;
      if (nowOpen) body.removeAttribute('hidden');
      else body.hidden = true;
      state.openSeats[entry.name] = nowOpen;
      toggle.setAttribute('aria-expanded', nowOpen ? 'true' : 'false');
      toggle.setAttribute('aria-label', (nowOpen ? 'Collapse seat ' : 'Expand seat ') + entry.name);
      toggle.title = nowOpen ? 'Collapse' : 'Expand';
    });

    function refreshHeader() {
      try {
        var s = state.draft && state.draft[entry.name] ? state.draft[entry.name] : seat;
        short.textContent = modelShort(s._modelText || '');
        short.title = String(s._modelText || '');
        badge.textContent = String(s._variantText || '—');
        badge.setAttribute('data-level', variantLevel(s._variantText));
      } catch (err) {}
    }

    var grid = el('div', 'edit-grid');

    if (state.newSeats.indexOf(entry.name) !== -1) {
      var nameLabel = el('label', 'field');
      nameLabel.appendChild(el('span', 'field-name', 'Seat name'));
      var nameInput = document.createElement('input');
      nameInput.type = 'text';
      nameInput.value = entry.name;
      nameInput.className = 'mono';
      nameInput.setAttribute('data-ps-field', 'seat-name');
      nameInput.setAttribute('data-seat', entry.name);
      nameInput.setAttribute('aria-label', 'Seat name for ' + entry.name);
      nameInput.autocomplete = 'off';
      nameInput.spellcheck = false;
      nameInput.addEventListener('change', function () {
        var next = String(nameInput.value || '').trim();
        if (!next || next === entry.name) {
          nameInput.value = entry.name;
          return;
        }
        if (state.draft[next]) {
          nameInput.value = entry.name;
          state.saveAsError = 'Two seats cannot share the name “' + next + '”.';
          render();
          return;
        }
        state.draft[next] = state.draft[entry.name];
        delete state.draft[entry.name];
        var at = state.newSeats.indexOf(entry.name);
        if (at !== -1) state.newSeats[at] = next;
        if (state.openSeats && Object.prototype.hasOwnProperty.call(state.openSeats, entry.name)) {
          state.openSeats[next] = state.openSeats[entry.name];
          delete state.openSeats[entry.name];
        }
        markDirty();
      });
      nameLabel.appendChild(nameInput);
      grid.appendChild(nameLabel);
    }

    // Single-value fields (Model single-id case, Effort) use an in-panel
    // scrollable popover (createSingleSelect) instead of a native <select>:
    // native popups open outside the narrow rail and get clipped by the
    // sticky apply bar with no usable scroll. The popover lists the union of
    // every preset's values (never filtered by the current value the way
    // Chromium filters <input list=datalist> suggestions), flips upward
    // near the bottom of the viewport, and truncates long ids with ellipsis.
    // A trailing "(custom…)" option reveals the free-text input for JSON
    // fallback arrays or any hand-typed value.
    var modelLabel = el('label', 'field');
    modelLabel.appendChild(el('span', 'field-name', 'Model'));
    var modelCurrent = seat._modelText || '';
    var modelSingle = false;
    try {
      var modelParsed = parseModelInput(modelCurrent);
      modelSingle = modelParsed.ok && typeof modelParsed.value === 'string';
    } catch (err) { modelSingle = false; }
    if (!modelCurrent) modelSingle = true;
    if (!modelSingle) seat._modelCustom = true;
    var modelCustomWrap = document.createElement('div');
    modelCustomWrap.style.display = seat._modelCustom ? '' : 'none';
    modelCustomWrap.style.marginTop = '6px';
    var modelCustomInput = document.createElement('input');
    modelCustomInput.type = 'text';
    modelCustomInput.value = seat._modelText || '';
    modelCustomInput.className = 'mono';
    modelCustomInput.setAttribute('list', 'ps-model-options');
    modelCustomInput.setAttribute('data-ps-field', 'model-custom');
    modelCustomInput.setAttribute('data-seat', entry.name);
    modelCustomInput.setAttribute('aria-label', 'Custom model for ' + entry.name);
    modelCustomInput.autocomplete = 'off';
    modelCustomInput.spellcheck = false;
    modelCustomInput.placeholder = 'provider/model-id or ["a", {"id": "b"}]';
    bindDraftInput(modelCustomInput, entry.name, '_modelText');
    modelCustomInput.addEventListener('input', refreshHeader);
    modelCustomWrap.appendChild(modelCustomInput);
    var modelSingleSel = createSingleSelect(entry.name, 'model', {
      label: 'Model',
      placeholder: 'Choose a model…',
      customText: '(custom…) — type any id or JSON array',
      unionFn: function () {
        var u = (state.opts.models && state.opts.models.length > 0) ? state.opts.models.slice() : [];
        var cur = state.draft && state.draft[entry.name] ? state.draft[entry.name]._modelText || '' : '';
        var single = false;
        try {
          var probe = parseModelInput(cur);
          single = probe.ok && typeof probe.value === 'string';
        } catch (err) { single = false; }
        if (!cur) single = true;
        if (single && cur && u.indexOf(cur) === -1) {
          u.push(cur);
          u = uniqSorted(u);
        }
        return u;
      },
      currentFn: function () {
        return state.draft && state.draft[entry.name] ? state.draft[entry.name]._modelText || '' : '';
      },
      isCustomFn: function () {
        return !!(state.draft && state.draft[entry.name] && state.draft[entry.name]._modelCustom);
      },
      onPick: function (val) {
        if (!state.draft || !state.draft[entry.name]) return;
        state.draft[entry.name]._modelCustom = false;
        state.draft[entry.name]._modelText = val;
        modelCustomInput.value = val;
        modelCustomWrap.style.display = 'none';
        touchDraft();
        refreshHeader();
      },
      onCustom: function () {
        if (!state.draft || !state.draft[entry.name]) return;
        state.draft[entry.name]._modelCustom = true;
        modelCustomWrap.style.display = '';
        modelCustomInput.focus();
      },
    });
    modelLabel.appendChild(modelSingleSel.wrap);
    modelLabel.appendChild(modelCustomWrap);
    modelCustomInput.addEventListener('input', function () { try { modelSingleSel.repaint(); } catch (err) {} });
    modelLabel.appendChild(el('span', 'field-hint', 'Choose from every preset — or (custom…) for a fallback array / any id.'));
    grid.appendChild(modelLabel);

    var variantLabel = el('label', 'field');
    variantLabel.appendChild(el('span', 'field-name', 'Effort level'));
    var variantCustomWrap = document.createElement('div');
    variantCustomWrap.style.display = seat._variantCustom ? '' : 'none';
    variantCustomWrap.style.marginTop = '6px';
    var variantCustomInput = document.createElement('input');
    variantCustomInput.type = 'text';
    variantCustomInput.value = seat._variantText || '';
    variantCustomInput.setAttribute('list', 'ps-variant-options');
    variantCustomInput.setAttribute('data-ps-field', 'variant-custom');
    variantCustomInput.setAttribute('data-seat', entry.name);
    variantCustomInput.setAttribute('aria-label', 'Custom effort level for ' + entry.name);
    variantCustomInput.autocomplete = 'off';
    bindDraftInput(variantCustomInput, entry.name, '_variantText');
    variantCustomInput.addEventListener('input', refreshHeader);
    variantCustomWrap.appendChild(variantCustomInput);
    var variantSingleSel = createSingleSelect(entry.name, 'variant', {
      label: 'Effort level',
      placeholder: 'Choose effort…',
      customText: '(custom…) — type your own',
      unionFn: function () {
        var u = (state.opts.variants && state.opts.variants.length > 0) ? state.opts.variants.slice() : VARIANT_SUGGESTIONS.slice();
        var cur = state.draft && state.draft[entry.name] ? state.draft[entry.name]._variantText || '' : '';
        if (cur && u.indexOf(cur) === -1) {
          u.push(cur);
          u = uniqSorted(u);
        }
        return u;
      },
      currentFn: function () {
        return state.draft && state.draft[entry.name] ? state.draft[entry.name]._variantText || '' : '';
      },
      isCustomFn: function () {
        return !!(state.draft && state.draft[entry.name] && state.draft[entry.name]._variantCustom);
      },
      onPick: function (val) {
        if (!state.draft || !state.draft[entry.name]) return;
        state.draft[entry.name]._variantCustom = false;
        state.draft[entry.name]._variantText = val;
        variantCustomInput.value = val;
        variantCustomWrap.style.display = 'none';
        touchDraft();
        refreshHeader();
      },
      onCustom: function () {
        if (!state.draft || !state.draft[entry.name]) return;
        state.draft[entry.name]._variantCustom = true;
        variantCustomWrap.style.display = '';
        variantCustomInput.focus();
      },
    });
    variantLabel.appendChild(variantSingleSel.wrap);
    variantLabel.appendChild(variantCustomWrap);
    variantCustomInput.addEventListener('input', function () { try { variantSingleSel.repaint(); } catch (err) {} });
    variantLabel.appendChild(el('span', 'field-hint', 'Choose from every preset — or (custom…) for your own level.'));
    grid.appendChild(variantLabel);

    // Multi-value comma fields: free-text input beside a checkbox
    // multi-select dropdown. Skills and Skills-to-add share the
    // installed-only union ('*' plus installed sources, skill dirs, and
    // names already assigned in the file). Skills-to-remove offers only
    // this seat's own Skills + Skills-to-add values (with "*" expansion).
    // MCP fields mirror that with the available-MCP union. Checking boxes
    // accumulates into the draft comma value immediately; the list stays
    // open so several picks gather without focus loss.
    function addCommaField(key, title, hintKind, hintFallback, afterChange) {
      var lab = el('label', 'field');
      lab.appendChild(el('span', 'field-name', title));
      var row = el('div', 'ps-multi-row');
      var inp = document.createElement('input');
      inp.type = 'text';
      inp.value = seat[key] || '';
      inp.className = 'mono grow';
      inp.setAttribute('data-ps-field', key);
      inp.setAttribute('data-seat', entry.name);
      inp.setAttribute('aria-label', title + ' for ' + entry.name);
      inp.autocomplete = 'off';
      inp.spellcheck = false;
      bindDraftInput(inp, entry.name, key);
      row.appendChild(inp);
      var multi = createMultiSelect(entry.name, key, inp, afterChange);
      row.appendChild(multi.wrap);
      lab.appendChild(row);
      var hint = el('span', 'field-hint', hintFallback);
      if (hintKind) hint.setAttribute('data-ps-installed-hint', hintKind);
      lab.appendChild(hint);
      grid.appendChild(lab);
      return inp;
    }
    function refreshOwnRemove() {
      try {
        var cur = state.draft ? state.draft[entry.name] : null;
        if (!cur) return;
        var skillExp = seatSkillsHasStar(cur);
        var next = seatOwnSkillNames(cur);
        setDatalist(removeDatalistId(entry.name), next);
        var h = document.getElementById(removeHintId(entry.name));
        if (h) h.textContent = seatRemoveHintText(next, skillExp);
        refreshMultiPop(entry.name, '_skills_remove');
      } catch (err) {}
    }
    function refreshOwnMcpRemove() {
      try {
        var curM = state.draft ? state.draft[entry.name] : null;
        if (!curM) return;
        var mcpExp = seatMcpHasStar(curM);
        var nextM = seatOwnMcpNames(curM);
        setDatalist(mcpRemoveDatalistId(entry.name), nextM);
        var hm = document.getElementById(mcpRemoveHintId(entry.name));
        if (hm) hm.textContent = mcpRemoveHintText(nextM, mcpExp);
        refreshMultiPop(entry.name, '_mcps_remove');
      } catch (err) {}
    }
    var skillsInput = addCommaField('_skills', 'Skills', 'skills', installedSkillHintText('skills'), refreshOwnRemove);
    var skillsAddInput = addCommaField('_skills_add', 'Skills to add', 'skills_add', installedSkillHintText('skills_add'), refreshOwnRemove);
    var skillExpanded = seatSkillsHasStar(seat);
    var ownRemove = seatOwnSkillNames(seat);
    var removeLab = el('label', 'field');
    removeLab.appendChild(el('span', 'field-name', 'Skills to remove'));
    var removeRow = el('div', 'ps-multi-row');
    var removeInput = document.createElement('input');
    removeInput.type = 'text';
    removeInput.value = seat._skills_remove || '';
    removeInput.className = 'mono grow';
    removeInput.setAttribute('data-ps-field', '_skills_remove');
    removeInput.setAttribute('data-seat', entry.name);
    removeInput.setAttribute('aria-label', 'Skills to remove for ' + entry.name);
    removeInput.autocomplete = 'off';
    removeInput.spellcheck = false;
    bindDraftInput(removeInput, entry.name, '_skills_remove');
    removeRow.appendChild(removeInput);
    var removeMulti = createMultiSelect(entry.name, '_skills_remove', removeInput, null);
    removeRow.appendChild(removeMulti.wrap);
    removeLab.appendChild(removeRow);
    var removeHint = el('span', 'field-hint', seatRemoveHintText(ownRemove, skillExpanded));
    removeHint.id = removeHintId(entry.name);
    removeLab.appendChild(removeHint);
    grid.appendChild(removeLab);
    var removeDl = document.createElement('datalist');
    removeDl.id = removeDatalistId(entry.name);
    removeDl.setAttribute('data-ps-remove-for', entry.name);
    ownRemove.forEach(function (v) {
      var o = document.createElement('option');
      o.value = v;
      removeDl.appendChild(o);
    });
    grid.appendChild(removeDl);
    var mcpsInput = addCommaField('_mcps', 'MCPs', null, 'Comma-separated. * keeps all, !name drops one. Pick from the list or type.', refreshOwnMcpRemove);
    var mcpsAddInput = addCommaField('_mcps_add', 'MCPs to add', null, 'Optional. Comma-separated. Pick from the list or type.', refreshOwnMcpRemove);
    var mcpExpanded = seatMcpHasStar(seat);
    var ownMcpRemove = seatOwnMcpNames(seat);
    var mcpRemoveLab = el('label', 'field');
    mcpRemoveLab.appendChild(el('span', 'field-name', 'MCPs to remove'));
    var mcpRemoveRow = el('div', 'ps-multi-row');
    var mcpRemoveInput = document.createElement('input');
    mcpRemoveInput.type = 'text';
    mcpRemoveInput.value = seat._mcps_remove || '';
    mcpRemoveInput.className = 'mono grow';
    mcpRemoveInput.setAttribute('data-ps-field', '_mcps_remove');
    mcpRemoveInput.setAttribute('data-seat', entry.name);
    mcpRemoveInput.setAttribute('aria-label', 'MCPs to remove for ' + entry.name);
    mcpRemoveInput.autocomplete = 'off';
    mcpRemoveInput.spellcheck = false;
    bindDraftInput(mcpRemoveInput, entry.name, '_mcps_remove');
    mcpRemoveRow.appendChild(mcpRemoveInput);
    var mcpRemoveMulti = createMultiSelect(entry.name, '_mcps_remove', mcpRemoveInput, null);
    mcpRemoveRow.appendChild(mcpRemoveMulti.wrap);
    mcpRemoveLab.appendChild(mcpRemoveRow);
    var mcpRemoveHint = el('span', 'field-hint', mcpRemoveHintText(ownMcpRemove, mcpExpanded));
    mcpRemoveHint.id = mcpRemoveHintId(entry.name);
    mcpRemoveLab.appendChild(mcpRemoveHint);
    grid.appendChild(mcpRemoveLab);
    var mcpRemoveDl = document.createElement('datalist');
    mcpRemoveDl.id = mcpRemoveDatalistId(entry.name);
    mcpRemoveDl.setAttribute('data-ps-mcp-remove-for', entry.name);
    ownMcpRemove.forEach(function (v) {
      var mo = document.createElement('option');
      mo.value = v;
      mcpRemoveDl.appendChild(mo);
    });
    grid.appendChild(mcpRemoveDl);
    skillsInput.addEventListener('input', refreshOwnRemove);
    skillsAddInput.addEventListener('input', refreshOwnRemove);
    mcpsInput.addEventListener('input', refreshOwnMcpRemove);
    mcpsAddInput.addEventListener('input', refreshOwnMcpRemove);

    if (typeof seat.extends === 'string' && seat.extends) {
      grid.appendChild(el('div', 'seat-meta', 'extends ' + seat.extends + ' (kept as-is)'));
    }
    body.appendChild(grid);
    card.appendChild(body);
  }

  function startEdit() {
    if (!state.doc || !state.selected) return;
    var preset = state.doc.presets[state.selected];
    var draft = {};
    var order = [];
    seatEntries(preset).forEach(function (entry) {
      var seat = deepClone(entry.seat);
      seat._modelText = typeof seat.model === 'string' ? seat.model : JSON.stringify(seat.model);
      seat._variantText = seat.variant === undefined || seat.variant === null ? '' : String(seat.variant);
      seat._modelCustom = false;
      try {
        var probe = parseModelInput(seat._modelText);
        seat._modelCustom = !(probe.ok && typeof probe.value === 'string') && !!seat._modelText;
      } catch (err) { seat._modelCustom = !!seat._modelText; }
      seat._variantCustom = false;
      seat._skills = listToInput(seat.skills);
      seat._skills_add = listToInput(seat.skills_add);
      seat._skills_remove = listToInput(seat.skills_remove);
      var mcpBase = [];
      var mcpRems = [];
      try {
        var rawMcps = Array.isArray(seat.mcps)
          ? seat.mcps.slice()
          : (typeof seat.mcps === 'string' && seat.mcps.trim() ? parseCsv(seat.mcps) : []);
        rawMcps.forEach(function (m) {
          if (typeof m !== 'string') return;
          var t = m.trim();
          if (!t) return;
          if (t === '*') mcpBase.push(t);
          else if (t.charAt(0) === '!' && t.length > 1 && t.slice(1).trim()) mcpRems.push(t.slice(1).trim());
          else mcpBase.push(t);
        });
      } catch (err) {}
      seat._mcps = mcpBase.join(', ');
      seat._mcps_add = '';
      seat._mcps_remove = mcpRems.join(', ');
      draft[entry.name] = seat;
      order.push(entry.name);
    });
    state.draft = draft;
    state.newSeats = [];
    state.removedSeats = {};
    // Scannable by default: first seat open, the rest collapsed. Inputs for
    // every seat stay in the DOM so collapsed cards remain reachable.
    state.openSeats = {};
    order.forEach(function (name, i) {
      state.openSeats[name] = i === 0;
    });
    state.edit = true;
    state.dirty = false;
    state.applyArmed = false;
    state.saveAsName = '';
    state.saveAsError = '';
    state.saveError = '';
    ensureDraftValuesInOpts();
    render();
  }

  function cancelEdit() {
    state.edit = false;
    state.draft = null;
    state.newSeats = [];
    state.removedSeats = {};
    state.openSeats = {};
    state.dirty = false;
    state.applyArmed = false;
    state.saveAsName = '';
    state.saveAsError = '';
    state.saveError = '';
    render();
  }

  function renderSeats(wrap) {
    var section = el('section', 'card');
    var head = el('div', 'card-head');
    var titleBox = el('div', 'grow');
    titleBox.appendChild(el('h2', 'card-title', 'Agent seats'));
    var seats = currentSeats();
    titleBox.appendChild(el('p', 'card-sub', seats.length ? (state.edit ? 'Expand a seat to edit its model and effort for “' + state.selected + '”.' : 'Models and effort for “' + state.selected + '”.') : 'No seats in this preset.'));
    head.appendChild(titleBox);

    var seg = el('div', 'seg');
    seg.setAttribute('role', 'group');
    seg.setAttribute('aria-label', 'View or edit seats');
    var viewBtn = el('button', null, 'View');
    viewBtn.type = 'button';
    viewBtn.setAttribute('aria-pressed', state.edit ? 'false' : 'true');
    viewBtn.addEventListener('click', function () {
      if (state.edit) cancelEdit();
    });
    var editBtn = el('button', null, 'Edit');
    editBtn.type = 'button';
    editBtn.setAttribute('aria-pressed', state.edit ? 'true' : 'false');
    editBtn.disabled = state.busy || !state.selected || presetNames(state.doc).length === 0;
    editBtn.addEventListener('click', function () {
      if (!state.edit) startEdit();
    });
    seg.appendChild(viewBtn);
    seg.appendChild(editBtn);
    head.appendChild(seg);
    section.appendChild(head);

    if (state.phase === 'loading') {
      section.appendChild(el('p', 'empty-note', 'Loading…'));
      wrap.appendChild(section);
      return;
    }

    if (!state.selected) {
      section.appendChild(el('p', 'empty-note', 'Nothing to show yet.'));
      wrap.appendChild(section);
      return;
    }

    var list = el('div', 'seats');
    if (seats.length === 0) {
      list.appendChild(el('p', 'empty-note', state.edit ? 'This preset has no seats. Add one below.' : 'This preset has no agent seats.'));
    }
    seats.forEach(function (entry, idx) {
      var card = el('article', 'seat' + (state.edit ? ' editing' : ''));
      card.setAttribute('aria-label', 'Seat ' + entry.name);
      if (state.edit) renderSeatEdit(card, entry, idx);
      else renderSeatView(card, entry);
      list.appendChild(card);
    });
    section.appendChild(list);

    if (state.edit) {
      var actions = el('div', 'row wrap');
      var add = el('button', 'btn btn-ghost btn-sm', '+ Add seat');
      add.type = 'button';
      add.addEventListener('click', function () {
        var base = 'agent';
        var n = 1;
        while (state.draft[base + '-' + n]) n += 1;
        var name = base + '-' + n;
        state.draft[name] = { model: '', _modelText: '', _modelCustom: false, _variantText: 'medium', _variantCustom: false, _skills: '', _skills_add: '', _skills_remove: '', _mcps: '', _mcps_add: '', _mcps_remove: '', skills: [], mcps: [] };
        state.newSeats.push(name);
        state.openSeats[name] = true;
        markDirty();
      });
      actions.appendChild(add);
      var discard = el('button', 'btn btn-ghost btn-sm', 'Discard edits');
      discard.type = 'button';
      discard.addEventListener('click', function () {
        cancelEdit();
      });
      actions.appendChild(discard);
      if (state.dirty) actions.appendChild(el('span', 'card-sub', 'Unsaved edits — save below, or discard.'));
      section.appendChild(actions);
    }
    wrap.appendChild(section);
  }

  function renderSaveInPlace(wrap) {
    if (!state.edit || !state.selected) return;
    var card = el('section', 'card tight');
    card.appendChild(el('h2', 'card-title', 'Save changes'));
    if (isPreseededPreset(state.selected)) {
      card.appendChild(el('p', 'card-sub', '“' + state.selected + '” comes with the image and stays pristine — keep your edits under a new name below.'));
      wrap.appendChild(card);
      return;
    }
    var row = el('div', 'row');
    var btn = el('button', 'btn btn-primary', 'Save');
    btn.type = 'button';
    btn.id = 'ps-save';
    btn.disabled = state.busy || !state.dirty;
    btn.title = 'Update “' + state.selected + '” in place.';
    btn.addEventListener('click', function () {
      saveInPlace();
    });
    row.appendChild(btn);
    var hint = 'Updates “' + state.selected + '” in place.';
    var ext = extendsCount(state.selected);
    if (ext > 0) hint += ' ' + (ext === 1 ? 'One preset extends' : ext + ' presets extend') + ' it and picks the change up on its next apply or reload.';
    row.appendChild(el('span', 'card-sub', hint));
    card.appendChild(row);
    if (state.saveError) {
      var errBox = el('div', 'field-error', state.saveError);
      errBox.id = 'ps-save-error';
      card.appendChild(errBox);
    }
    wrap.appendChild(card);
  }

  function renderSaveAs(wrap) {
    if (!state.edit) return;
    var card = el('section', 'card tight');
    card.appendChild(el('h2', 'card-title', 'Save as new preset'));
    card.appendChild(el('p', 'card-sub', 'Keep the edits as a separate preset. Preseeded names are never overwritten.'));
    var row = el('div', 'row');
    var nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.id = 'ps-saveas-name';
    nameInput.placeholder = 'my-preset';
    nameInput.className = 'mono grow';
    nameInput.autocomplete = 'off';
    nameInput.spellcheck = false;
    nameInput.value = state.saveAsName || '';
    nameInput.setAttribute('aria-label', 'New preset name');
    nameInput.disabled = state.busy;
    nameInput.addEventListener('input', function () {
      state.saveAsName = nameInput.value;
      state.saveAsError = '';
      var errNode = document.getElementById('ps-saveas-error');
      if (errNode) errNode.textContent = '';
    });
    row.appendChild(nameInput);
    var btn = el('button', 'btn btn-primary', 'Save as');
    btn.type = 'button';
    btn.id = 'ps-saveas';
    btn.disabled = state.busy || !state.dirty;
    btn.addEventListener('click', function () {
      saveAs();
    });
    row.appendChild(btn);
    card.appendChild(row);
    card.appendChild(el('div', 'field-hint', 'Letters, digits, dashes and underscores only.'));
    if (state.saveAsError) {
      var errBox = el('div', 'field-error', state.saveAsError);
      errBox.id = 'ps-saveas-error';
      card.appendChild(errBox);
    }
    wrap.appendChild(card);
  }

  function renderApplyBar(wrap) {
    var bar = el('div', 'applybar');
    var inner = el('div', 'applybar-inner');
    var row = el('div', 'row between');
    var label = el('div', 'grow');
    label.appendChild(el('div', 'field-name', state.selected ? 'Apply “' + state.selected + '”' : 'Apply'));
    row.appendChild(label);
    var btn = el('button', 'btn btn-primary', state.applyArmed ? 'Confirm apply' : 'Apply');
    btn.type = 'button';
    btn.id = 'ps-apply';
    btn.disabled = state.busy || !state.selected || presetNames(state.doc).length === 0;
    if (state.busy) {
      btn.textContent = '';
      btn.appendChild(el('span', 'spinner'));
      btn.appendChild(el('span', null, 'Working…'));
    }
    btn.addEventListener('click', function () {
      applyPreset();
    });
    row.appendChild(btn);
    inner.appendChild(row);
    var status = el('div', 'apply-status', state.applyStatus || defaultApplyStatus());
    status.id = 'ps-apply-status';
    if (state.applyTone) status.setAttribute('data-tone', state.applyTone);
    inner.appendChild(status);
    bar.appendChild(inner);
    wrap.appendChild(bar);
  }

  function render() {
    openMulti = null;
    clearRoot();
    var wrap = el('div', 'wrap');
    root.appendChild(wrap);
    renderToastStack(wrap);
    renderHeader(wrap);
    if (state.phase === 'error' && !state.doc) {
      var card = el('section', 'card tight');
      card.appendChild(el('h2', 'card-title', 'Preset file'));
      card.appendChild(el('p', 'card-sub', 'Fix the problem above, then try again.'));
      var retry = el('button', 'btn btn-ghost btn-sm', 'Retry');
      retry.type = 'button';
      retry.addEventListener('click', function () {
        load();
      });
      var row = el('div', 'row');
      row.appendChild(retry);
      card.appendChild(row);
      wrap.appendChild(card);
      buildDatalists(wrap);
      return;
    }
    renderPresetCard(wrap);
    renderSeats(wrap);
    renderSaveInPlace(wrap);
    renderSaveAs(wrap);
    renderApplyBar(wrap);
    buildDatalists(wrap);
  }

  /* ------------------------------------------------------------------ *
   * Test hook (harness only): when window.__psTestHook is set before the
   * script runs, it receives the pure collectors plus state mutators so a
   * fake-host harness can drive unions without a real host or DOM.
   * ------------------------------------------------------------------ */

  try {
    if (typeof window !== 'undefined' && window.__psTestHook) {
      window.__psTestHook({
        state: state,
        collectDocModels: collectDocModels,
        collectDocVariants: collectDocVariants,
        collectDocListField: collectDocListField,
        collectDocDisabledMcps: collectDocDisabledMcps,
        mcpsFromOpencodeConfig: mcpsFromOpencodeConfig,
        modelsFromOpencodeConfig: modelsFromOpencodeConfig,
        modelsFromSnapshotContent: modelsFromSnapshotContent,
        mergeSkillNames: mergeSkillNames,
        skillNamesFromEntries: skillNamesFromEntries,
        skillNamesFromInstalledSourcesText: skillNamesFromInstalledSourcesText,
        installedSkillsEmpty: installedSkillsEmpty,
        seatOwnSkillNames: seatOwnSkillNames,
        seatOwnMcpNames: seatOwnMcpNames,
        seatSkillsHasStar: seatSkillsHasStar,
        seatMcpHasStar: seatMcpHasStar,
        skillsAddValues: skillsAddValues,
        mcpAddValues: mcpAddValues,
        mcpBaseValues: mcpBaseValues,
        foldMcpFields: foldMcpFields,
        buildPresetFromDraft: buildPresetFromDraft,
        mcpRemoveDatalistId: mcpRemoveDatalistId,
        mcpRemoveHintId: mcpRemoveHintId,
        mcpRemoveHintText: mcpRemoveHintText,
        seatRemoveHintText: seatRemoveHintText,
        installedSkillHintText: installedSkillHintText,
        removeDatalistId: removeDatalistId,
        removeHintId: removeHintId,
        refreshSeatRemoveUI: refreshSeatRemoveUI,
        presetSeatMap: presetSeatMap,
        seatEntries: seatEntries,
        syncOptionsFromDoc: syncOptionsFromDoc,
        ensureDraftValuesInOpts: ensureDraftValuesInOpts,
        updateDatalists: updateDatalists,
        startEdit: startEdit,
        render: render,
        isPreseededPreset: isPreseededPreset,
        extendsCount: extendsCount,
        loadPreseeded: loadPreseeded,
        saveInPlace: saveInPlace,
        deleteBlockReason: deleteBlockReason,
        requestDelete: requestDelete,
        performDelete: performDelete,
        isSeatOpen: isSeatOpen,
        modelShort: modelShort,
        parseCsv: parseCsv,
        multiSummary: multiSummary,
        getMultiOptions: getMultiOptions,
        closeAllMultis: closeAllMultis,
      });
    }
  } catch (err) {}

  /* ------------------------------------------------------------------ *
   * Boot.
   * ------------------------------------------------------------------ */

  function boot() {
    try {
      if (typeof console !== 'undefined' && console.info) console.info('[ps] build ' + BUILD);
    } catch (err) {}
    if (typeof window !== 'undefined') {
      window.addEventListener('message', onHostMessage);
      var inFrame = false;
      try {
        inFrame = window.parent !== window;
      } catch (err) {
        inFrame = true;
      }
      if (inFrame) {
        sendToHost({ channel: CHANNEL, v: WIRE_VERSION, type: 'hello' });
        onReady(function () {
          if (state.phase === 'loading') load();
        });
        setTimeout(function () {
          if (!hostConnected && state.phase === 'loading') {
            enterDemo('No host handshake yet — showing a preview. Open this panel from the OpenChamber rail for the live file.');
          }
        }, 1500);
      } else {
        enterDemo('Opened outside OpenChamber — showing a preview with sample presets.');
        return;
      }
    }
    state.phase = 'loading';
    render();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
