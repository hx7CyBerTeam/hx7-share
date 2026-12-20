(function () {
  'use strict';
  var ITER = 600000;
  var AAD = new TextEncoder().encode('hx7share1');
  var ALPHA = /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{8}$/;
  var HIDDEN = '••••••';
  var ICONS = {
    copy: '<rect x="8" y="8" width="11.5" height="11.5" rx="2.5"/><path d="M15.5 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v7.5a2 2 0 0 0 2 2h2"/>',
    check: '<path d="M5 12.5l4.2 4.2L19 7"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
    eyeOff: '<path d="M4 4l16 16M10.2 6a8.9 8.9 0 0 1 1.8-.2C18 5.8 21.5 12 21.5 12a15.6 15.6 0 0 1-2.9 3.6M6.5 7.4A15.3 15.3 0 0 0 2.5 12S6 18.2 12 18.2a8.7 8.7 0 0 0 4-1M9.9 10a2.8 2.8 0 0 0 4 4"/>'
  };
  var $ = function (id) { return document.getElementById(id); };
  var payload = location.hash.slice(1);
  var shown = null;

  if (payload) history.replaceState(null, '', location.pathname + location.search);

  function svg(name) {
    var s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('aria-hidden', 'true');
    s.innerHTML = ICONS[name];
    return s;
  }

  function h(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function b64(s) {
    var t = s.replace(/-/g, '+').replace(/_/g, '/');
    while (t.length % 4) t += '=';
    var bin = atob(t);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  var TAIL = [0, 3, 5, 8, 10, 13, 15, 17];
  var STORE = 'hx7.parts.';
  var KEEP_MS = 3600000;

  function fromDigits(s) {
    var out = [];
    for (var i = 0; i < s.length;) {
      var w = s.length - i >= 20 ? 20 : s.length - i;
      var len = w === 20 ? 8 : TAIL.indexOf(w);
      if (len < 1) return null;
      var n = BigInt(s.slice(i, i + w));
      for (var k = len - 1; k >= 0; k--) out.push(Number((n >> BigInt(8 * k)) & BigInt(255)));
      i += w;
    }
    return new Uint8Array(out);
  }

  function boxOf(bytes) {
    if (!bytes || bytes.length < 16 + 12 + 17) return null;
    return { salt: bytes.slice(0, 16), iv: bytes.slice(16, 28), ct: bytes.slice(28) };
  }

  function piece(p) {
    var m = /^([23])([1-8])([1-8])(\d{6})([0-9A-Za-z_-]+)$/.exec(p);
    if (!m || +m[2] > +m[3] || (m[1] === '2' && /\D/.test(m[5]))) return null;
    return { k: m[1], i: +m[2], n: +m[3], id: m[4], digits: m[5] };
  }

  function decode(k, data) {
    try { return k === '2' ? fromDigits(data) : b64(data); } catch (e) { return null; }
  }

  function joinParts(rec) {
    var all = '';
    var chunks = [];
    for (var i = 1; i <= rec.n; i++) {
      var b = decode(rec.k || '2', rec.p[i] || '');
      if (!b) return null;
      chunks.push(b);
    }
    var len = chunks.reduce(function (a, c) { return a + c.length; }, 0);
    var out = new Uint8Array(len);
    var at = 0;
    chunks.forEach(function (c) { out.set(c, at); at += c.length; });
    return boxOf(out);
  }

  function storage() {
    try { var s = window.localStorage; s.getItem('x'); return s; } catch (e) { return null; }
  }

  function purge(ls) {
    var now = Date.now();
    for (var i = ls.length - 1; i >= 0; i--) {
      var k = ls.key(i);
      if (!k || k.indexOf(STORE) !== 0) continue;
      try { var r = JSON.parse(ls.getItem(k)); if (!r || now - r.at > KEEP_MS) ls.removeItem(k); } catch (e) { ls.removeItem(k); }
    }
  }

  function parse(p) {
    if (p.charAt(0) === '2' || p.charAt(0) === '3') {
      var one = piece(p);
      if (!one || one.n !== 1) return null;
      return boxOf(decode(one.k, one.digits));
    }
    var parts = p.split('.');
    if (parts.length !== 4 || parts[0] !== '1') return null;
    try {
      var salt = b64(parts[1]);
      var iv = b64(parts[2]);
      var ct = b64(parts[3]);
      if (salt.length !== 16 || iv.length !== 12 || ct.length < 17) return null;
      return { salt: salt, iv: iv, ct: ct };
    } catch (e) { return null; }
  }

  function normalize(v) { return v.toUpperCase().replace(/[^0-9A-Z]/g, ''); }

  async function inflate(bytes) {
    var stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    var buf = await new Response(stream).arrayBuffer();
    if (buf.byteLength > 200000) throw new Error('too big');
    return new TextDecoder().decode(buf);
  }

  async function open(box, code) {
    var base = await crypto.subtle.importKey('raw', new TextEncoder().encode(code), 'PBKDF2', false, ['deriveKey']);
    var key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: box.salt, iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    var plain;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: AAD }, key, box.ct);
    } catch (e) { return null; }
    var data = JSON.parse(await inflate(new Uint8Array(plain)));
    if (!data || data.v !== 1 || typeof data.b !== 'string') throw new Error('bad payload');
    return { title: typeof data.t === 'string' ? data.t : '', body: data.b, at: typeof data.at === 'number' ? data.at : 0 };
  }

  var toastTimer = 0;
  function toast(text) {
    var t = $('toast');
    t.replaceChildren(svg('check'), document.createTextNode(text));
    t.classList.add('on');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('on'); }, 1500);
  }

  async function copy(text, what, btn) {
    try {
      await navigator.clipboard.writeText(text);
      toast((what || 'Text') + ' copied');
      if (btn) {
        btn.replaceChildren(svg('check'));
        btn.classList.add('done');
        setTimeout(function () { btn.replaceChildren(svg('copy')); btn.classList.remove('done'); }, 1300);
      }
    } catch (e) { toast('Long-press the text to copy it'); }
  }

  function iconBtn(name, label, run) {
    var b = h('button', 'ibtn');
    b.type = 'button';
    b.setAttribute('aria-label', label);
    b.title = label;
    b.append(svg(name));
    b.addEventListener('click', function () { run(b); });
    return b;
  }

  function field(label, value, opts) {
    opts = opts || {};
    var row = h('div', 'field');
    var body = h('div', 'body');
    if (label) body.append(h('span', 'label', label));
    var unshared = value === HIDDEN;
    var v = h('span', 'value' + (opts.plain ? ' plain' : '') + (unshared ? ' none' : ''), unshared ? 'Not included in this share' : value);
    body.append(v);
    row.append(body);
    if (unshared) return row;
    if (opts.secret) {
      var masked = true;
      v.textContent = '•'.repeat(Math.min(Math.max(value.length, 8), 14));
      v.classList.add('masked');
      var eye = iconBtn('eye', 'Show ' + label.toLowerCase(), function (b) {
        masked = !masked;
        v.textContent = masked ? '•'.repeat(Math.min(Math.max(value.length, 8), 14)) : value;
        v.classList.toggle('masked', masked);
        b.replaceChildren(svg(masked ? 'eye' : 'eyeOff'));
        b.setAttribute('aria-label', (masked ? 'Show ' : 'Hide ') + label.toLowerCase());
      });
      row.append(eye);
    }
    row.append(iconBtn('copy', 'Copy ' + (label ? label.toLowerCase() : 'line'), function (b) { copy(value, label || 'Line', b); }));
    return row;
  }

  var ACCOUNT = /^\s*([^:/]{1,40}?)\s*:\s*(\S[^/]*?)\s+\/\s+(\S.*?)\s*$/;
  var KV = /^\s*([^:]{1,32}?)\s*:\s+(.+?)\s*$/;
  var SECRETY = /pass|pwd|pin|secret|key|token|2fa|otp|cvv/i;

  function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }

  function render(note) {
    shown = note;
    $('ask').hidden = true;
    $('view').hidden = false;
    $('state').textContent = 'Decrypted';
    $('state').classList.add('open');
    $('title').textContent = note.title || 'Shared note';
    var meta = $('meta');
    meta.replaceChildren();
    var lines = note.body.split('\n');
    var count = lines.filter(function (l) { return l.trim(); }).length;
    if (note.at) {
      var d = new Date(note.at);
      meta.append(h('span', 'chip', d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) + ' · ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })));
    }
    meta.append(h('span', 'chip', count + (count === 1 ? ' line' : ' lines')));

    var stack = $('lines');
    stack.replaceChildren();
    var loose = null;
    var flush = function () { loose = null; };
    lines.forEach(function (line) {
      if (!line.trim()) { flush(); return; }
      var a = /:\/\//.test(line) ? null : line.match(ACCOUNT);
      if (a) {
        flush();
        var g = h('div', 'group');
        var head = h('div', 'group-h');
        head.append(h('span', 'avatar', a[1].trim().charAt(0).toUpperCase()), h('strong', '', cap(a[1].trim())));
        g.append(head, field('Username', a[2]), field('Password', a[3], { secret: true }));
        stack.append(g);
        return;
      }
      if (!loose) { loose = h('div', 'group'); stack.append(loose); }
      var kv = line.match(KV);
      if (kv && !/^https?$/i.test(kv[1])) loose.append(field(cap(kv[1]), kv[2], { secret: SECRETY.test(kv[1]) }));
      else loose.append(field('', line.trim(), { plain: true }));
    });
    document.title = (note.title || 'Shared note') + ' · Hx7 Secure Share';
    window.scrollTo(0, 0);
  }

  function wipe() {
    shown = null;
    payload = '';
    $('lines').replaceChildren();
    $('title').textContent = '';
    $('meta').replaceChildren();
    $('view').hidden = true;
    $('empty').hidden = false;
    $('empty').querySelector('h1').textContent = 'Closed and erased';
    $('empty').querySelector('.lede').textContent = 'The note was removed from this page. Scan the QR code again to reopen it.';
    $('state').textContent = 'Erased';
    $('state').classList.remove('open');
    document.title = 'Hx7 Secure Share';
  }

  var box = null;
  var ls = null;
  var key = '';
  var rec = null;
  var collecting = false;
  var reduced = !!(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches);

  function have(r) { var c = 0; for (var i = 1; i <= r.n; i++) if (r.p[i]) c++; return c; }

  function only(id) {
    ['empty', 'collect', 'ask', 'view'].forEach(function (s) { $(s).hidden = s !== id; });
  }

  function showEmpty(title, lede) {
    collecting = false;
    only('empty');
    if (title) $('empty').querySelector('h1').textContent = title;
    if (lede) $('empty').querySelector('.lede').textContent = lede;
  }

  function paintParts(r, fresh, gone) {
    var got = have(r);
    var done = got >= r.n;
    $('c-title').textContent = gone ? 'Opened in another tab' : done ? 'All parts received' : 'Scan the next QR code';
    $('c-lede').textContent = gone ? 'All parts arrived in another tab. You can close this one.' : done ? 'Opening the code screen…' : 'Part ' + fresh + ' saved — ' + got + ' of ' + r.n + ' received. Scan the remaining codes on the PC, in any order.';
    var grid = $('parts');
    if (grid.children.length !== r.n) {
      grid.replaceChildren();
      for (var i = 1; i <= r.n; i++) grid.append(h('div', 'part'));
    }
    for (var k = 1; k <= r.n; k++) {
      var c = grid.children[k - 1];
      var ok = !!r.p[k];
      c.classList.toggle('ok', ok);
      c.replaceChildren(document.createTextNode(String(k)), h('small', '', ok ? 'Saved' : 'Waiting'));
    }
    var f = fresh ? grid.children[fresh - 1] : null;
    if (f && !reduced) { f.classList.remove('pop'); void f.offsetWidth; f.classList.add('pop'); }
    $('collect').classList.toggle('done', done);
    $('discard').hidden = gone || done;
    $('state').textContent = got + ' / ' + r.n;
    $('state').classList.toggle('open', done);
  }

  function take(m) {
    if (!ls) ls = storage();
    if (!ls) {
      showEmpty('Private tab', 'This note comes in ' + m.n + ' QR codes. Private browsing can’t hold the parts — scan them in a normal tab.');
      return;
    }
    purge(ls);
    if (key !== STORE + m.id || !rec) {
      key = STORE + m.id;
      try { rec = JSON.parse(ls.getItem(key)); } catch (e) { rec = null; }
    }
    if (!rec || rec.n !== m.n || (rec.k || '2') !== m.k || typeof rec.p !== 'object') rec = { k: m.k, n: m.n, at: Date.now(), p: {} };
    rec.p[m.i] = m.digits;
    rec.at = Date.now();
    only('collect');
    collecting = true;
    paintParts(rec, m.i, false);
    if (have(rec) < rec.n) {
      try { ls.setItem(key, JSON.stringify(rec)); } catch (e) { /* full */ }
      return;
    }
    ls.removeItem(key);
    collecting = false;
    var joined = joinParts(rec);
    rec = null;
    if (!joined) { showEmpty('Parts don’t match', 'These codes belong to different shares. Create new codes on the PC and scan them again.'); return; }
    box = joined;
    if (reduced) { ask(); return; }
    setTimeout(function () {
      var c = $('collect');
      c.classList.add('leave');
      setTimeout(function () { c.classList.remove('leave', 'done'); ask(); }, 280);
    }, 700);
  }

  function route(p) {
    if (shown) wipe();
    if (typeof BigInt === 'undefined' && p.charAt(0) === '2') p = '';
    var m = p ? piece(p) : null;
    if (m && m.n > 1) { take(m); return; }
    var b = p ? parse(p) : null;
    if (!b) {
      showEmpty('Nothing to open', p ? 'This link is damaged or incomplete. Scan the QR code again and hold the phone steady.' : 'Scan a QR code from Hx7 Smart Notepad to open a shared note here. If you refreshed, scan again: the data leaves the address bar as soon as the page opens.');
      return;
    }
    box = b;
    ask();
  }

  var input = $('code');
  var otp = $('otp');
  var cells = Array.prototype.slice.call(otp.querySelectorAll('.cells i'));
  var btn = $('go');
  var msg = $('msg');
  var busy = false;

  function paint() {
    var v = normalize(input.value).slice(0, 8);
    cells.forEach(function (c, i) {
      c.textContent = v.charAt(i);
      c.classList.toggle('cur', i === Math.min(v.length, 7));
    });
    return v;
  }

  function ask() {
    if (!window.crypto || !crypto.subtle || typeof DecompressionStream === 'undefined') {
      showEmpty('Browser too old', 'Update your phone browser (Safari 16.4+ or Chrome 80+), then scan again.');
      return;
    }
    only('ask');
    var a = $('ask');
    if (!reduced) { a.classList.remove('enter'); void a.offsetWidth; a.classList.add('enter'); }
    $('state').textContent = 'Encrypted';
    $('state').classList.remove('open');
    input.value = '';
    msg.textContent = '';
    otp.classList.remove('bad');
    paint();
    input.focus();
  }

  input.addEventListener('focus', function () { otp.classList.add('focus'); });
  input.addEventListener('blur', function () { otp.classList.remove('focus'); });
  input.addEventListener('input', function () {
    var v = paint();
    input.value = v;
    otp.classList.remove('bad');
    msg.textContent = '';
    if (v.length === 8 && ALPHA.test(v)) submit();
  });

  async function submit() {
    if (busy || !box) return;
    var code = normalize(input.value);
    if (!ALPHA.test(code)) {
      otp.classList.add('bad');
      msg.textContent = code.length < 8 ? 'Enter all 8 characters.' : 'Codes never contain 0, O, 1, I or L.';
      return;
    }
    busy = true;
    btn.disabled = true;
    btn.replaceChildren(h('span', 'spin'), document.createTextNode('Decrypting'));
    try {
      var note = await open(box, code);
      if (note) { input.value = ''; render(note); }
      else {
        otp.classList.remove('bad');
        void otp.offsetWidth;
        otp.classList.add('bad');
        msg.textContent = 'That code doesn’t match. Check the PC screen.';
        input.select();
      }
    } catch (err) {
      msg.textContent = 'This share could not be opened.';
    } finally {
      busy = false;
      btn.disabled = false;
      btn.textContent = 'Unlock';
    }
  }

  $('discard').addEventListener('click', function () {
    if (ls && key) ls.removeItem(key);
    rec = null;
    showEmpty('Parts discarded', 'Nothing is left on this phone. Scan the first QR code again to restart.');
    $('state').textContent = 'Erased';
  });

  window.addEventListener('storage', function (e) {
    if (!collecting || e.key !== key || !rec) return;
    if (e.newValue === null) { collecting = false; paintParts(rec, 0, true); return; }
    try {
      var r = JSON.parse(e.newValue);
      if (!r || r.n !== rec.n) return;
      var fresh = 0;
      for (var i = 1; i <= r.n; i++) if (r.p[i] && !rec.p[i]) fresh = i;
      rec = r;
      paintParts(rec, fresh, false);
    } catch (er) { /* ignore */ }
  });

  window.addEventListener('hashchange', function () {
    var p = location.hash.slice(1);
    if (!p) return;
    history.replaceState(null, '', location.pathname + location.search);
    route(p);
  });

  $('form').addEventListener('submit', function (e) { e.preventDefault(); submit(); });
  $('all').addEventListener('click', function () { if (shown) copy((shown.title ? shown.title + '\n\n' : '') + shown.body, 'Note'); });
  $('close').addEventListener('click', wipe);

  route(payload);
})();
