(function () {
'use strict';

var HOST = '__HOST__';
var BOOTSTRAP = '__BOOTSTRAP__';
var MODE = '__CARRIER__';
var BATCH = __BATCH__;
var BASE = 'https://' + HOST + '/';

var WS = MODE === 'websocket';
var WS_LANES = MODE === 'websocket-lanes';
var LANES = MODE === 'https-lanes' || WS_LANES;

try { history.replaceState(null, '', location.pathname); } catch (e) {}

var closed = false, port = null, sessionToken = '', helloStarted = false;
var pending = [], items = 0, bytes = 0;
var upRing = [], upRunning = false, upSeq = 1, downCursor = 0;
var lanes = new Map(), pollController = null, mux = null, muxBusy = false;

var QUEUE_BYTES = 16 * 1024 * 1024, QUEUE_ITEMS = 16384;
var WS_MUX_BYTES = 32 * 1024 * 1024, LANE_BYTES = 8 * 1024 * 1024, LANE_ITEMS = 1024;

function status(state) { if (port && !closed) port.postMessage({ t: 'status', state: state }); }
function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

function headers(token, extra, body) {
  var h = {};
  if (token) h['Authorization'] = 'Bearer ' + token;
  if (body !== null && body !== undefined) h['Content-Type'] = 'application/octet-stream';
  if (extra) for (var k in extra) h[k] = extra[k];
  return h;
}

function request(path, token, body, extra, signal) {
  var attempt = 0;
  function once() {
    var controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, 90000);
    if (signal) signal.addEventListener('abort', function () { controller.abort(); }, { once: true });
    return fetch(BASE + path, {
      method: 'POST', body: body, signal: controller.signal,
      headers: headers(token, extra, body),
      mode: 'same-origin', credentials: 'omit', cache: 'no-store',
      redirect: 'error', referrerPolicy: 'no-referrer'
    }).finally(function () { clearTimeout(timer); });
  }
  function loop() {
    return once().then(function (r) {
      if (r.status !== 503) return r;
      var wait = parseFloat(r.headers.get('Retry-After') || '1');
      if (!isFinite(wait) || wait < 0) wait = 1;
      return r.arrayBuffer().then(function () {
        if (closed) throw new Error('closed');
        status('reconnecting');
        return sleep(Math.min(wait, 5) * 1000).then(loop);
      });
    }, function (err) {
      if (closed) throw err;
      if (++attempt > 8) throw err;
      status('reconnecting');
      return sleep(Math.min(250 * Math.pow(2, attempt), 5000)).then(loop);
    });
  }
  return loop();
}

function fail() {
  if (closed) return;
  status('failed');
  if (port) port.postMessage({ t: 'close' });
  close(true);
}

function close(notify) {
  if (closed) return;
  closed = true;
  if (pollController) pollController.abort();
  if (mux) {
    mux.onopen = mux.onmessage = mux.onclose = null;
    try { mux.close(); } catch (e) {}
  }
  lanes.forEach(function (lane) {
    if (lane.controller) lane.controller.abort();
    if (lane.ws) {
      lane.ws.onopen = lane.ws.onmessage = lane.ws.onclose = null;
      try { lane.ws.close(); } catch (e) {}
    }
  });
  if (notify && sessionToken) {
    fetch(BASE + 'api/v1/session', {
      method: 'DELETE', headers: headers(sessionToken, null, null),
      keepalive: true, mode: 'same-origin', credentials: 'omit', cache: 'no-store'
    }).catch(function () {});
  }
  if (port) port.close();
}

function reserve(data) {
  if (items >= QUEUE_ITEMS || bytes + data.byteLength > QUEUE_BYTES) return false;
  items++; bytes += data.byteLength;
  return true;
}

function release(data) { items--; bytes -= data.byteLength; }

function frameBound(buffer, maxFrames, maxBytes) {
  var view = new DataView(buffer), offset = 0, frames = 0;
  while (offset < buffer.byteLength) {
    if (buffer.byteLength - offset < 8) throw new Error('frame');
    var size = view.getUint32(offset + 4);
    if (size > 1048576) throw new Error('frame');
    var end = offset + 8 + size;
    if (end > buffer.byteLength) throw new Error('frame');
    if (frames > 0 && (frames >= maxFrames || end > maxBytes)) break;
    frames++; offset = end;
  }
  return { frames: frames, bytes: offset };
}

// join собирает очередь в один batch не больше BATCH байт и 4096 кадров.
function join(ring) {
  var total = 0, frames = 0, count = 0;
  while (count < ring.length) {
    var bound = frameBound(ring[count], 4096 - frames, BATCH - total);
    if (count === 0 && bound.bytes < ring[0].byteLength) {
      var head = ring[0].slice(0, bound.bytes);
      ring[0] = ring[0].slice(bound.bytes);
      return { body: head, bytes: head.byteLength, count: 0 };
    }
    total += bound.bytes; frames += bound.frames; count++;
    if (total >= BATCH || frames >= 4096) break;
  }
  var out = new Uint8Array(total), offset = 0;
  for (var i = 0; i < count; i++) {
    out.set(new Uint8Array(ring[i]), offset);
    offset += ring[i].byteLength;
  }
  ring.splice(0, count);
  return { body: out.buffer, bytes: total, count: count };
}

function splitFrames(buffer) {
  var view = new DataView(buffer), result = [], offset = 0;
  while (offset < buffer.byteLength) {
    if (buffer.byteLength - offset < 8 || result.length >= 4096) throw new Error('batch');
    var type = view.getUint8(offset);
    var id = (view.getUint8(offset + 1) << 16) | (view.getUint8(offset + 2) << 8) | view.getUint8(offset + 3);
    var size = view.getUint32(offset + 4);
    var end = offset + 8 + size;
    if (size > 1048576 || end > buffer.byteLength) throw new Error('frame');
    result.push({ type: type, id: id, data: buffer.slice(offset, end) });
    offset = end;
  }
  if (!result.length) throw new Error('batch');
  return result;
}

// scanFrames проверяет границы пакета и отдаёт только заголовки кадров.
function scanFrames(buffer) {
  var view = new DataView(buffer), result = [], offset = 0;
  while (offset < buffer.byteLength) {
    if (buffer.byteLength - offset < 8 || result.length >= 4096) throw new Error('batch');
    var type = view.getUint8(offset);
    var id = (view.getUint8(offset + 1) << 16) | (view.getUint8(offset + 2) << 8) | view.getUint8(offset + 3);
    var size = view.getUint32(offset + 4);
    var end = offset + 8 + size;
    if (size > 1048576 || end > buffer.byteLength) throw new Error('frame');
    result.push({ type: type, id: id });
    offset = end;
  }
  if (!result.length) throw new Error('batch');
  return result;
}

// closeFrame собирает CLOSE для потока: приложение узнаёт о потере канала.
function closeFrame(id) {
  var b = new Uint8Array(8);
  b[0] = 3;
  b[1] = (id >> 16) & 255; b[2] = (id >> 8) & 255; b[3] = id & 255;
  return b.buffer;
}

function createSession(hello) {
  status('connecting');
  request('api/v1/session', BOOTSTRAP, hello, null, null).then(function (r) {
    if (r.status !== 200 || r.headers.get('X-Carrier-Mode') !== MODE) throw new Error('session');
    sessionToken = r.headers.get('X-Session-Token') || '';
    downCursor = parseInt(r.headers.get('X-Down-Cursor') || '0', 10);
    if (!sessionToken) throw new Error('token');
    return r.arrayBuffer().then(function (welcome) {
      if (closed) return;
      port.postMessage(welcome, [welcome]);
      var queued = pending; pending = []; items = 0; bytes = 0;
      if (WS) {
        for (var i = 0; i < queued.length; i++) queueUp(queued[i]);
        startMux();
        return;
      }
      status('connected');
      if (MODE === 'https') {
        for (var j = 0; j < queued.length; j++) queueUp(queued[j]);
        poll(cancelable());
      } else {
        for (var k = 0; k < queued.length; k++) route(queued[k]);
      }
    });
  }).catch(fail);
}

function cancelable() {
  var c = new AbortController();
  pollController = c;
  return c.signal;
}

function poll(signal) {
  if (closed || !sessionToken) return;
  request('api/v1/down', sessionToken, null, { 'X-Down-Cursor': String(downCursor) }, signal).then(function (r) {
    if (r.status === 204) { poll(signal); return; }
    if (r.status !== 200) throw new Error('down');
    var next = parseInt(r.headers.get('X-Down-Cursor') || '-1', 10);
    return r.arrayBuffer().then(function (data) {
      if (next < 0 || !data.byteLength) throw new Error('down');
      if (closed) return;
      port.postMessage({ t: 'traffic', up: 0, down: data.byteLength });
      port.postMessage(data, [data]);
      downCursor = next;
      poll(signal);
    });
  }).catch(function (err) { if (!closed && err.name !== 'AbortError') fail(); });
}

function queueUp(data) {
  if (bytes + data.byteLength > (WS ? WS_MUX_BYTES : QUEUE_BYTES)) { fail(); return; }
  bytes += data.byteLength;
  upRing.push(data);
  if (WS) { if (!muxBusy) muxPump(); } else runUp();
}

function runUp() {
  if (upRunning || closed || !sessionToken) return;
  upRunning = true;
  function step() {
    if (closed || !sessionToken || !upRing.length) { upRunning = false; return; }
    var batch = join(upRing);
    var seq = String(upSeq);
    request('api/v1/up', sessionToken, batch.body, { 'X-Up-Seq': seq }, null).then(function (r) {
      if (r.status !== 204 || r.headers.get('X-Up-Ack') !== seq) throw new Error('up');
      upSeq++;
      bytes -= batch.bytes;
      port.postMessage({ t: 'traffic', up: batch.bytes, down: 0 });
      step();
    }).catch(fail);
  }
  step();
}

function route(data) {
  try {
    var frames = splitFrames(data);
    for (var i = 0; i < frames.length; i++) laneQueue(frames[i]);
  } catch (e) { fail(); }
}

function ensureLane(id) {
  var lane = lanes.get(id);
  if (!lane) {
    lane = {
      id: id, seq: 1, cursor: 0, ring: [], bytes: 0, running: false,
      opened: false, polling: false, controller: null, ws: null, ready: false, closed: false
    };
    lanes.set(id, lane);
  }
  return lane;
}

function laneQueue(frame) {
  if (frame.id === 0) return; // PONG и управляющие кадры релею не нужны
  var lane = lanes.get(frame.id);
  if (!lane && frame.type !== 1) return; // кадр закрытого lane игнорируем
  lane = lane || ensureLane(frame.id);
  if (!lane.opened) {
    if (frame.type !== 1) return;
    lane.opened = true;
    if (WS_LANES) laneOpen(lane);
  }
  if (lane.ring.length >= LANE_ITEMS) { fail(); return; }
  lane.ring.push(frame.data);
  lane.bytes += frame.data.byteLength;
  bytes += frame.data.byteLength;
  if (WS_LANES) lanePump(lane); else laneUp(lane);
}

function laneUp(lane) {
  if (lane.running || closed || !sessionToken || !lane.ring.length) return;
  lane.running = true;
  function step() {
    if (closed || !sessionToken || !lane.ring.length) { lane.running = false; return; }
    var batch = join(lane.ring);
    var seq = String(lane.seq), id = String(lane.id);
    request('api/v1/up', sessionToken, batch.body, { 'X-Up-Seq': seq, 'X-Lane-ID': id }, null).then(function (r) {
      if (r.status !== 204 || r.headers.get('X-Up-Ack') !== seq) throw new Error('lane up');
      lane.seq++;
      lane.bytes -= batch.bytes;
      bytes -= batch.bytes;
      port.postMessage({ t: 'traffic', up: batch.bytes, down: 0 });
      step();
    }).catch(fail);
  }
  step();
}

function lanePoll(lane) {
  if (closed || !sessionToken || !lanes.has(lane.id)) return;
  lane.polling = true;
  lane.controller = new AbortController();
  var id = String(lane.id);
  request('api/v1/down', sessionToken, null, { 'X-Down-Cursor': String(lane.cursor), 'X-Lane-ID': id }, lane.controller.signal).then(function (r) {
    if (r.status === 204) {
      if (r.headers.get('X-Lane-Closed') === '1') { lanes.delete(lane.id); lane.polling = false; return; }
      lane.polling = false;
      lanePoll(lane);
      return;
    }
    if (r.status !== 200) throw new Error('lane down');
    var next = parseInt(r.headers.get('X-Down-Cursor') || '-1', 10);
    return r.arrayBuffer().then(function (data) {
      if (next < 0 || !data.byteLength) throw new Error('lane down');
      var frames = splitFrames(data);
      for (var i = 0; i < frames.length; i++) if (frames[i].id !== lane.id) throw new Error('cross-lane');
      if (closed) return;
      port.postMessage({ t: 'traffic', up: 0, down: data.byteLength });
      port.postMessage(data, [data]);
      lane.cursor = next;
      lane.polling = false;
      lanePoll(lane);
    });
  }).catch(function (err) { lane.polling = false; if (!closed && err.name !== 'AbortError') fail(); });
}

function activate(nextPort) {
  port = nextPort;
  port.onmessage = function (event) {
    var data = event.data;
    if (data instanceof ArrayBuffer) {
      if (!helloStarted) { helloStarted = true; createSession(data); return; }
      if (!sessionToken) { if (reserve(data)) pending.push(data); return; }
      if (WS || MODE === 'https') queueUp(data); else route(data);
      return;
    }
    if (data && data.t === 'close') close(true);
  };
  if (port.start) port.start();
  status('connecting');
}

addEventListener('message', function (event) {
  if (port || event.source !== parent || !event.data || typeof event.data !== 'object') return;
  var keys = Object.keys(event.data).sort();
  if (keys.length !== 2 || keys[0] !== 't' || keys[1] !== 'v') return;
  if (event.data.t !== 'tproxy-init' || event.data.v !== 1 || event.ports.length !== 1) return;
  var source;
  try { source = new URL(event.origin); } catch (e) { return; }
  if (source.protocol !== 'http:' || source.hostname !== '127.0.0.1' || !source.port || source.origin !== event.origin) return;
  activate(event.ports[0]);
});

var android = globalThis.TelegramWebProxy;
var nonce = /^#android=([A-Za-z0-9_-]{43})$/.exec(location.hash);
if (!port && nonce && android && typeof android.postMessage === 'function') {
  var shim = {
    onmessage: null,
    start: function () {},
    close: function () { android.onmessage = null; },
    postMessage: function (value) {
      if (value instanceof ArrayBuffer) {
        var frames;
        try { frames = splitFrames(value); } catch (e) { fail(); return; }
        for (var i = 0; i < frames.length; i++) android.postMessage(frames[i].data);
      } else {
        android.postMessage(JSON.stringify(value));
      }
    }
  };
  android.onmessage = function (event) {
    var data = event.data;
    if (typeof data === 'string') { try { data = JSON.parse(data); } catch (e) { return; } }
    if (shim.onmessage) shim.onmessage({ data: data });
  };
  activate(shim);
  android.postMessage(JSON.stringify({ t: 'tproxy-android-init', v: 1, nonce: nonce[1] }));
}

addEventListener('pagehide', function () { close(true); }, { once: true });

// Расширение сокетных режимов подключается отдельным файлом: в остальных
// режимах страница не содержит ни одного внешнего адреса и конструктора сокета
// (PROTOCOL.md, «Hardened WebView execution profile»).
__WS_EXTENSION__
})();
