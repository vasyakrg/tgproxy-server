
// ---- расширение WebSocket-режимов ----

var WS_BASE = 'wss://' + HOST + '/api/v1/ws';

// startMux открывает единственный мультиплексирующий сокет режима websocket.
function startMux() {
  if (closed || !sessionToken) return;
  mux = new WebSocket(WS_BASE, ['tproxy-v1.' + sessionToken]);
  mux.binaryType = 'arraybuffer';
  mux.onopen = function () {
    if (closed) return;
    muxBusy = false;
    status('connected');
    muxPump();
  };
  mux.onmessage = function (event) {
    if (closed) return;
    var data = event.data;
    if (!(data instanceof ArrayBuffer)) { fail(); return; }
    var size = data.byteLength;
    port.postMessage({ t: 'traffic', up: 0, down: size });
    port.postMessage(data, [data]);
  };
  mux.onclose = function () { if (!closed) fail(); };
}

// muxPump отдаёт очередь в сокет, не превышая 32 MiB очередь + буфер браузера.
function muxPump() {
  if (closed || !mux || mux.readyState !== 1) { muxBusy = false; return; }
  if (!upRing.length) { muxBusy = false; return; }
  muxBusy = true;
  if (bytes + mux.bufferedAmount > WS_MUX_BYTES) { setTimeout(muxPump, 5); return; }
  var batch = join(upRing);
  bytes -= batch.bytes;
  mux.send(batch.body);
  port.postMessage({ t: 'traffic', up: batch.bytes, down: 0 });
  if (upRing.length) setTimeout(muxPump, 0); else muxBusy = false;
}

// laneOpen открывает сокет потока: tproxy-lane-v1.<token>.<stream_id>.
function laneOpen(lane) {
  if (closed || !sessionToken) return;
  var ws = new WebSocket(WS_BASE, ['tproxy-lane-v1.' + sessionToken + '.' + lane.id]);
  ws.binaryType = 'arraybuffer';
  lane.ws = ws;
  ws.onopen = function () {
    lane.ready = true;
    lanePump(lane);
  };
  ws.onmessage = function (event) {
    if (closed) return;
    var data = event.data;
    if (!(data instanceof ArrayBuffer)) { fail(); return; }
    var heads;
    try { heads = scanFrames(data); } catch (e) { fail(); return; }
    for (var i = 0; i < heads.length; i++) {
      if (heads[i].id !== lane.id) { fail(); return; }
      if (heads[i].type === 3) lane.closed = true;
    }
    var size = data.byteLength;
    port.postMessage({ t: 'traffic', up: 0, down: size });
    port.postMessage(data, [data]);
  };
  ws.onclose = function () {
    lane.ready = false;
    if (closed) return;
    lanes.delete(lane.id);
    // Обрыв канала закрывает только этот поток: приложение получает CLOSE.
    if (!lane.closed && port) port.postMessage(closeFrame(lane.id));
  };
}

function lanePump(lane) {
  if (closed || !lane.ws || !lane.ready || lane.ws.readyState !== 1) return;
  if (!lane.ring.length) return;
  if (lane.bytes + lane.ws.bufferedAmount > LANE_BYTES || bytes + lane.ws.bufferedAmount > WS_MUX_BYTES) {
    setTimeout(function () { lanePump(lane); }, 5);
    return;
  }
  var batch = join(lane.ring);
  lane.bytes -= batch.bytes;
  bytes -= batch.bytes;
  lane.ws.send(batch.body);
  port.postMessage({ t: 'traffic', up: batch.bytes, down: 0 });
  if (lane.ring.length) setTimeout(function () { lanePump(lane); }, 0);
}
