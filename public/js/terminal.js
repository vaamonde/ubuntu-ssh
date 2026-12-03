'use strict';
// Terminal web (xterm.js + WebSocket → ssh2 shell no servidor). Saída binária, entrada JSON.
window.openTerminal = function (el, hostId, onClose) {
  const term = new Terminal({ cursorBlink: true, fontSize: 14, fontFamily: 'ui-monospace, Menlo, Consolas, monospace', scrollback: 5000, theme: { background: '#000000' } });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(el);
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}/ws/terminal?host=${encodeURIComponent(hostId)}`);
  ws.binaryType = 'arraybuffer';
  const dec = new TextDecoder('utf-8');
  const send = (o) => { if (ws.readyState === 1) ws.send(JSON.stringify(o)); };
  const resize = () => { try { fit.fit(); send({ t: 'resize', cols: term.cols, rows: term.rows }); } catch (e) { /* ignore */ } };
  ws.onopen = () => { resize(); term.focus(); };
  ws.onmessage = (ev) => { term.write(typeof ev.data === 'string' ? ev.data : dec.decode(new Uint8Array(ev.data), { stream: true })); };
  ws.onclose = () => { term.write('\r\n\x1b[33m[conexão do terminal encerrada]\x1b[0m\r\n'); if (onClose) onClose(); };
  term.onData((d) => send({ t: 'in', d }));
  const ro = new ResizeObserver(() => resize());
  ro.observe(el);
  window.addEventListener('resize', resize);
  return { dispose() { ro.disconnect(); window.removeEventListener('resize', resize); try { ws.close(); } catch (e) { /* ignore */ } term.dispose(); }, term };
};
