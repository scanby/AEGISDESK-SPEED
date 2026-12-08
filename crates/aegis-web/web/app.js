if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').catch(() => {});
}

const $ = (id) => document.getElementById(id);
const peer = (crypto.randomUUID ? crypto.randomUUID() : String(Math.random())).slice(0, 8);
$('peer').textContent = peer;

let pc = null, dc = null, key = null, polling = false;

$('accept').addEventListener('change', () => {
  $('connect').disabled = !$('accept').checked;
});

async function deriveKey(secret, room) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode(room), iterations: 150000, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function toB64(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}
function fromB64(text) {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function encrypt(text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
  const out = new Uint8Array(iv.length + cipher.byteLength);
  out.set(iv);
  out.set(new Uint8Array(cipher), iv.length);
  return toB64(out);
}

async function decrypt(encoded) {
  const raw = fromB64(encoded);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, key, raw.slice(12));
  return new TextDecoder().decode(plain);
}

async function signal(kind, data, to = '*') {
  await fetch('/api/signal', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ room: $('room').value, from: peer, to, kind, data })
  });
}

function log(text) {
  const div = document.createElement('div');
  div.textContent = text;
  $('chat').appendChild(div);
  $('chat').scrollTop = $('chat').scrollHeight;
}

function bindDataChannel(channel) {
  channel.onopen = () => {
    $('send').disabled = false;
    $('share').disabled = false;
    log('Canal cifrado abierto');
  };
  channel.onmessage = async (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === 'chat') {
        log('Remoto: ' + await decrypt(msg.payload));
      } else if (msg.type === 'screen') {
        const image = await decrypt(msg.payload);
        const element = $('screen');
        element.style.display = 'block';
        element.src = 'data:image/jpeg;base64,' + image;
      }
    } catch (error) {
      log('No se pudo descifrar: ' + error.message);
    }
  };
}

async function setupPeer(initiator) {
  pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
  pc.onicecandidate = (event) => {
    if (event.candidate) signal('candidate', JSON.stringify(event.candidate));
  };
  pc.onconnectionstatechange = () => {
    $('status').textContent = 'WebRTC: ' + pc.connectionState;
  };
  if (initiator) {
    dc = pc.createDataChannel('aegis');
    bindDataChannel(dc);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await signal('offer', JSON.stringify(offer));
  } else {
    pc.ondatachannel = (event) => {
      dc = event.channel;
      bindDataChannel(dc);
    };
  }
}

async function handleSignal(item) {
  if (item.from === peer) return;
  if (item.kind === 'offer') {
    key = await deriveKey($('secret').value, item.room);
    await setupPeer(false);
    await pc.setRemoteDescription(JSON.parse(item.data));
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await signal('answer', JSON.stringify(answer));
  } else if (item.kind === 'answer') {
    await pc.setRemoteDescription(JSON.parse(item.data));
  } else if (item.kind === 'candidate') {
    try { await pc.addIceCandidate(JSON.parse(item.data)); } catch (_) { /* ICE tardío */ }
  }
}

async function poll() {
  while (true) {
    try {
      const response = await fetch('/api/signal?room=' + encodeURIComponent($('room').value) + '&from=' + peer);
      const items = await response.json();
      for (const item of items) await handleSignal(item);
    } catch (_) { /* red temporal */ }
    await new Promise((resolve) => setTimeout(resolve, 400));
  }
}

$('connect').onclick = async () => {
  key = await deriveKey($('secret').value, $('room').value);
  await setupPeer(true);
  if (!polling) { polling = true; poll(); }
  $('connect').disabled = true;
  log('Oferta enviada; esperando al otro par…');
};

$('send').onclick = async () => {
  const text = $('message').value;
  if (!text || !dc || dc.readyState !== 'open') return;
  dc.send(JSON.stringify({ type: 'chat', payload: await encrypt(text) }));
  log('Yo: ' + text);
  $('message').value = '';
};

$('share').onclick = async () => {
  const stream = await navigator.mediaDevices.getDisplayMedia({ video: true });
  const video = document.createElement('video');
  video.srcObject = stream;
  await video.play();
  const canvas = document.createElement('canvas');
  setInterval(async () => {
    canvas.width = Math.max(1, Math.floor(video.videoWidth / 2));
    canvas.height = Math.max(1, Math.floor(video.videoHeight / 2));
    canvas.getContext('2d').drawImage(video, 0, 0, canvas.width, canvas.height);
    const image = canvas.toDataURL('image/jpeg', 0.4).split(',')[1];
    if (dc && dc.readyState === 'open') {
      dc.send(JSON.stringify({ type: 'screen', payload: await encrypt(image) }));
    }
  }, 1000);
};
