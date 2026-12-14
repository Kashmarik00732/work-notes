// Zero-dependency E2EE + multi-relay transport (Nostr NIP-01 + MQTT 3.1.1 over WSS)
// Works identically in modern browsers (Web Crypto + WebSocket) and Node 24+.

export const DEFAULT_NOSTR_RELAYS = [
  "wss://nos.lol",
  "wss://relay.primal.net",
  "wss://nostr.mom",
  "wss://relay.snort.social"
];

export const DEFAULT_MQTT_BROKERS = [
  "wss://broker.emqx.io:8084/mqtt",
  "wss://broker.hivemq.com:8884/mqtt"
];

export const MAX_CHUNK_CHARS = 16000;
const PBKDF2_ITERATIONS = 210000;
const CHUNK_TTL_MS = 10 * 60 * 1000;
const NOSTR_HISTORY_LIMIT = 150;

// secp256k1 domain parameters
const SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

const te = new TextEncoder();
const td = new TextDecoder();

function getCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle || !c.getRandomValues) {
    throw new Error("Web Crypto API unavailable (requires HTTPS or localhost)");
  }
  return c;
}

export function randomBytes(len) {
  const out = new Uint8Array(len);
  getCrypto().getRandomValues(out);
  return out;
}

export function randomHex(byteLen = 16) {
  return bytesToHex(randomBytes(byteLen));
}

export function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

export function hexToBytes(hex) {
  if (hex.length % 2 !== 0) throw new Error("Invalid hex length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBigInt(bytes) {
  return BigInt("0x" + (bytes.length ? bytesToHex(bytes) : "00"));
}

function bigintTo32Bytes(n) {
  return hexToBytes(n.toString(16).padStart(64, "0"));
}

function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function toBase64Url(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Bytes(bytes) {
  const buf = await getCrypto().subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

async function sha256Hex(bytes) {
  return bytesToHex(await sha256Bytes(bytes));
}

// Modular arithmetic & secp256k1 point math
function mod(a, m = SECP_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function powMod(b, e, m = SECP_P) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

function invMod(a, m = SECP_P) {
  return powMod(a, m - 2n, m);
}

function ptAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (mod(y1 + y2) === 0n) return null;
    const lam = mod(3n * x1 * x1 * invMod(2n * y1));
    const x3 = mod(lam * lam - 2n * x1);
    return [x3, mod(lam * (x1 - x3) - y1)];
  }
  const lam = mod((y2 - y1) * invMod(x2 - x1));
  const x3 = mod(lam * lam - x1 - x2);
  return [x3, mod(lam * (x1 - x3) - y1)];
}

function ptMul(k, pt = [SECP_GX, SECP_GY]) {
  let r = null;
  let add = pt;
  while (k > 0n) {
    if (k & 1n) r = ptAdd(r, add);
    add = ptAdd(add, add);
    k >>= 1n;
  }
  return r;
}

const tagHashCache = new Map();
async function tagHash(tag, ...parts) {
  let th = tagHashCache.get(tag);
  if (!th) {
    th = await sha256Bytes(te.encode(tag));
    tagHashCache.set(tag, th);
  }
  return sha256Bytes(concatBytes(th, th, ...parts));
}

async function schnorrSign(msgHex, privScalar) {
  const P = ptMul(privScalar);
  if (!P) throw new Error("Invalid scalar");
  const d = (P[1] & 1n) === 0n ? privScalar : SECP_N - privScalar;
  const px = bigintTo32Bytes(P[0]);
  const msg = hexToBytes(msgHex);
  const aux = randomBytes(32);
  const t = bigintTo32Bytes(d ^ bytesToBigInt(await tagHash("BIP0340/aux", aux)));
  const k0 = mod(bytesToBigInt(await tagHash("BIP0340/nonce", t, px, msg)), SECP_N);
  if (k0 === 0n) throw new Error("Zero nonce");
  const R = ptMul(k0);
  const k = (R[1] & 1n) === 0n ? k0 : SECP_N - k0;
  const rx = bigintTo32Bytes(R[0]);
  const e = mod(bytesToBigInt(await tagHash("BIP0340/challenge", rx, px, msg)), SECP_N);
  const s = mod(k + e * d, SECP_N);
  return {
    pubkey: bytesToHex(px),
    sig: bytesToHex(concatBytes(rx, bigintTo32Bytes(s)))
  };
}

export async function createSignedNostrEvent(roomPubKeyHex, wireContent, createdAtSec) {
  const rawSk = randomBytes(32);
  const privScalar = (bytesToBigInt(rawSk) % (SECP_N - 1n)) + 1n;
  const P = ptMul(privScalar);
  const pubkey = bytesToHex(bigintTo32Bytes(P[0]));
  const created_at = createdAtSec ?? Math.floor(Date.now() / 1000);
  const kind = 4;
  const tags = [["p", roomPubKeyHex]];
  const serialized = JSON.stringify([0, pubkey, created_at, kind, tags, wireContent]);
  const id = await sha256Hex(te.encode(serialized));
  const { sig } = await schnorrSign(id, privScalar);
  return { id, pubkey, created_at, kind, tags, content: wireContent, sig };
}

export async function deriveRoomSecrets(roomSlug, password) {
  const normRoom = String(roomSlug || "").trim().toLowerCase();
  if (!normRoom) throw new Error("Room code is required");
  if (!password) throw new Error("Password is required");

  const c = getCrypto();
  const baseKey = await c.subtle.importKey(
    "raw",
    te.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await c.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: te.encode("work-notes-e2ee-v1:" + normRoom),
      iterations: PBKDF2_ITERATIONS
    },
    baseKey,
    512
  );
  const keyMaterial = new Uint8Array(bits);
  const aesBytes = keyMaterial.subarray(0, 32);
  const channelBytes = keyMaterial.subarray(32, 64);

  const aesKey = await c.subtle.importKey(
    "raw",
    aesBytes,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  const roomPrivScalar = (bytesToBigInt(channelBytes) % (SECP_N - 1n)) + 1n;
  const roomPubKeyHex = bytesToHex(bigintTo32Bytes(ptMul(roomPrivScalar)[0]));
  const mqttTopic = "wn/v1/" + (await sha256Hex(channelBytes)).slice(0, 32);

  return {
    roomSlug: normRoom,
    aesKey,
    roomPubKeyHex,
    mqttTopic
  };
}

export async function encryptEnvelope(aesKey, obj) {
  const iv = randomBytes(12);
  const plaintext = te.encode(JSON.stringify(obj));
  const cipherBuf = await getCrypto().subtle.encrypt(
    { name: "AES-GCM", iv, tagLength: 128 },
    aesKey,
    plaintext
  );
  return "wn1." + toBase64Url(iv) + "." + toBase64Url(new Uint8Array(cipherBuf));
}

export async function decryptEnvelope(aesKey, wireStr) {
  if (typeof wireStr !== "string" || !wireStr.startsWith("wn1.")) return null;
  const parts = wireStr.split(".");
  if (parts.length !== 3) return null;
  try {
    const iv = fromBase64Url(parts[1]);
    const data = fromBase64Url(parts[2]);
    if (iv.length !== 12 || data.length < 16) return null;
    const plainBuf = await getCrypto().subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      aesKey,
      data
    );
    return JSON.parse(td.decode(plainBuf));
  } catch {
    return null;
  }
}

// Pure-JS MQTT 3.1.1 over WebSocket client
function mqttEncodeLength(len) {
  const out = [];
  do {
    let b = len % 128;
    len = Math.floor(len / 128);
    if (len > 0) b |= 128;
    out.push(b);
  } while (len > 0);
  return new Uint8Array(out);
}

function mqttEncodeString(str) {
  const b = te.encode(str);
  const hdr = new Uint8Array(2);
  hdr[0] = (b.length >> 8) & 0xff;
  hdr[1] = b.length & 0xff;
  return concatBytes(hdr, b);
}

function mqttPacketConnect(clientId, keepAliveSec = 45) {
  const body = concatBytes(
    mqttEncodeString("MQTT"),
    new Uint8Array([4, 2, (keepAliveSec >> 8) & 0xff, keepAliveSec & 0xff]),
    mqttEncodeString(clientId)
  );
  return concatBytes(new Uint8Array([0x10]), mqttEncodeLength(body.length), body);
}

function mqttPacketSubscribe(packetId, topic) {
  const pid = new Uint8Array([(packetId >> 8) & 0xff, packetId & 0xff]);
  const body = concatBytes(pid, mqttEncodeString(topic), new Uint8Array([0]));
  return concatBytes(new Uint8Array([0x82]), mqttEncodeLength(body.length), body);
}

function mqttPacketPublish(topic, payloadStr) {
  const body = concatBytes(mqttEncodeString(topic), te.encode(payloadStr));
  return concatBytes(new Uint8Array([0x30]), mqttEncodeLength(body.length), body);
}

export class MqttWsClient {
  constructor(url, topic, { onWire, onStateChange } = {}) {
    this.url = url;
    this.topic = topic;
    this.onWire = onWire;
    this.onStateChange = onStateChange;
    this.ws = null;
    this.connected = false;
    this.destroyed = false;
    this.retryMs = 2000;
    this.pingTimer = null;
    this.reconnectTimer = null;
    this.pendingPublish = [];
    this.packetId = 1;
  }

  start() {
    if (this.destroyed) return;
    this._connect();
  }

  _setConnected(val) {
    if (this.connected !== val) {
      this.connected = val;
      if (this.onStateChange) this.onStateChange(this.url, val);
    }
  }

  _clearTimers() {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  _connect() {
    if (this.destroyed) return;
    this._clearTimers();
    let ws;
    try {
      ws = new WebSocket(this.url, "mqtt");
    } catch {
      this._scheduleReconnect();
      return;
    }
    this.ws = ws;
    ws.binaryType = "arraybuffer";

    ws.onopen = () => {
      if (this.destroyed || this.ws !== ws) return;
      try {
        ws.send(mqttPacketConnect("wn_" + randomHex(6), 45));
      } catch {}
    };

    ws.onmessage = (evt) => {
      if (this.destroyed || this.ws !== ws) return;
      if (!(evt.data instanceof ArrayBuffer)) return;
      const buf = new Uint8Array(evt.data);
      let offset = 0;
      while (offset < buf.length) {
        const header = buf[offset++];
        const type = header >> 4;
        let mult = 1;
        let remLen = 0;
        let byte = 0;
        do {
          if (offset >= buf.length) return;
          byte = buf[offset++];
          remLen += (byte & 127) * mult;
          mult *= 128;
        } while ((byte & 128) !== 0);

        if (offset + remLen > buf.length) return;
        const payloadEnd = offset + remLen;

        if (type === 2 && remLen >= 2) {
          // CONNACK
          const rc = buf[offset + 1];
          if (rc === 0) {
            this.retryMs = 2000;
            try {
              ws.send(mqttPacketSubscribe(this.packetId++, this.topic));
            } catch {}
            this.pingTimer = setInterval(() => {
              if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                try {
                  this.ws.send(new Uint8Array([0xc0, 0x00]));
                } catch {}
              }
            }, 20000);
          }
        } else if (type === 9) {
          // SUBACK
          this._setConnected(true);
          while (this.pendingPublish.length > 0 && this.ws?.readyState === WebSocket.OPEN) {
            const msg = this.pendingPublish.shift();
            try {
              this.ws.send(mqttPacketPublish(this.topic, msg));
            } catch {}
          }
        } else if (type === 3) {
          // PUBLISH
          let p = offset;
          if (p + 2 <= payloadEnd) {
            const topicLen = (buf[p] << 8) | buf[p + 1];
            p += 2 + topicLen;
            const qos = (header >> 1) & 3;
            if (qos > 0) p += 2;
            if (p <= payloadEnd) {
              const text = td.decode(buf.subarray(p, payloadEnd));
              if (this.onWire) this.onWire(text, this.url);
            }
          }
        }

        offset = payloadEnd;
      }
    };

    ws.onerror = () => {};

    ws.onclose = () => {
      if (this.ws !== ws) return;
      this._setConnected(false);
      this._clearTimers();
      this._scheduleReconnect();
    };
  }

  _scheduleReconnect() {
    if (this.destroyed) return;
    const wait = this.retryMs;
    this.retryMs = Math.min(20000, Math.round(this.retryMs * 1.6));
    this.reconnectTimer = setTimeout(() => this._connect(), wait);
  }

  publish(wireStr) {
    if (this.destroyed) return false;
    if (this.connected && this.ws && this.ws.readyState === WebSocket.OPEN) {
      try {
        this.ws.send(mqttPacketPublish(this.topic, wireStr));
        return true;
      } catch {
        return false;
      }
    }
    if (this.pendingPublish.length < 32) {
      this.pendingPublish.push(wireStr);
    }
    return false;
  }

  destroy() {
    this.destroyed = true;
    this._clearTimers();
    this._setConnected(false);
    this.pendingPublish = [];
    if (this.ws) {
      try {
        if (this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(new Uint8Array([0xe0, 0x00])); // DISCONNECT
        }
        this.ws.close();
      } catch {}
      this.ws = null;
    }
  }
}

export class NostrRelayClient {
  constructor(url, roomPubKeyHex, { onWire, onStateChange } = {}) {
    this.url = url;
    this.roomPubKeyHex = roomPubKeyHex;
    this.onWire = onWire;
    this.onStateChange = onStateChange;
    this.ws = null;
    this.connected = false;
    this.destroyed = false;
    this.retryMs = 2000;
    this.reconnectTimer = null;
    this.keepAliveTimer = null;
    this.subId = "wn_" + randomHex(4);
    this.pendingEvents = [];
  }

  start() {
    if (this.destroyed) return;
    this._connect();
  }

  _setConnected(val) {
    if (this.connected !== val) {
      this.connected = val;
      if (this.onStateChange) this.onStateChange(this.url, val);
    }
  }

  _clearTimers() {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.keepAliveTimer) {
      clearInterval(this.keepAliveTimer);
      this.keepAliveTimer = null;
    }
  }

  _connect() {
    if (this.destroyed) return;
    this._clearTimers();
    let ws;
    try {
      ws = new WebSocket(this.url);
    } catch {
      this._scheduleReconnect();
      return;
    }
    this.ws = ws;

    ws.onopen = () => {
      if (this.destroyed || this.ws !== ws) return;
      this.retryMs = 2000;
      this._setConnected(true);
      try {
        ws.send(
          JSON.stringify([
            "REQ",
            this.subId,
            { kinds: [4], "#p": [this.roomPubKeyHex], limit: NOSTR_HISTORY_LIMIT }
          ])
        );
        while (this.pendingEvents.length > 0) {
          const ev = this.pendingEvents.shift();
          ws.send(JSON.stringify(["EVENT", ev]));
        }
      } catch {}
    };

    ws.onmessage = (evt) => {
      if (this.destroyed || this.ws !== ws) return;
      if (typeof evt.data !== "string") return;
      let frame;
      try {
        frame = JSON.parse(evt.data);
      } catch {
        return;
      }
      if (!Array.isArray(frame)) return;
      if (frame[0] === "EVENT" && frame[2] && typeof frame[2].content === "string") {
        if (this.onWire) this.onWire(frame[2].content, this.url, frame[2]);
      }
    };

    ws.onerror = () => {};

    ws.onclose = () => {
      if (this.ws !== ws) return;
      this._setConnected(false);
      this._clearTimers();
      this._scheduleReconnect();
    };
  }

  _scheduleReconnect() {
    if (this.destroyed) return;
    const wait = this.retryMs;
    this.retryMs = Math.min(20000, Math.round(this.retryMs * 1.6));
    this.reconnectTimer = setTimeout(() => this._connect(), wait);
  }

  publishEvent(eventObj) {
    if (this.destroyed) return false;
    if (this.connected && this.ws && this.ws.readyState === WebSocket.OPEN) {
      try {
        this.ws.send(JSON.stringify(["EVENT", eventObj]));
        return true;
      } catch {
        return false;
      }
    }
    if (this.pendingEvents.length < 32) {
      this.pendingEvents.push(eventObj);
    }
    return false;
  }

  destroy() {
    this.destroyed = true;
    this._clearTimers();
    this._setConnected(false);
    this.pendingEvents = [];
    if (this.ws) {
      try {
        if (this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(JSON.stringify(["CLOSE", this.subId]));
        }
        this.ws.close();
      } catch {}
      this.ws = null;
    }
  }
}

export class MultiRelayTransport {
  constructor({
    secrets,
    nostrRelays = DEFAULT_NOSTR_RELAYS,
    mqttBrokers = DEFAULT_MQTT_BROKERS,
    onMessage,
    onBurn,
    onPresence,
    onStatus
  }) {
    this.secrets = secrets;
    this.nostrUrls = [...new Set(nostrRelays.filter(Boolean))];
    this.mqttUrls = [...new Set(mqttBrokers.filter(Boolean))];
    this.onMessage = onMessage;
    this.onBurn = onBurn;
    this.onPresence = onPresence;
    this.onStatus = onStatus;

    this.nostrClients = [];
    this.mqttClients = [];
    this.seenWire = new Set();
    this.seenIds = new Set();
    this.chunkBuffers = new Map();
    this.burnCutoffTs = 0;
    this.destroyed = false;
    this.presenceTimer = null;
  }

  start() {
    if (this.destroyed) return;
    for (const url of this.nostrUrls) {
      const client = new NostrRelayClient(url, this.secrets.roomPubKeyHex, {
        onWire: (wire, srcUrl) => this._handleWire(wire, srcUrl),
        onStateChange: () => this._emitStatus()
      });
      this.nostrClients.push(client);
      client.start();
    }
    for (const url of this.mqttUrls) {
      const client = new MqttWsClient(url, this.secrets.mqttTopic, {
        onWire: (wire, srcUrl) => this._handleWire(wire, srcUrl),
        onStateChange: () => this._emitStatus()
      });
      this.mqttClients.push(client);
      client.start();
    }
    this._emitStatus();
  }

  startPresenceLoop(getNick, intervalMs = 25000) {
    this.stopPresenceLoop();
    this.sendPresence(getNick()).catch(() => {});
    this.presenceTimer = setInterval(() => {
      if (!this.destroyed) this.sendPresence(getNick()).catch(() => {});
    }, intervalMs);
  }

  stopPresenceLoop() {
    if (this.presenceTimer) {
      clearInterval(this.presenceTimer);
      this.presenceTimer = null;
    }
  }

  getStatus() {
    const relays = [
      ...this.nostrClients.map((c) => ({ url: c.url, kind: "nostr", connected: c.connected })),
      ...this.mqttClients.map((c) => ({ url: c.url, kind: "mqtt", connected: c.connected }))
    ];
    const nostrConnected = this.nostrClients.filter((c) => c.connected).length;
    const mqttConnected = this.mqttClients.filter((c) => c.connected).length;
    return {
      total: relays.length,
      connected: nostrConnected + mqttConnected,
      nostrConnected,
      nostrTotal: this.nostrClients.length,
      mqttConnected,
      mqttTotal: this.mqttClients.length,
      relays
    };
  }

  _emitStatus() {
    if (this.onStatus && !this.destroyed) {
      this.onStatus(this.getStatus());
    }
  }

  async _handleWire(wireStr, srcUrl) {
    if (this.destroyed || typeof wireStr !== "string") return;
    if (this.seenWire.has(wireStr)) return;
    this.seenWire.add(wireStr);
    if (this.seenWire.size > 4000) {
      const first = this.seenWire.values().next().value;
      this.seenWire.delete(first);
    }

    const obj = await decryptEnvelope(this.secrets.aesKey, wireStr);
    if (!obj || typeof obj !== "object" || obj.v !== 1 || !obj.id) return;
    this._processInnerObject(obj, srcUrl);
  }

  _processInnerObject(obj, srcUrl) {
    if (this.destroyed) return;
    if (this.seenIds.has(obj.id)) return;
    this.seenIds.add(obj.id);
    if (this.seenIds.size > 4000) {
      const first = this.seenIds.values().next().value;
      this.seenIds.delete(first);
    }

    if (obj.type === "chunk") {
      this._handleChunk(obj, srcUrl);
      return;
    }

    if (obj.type === "presence") {
      if (this.onPresence) this.onPresence(obj, srcUrl);
      return;
    }

    if (obj.type === "burn") {
      const burnTs = Number(obj.ts) || 0;
      if (burnTs > this.burnCutoffTs) {
        this.burnCutoffTs = burnTs;
      }
      if (this.onBurn) this.onBurn(obj, srcUrl);
      return;
    }

    if (obj.type === "msg") {
      const ts = Number(obj.ts) || 0;
      if (ts <= this.burnCutoffTs) return;
      if (obj.ttlMs && Date.now() > ts + Number(obj.ttlMs)) return;
      if (this.onMessage) this.onMessage(obj, srcUrl);
    }
  }

  _handleChunk(chunk, srcUrl) {
    const { tid, idx, total, part } = chunk;
    if (!tid || typeof idx !== "number" || typeof total !== "number" || total < 1 || total > 128) {
      return;
    }
    if (idx < 0 || idx >= total || typeof part !== "string") return;

    const now = Date.now();
    for (const [k, entry] of this.chunkBuffers) {
      if (now - entry.updatedAt > CHUNK_TTL_MS) this.chunkBuffers.delete(k);
    }

    let entry = this.chunkBuffers.get(tid);
    if (!entry) {
      entry = { total, parts: new Array(total).fill(null), count: 0, updatedAt: now };
      this.chunkBuffers.set(tid, entry);
    }
    if (entry.total !== total) return;
    if (entry.parts[idx] === null) {
      entry.parts[idx] = part;
      entry.count++;
    }
    entry.updatedAt = now;

    if (entry.count === entry.total) {
      this.chunkBuffers.delete(tid);
      try {
        const inner = JSON.parse(entry.parts.join(""));
        if (inner && typeof inner === "object" && inner.v === 1 && inner.id) {
          this._processInnerObject(inner, srcUrl);
        }
      } catch {}
    }
  }

  async _publishEnvelope(obj, { nostr = true, mqtt = true } = {}) {
    const wire = await encryptEnvelope(this.secrets.aesKey, obj);
    let sentCount = 0;

    if (mqtt) {
      for (const client of this.mqttClients) {
        if (client.publish(wire)) sentCount++;
      }
    }

    if (nostr) {
      const ev = await createSignedNostrEvent(
        this.secrets.roomPubKeyHex,
        wire,
        Math.floor((Number(obj.ts) || Date.now()) / 1000)
      );
      for (const client of this.nostrClients) {
        if (client.publishEvent(ev)) sentCount++;
      }
    }

    return sentCount;
  }

  async sendMessage({ nick, text = "", imgDataUrl = "", ttlMs = 0 }, onProgress) {
    const payload = {
      v: 1,
      type: "msg",
      id: randomHex(16),
      ts: Date.now(),
      nick: String(nick || "Участник").slice(0, 32),
      text: String(text || ""),
      ...(imgDataUrl ? { imgDataUrl } : {}),
      ...(ttlMs > 0 ? { ttlMs } : {})
    };

    // Remember locally so echoes are deduped cleanly
    this.seenIds.add(payload.id);

    const rawJson = JSON.stringify(payload);
    if (rawJson.length <= MAX_CHUNK_CHARS) {
      const sent = await this._publishEnvelope(payload, { nostr: true, mqtt: true });
      return { payload, sent, chunks: 1 };
    }

    const total = Math.ceil(rawJson.length / MAX_CHUNK_CHARS);
    const tid = randomHex(12);
    let totalSent = 0;

    for (let i = 0; i < total; i++) {
      if (this.destroyed) break;
      const chunkObj = {
        v: 1,
        type: "chunk",
        id: randomHex(16),
        tid,
        idx: i,
        total,
        ts: payload.ts,
        part: rawJson.slice(i * MAX_CHUNK_CHARS, (i + 1) * MAX_CHUNK_CHARS)
      };
      this.seenIds.add(chunkObj.id);
      const sent = await this._publishEnvelope(chunkObj, { nostr: true, mqtt: true });
      totalSent += sent;
      if (onProgress) onProgress(i + 1, total);
      if (i < total - 1) {
        await new Promise((r) => setTimeout(r, 120));
      }
    }

    return { payload, sent: totalSent, chunks: total };
  }

  async sendBurn(nick) {
    const payload = {
      v: 1,
      type: "burn",
      id: randomHex(16),
      ts: Date.now(),
      nick: String(nick || "Участник").slice(0, 32)
    };
    this.seenIds.add(payload.id);
    if (payload.ts > this.burnCutoffTs) {
      this.burnCutoffTs = payload.ts;
    }
    const sent = await this._publishEnvelope(payload, { nostr: true, mqtt: true });
    return { payload, sent };
  }

  async sendPresence(nick) {
    // Presence goes strictly over MQTT so Nostr history slots are never crowded by heartbeats
    const payload = {
      v: 1,
      type: "presence",
      id: randomHex(16),
      ts: Date.now(),
      nick: String(nick || "Участник").slice(0, 32)
    };
    this.seenIds.add(payload.id);
    return this._publishEnvelope(payload, { nostr: false, mqtt: true });
  }

  destroy() {
    this.destroyed = true;
    this.stopPresenceLoop();
    for (const c of this.nostrClients) c.destroy();
    for (const c of this.mqttClients) c.destroy();
    this.nostrClients = [];
    this.mqttClients = [];
    this.chunkBuffers.clear();
  }
}
