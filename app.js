import {
  DEFAULT_NOSTR_RELAYS,
  DEFAULT_MQTT_BROKERS,
  deriveRoomSecrets,
  MultiRelayTransport,
  randomHex
} from "./crypto-transport.js";

const NORMAL_TITLE = "Рабочие заметки — Синхронизация";
const PANIC_TITLE = "Рабочие заметки — План задач";
const NORMAL_FAVICON =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23475569' stroke-width='2'%3E%3Cpath d='M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z'/%3E%3Cpolyline points='14 2 14 8 20 8'/%3E%3Cline x1='8' y1='13' x2='16' y2='13'/%3E%3Cline x1='8' y1='17' x2='13' y2='17'/%3E%3C/svg%3E";
const PANIC_FAVICON =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%2394a3b8' stroke-width='2'%3E%3Crect x='4' y='3' width='16' height='18' rx='2'/%3E%3Cline x1='8' y1='8' x2='16' y2='8'/%3E%3Cline x1='8' y1='12' x2='16' y2='12'/%3E%3Cline x1='8' y1='16' x2='12' y2='16'/%3E%3C/svg%3E";

const RELAYS_STORAGE_KEY = "work_notes_custom_relays_v1";
const THEME_STORAGE_KEY = "work_notes_theme_v1";

const $ = (id) => document.getElementById(id);

const els = {
  insecureBanner: $("insecure-banner"),
  faviconLink: $("favicon-link"),
  panicView: $("panic-view"),
  panicSearch: $("panic-search"),
  panicChecklist: $("panic-checklist"),
  panicVersionBadge: $("panic-version-badge"),

  authView: $("auth-view"),
  authForm: $("auth-form"),
  roomInput: $("room-input"),
  genRoomBtn: $("gen-room-btn"),
  passInput: $("pass-input"),
  togglePassBtn: $("toggle-pass-btn"),
  nickInput: $("nick-input"),
  nostrRelaysInput: $("nostr-relays-input"),
  mqttBrokersInput: $("mqtt-brokers-input"),
  resetRelaysBtn: $("reset-relays-btn"),
  authError: $("auth-error"),
  connectBtn: $("connect-btn"),
  authPanicBtn: $("auth-panic-btn"),

  chatView: $("chat-view"),
  activeRoomLabel: $("active-room-label"),
  netStatus: $("net-status"),
  presencePill: $("presence-pill"),
  copyLinkBtn: $("copy-link-btn"),
  ttlSelect: $("ttl-select"),
  themeToggleBtn: $("theme-toggle-btn"),
  burnBtn: $("burn-btn"),
  burnConfirmBar: $("burn-confirm-bar"),
  burnConfirmYes: $("burn-confirm-yes"),
  burnConfirmNo: $("burn-confirm-no"),
  panicBtn: $("panic-btn"),
  logoutBtn: $("logout-btn"),

  messagesList: $("messages-list"),
  emptyState: $("empty-state"),
  pendingImgBar: $("pending-img-bar"),
  pendingImgPreview: $("pending-img-preview"),
  pendingImgInfo: $("pending-img-info"),
  pendingImgClear: $("pending-img-clear"),
  composerForm: $("composer-form"),
  fileInput: $("file-input"),
  attachBtn: $("attach-btn"),
  msgInput: $("msg-input"),
  sendBtn: $("send-btn"),
  composerStatus: $("composer-status"),

  imgModal: $("img-modal"),
  modalImg: $("modal-img"),
  modalCloseBtn: $("modal-close-btn")
};

const state = {
  isPanic: false,
  connected: false,
  roomSlug: "",
  nick: "",
  transport: null,
  messages: [],
  peers: new Map(),
  pendingImgDataUrl: "",
  unreadCount: 0,
  ttlTimer: null,
  presencePruneTimer: null
};

function initSecureCheck() {
  if (!window.isSecureContext || !globalThis.crypto?.subtle) {
    els.insecureBanner.hidden = false;
  }
}

function loadTheme() {
  try {
    if (localStorage.getItem(THEME_STORAGE_KEY) === "dark") {
      document.body.classList.add("theme-dark");
    }
  } catch {}
}

function toggleTheme() {
  const isDark = document.body.classList.toggle("theme-dark");
  try {
    localStorage.setItem(THEME_STORAGE_KEY, isDark ? "dark" : "light");
  } catch {}
}

function loadRelayInputs() {
  let nostr = DEFAULT_NOSTR_RELAYS;
  let mqtt = DEFAULT_MQTT_BROKERS;
  try {
    const raw = localStorage.getItem(RELAYS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed.nostr) && parsed.nostr.length) nostr = parsed.nostr;
      if (Array.isArray(parsed.mqtt) && parsed.mqtt.length) mqtt = parsed.mqtt;
    }
  } catch {}
  els.nostrRelaysInput.value = nostr.join("\n");
  els.mqttBrokersInput.value = mqtt.join("\n");
}

function parseRelayLines(text, fallback) {
  const lines = String(text || "")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.startsWith("wss://") || s.startsWith("ws://"));
  return lines.length ? lines : fallback;
}

function saveRelayPrefsIfChanged(nostr, mqtt) {
  const sameNostr = JSON.stringify(nostr) === JSON.stringify(DEFAULT_NOSTR_RELAYS);
  const sameMqtt = JSON.stringify(mqtt) === JSON.stringify(DEFAULT_MQTT_BROKERS);
  try {
    if (sameNostr && sameMqtt) {
      localStorage.removeItem(RELAYS_STORAGE_KEY);
    } else {
      localStorage.setItem(RELAYS_STORAGE_KEY, JSON.stringify({ nostr, mqtt }));
    }
  } catch {}
}

function parseRoomFromHash() {
  const hash = window.location.hash || "";
  const m = hash.match(/(?:^|[#&])r=([^&]+)/);
  if (m && m[1]) {
    try {
      return decodeURIComponent(m[1]).trim();
    } catch {
      return m[1].trim();
    }
  }
  return "";
}

function syncRoomHash(roomSlug) {
  if (!roomSlug) return;
  const target = "#r=" + encodeURIComponent(roomSlug);
  if (window.location.hash !== target) {
    history.replaceState(null, "", target);
  }
}

function updateDocumentTitle() {
  if (state.isPanic) {
    document.title = PANIC_TITLE;
    els.faviconLink.href = PANIC_FAVICON;
    return;
  }
  els.faviconLink.href = NORMAL_FAVICON;
  if (document.hidden && state.connected && state.unreadCount > 0) {
    document.title = `(${state.unreadCount}) ${NORMAL_TITLE}`;
  } else {
    document.title = NORMAL_TITLE;
  }
}

function enterPanicMode() {
  closeImageModal();
  if (state.isPanic) return;
  state.isPanic = true;
  state.unreadCount = 0;
  els.authView.hidden = true;
  els.chatView.hidden = true;
  els.panicView.hidden = false;
  updateDocumentTitle();
}

function exitPanicMode() {
  if (!state.isPanic) return;
  state.isPanic = false;
  els.panicView.hidden = true;
  if (state.connected) {
    els.chatView.hidden = false;
    els.msgInput.focus();
  } else {
    els.authView.hidden = false;
  }
  updateDocumentTitle();
}

function formatTime(ts) {
  const d = new Date(ts);
  return d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
}

function formatTtlBadge(msg) {
  if (!msg.ttlMs) return "";
  const leftMs = Math.max(0, msg.ts + Number(msg.ttlMs) - Date.now());
  const mins = Math.ceil(leftMs / 60000);
  if (mins >= 60) return `TTL ~${Math.ceil(mins / 60)}ч`;
  return `TTL ~${mins}м`;
}

function appendLinkifiedText(container, text) {
  const urlRe = /(https?:\/\/[^\s<>"']+)/g;
  let last = 0;
  let match;
  while ((match = urlRe.exec(text)) !== null) {
    if (match.index > last) {
      container.appendChild(document.createTextNode(text.slice(last, match.index)));
    }
    const a = document.createElement("a");
    a.href = match[1];
    a.target = "_blank";
    a.rel = "noopener noreferrer nofollow";
    a.textContent = match[1];
    container.appendChild(a);
    last = urlRe.lastIndex;
  }
  if (last < text.length) {
    container.appendChild(document.createTextNode(text.slice(last)));
  }
}

function renderMessages() {
  const list = els.messagesList;
  const wasNearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 90;

  while (list.firstChild) list.removeChild(list.firstChild);

  if (state.messages.length === 0) {
    list.appendChild(els.emptyState);
    els.emptyState.hidden = false;
    return;
  }

  for (const msg of state.messages) {
    const row = document.createElement("article");
    if (msg.system) {
      row.className = "msg-row system";
      row.textContent = `${formatTime(msg.ts)} · ${msg.text}`;
      list.appendChild(row);
      continue;
    }

    row.className = "msg-row" + (msg.mine ? " mine" : "");

    const meta = document.createElement("div");
    meta.className = "msg-meta";

    const author = document.createElement("span");
    author.className = "msg-author";
    author.textContent = msg.nick + (msg.mine ? " (вы)" : "");

    const rightMeta = document.createElement("span");
    rightMeta.className = "msg-right-meta";
    const ttlLabel = formatTtlBadge(msg);
    rightMeta.textContent = (ttlLabel ? ttlLabel + " · " : "") + formatTime(msg.ts);

    meta.appendChild(author);
    meta.appendChild(rightMeta);
    row.appendChild(meta);

    if (msg.text) {
      const body = document.createElement("div");
      body.className = "msg-body";
      appendLinkifiedText(body, msg.text);
      row.appendChild(body);
    }

    if (msg.imgDataUrl && msg.imgDataUrl.startsWith("data:image/")) {
      const img = document.createElement("img");
      img.className = "msg-img";
      img.src = msg.imgDataUrl;
      img.alt = "Зашифрованное вложение";
      img.addEventListener("click", () => openImageModal(msg.imgDataUrl));
      row.appendChild(img);
    }

    list.appendChild(row);
  }

  if (wasNearBottom || state.messages.length <= 3) {
    list.scrollTop = list.scrollHeight;
  }
}

function insertMessageSorted(msg) {
  if (state.messages.some((m) => m.id === msg.id)) return false;
  state.messages.push(msg);
  state.messages.sort((a, b) => a.ts - b.ts || a.id.localeCompare(b.id));
  return true;
}

function renderStatus(status) {
  els.netStatus.textContent = `Сеть: ${status.connected}/${status.total} узлов`;
  els.netStatus.className =
    "status-pill " + (status.connected > 0 ? "online" : "offline");
  els.netStatus.title = status.relays
    .map((r) => `${r.connected ? "OK" : ".."} [${r.kind}] ${r.url}`)
    .join("\n");
}

function renderPresence() {
  const now = Date.now();
  const active = [];
  for (const [nick, ts] of state.peers.entries()) {
    if (now - ts <= 65000) {
      active.push(nick);
    } else {
      state.peers.delete(nick);
    }
  }
  const uniqueNames = new Set([state.nick, ...active]);
  els.presencePill.textContent = `В сети: ${uniqueNames.size}`;
  els.presencePill.title = "Активные участники: " + [...uniqueNames].join(", ");
}

function openImageModal(src) {
  els.modalImg.src = src;
  els.imgModal.hidden = false;
}

function closeImageModal() {
  els.imgModal.hidden = true;
  els.modalImg.removeAttribute("src");
}

function setPendingImage(dataUrl) {
  state.pendingImgDataUrl = dataUrl;
  if (!dataUrl) {
    els.pendingImgBar.hidden = true;
    els.pendingImgPreview.removeAttribute("src");
    els.pendingImgInfo.textContent = "";
    return;
  }
  const kb = Math.max(1, Math.round((dataUrl.length * 3) / 4 / 1024));
  els.pendingImgPreview.src = dataUrl;
  els.pendingImgInfo.textContent = `Изображение готово к шифрованию (~${kb} КБ)`;
  els.pendingImgBar.hidden = false;
}

async function loadImageElement(file) {
  if (typeof createImageBitmap === "function") {
    try {
      const bmp = await createImageBitmap(file);
      return { width: bmp.width, height: bmp.height, draw: (ctx, w, h) => ctx.drawImage(bmp, 0, 0, w, h), close: () => bmp.close() };
    } catch {}
  }
  const url = URL.createObjectURL(file);
  try {
    const img = await new Promise((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = reject;
      el.src = url;
    });
    return {
      width: img.naturalWidth,
      height: img.naturalHeight,
      draw: (ctx, w, h) => ctx.drawImage(img, 0, 0, w, h),
      close: () => URL.revokeObjectURL(url)
    };
  } catch (e) {
    URL.revokeObjectURL(url);
    throw e;
  }
}

function encodeCanvas(src, maxSide, quality) {
  const scale = Math.min(1, maxSide / Math.max(src.width, src.height));
  const w = Math.max(1, Math.round(src.width * scale));
  const h = Math.max(1, Math.round(src.height * scale));
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d");
  ctx.drawImage ? src.draw(ctx, w, h) : null;
  let out = canvas.toDataURL("image/webp", quality);
  if (!out.startsWith("data:image/webp")) {
    out = canvas.toDataURL("image/jpeg", quality);
  }
  return out;
}

async function compressImageFile(file) {
  const src = await loadImageElement(file);
  try {
    let dataUrl = encodeCanvas(src, 1200, 0.76);
    if (dataUrl.length > 140000) {
      dataUrl = encodeCanvas(src, 880, 0.65);
    }
    return dataUrl;
  } finally {
    src.close();
  }
}

async function handleImageFile(file) {
  if (!file || !file.type.startsWith("image/")) return;
  try {
    els.composerStatus.textContent = "Сжатие изображения…";
    const dataUrl = await compressImageFile(file);
    setPendingImage(dataUrl);
    els.composerStatus.textContent = "E2EE AES-256-GCM · изображение готово к отправке";
  } catch {
    els.composerStatus.textContent = "Не удалось обработать изображение";
  }
}

function disconnectSession() {
  if (state.transport) {
    state.transport.destroy();
    state.transport = null;
  }
  if (state.ttlTimer) {
    clearInterval(state.ttlTimer);
    state.ttlTimer = null;
  }
  if (state.presencePruneTimer) {
    clearInterval(state.presencePruneTimer);
    state.presencePruneTimer = null;
  }
  state.connected = false;
  state.roomSlug = "";
  state.messages = [];
  state.peers.clear();
  state.unreadCount = 0;
  setPendingImage("");
  els.burnConfirmBar.hidden = true;
  els.chatView.hidden = true;
  els.authView.hidden = false;
  els.passInput.value = "";
  updateDocumentTitle();
}

async function connectRoom(e) {
  e.preventDefault();
  els.authError.hidden = true;

  if (!window.isSecureContext || !globalThis.crypto?.subtle) {
    els.authError.textContent = "Web Crypto API недоступен (откройте сайт по HTTPS или localhost).";
    els.authError.hidden = false;
    return;
  }

  const roomSlug = els.roomInput.value.trim().toLowerCase();
  const password = els.passInput.value;
  const nick = els.nickInput.value.trim() || `Участник-${Math.floor(10 + Math.random() * 89)}`;

  if (roomSlug.length < 3) {
    els.authError.textContent = "Код раздела должен быть не короче 3 символов.";
    els.authError.hidden = false;
    return;
  }
  if (password.length < 4) {
    els.authError.textContent = "Пароль должен быть не короче 4 символов.";
    els.authError.hidden = false;
    return;
  }

  const nostrRelays = parseRelayLines(els.nostrRelaysInput.value, DEFAULT_NOSTR_RELAYS);
  const mqttBrokers = parseRelayLines(els.mqttBrokersInput.value, DEFAULT_MQTT_BROKERS);
  saveRelayPrefsIfChanged(nostrRelays, mqttBrokers);

  els.connectBtn.disabled = true;
  els.connectBtn.textContent = "Подключение…";

  try {
    const secrets = await deriveRoomSecrets(roomSlug, password);
    syncRoomHash(secrets.roomSlug);

    state.roomSlug = secrets.roomSlug;
    state.nick = nick;
    state.messages = [];
    state.peers.clear();
    state.connected = true;

    const transport = new MultiRelayTransport({
      secrets,
      nostrRelays,
      mqttBrokers,
      onMessage: (msg) => {
        const inserted = insertMessageSorted({ ...msg, mine: false });
        if (inserted) {
          state.peers.set(msg.nick, Math.max(state.peers.get(msg.nick) || 0, msg.ts));
          renderPresence();
          renderMessages();
          if (document.hidden && !state.isPanic) {
            state.unreadCount++;
            updateDocumentTitle();
          }
        }
      },
      onBurn: (burnObj) => {
        state.messages = state.messages.filter((m) => m.ts > burnObj.ts && !m.system);
        insertMessageSorted({
          id: "sys_" + burnObj.id,
          ts: burnObj.ts,
          system: true,
          text: `История очищена (${burnObj.nick})`
        });
        renderMessages();
      },
      onPresence: (p) => {
        if (p.nick) {
          state.peers.set(p.nick, Date.now());
          renderPresence();
        }
      },
      onStatus: renderStatus
    });

    state.transport = transport;
    transport.start();
    transport.startPresenceLoop(() => state.nick, 25000);

    state.ttlTimer = setInterval(() => {
      const now = Date.now();
      const before = state.messages.length;
      state.messages = state.messages.filter((m) => !m.ttlMs || now <= m.ts + Number(m.ttlMs));
      if (state.messages.length !== before) renderMessages();
    }, 15000);

    state.presencePruneTimer = setInterval(renderPresence, 15000);

    els.activeRoomLabel.textContent = "#" + secrets.roomSlug;
    els.authView.hidden = true;
    els.chatView.hidden = false;
    renderPresence();
    renderMessages();
    updateDocumentTitle();
    els.msgInput.focus();
  } catch (err) {
    els.authError.textContent = err?.message || "Ошибка инициализации шифрования.";
    els.authError.hidden = false;
  } finally {
    els.connectBtn.disabled = false;
    els.connectBtn.textContent = "Открыть раздел";
  }
}

async function handleSend(e) {
  if (e) e.preventDefault();
  if (!state.connected || !state.transport) return;

  const text = els.msgInput.value.trim();
  const imgDataUrl = state.pendingImgDataUrl;
  if (!text && !imgDataUrl) return;

  const ttlMs = Number(els.ttlSelect.value) || 0;

  els.sendBtn.disabled = true;
  els.msgInput.value = "";
  els.msgInput.style.height = "auto";
  setPendingImage("");

  try {
    const res = await state.transport.sendMessage(
      { nick: state.nick, text, imgDataUrl, ttlMs },
      (done, total) => {
        els.composerStatus.textContent = `Отправка зашифрованного вложения: ${done}/${total}…`;
      }
    );
    insertMessageSorted({ ...res.payload, mine: true });
    renderMessages();
    els.composerStatus.textContent = "E2EE AES-256-GCM · доставлено в релейную сеть";
  } catch {
    els.composerStatus.textContent = "Ошибка отправки (проверьте сеть)";
  } finally {
    els.sendBtn.disabled = false;
    els.msgInput.focus();
  }
}

function autoResizeComposer() {
  els.msgInput.style.height = "auto";
  els.msgInput.style.height = Math.min(150, els.msgInput.scrollHeight) + "px";
}

function wireEvents() {
  els.genRoomBtn.addEventListener("click", () => {
    els.roomInput.value = "note-" + randomHex(4);
  });

  els.togglePassBtn.addEventListener("click", () => {
    const show = els.passInput.type === "password";
    els.passInput.type = show ? "text" : "password";
    els.togglePassBtn.textContent = show ? "Скрыть" : "Показать";
  });

  els.resetRelaysBtn.addEventListener("click", () => {
    els.nostrRelaysInput.value = DEFAULT_NOSTR_RELAYS.join("\n");
    els.mqttBrokersInput.value = DEFAULT_MQTT_BROKERS.join("\n");
  });

  els.authForm.addEventListener("submit", connectRoom);
  els.authPanicBtn.addEventListener("click", enterPanicMode);
  els.panicBtn.addEventListener("click", enterPanicMode);
  els.panicVersionBadge.addEventListener("dblclick", exitPanicMode);

  els.panicSearch.addEventListener("input", () => {
    const q = els.panicSearch.value.trim().toLowerCase();
    for (const li of els.panicChecklist.querySelectorAll("li")) {
      const txt = li.textContent.toLowerCase();
      li.hidden = q ? !txt.includes(q) : false;
    }
  });

  els.copyLinkBtn.addEventListener("click", async () => {
    const url = window.location.origin + window.location.pathname + "#r=" + encodeURIComponent(state.roomSlug);
    try {
      await navigator.clipboard.writeText(url);
      const prev = els.copyLinkBtn.textContent;
      els.copyLinkBtn.textContent = "Скопировано";
      setTimeout(() => {
        els.copyLinkBtn.textContent = prev;
      }, 1500);
    } catch {
      window.prompt("Ссылка на комнату (без пароля):", url);
    }
  });

  els.themeToggleBtn.addEventListener("click", toggleTheme);

  els.burnBtn.addEventListener("click", () => {
    els.burnConfirmBar.hidden = !els.burnConfirmBar.hidden;
  });

  els.burnConfirmNo.addEventListener("click", () => {
    els.burnConfirmBar.hidden = true;
  });

  els.burnConfirmYes.addEventListener("click", async () => {
    els.burnConfirmBar.hidden = true;
    if (!state.transport) return;
    const { payload } = await state.transport.sendBurn(state.nick);
    state.messages = [];
    insertMessageSorted({
      id: "sys_" + payload.id,
      ts: payload.ts,
      system: true,
      text: `История очищена (${state.nick})`
    });
    renderMessages();
  });

  els.logoutBtn.addEventListener("click", disconnectSession);

  els.composerForm.addEventListener("submit", handleSend);

  els.msgInput.addEventListener("input", autoResizeComposer);
  els.msgInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  });

  els.attachBtn.addEventListener("click", () => els.fileInput.click());
  els.fileInput.addEventListener("change", () => {
    if (els.fileInput.files?.[0]) handleImageFile(els.fileInput.files[0]);
    els.fileInput.value = "";
  });

  els.pendingImgClear.addEventListener("click", () => setPendingImage(""));

  // Ctrl+V screenshot paste anywhere in chat view
  document.addEventListener("paste", (e) => {
    if (!state.connected || state.isPanic) return;
    const items = e.clipboardData?.items;
    if (!items) return;
    for (const item of items) {
      if (item.type.startsWith("image/")) {
        const file = item.getAsFile();
        if (file) {
          e.preventDefault();
          handleImageFile(file);
          return;
        }
      }
    }
  });

  // Drag-and-drop image into message stream
  els.messagesList.addEventListener("dragover", (e) => {
    e.preventDefault();
    els.messagesList.classList.add("drag-over");
  });
  els.messagesList.addEventListener("dragleave", () => {
    els.messagesList.classList.remove("drag-over");
  });
  els.messagesList.addEventListener("drop", (e) => {
    e.preventDefault();
    els.messagesList.classList.remove("drag-over");
    const file = e.dataTransfer?.files?.[0];
    if (file) handleImageFile(file);
  });

  els.modalCloseBtn.addEventListener("click", closeImageModal);
  els.imgModal.addEventListener("click", (e) => {
    if (e.target === els.imgModal) closeImageModal();
  });

  // Global hotkeys: Esc -> always enter/stay in Panic Mode; Alt+Q -> exit Panic Mode
  window.addEventListener(
    "keydown",
    (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        enterPanicMode();
        return;
      }
      if (e.altKey && (e.code === "KeyQ" || e.key.toLowerCase() === "q" || e.key.toLowerCase() === "й")) {
        e.preventDefault();
        exitPanicMode();
      }
    },
    true
  );

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      state.unreadCount = 0;
    }
    updateDocumentTitle();
  });
}

function bootstrap() {
  initSecureCheck();
  loadTheme();
  loadRelayInputs();
  const initialRoom = parseRoomFromHash();
  if (initialRoom) {
    els.roomInput.value = initialRoom;
  }
  wireEvents();
  updateDocumentTitle();
}

bootstrap();
