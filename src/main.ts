import QRCode from "qrcode";
import {
  FRAME_TAG,
  INNER_TAG,
  LIMITS,
  isValidRoomId,
} from "../shared/protocol.js";
import type { SessionCipher } from "./crypto/cipher.js";
import {
  completeResponderHandshake,
  createInitiatorHandshake,
  fromBase64Url,
  generateSessionId,
  type InitiatorHandshake,
} from "./crypto/handshake.js";
import { RelayClient } from "./net/relay.js";
import { FileReceiver, sendFile } from "./transfer/file.js";
import {
  createTextSyncController,
  decodeTextSync,
} from "./transfer/text.js";

const pairingEl = document.getElementById("pairing") as HTMLElement;
const qrCanvas = document.getElementById("qr") as HTMLCanvasElement;
const linkEl = document.getElementById("link") as HTMLParagraphElement;
const stateEl = document.getElementById("state") as HTMLElement;
const stateText = document.getElementById("state-text") as HTMLParagraphElement;
const newBtn = document.getElementById("new-btn") as HTMLButtonElement;
const workspaceEl = document.getElementById("workspace") as HTMLElement;
const safetyCodeEl = document.getElementById("safety-code") as HTMLSpanElement;
const wipeBtn = document.getElementById("wipe-btn") as HTMLButtonElement;
const sharedText = document.getElementById("shared-text") as HTMLTextAreaElement;
const copyTextBtn = document.getElementById("copy-text-btn") as HTMLButtonElement;
const clearTextBtn = document.getElementById("clear-text-btn") as HTMLButtonElement;
const textErrEl = document.getElementById("text-err") as HTMLSpanElement;
const dropzone = document.getElementById("dropzone") as HTMLLabelElement;
const fileInput = document.getElementById("file-input") as HTMLInputElement;
const transferList = document.getElementById("transfer-list") as HTMLUListElement;

let relay: RelayClient | null = null;
let initiator: InitiatorHandshake | null = null;
let cipher: SessionCipher | null = null;
let pendingSafetyCode = "";
let confirmed = false;
let helloASent = false;
let activeAbort: AbortController | null = null;
let wipeTimer: ReturnType<typeof setTimeout> | null = null;
const objectUrls: string[] = [];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function showState(message: string, allowRestart = false): void {
  if (wipeTimer) {
    clearTimeout(wipeTimer);
    wipeTimer = null;
  }
  pairingEl.classList.add("hidden");
  workspaceEl.classList.add("hidden");
  stateEl.classList.remove("hidden");
  stateText.classList.remove("hidden");
  stateText.textContent = message;
  newBtn.classList.add("hidden");

  if (allowRestart) {
    wipeTimer = setTimeout(() => {
      wipeTimer = null;
      stateText.classList.add("hidden");
      newBtn.classList.remove("hidden");
    }, 1000);
  }
}

function addTransferRow(
  id: string,
  name: string,
  totalBytes: number,
  direction: "tx" | "rx",
): { status: HTMLSpanElement; li: HTMLLIElement } {
  const li = document.createElement("li");
  li.className = "transfer-item";
  li.dataset.id = id;

  const label = document.createElement("span");
  label.textContent = `${direction}: ${name}`;
  const status = document.createElement("span");
  status.textContent = `0 B / ${formatBytes(totalBytes)}`;

  li.append(label, status);
  transferList.prepend(li);
  return { status, li };
}

const fileReceiver = new FileReceiver({
  onStart(meta) {
    addTransferRow(meta.fileId, meta.name, meta.size, "rx");
  },
  onProgress(fileId, received, total) {
    const li = transferList.querySelector<HTMLLIElement>(`[data-id="${fileId}"]`);
    const status = li?.querySelectorAll("span")[1];
    if (status) {
      status.textContent = `${formatBytes(received)} / ${formatBytes(total)}`;
    }
  },
  onComplete(meta, blob) {
    const li = transferList.querySelector<HTMLLIElement>(`[data-id="${meta.fileId}"]`);
    const url = URL.createObjectURL(blob);
    objectUrls.push(url);

    const link = document.createElement("a");
    link.href = url;
    link.download = meta.name;
    link.textContent = `save (${formatBytes(meta.size)})`;

    if (li) {
      li.querySelectorAll("span")[1]?.replaceWith(link);
    }
  },
  onCancel(fileId, reason) {
    const li = transferList.querySelector<HTMLLIElement>(`[data-id="${fileId}"]`);
    const status = li?.querySelectorAll("span")[1];
    if (status) {
      status.textContent = reason;
    }
  },
});

const textSync = createTextSyncController((innerFrame) => {
  if (!cipher || !confirmed || !relay) return;
  try {
    relay.sendBinary(cipher.encrypt(innerFrame));
  } catch (err) {
    textErrEl.textContent = err instanceof Error ? err.message : "send failed";
  }
});

function resetSessionState(): void {
  if (wipeTimer) {
    clearTimeout(wipeTimer);
    wipeTimer = null;
  }
  textSync.cancel();
  activeAbort?.abort();
  activeAbort = null;

  initiator?.wipe();
  initiator = null;
  cipher?.wipe();
  cipher = null;
  fileReceiver.wipe();
  relay?.close();
  relay = null;

  confirmed = false;
  helloASent = false;
  pendingSafetyCode = "";

  sharedText.value = "";
  textErrEl.textContent = "";
  linkEl.textContent = "";
  const ctx = qrCanvas.getContext("2d");
  ctx?.clearRect(0, 0, qrCanvas.width, qrCanvas.height);

  while (objectUrls.length > 0) {
    URL.revokeObjectURL(objectUrls.pop()!);
  }
  transferList.textContent = "";
  safetyCodeEl.textContent = "";
}

function wipeSession(reason = "session wiped"): void {
  resetSessionState();
  if (window.location.hash) {
    window.history.replaceState(null, "", "/");
  }
  showState(reason, true);
}

function sendEncryptedInner(inner: Uint8Array): void {
  if (!cipher || !relay) {
    throw new Error("session not ready");
  }
  relay.sendBinary(cipher.encrypt(inner));
}

function activateWorkspace(safetyCode: string): void {
  confirmed = true;
  pairingEl.classList.add("hidden");
  stateEl.classList.add("hidden");
  workspaceEl.classList.remove("hidden");
  safetyCodeEl.textContent = `code: ${safetyCode}`;
}

function handleDecryptedInner(inner: Uint8Array): void {
  if (inner.byteLength < 1) return;
  if (inner[0] === INNER_TAG.TEXT_SYNC) {
    sharedText.value = decodeTextSync(inner);
    return;
  }
  fileReceiver.handleInnerFrame(inner);
}

function processEncryptedFrame(frame: Uint8Array): void {
  if (!cipher) return;
  const inner = cipher.decrypt(frame);
  if (!confirmed) {
    if (inner.byteLength !== 1 || inner[0] !== INNER_TAG.PING_CONFIRM) {
      throw new Error("expected key confirmation");
    }
    activateWorkspace(pendingSafetyCode);
    return;
  }
  handleDecryptedInner(inner);
}

function parseHashFragment(): { roomId: string; hashB64: string } | null {
  const rawHash = window.location.hash.replace(/^#/, "");
  window.history.replaceState(null, "", "/");
  if (!rawHash) return null;

  const parts = rawHash.split(".");
  if (parts.length !== 2) return null;
  const [roomId, hashB64] = parts;
  if (!roomId || !hashB64 || !isValidRoomId(roomId) || hashB64.length !== 43) {
    return null;
  }
  return { roomId, hashB64 };
}

function startSession(): void {
  resetSessionState();
  const parsed = parseHashFragment();

  if (parsed) {
    let sessionIdRaw: Uint8Array;
    try {
      sessionIdRaw = fromBase64Url(parsed.roomId);
    } catch {
      showState("invalid pairing link", true);
      return;
    }

    showState("connecting...");
    relay = new RelayClient(parsed.roomId, {
      onJoined(msg) {
        if (msg.role !== "B") {
          wipeSession("session expired");
          return;
        }
        stateText.textContent = "handshaking...";
      },
      onPeerJoined() {},
      onPeerLeft() {
        wipeSession("peer disconnected");
      },
      onBinaryFrame(frame) {
        try {
          if (!cipher) {
            if (frame[0] !== FRAME_TAG.HELLO_A) {
              throw new Error("expected HELLO_A");
            }
            const res = completeResponderHandshake(
              sessionIdRaw,
              parsed.hashB64,
              frame,
            );
            cipher = res.cipher;
            pendingSafetyCode = res.safetyCode;
            relay?.sendBinary(res.helloBFrame);
            sendEncryptedInner(Uint8Array.of(INNER_TAG.PING_CONFIRM));
            return;
          }
          processEncryptedFrame(frame);
        } catch (err) {
          wipeSession(
            err instanceof Error ? err.message : "handshake failed",
          );
        }
      },
      onError(message) {
        wipeSession(message);
      },
      onClose() {
        if (relay !== null) {
          wipeSession("connection closed");
        }
      },
    });
    relay.connect();
    return;
  }

  stateEl.classList.add("hidden");
  workspaceEl.classList.add("hidden");
  pairingEl.classList.remove("hidden");

  const { raw: sessionIdRaw, encoded: roomId } = generateSessionId();
  initiator = createInitiatorHandshake(sessionIdRaw);
  const pairingUrl = `${window.location.origin}/#${roomId}.${initiator.fragmentHashB64}`;

  linkEl.textContent = pairingUrl;
  void QRCode.toCanvas(qrCanvas, pairingUrl, {
    width: 240,
    margin: 0,
    errorCorrectionLevel: "M",
    color: {
      dark: "#000000",
      light: "#ffffff",
    },
  });

  const maybeSendHelloA = () => {
    if (!helloASent && initiator && relay) {
      helloASent = true;
      showState("handshaking...");
      relay.sendBinary(initiator.helloAFrame);
    }
  };

  relay = new RelayClient(roomId, {
    onJoined(msg) {
      if (msg.peerPresent) {
        maybeSendHelloA();
      }
    },
    onPeerJoined() {
      maybeSendHelloA();
    },
    onPeerLeft() {
      wipeSession("peer disconnected");
    },
    onBinaryFrame(frame) {
      try {
        if (!cipher) {
          if (!initiator || frame[0] !== FRAME_TAG.HELLO_B) {
            throw new Error("expected HELLO_B");
          }
          const res = initiator.finish(frame);
          initiator = null;
          cipher = res.cipher;
          pendingSafetyCode = res.safetyCode;
          sendEncryptedInner(Uint8Array.of(INNER_TAG.PING_CONFIRM));
          return;
        }
        processEncryptedFrame(frame);
      } catch (err) {
        wipeSession(
          err instanceof Error ? err.message : "handshake failed",
        );
      }
    },
    onError(message) {
      wipeSession(message);
    },
    onClose() {
      if (relay !== null) {
        wipeSession("connection closed");
      }
    },
  });
  relay.connect();
}

async function handleFiles(files: FileList | null): Promise<void> {
  if (!files || files.length === 0 || !confirmed || !cipher || !relay) return;
  activeAbort = new AbortController();

  for (const file of Array.from(files)) {
    if (file.size > LIMITS.MAX_FILE_BYTES) {
      const row = addTransferRow(`err-${Date.now()}`, file.name, file.size, "tx");
      row.status.textContent = "exceeds 250 MiB";
      continue;
    }
    const rowId = `tx-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const row = addTransferRow(rowId, file.name, file.size, "tx");
    try {
      await sendFile(
        file,
        sendEncryptedInner,
        () => relay!.waitForBackpressure(),
        (sent, total) => {
          row.status.textContent = `${formatBytes(sent)} / ${formatBytes(total)}`;
        },
        activeAbort.signal,
      );
      row.status.textContent = `sent (${formatBytes(file.size)})`;
    } catch (err) {
      row.status.textContent =
        err instanceof Error ? err.message : "failed";
      break;
    }
  }
  fileInput.value = "";
}

sharedText.addEventListener("input", () => {
  if (!confirmed) return;
  textErrEl.textContent = "";
  try {
    textSync.schedule(sharedText.value);
  } catch (err) {
    textErrEl.textContent = err instanceof Error ? err.message : "text too large";
  }
});

copyTextBtn.addEventListener("click", () => {
  if (sharedText.value) {
    void navigator.clipboard.writeText(sharedText.value);
  }
});

clearTextBtn.addEventListener("click", () => {
  sharedText.value = "";
  textErrEl.textContent = "";
  if (confirmed) {
    textSync.flush("");
  }
});

fileInput.addEventListener("change", () => {
  void handleFiles(fileInput.files);
});

dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("dragover");
});

dropzone.addEventListener("dragleave", () => {
  dropzone.classList.remove("dragover");
});

dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  void handleFiles(e.dataTransfer?.files ?? null);
});

wipeBtn.addEventListener("click", () => wipeSession("session wiped"));
newBtn.addEventListener("click", () => startSession());
window.addEventListener("hashchange", () => {
  if (window.location.hash) {
    startSession();
  }
});
window.addEventListener("pagehide", () => wipeSession("session wiped"));

startSession();
