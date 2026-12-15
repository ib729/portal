import QRCode from "qrcode";
import {
  createInitiatorHandshake,
  generateSessionId,
} from "./crypto/handshake.js";

const qrCanvas = document.getElementById("qr") as HTMLCanvasElement;
const linkEl = document.getElementById("link") as HTMLParagraphElement;

if (window.location.hash) {
  window.history.replaceState(null, "", "/");
}

const { raw: sessionIdRaw, encoded: roomId } = generateSessionId();
const initiator = createInitiatorHandshake(sessionIdRaw);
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

window.addEventListener("pagehide", () => {
  initiator.wipe();
  linkEl.textContent = "";
  const ctx = qrCanvas.getContext("2d");
  ctx?.clearRect(0, 0, qrCanvas.width, qrCanvas.height);
});
