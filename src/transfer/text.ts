import { INNER_TAG, LIMITS } from "../../shared/protocol.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export const MAX_TEXT_BYTES = LIMITS.CHUNK_BYTES;

export function encodeTextSync(text: string): Uint8Array {
  const utf8 = encoder.encode(text);
  if (utf8.byteLength > MAX_TEXT_BYTES) {
    throw new Error(`Text exceeds ${MAX_TEXT_BYTES} byte limit`);
  }
  const out = new Uint8Array(1 + utf8.byteLength);
  out[0] = INNER_TAG.TEXT_SYNC;
  out.set(utf8, 1);
  return out;
}

export function decodeTextSync(payload: Uint8Array): string {
  if (payload.byteLength < 1 || payload[0] !== INNER_TAG.TEXT_SYNC) {
    throw new Error("Invalid TEXT_SYNC payload");
  }
  return decoder.decode(payload.subarray(1));
}

export function createTextSyncController(
  onSendFrame: (frame: Uint8Array) => void,
  delayMs = 120,
) {
  let timer: ReturnType<typeof setTimeout> | null = null;

  return {
    schedule(text: string): void {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        onSendFrame(encodeTextSync(text));
      }, delayMs);
    },
    flush(text: string): void {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      onSendFrame(encodeTextSync(text));
    },
    cancel(): void {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    },
  };
}
