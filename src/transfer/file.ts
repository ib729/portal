import { sha256 } from "@noble/hashes/sha2.js";
import { INNER_TAG, LIMITS, type FileMeta } from "../../shared/protocol.js";
import { constantTimeEqual, zeroize } from "../crypto/cipher.js";

const FILE_ID_BYTES = 16;
const FILE_ID_HEX_RE = /^[0-9a-f]{32}$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function sanitizeFileName(name: string): string {
  const base = name.split(/[/\\]/).pop() ?? "";
  const cleaned = base
    .replace(/[\x00-\x1f\x7f]/g, "")
    .replace(/\.\.+/g, ".")
    .trim()
    .slice(0, 180);
  return cleaned && cleaned !== "." ? cleaned : "download.bin";
}

export async function sendFile(
  file: File,
  sendInner: (innerPayload: Uint8Array) => void,
  waitBackpressure: () => Promise<void>,
  onProgress: (sentBytes: number, totalBytes: number) => void,
  signal?: AbortSignal,
): Promise<void> {
  if (file.size > LIMITS.MAX_FILE_BYTES) {
    throw new Error(`File exceeds ${LIMITS.MAX_FILE_BYTES} byte limit`);
  }

  const fileIdBytes = new Uint8Array(FILE_ID_BYTES);
  globalThis.crypto.getRandomValues(fileIdBytes);
  const fileId = bytesToHex(fileIdBytes);

  const chunkSize = LIMITS.CHUNK_BYTES;
  const totalChunks = file.size === 0 ? 0 : Math.ceil(file.size / chunkSize);
  const meta: FileMeta = {
    fileId,
    name: sanitizeFileName(file.name),
    size: file.size,
    chunkSize,
    totalChunks,
  };

  const metaJson = encoder.encode(JSON.stringify(meta));
  const metaFrame = new Uint8Array(1 + metaJson.byteLength);
  metaFrame[0] = INNER_TAG.FILE_META;
  metaFrame.set(metaJson, 1);
  sendInner(metaFrame);

  const hasher = sha256.create();
  let sentBytes = 0;
  onProgress(0, file.size);

  try {
    for (let index = 0; index < totalChunks; index++) {
      if (signal?.aborted) {
        throw new Error("Transfer aborted");
      }
      await waitBackpressure();

      const start = index * chunkSize;
      const end = Math.min(start + chunkSize, file.size);
      const sliceBuf = new Uint8Array(await file.slice(start, end).arrayBuffer());

      hasher.update(sliceBuf);

      const frame = new Uint8Array(1 + FILE_ID_BYTES + 4 + sliceBuf.byteLength);
      frame[0] = INNER_TAG.FILE_CHUNK;
      frame.set(fileIdBytes, 1);
      new DataView(frame.buffer, 1 + FILE_ID_BYTES, 4).setUint32(0, index, false);
      frame.set(sliceBuf, 1 + FILE_ID_BYTES + 4);

      zeroize(sliceBuf);
      try {
        sendInner(frame);
      } finally {
        zeroize(frame);
      }

      sentBytes = end;
      onProgress(sentBytes, file.size);

      if (index % 8 === 7) {
        await new Promise((r) => setTimeout(r, 0));
      }
    }

    const digest = hasher.digest();
    const doneFrame = new Uint8Array(1 + FILE_ID_BYTES + 32);
    doneFrame[0] = INNER_TAG.FILE_DONE;
    doneFrame.set(fileIdBytes, 1);
    doneFrame.set(digest, 1 + FILE_ID_BYTES);
    zeroize(digest);
    sendInner(doneFrame);
  } catch (err) {
    const cancelFrame = new Uint8Array(1 + FILE_ID_BYTES);
    cancelFrame[0] = INNER_TAG.FILE_CANCEL;
    cancelFrame.set(fileIdBytes, 1);
    try {
      sendInner(cancelFrame);
    } catch {
      // Ignore send failures while aborting
    }
    throw err;
  }
}

interface IncomingFile {
  meta: FileMeta;
  chunks: Uint8Array<ArrayBuffer>[];
  receivedBytes: number;
  nextChunkIndex: number;
  hasher: ReturnType<typeof sha256.create>;
}

export interface FileReceiverCallbacks {
  onStart: (meta: FileMeta) => void;
  onProgress: (fileId: string, receivedBytes: number, totalBytes: number) => void;
  onComplete: (meta: FileMeta, blob: Blob) => void;
  onCancel: (fileId: string, reason: string) => void;
}

export class FileReceiver {
  private readonly active = new Map<string, IncomingFile>();

  constructor(private readonly callbacks: FileReceiverCallbacks) {}

  handleInnerFrame(payload: Uint8Array): boolean {
    if (payload.byteLength < 1) return false;
    const tag = payload[0];

    if (tag === INNER_TAG.FILE_META) {
      this.handleMeta(payload.subarray(1));
      return true;
    }
    if (tag === INNER_TAG.FILE_CHUNK) {
      this.handleChunk(payload.subarray(1));
      return true;
    }
    if (tag === INNER_TAG.FILE_DONE) {
      this.handleDone(payload.subarray(1));
      return true;
    }
    if (tag === INNER_TAG.FILE_CANCEL) {
      this.handleCancel(payload.subarray(1));
      return true;
    }
    return false;
  }

  private handleMeta(body: Uint8Array): void {
    const raw = JSON.parse(decoder.decode(body)) as Partial<FileMeta>;
    if (
      typeof raw.fileId !== "string" ||
      !FILE_ID_HEX_RE.test(raw.fileId) ||
      typeof raw.name !== "string" ||
      typeof raw.size !== "number" ||
      !Number.isSafeInteger(raw.size) ||
      raw.size < 0 ||
      raw.size > LIMITS.MAX_FILE_BYTES ||
      typeof raw.chunkSize !== "number" ||
      !Number.isSafeInteger(raw.chunkSize) ||
      raw.chunkSize <= 0 ||
      raw.chunkSize > LIMITS.CHUNK_BYTES ||
      typeof raw.totalChunks !== "number" ||
      !Number.isSafeInteger(raw.totalChunks) ||
      raw.totalChunks < 0
    ) {
      throw new Error("Invalid FILE_META payload");
    }

    const expectedChunks = raw.size === 0 ? 0 : Math.ceil(raw.size / raw.chunkSize);
    if (raw.totalChunks !== expectedChunks) {
      throw new Error("Inconsistent FILE_META chunk count");
    }
    if (this.active.size >= 8) {
      throw new Error("Too many concurrent incoming files");
    }

    const meta: FileMeta = {
      fileId: raw.fileId,
      name: sanitizeFileName(raw.name),
      size: raw.size,
      chunkSize: raw.chunkSize,
      totalChunks: raw.totalChunks,
    };

    this.active.set(meta.fileId, {
      meta,
      chunks: [],
      receivedBytes: 0,
      nextChunkIndex: 0,
      hasher: sha256.create(),
    });
    this.callbacks.onStart(meta);
  }

  private handleChunk(body: Uint8Array): void {
    if (body.byteLength < FILE_ID_BYTES + 4) {
      throw new Error("Invalid FILE_CHUNK payload");
    }
    const fileId = bytesToHex(body.subarray(0, FILE_ID_BYTES));
    const entry = this.active.get(fileId);
    if (!entry) return;

    const index = new DataView(
      body.buffer,
      body.byteOffset + FILE_ID_BYTES,
      4,
    ).getUint32(0, false);
    const data = body.subarray(FILE_ID_BYTES + 4);

    if (
      index !== entry.nextChunkIndex ||
      index >= entry.meta.totalChunks ||
      data.byteLength > entry.meta.chunkSize ||
      entry.receivedBytes + data.byteLength > entry.meta.size
    ) {
      this.cleanupEntry(fileId);
      this.callbacks.onCancel(fileId, "Invalid chunk bounds");
      return;
    }

    const copy = new Uint8Array(data);
    entry.hasher.update(copy);
    entry.chunks.push(copy);
    entry.receivedBytes += copy.byteLength;
    entry.nextChunkIndex += 1;
    this.callbacks.onProgress(fileId, entry.receivedBytes, entry.meta.size);
  }

  private handleDone(body: Uint8Array): void {
    if (body.byteLength !== FILE_ID_BYTES + 32) {
      throw new Error("Invalid FILE_DONE payload");
    }
    const fileId = bytesToHex(body.subarray(0, FILE_ID_BYTES));
    const entry = this.active.get(fileId);
    if (!entry) return;

    const expectedDigest = body.subarray(FILE_ID_BYTES);
    const actualDigest = entry.hasher.digest();
    const ok =
      entry.nextChunkIndex === entry.meta.totalChunks &&
      entry.receivedBytes === entry.meta.size &&
      constantTimeEqual(actualDigest, expectedDigest);
    zeroize(actualDigest);

    if (!ok) {
      this.cleanupEntry(fileId);
      this.callbacks.onCancel(fileId, "File SHA-256 verification failed");
      return;
    }

    const blob = new Blob(entry.chunks, { type: "application/octet-stream" });
    this.cleanupEntry(fileId);
    this.callbacks.onComplete(entry.meta, blob);
  }

  private handleCancel(body: Uint8Array): void {
    if (body.byteLength !== FILE_ID_BYTES) return;
    const fileId = bytesToHex(body);
    if (this.active.has(fileId)) {
      this.cleanupEntry(fileId);
      this.callbacks.onCancel(fileId, "Sender canceled transfer");
    }
  }

  private cleanupEntry(fileId: string): void {
    const entry = this.active.get(fileId);
    if (!entry) return;
    for (const chunk of entry.chunks) {
      zeroize(chunk);
    }
    entry.chunks.length = 0;
    this.active.delete(fileId);
  }

  wipe(): void {
    for (const fileId of [...this.active.keys()]) {
      this.cleanupEntry(fileId);
    }
  }
}
