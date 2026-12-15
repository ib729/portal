import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { FRAME_TAG } from "../../shared/protocol.js";

const KEY_BYTES = 32;
const NONCE_BYTES = 24;
const HEADER_BYTES = 9; // 1B tag + 8B uint64 seq
const TAG_BYTES = 16;
const MAX_SEQ = 0xffff_ffff_ffff_ffffn;

export function zeroize(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf) {
      buf.fill(0);
    }
  }
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function isAllZero(buf: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < buf.byteLength; i++) {
    acc |= buf[i]!;
  }
  return acc === 0;
}

function writeSeqBe64(target: Uint8Array, offset: number, seq: bigint): void {
  const view = new DataView(target.buffer, target.byteOffset + offset, 8);
  view.setBigUint64(0, seq, false);
}

function readSeqBe64(source: Uint8Array, offset: number): bigint {
  const view = new DataView(source.buffer, source.byteOffset + offset, 8);
  return view.getBigUint64(0, false);
}

function makeNonce(seq: bigint): Uint8Array {
  const nonce = new Uint8Array(NONCE_BYTES);
  writeSeqBe64(nonce, 0, seq);
  return nonce;
}

function makeAad(seq: bigint): Uint8Array {
  const aad = new Uint8Array(HEADER_BYTES);
  aad[0] = FRAME_TAG.ENC_DATA;
  writeSeqBe64(aad, 1, seq);
  return aad;
}

export class SessionCipher {
  private readonly txKey: Uint8Array;
  private readonly rxKey: Uint8Array;
  private txSeq = 0n;
  private expectedRxSeq = 0n;
  private wiped = false;

  constructor(txKey: Uint8Array, rxKey: Uint8Array) {
    if (txKey.byteLength !== KEY_BYTES || rxKey.byteLength !== KEY_BYTES) {
      throw new Error("Invalid session key length");
    }
    this.txKey = new Uint8Array(txKey);
    this.rxKey = new Uint8Array(rxKey);
  }

  get isWiped(): boolean {
    return this.wiped;
  }

  encrypt(innerPayload: Uint8Array): Uint8Array {
    if (this.wiped) {
      throw new Error("Session cipher has been wiped");
    }
    if (this.txSeq > MAX_SEQ) {
      throw new Error("Sequence counter exhausted");
    }

    const seq = this.txSeq;
    const nonce = makeNonce(seq);
    const aad = makeAad(seq);
    const ciphertext = xchacha20poly1305(this.txKey, nonce, aad).encrypt(
      innerPayload,
    );

    const frame = new Uint8Array(HEADER_BYTES + ciphertext.byteLength);
    frame.set(aad, 0);
    frame.set(ciphertext, HEADER_BYTES);

    this.txSeq += 1n;
    return frame;
  }

  decrypt(frame: Uint8Array): Uint8Array {
    if (this.wiped) {
      throw new Error("Session cipher has been wiped");
    }
    if (frame.byteLength < HEADER_BYTES + TAG_BYTES) {
      throw new Error("Encrypted frame too short");
    }
    if (frame[0] !== FRAME_TAG.ENC_DATA) {
      throw new Error("Unexpected frame tag");
    }

    const seq = readSeqBe64(frame, 1);
    if (seq !== this.expectedRxSeq) {
      throw new Error("Unexpected sequence number");
    }

    const nonce = makeNonce(seq);
    const aad = frame.subarray(0, HEADER_BYTES);
    const ciphertext = frame.subarray(HEADER_BYTES);
    const plaintext = xchacha20poly1305(this.rxKey, nonce, aad).decrypt(
      ciphertext,
    );

    this.expectedRxSeq += 1n;
    return plaintext;
  }

  wipe(): void {
    if (this.wiped) return;
    zeroize(this.txKey, this.rxKey);
    this.wiped = true;
  }
}
