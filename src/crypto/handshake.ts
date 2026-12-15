import { x25519 } from "@noble/curves/ed25519.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { FRAME_TAG, LIMITS } from "../../shared/protocol.js";
import {
  SessionCipher,
  constantTimeEqual,
  isAllZero,
  zeroize,
} from "./cipher.js";

const X25519_KEY_BYTES = 32;
const MLKEM_PK_BYTES = 1184;
const MLKEM_CT_BYTES = 1088;
const OOB_KEY_BYTES = 32;
const MAC_BYTES = 32;
const HELLO_A_BYTES = 1 + X25519_KEY_BYTES + MLKEM_PK_BYTES + MAC_BYTES;
const HELLO_B_BYTES = 1 + X25519_KEY_BYTES + MLKEM_CT_BYTES + MAC_BYTES;

const encoder = new TextEncoder();
const PROTOCOL_LABEL = encoder.encode("portal-v1");
const MAC_LABEL_A = encoder.encode("portal-v1-hello-a");
const MAC_LABEL_B = encoder.encode("portal-v1-hello-b");
const INFO_A2B = encoder.encode("portal-v1-a2b");
const INFO_B2A = encoder.encode("portal-v1-b2a");
const INFO_SAFETY = encoder.encode("portal-v1-safety");
const SAFETY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(str: string): Uint8Array {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function formatSafetyCode(bytes: Uint8Array): string {
  const view = new DataView(bytes.buffer, bytes.byteOffset, 4);
  const val = view.getUint32(0, false) >>> 2; // 30 bits -> 6 x 5-bit chars
  let code = "";
  for (let i = 5; i >= 0; i--) {
    code += SAFETY_ALPHABET[(val >>> (i * 5)) & 0x1f]!;
  }
  return code;
}

function computeHelloAMac(
  kOob: Uint8Array,
  sessionIdRaw: Uint8Array,
  pkAx: Uint8Array,
  pkApq: Uint8Array,
): Uint8Array {
  const msg = concatBytes(MAC_LABEL_A, sessionIdRaw, pkAx, pkApq);
  return hmac(sha256, kOob, msg);
}

function computeHelloBMac(
  kOob: Uint8Array,
  sessionIdRaw: Uint8Array,
  pkAx: Uint8Array,
  pkApq: Uint8Array,
  pkBx: Uint8Array,
  ctPq: Uint8Array,
): Uint8Array {
  const msg = concatBytes(MAC_LABEL_B, sessionIdRaw, pkAx, pkApq, pkBx, ctPq);
  return hmac(sha256, kOob, msg);
}

function deriveSessionKeys(
  sessionIdRaw: Uint8Array,
  pkAx: Uint8Array,
  pkApq: Uint8Array,
  pkBx: Uint8Array,
  ctPq: Uint8Array,
  ssX: Uint8Array,
  ssPq: Uint8Array,
  kOob: Uint8Array,
): { keyA2B: Uint8Array; keyB2A: Uint8Array; safetyCode: string } {
  const transcript = concatBytes(
    PROTOCOL_LABEL,
    sessionIdRaw,
    pkAx,
    pkApq,
    pkBx,
    ctPq,
  );
  const transcriptHash = sha256(transcript);
  const ikm = concatBytes(ssX, ssPq, kOob);
  const prk = extract(sha256, ikm, transcriptHash);

  const keyA2B = expand(sha256, prk, INFO_A2B, 32);
  const keyB2A = expand(sha256, prk, INFO_B2A, 32);
  const safetyBytes = expand(sha256, prk, INFO_SAFETY, 4);
  const safetyCode = formatSafetyCode(safetyBytes);

  zeroize(ikm, prk, safetyBytes);
  return { keyA2B, keyB2A, safetyCode };
}

export function generateSessionId(): { raw: Uint8Array; encoded: string } {
  const raw = new Uint8Array(LIMITS.ROOM_ID_BYTES);
  globalThis.crypto.getRandomValues(raw);
  return { raw, encoded: toBase64Url(raw) };
}

export interface InitiatorHandshake {
  helloAFrame: Uint8Array;
  fragmentKeyB64: string;
  finish: (helloBFrame: Uint8Array) => { cipher: SessionCipher; safetyCode: string };
  wipe: () => void;
}

export function createInitiatorHandshake(
  sessionIdRaw: Uint8Array,
): InitiatorHandshake {
  if (sessionIdRaw.byteLength !== LIMITS.ROOM_ID_BYTES) {
    throw new Error("Invalid session ID length");
  }

  const kOob = new Uint8Array(OOB_KEY_BYTES);
  globalThis.crypto.getRandomValues(kOob);
  const fragmentKeyB64 = toBase64Url(kOob);

  const skAx = x25519.utils.randomSecretKey();
  const pkAx = x25519.getPublicKey(skAx);
  const mlkem = ml_kem768.keygen();
  const pkApq = mlkem.publicKey;
  const skApq = mlkem.secretKey;

  const macA = computeHelloAMac(kOob, sessionIdRaw, pkAx, pkApq);
  const helloAFrame = new Uint8Array(HELLO_A_BYTES);
  helloAFrame[0] = FRAME_TAG.HELLO_A;
  helloAFrame.set(pkAx, 1);
  helloAFrame.set(pkApq, 1 + X25519_KEY_BYTES);
  helloAFrame.set(macA, 1 + X25519_KEY_BYTES + MLKEM_PK_BYTES);

  let consumed = false;

  const wipe = () => {
    zeroize(skAx, skApq, kOob);
    consumed = true;
  };

  const finish = (helloBFrame: Uint8Array) => {
    if (consumed) {
      throw new Error("Initiator handshake already consumed or wiped");
    }
    if (
      helloBFrame.byteLength !== HELLO_B_BYTES ||
      helloBFrame[0] !== FRAME_TAG.HELLO_B
    ) {
      throw new Error("Invalid HELLO_B frame");
    }

    const pkBx = helloBFrame.subarray(1, 1 + X25519_KEY_BYTES);
    const ctPq = helloBFrame.subarray(
      1 + X25519_KEY_BYTES,
      1 + X25519_KEY_BYTES + MLKEM_CT_BYTES,
    );
    const macB = helloBFrame.subarray(1 + X25519_KEY_BYTES + MLKEM_CT_BYTES);

    let ssX: Uint8Array | null = null;
    let ssPq: Uint8Array | null = null;
    let keyA2B: Uint8Array | null = null;
    let keyB2A: Uint8Array | null = null;
    let expectedMacB: Uint8Array | null = null;

    try {
      expectedMacB = computeHelloBMac(
        kOob,
        sessionIdRaw,
        pkAx,
        pkApq,
        pkBx,
        ctPq,
      );
      if (!constantTimeEqual(macB, expectedMacB)) {
        throw new Error("Responder authentication failed");
      }

      ssX = x25519.getSharedSecret(skAx, pkBx);
      if (isAllZero(ssX)) {
        throw new Error("Invalid peer X25519 public key");
      }
      ssPq = ml_kem768.decapsulate(ctPq, skApq);

      const derived = deriveSessionKeys(
        sessionIdRaw,
        pkAx,
        pkApq,
        pkBx,
        ctPq,
        ssX,
        ssPq,
        kOob,
      );
      keyA2B = derived.keyA2B;
      keyB2A = derived.keyB2A;

      return {
        cipher: new SessionCipher(keyA2B, keyB2A),
        safetyCode: derived.safetyCode,
      };
    } finally {
      wipe();
      zeroize(expectedMacB, ssX, ssPq, keyA2B, keyB2A);
    }
  };

  return { helloAFrame, fragmentKeyB64, finish, wipe };
}

export function completeResponderHandshake(
  sessionIdRaw: Uint8Array,
  fragmentKeyB64: string,
  helloAFrame: Uint8Array,
): { helloBFrame: Uint8Array; cipher: SessionCipher; safetyCode: string } {
  if (sessionIdRaw.byteLength !== LIMITS.ROOM_ID_BYTES) {
    throw new Error("Invalid session ID length");
  }
  if (
    helloAFrame.byteLength !== HELLO_A_BYTES ||
    helloAFrame[0] !== FRAME_TAG.HELLO_A
  ) {
    throw new Error("Invalid HELLO_A frame");
  }

  const kOob = fromBase64Url(fragmentKeyB64);
  const skBx = x25519.utils.randomSecretKey();
  let expectedMacA: Uint8Array | null = null;
  let macB: Uint8Array | null = null;
  let ssX: Uint8Array | null = null;
  let ssPq: Uint8Array | null = null;
  let keyA2B: Uint8Array | null = null;
  let keyB2A: Uint8Array | null = null;

  try {
    if (kOob.byteLength !== OOB_KEY_BYTES) {
      throw new Error("Invalid fragment key length");
    }

    const pkAx = helloAFrame.subarray(1, 1 + X25519_KEY_BYTES);
    const pkApq = helloAFrame.subarray(
      1 + X25519_KEY_BYTES,
      1 + X25519_KEY_BYTES + MLKEM_PK_BYTES,
    );
    const macA = helloAFrame.subarray(1 + X25519_KEY_BYTES + MLKEM_PK_BYTES);

    expectedMacA = computeHelloAMac(kOob, sessionIdRaw, pkAx, pkApq);
    if (!constantTimeEqual(macA, expectedMacA)) {
      throw new Error("Initiator authentication failed");
    }

    const pkBx = x25519.getPublicKey(skBx);
    ssX = x25519.getSharedSecret(skBx, pkAx);
    if (isAllZero(ssX)) {
      throw new Error("Invalid initiator X25519 public key");
    }

    const enc = ml_kem768.encapsulate(pkApq);
    ssPq = enc.sharedSecret;

    macB = computeHelloBMac(
      kOob,
      sessionIdRaw,
      pkAx,
      pkApq,
      pkBx,
      enc.cipherText,
    );

    const helloBFrame = new Uint8Array(HELLO_B_BYTES);
    helloBFrame[0] = FRAME_TAG.HELLO_B;
    helloBFrame.set(pkBx, 1);
    helloBFrame.set(enc.cipherText, 1 + X25519_KEY_BYTES);
    helloBFrame.set(macB, 1 + X25519_KEY_BYTES + MLKEM_CT_BYTES);

    const derived = deriveSessionKeys(
      sessionIdRaw,
      pkAx,
      pkApq,
      pkBx,
      enc.cipherText,
      ssX,
      ssPq,
      kOob,
    );
    keyA2B = derived.keyA2B;
    keyB2A = derived.keyB2A;

    return {
      helloBFrame,
      cipher: new SessionCipher(keyB2A, keyA2B),
      safetyCode: derived.safetyCode,
    };
  } finally {
    zeroize(kOob, skBx, expectedMacA, macB, ssX, ssPq, keyA2B, keyB2A);
  }
}
