import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import { LIMITS } from "../shared/protocol.js";
import { PAD_BUCKETS, SessionCipher } from "../src/crypto/cipher.js";
import {
  completeResponderHandshake,
  createInitiatorHandshake,
  fromBase64Url,
  generateSessionId,
  toBase64Url,
} from "../src/crypto/handshake.js";

describe("hybrid post-quantum handshake & cipher", () => {
  it("establishes matching keys and safety code for A and B", () => {
    const { raw: sessionId } = generateSessionId();
    const initiator = createInitiatorHandshake(sessionId);

    const responder = completeResponderHandshake(
      sessionId,
      initiator.fragmentKeyB64,
      initiator.helloAFrame,
    );
    const doneA = initiator.finish(responder.helloBFrame);

    expect(doneA.safetyCode).toMatch(/^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{6}$/);
    expect(doneA.safetyCode).toBe(responder.safetyCode);

    const msgA = new TextEncoder().encode("hello from public pc");
    const encA = doneA.cipher.encrypt(msgA);
    expect(responder.cipher.decrypt(encA)).toEqual(msgA);

    const msgB = new TextEncoder().encode("hello from phone");
    const encB = responder.cipher.encrypt(msgB);
    expect(doneA.cipher.decrypt(encB)).toEqual(msgB);
  });

  it("rejects tampered HELLO_A via K_oob MAC", () => {
    const { raw: sessionId } = generateSessionId();
    const initiator = createInitiatorHandshake(sessionId);
    const tampered = new Uint8Array(initiator.helloAFrame);
    tampered[5] = tampered[5]! ^ 0xff;

    expect(() =>
      completeResponderHandshake(sessionId, initiator.fragmentKeyB64, tampered),
    ).toThrow("Initiator authentication failed");
  });

  it("rejects tampered or forged HELLO_B via K_oob MAC", () => {
    const { raw: sessionId } = generateSessionId();
    const initiator = createInitiatorHandshake(sessionId);
    const responder = completeResponderHandshake(
      sessionId,
      initiator.fragmentKeyB64,
      initiator.helloAFrame,
    );

    const tamperedB = new Uint8Array(responder.helloBFrame);
    tamperedB[40] = tamperedB[40]! ^ 0x01;
    expect(() => initiator.finish(tamperedB)).toThrow(
      "Responder authentication failed",
    );
  });

  it("rejects mismatched sessionId or wrong fragment key K_oob", () => {
    const { raw: sessionA } = generateSessionId();
    const { raw: sessionB } = generateSessionId();
    const initiator = createInitiatorHandshake(sessionA);

    expect(() =>
      completeResponderHandshake(
        sessionB,
        initiator.fragmentKeyB64,
        initiator.helloAFrame,
      ),
    ).toThrow("Initiator authentication failed");

    const wrongKey = toBase64Url(new Uint8Array(32).fill(0x5a));
    expect(() =>
      completeResponderHandshake(sessionA, wrongKey, initiator.helloAFrame),
    ).toThrow("Initiator authentication failed");
    initiator.wipe();
  });

  it("pads encrypted payloads to fixed buckets to hide exact length", () => {
    const tx = new Uint8Array(32).fill(0x11);
    const rx = new Uint8Array(32).fill(0x22);
    const alice = new SessionCipher(tx, rx);
    const bob = new SessionCipher(rx, tx);

    const fShort = alice.encrypt(new Uint8Array([0x30]));
    const fMedium = alice.encrypt(new Uint8Array(200).fill(0x41));
    // Both fit in the 256B bucket: 9B header + 256B padded + 16B tag = 281B
    expect(fShort.byteLength).toBe(9 + PAD_BUCKETS[0] + 16);
    expect(fMedium.byteLength).toBe(fShort.byteLength);

    const fNextBucket = alice.encrypt(new Uint8Array(300).fill(0x42));
    expect(fNextBucket.byteLength).toBe(9 + PAD_BUCKETS[1] + 16);

    expect(bob.decrypt(fShort)).toEqual(new Uint8Array([0x30]));
    expect(bob.decrypt(fMedium)).toEqual(new Uint8Array(200).fill(0x41));
    expect(bob.decrypt(fNextBucket)).toEqual(new Uint8Array(300).fill(0x42));

    // Max FILE_CHUNK inner payload (1 + 16 + 4 + LIMITS.CHUNK_BYTES = 245,781 B) fits within MAX_FRAME_BYTES
    const maxChunkPayload = new Uint8Array(1 + 16 + 4 + LIMITS.CHUNK_BYTES).fill(0x55);
    const fMaxChunk = alice.encrypt(maxChunkPayload);
    expect(fMaxChunk.byteLength).toBe(9 + PAD_BUCKETS[PAD_BUCKETS.length - 1]! + 16);
    expect(fMaxChunk.byteLength).toBeLessThanOrEqual(LIMITS.MAX_FRAME_BYTES);
    expect(bob.decrypt(fMaxChunk)).toEqual(maxChunkPayload);
  });

  it("rejects replayed, out-of-order, or AAD-tampered frames", () => {
    const tx = new Uint8Array(32).fill(0x11);
    const rx = new Uint8Array(32).fill(0x22);
    const alice = new SessionCipher(tx, rx);
    const bob = new SessionCipher(rx, tx);

    const f0 = alice.encrypt(new Uint8Array([1]));
    const f1 = alice.encrypt(new Uint8Array([2]));

    expect(() => bob.decrypt(f1)).toThrow("Unexpected sequence number");
    expect(bob.decrypt(f0)).toEqual(new Uint8Array([1]));
    expect(() => bob.decrypt(f0)).toThrow("Unexpected sequence number");

    const badSeq = new Uint8Array(f1);
    badSeq[8] = badSeq[8]! ^ 0xff;
    expect(() => bob.decrypt(badSeq)).toThrow();

    const badCt = new Uint8Array(f1);
    badCt[badCt.length - 1] = badCt[badCt.length - 1]! ^ 0x01;
    expect(() => bob.decrypt(badCt)).toThrow();

    expect(bob.decrypt(f1)).toEqual(new Uint8Array([2]));
  });

  it("rejects all-zero X25519 low-order point", () => {
    const { raw: sessionId } = generateSessionId();
    const kOob = new Uint8Array(32).fill(0x77);
    const kOobB64 = toBase64Url(kOob);

    const fakeHelloA = new Uint8Array(1 + 32 + 1184 + 32);
    fakeHelloA[0] = 0x01;
    const msg = new Uint8Array(17 + 16 + 32 + 1184);
    msg.set(new TextEncoder().encode("portal-v1-hello-a"), 0);
    msg.set(sessionId, 17);
    const mac = hmac(sha256, fromBase64Url(kOobB64), msg);
    fakeHelloA.set(mac, 1 + 32 + 1184);

    expect(() =>
      completeResponderHandshake(sessionId, kOobB64, fakeHelloA),
    ).toThrow(/invalid/i);
  });

  it("zeroizes cipher keys and blocks further use on wipe()", () => {
    const tx = new Uint8Array(32).fill(0xaa);
    const rx = new Uint8Array(32).fill(0xbb);
    const cipher = new SessionCipher(tx, rx);
    const frame = cipher.encrypt(new Uint8Array([42]));
    expect(frame.byteLength).toBeGreaterThan(0);

    cipher.wipe();
    expect(cipher.isWiped).toBe(true);
    expect(() => cipher.encrypt(new Uint8Array([1]))).toThrow("wiped");
    expect(() => cipher.decrypt(frame)).toThrow("wiped");
  });
});
