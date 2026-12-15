import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import { SessionCipher } from "../src/crypto/cipher.js";
import {
  completeResponderHandshake,
  createInitiatorHandshake,
  generateSessionId,
  toBase64Url,
} from "../src/crypto/handshake.js";

describe("hybrid post-quantum handshake & cipher", () => {
  it("establishes matching keys and safety code for A and B", () => {
    const { raw: sessionId } = generateSessionId();
    const initiator = createInitiatorHandshake(sessionId);

    const responder = completeResponderHandshake(
      sessionId,
      initiator.fragmentHashB64,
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

  it("rejects tampered HELLO_A against fragment commitment H_A", () => {
    const { raw: sessionId } = generateSessionId();
    const initiator = createInitiatorHandshake(sessionId);
    const tampered = new Uint8Array(initiator.helloAFrame);
    tampered[5] = tampered[5]! ^ 0xff;

    expect(() =>
      completeResponderHandshake(sessionId, initiator.fragmentHashB64, tampered),
    ).toThrow("Public key commitment mismatch");
  });

  it("diverges safetyCode and fails decryption if HELLO_B is tampered", () => {
    const { raw: sessionId } = generateSessionId();
    const initiator = createInitiatorHandshake(sessionId);
    const responder = completeResponderHandshake(
      sessionId,
      initiator.fragmentHashB64,
      initiator.helloAFrame,
    );

    const tamperedB = new Uint8Array(responder.helloBFrame);
    tamperedB[40] = tamperedB[40]! ^ 0x01; // flip bit inside ML-KEM ciphertext -> implicit rejection key
    const doneA = initiator.finish(tamperedB);

    expect(doneA.safetyCode).not.toBe(responder.safetyCode);
    const encB = responder.cipher.encrypt(new Uint8Array([0x30]));
    expect(() => doneA.cipher.decrypt(encB)).toThrow();
  });

  it("rejects wrong sessionId in transcript binding", () => {
    const { raw: sessionA } = generateSessionId();
    const { raw: sessionB } = generateSessionId();
    const initiator = createInitiatorHandshake(sessionA);
    const responder = completeResponderHandshake(
      sessionB,
      initiator.fragmentHashB64,
      initiator.helloAFrame,
    );
    const doneA = initiator.finish(responder.helloBFrame);

    expect(doneA.safetyCode).not.toBe(responder.safetyCode);
    expect(() =>
      doneA.cipher.decrypt(responder.cipher.encrypt(new Uint8Array([1, 2, 3]))),
    ).toThrow();
  });

  it("rejects replayed, out-of-order, or AAD-tampered frames", () => {
    const tx = new Uint8Array(32).fill(0x11);
    const rx = new Uint8Array(32).fill(0x22);
    const alice = new SessionCipher(tx, rx);
    const bob = new SessionCipher(rx, tx);

    const f0 = alice.encrypt(new Uint8Array([1]));
    const f1 = alice.encrypt(new Uint8Array([2]));

    // Out-of-order rejected
    expect(() => bob.decrypt(f1)).toThrow("Unexpected sequence number");

    // Valid f0 accepted
    expect(bob.decrypt(f0)).toEqual(new Uint8Array([1]));

    // Replay of f0 rejected
    expect(() => bob.decrypt(f0)).toThrow("Unexpected sequence number");

    // Tampered sequence header / AAD rejected
    const badSeq = new Uint8Array(f1);
    badSeq[8] = badSeq[8]! ^ 0xff;
    expect(() => bob.decrypt(badSeq)).toThrow();

    // Tampered ciphertext rejected
    const badCt = new Uint8Array(f1);
    badCt[badCt.length - 1] = badCt[badCt.length - 1]! ^ 0x01;
    expect(() => bob.decrypt(badCt)).toThrow();

    // Valid f1 still accepted after failed decrypts
    expect(bob.decrypt(f1)).toEqual(new Uint8Array([2]));
  });

  it("rejects all-zero X25519 low-order point", () => {
    const { raw: sessionId } = generateSessionId();
    const fakeHelloA = new Uint8Array(1 + 32 + 1184);
    fakeHelloA[0] = 0x01; // all-zero X25519 pk at bytes 1..33
    const validCommitment = toBase64Url(sha256(fakeHelloA.subarray(1)));
    expect(() =>
      completeResponderHandshake(sessionId, validCommitment, fakeHelloA),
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
