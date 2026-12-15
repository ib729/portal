import crypto from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { createRelayServer } from "../server/index.js";
import { LIMITS } from "../shared/protocol.js";

function randomRoomId(): string {
  return crypto.randomBytes(LIMITS.ROOM_ID_BYTES).toString("base64url");
}

function connectClient(port: number): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`);
    ws.once("open", () => resolve(ws));
    ws.once("error", reject);
  });
}

function nextMessage(ws: WebSocket): Promise<{ data: Buffer; isBinary: boolean }> {
  return new Promise((resolve, reject) => {
    ws.once("message", (data, isBinary) => {
      const buf = Buffer.isBuffer(data)
        ? data
        : Buffer.from(data as ArrayBuffer);
      resolve({ data: buf, isBinary });
    });
    ws.once("error", reject);
  });
}

describe("relay server", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it("pairs two peers, forwards opaque binary frames, and cleans up on leave", async () => {
    const relay = createRelayServer();
    const port = await relay.listen(0);
    cleanups.push(() => relay.close());

    const roomId = randomRoomId();
    const a = await connectClient(port);
    const b = await connectClient(port);
    cleanups.push(async () => {
      a.close();
      b.close();
    });

    const aJoinPromise = nextMessage(a);
    a.send(JSON.stringify({ type: "join", roomId }));
    const aJoined = JSON.parse((await aJoinPromise).data.toString("utf8"));
    expect(aJoined).toEqual({ type: "joined", role: "A", peerPresent: false });

    const aPeerJoinedPromise = nextMessage(a);
    const bJoinPromise = nextMessage(b);
    b.send(JSON.stringify({ type: "join", roomId }));

    const [aNotified, bJoined] = await Promise.all([
      aPeerJoinedPromise,
      bJoinPromise,
    ]);
    expect(JSON.parse(aNotified.data.toString("utf8"))).toEqual({
      type: "peer_joined",
    });
    expect(JSON.parse(bJoined.data.toString("utf8"))).toEqual({
      type: "joined",
      role: "B",
      peerPresent: true,
    });

    const payload = Buffer.from([0x01, 0xaa, 0xbb, 0xcc]);
    const bRecvPromise = nextMessage(b);
    a.send(payload, { binary: true });
    const received = await bRecvPromise;
    expect(received.isBinary).toBe(true);
    expect(received.data.equals(payload)).toBe(true);

    const aLeftPromise = nextMessage(a);
    b.close();
    expect(JSON.parse((await aLeftPromise).data.toString("utf8"))).toEqual({
      type: "peer_left",
    });

    const aClosed = new Promise<void>((resolve) => a.once("close", () => resolve()));
    a.close();
    await aClosed;
    await new Promise((r) => setTimeout(r, 20));
    expect(relay.roomCount()).toBe(0);
  });

  it("rejects a 3rd peer with ROOM_FULL", async () => {
    const relay = createRelayServer();
    const port = await relay.listen(0);
    cleanups.push(() => relay.close());

    const roomId = randomRoomId();
    const a = await connectClient(port);
    const b = await connectClient(port);
    const c = await connectClient(port);
    cleanups.push(async () => {
      a.close();
      b.close();
      c.close();
    });

    const aJoin = nextMessage(a);
    const aPeerJoined = new Promise<{ data: Buffer; isBinary: boolean }>((resolve) => {
      let count = 0;
      a.on("message", function handler(data, isBinary) {
        count++;
        if (count === 2) {
          a.off("message", handler);
          resolve({
            data: Buffer.isBuffer(data) ? data : Buffer.from(data as ArrayBuffer),
            isBinary,
          });
        }
      });
    });
    a.send(JSON.stringify({ type: "join", roomId }));
    await aJoin;

    const bJoin = nextMessage(b);
    b.send(JSON.stringify({ type: "join", roomId }));
    await Promise.all([bJoin, aPeerJoined]);

    const cErrPromise = nextMessage(c);
    const cClosePromise = new Promise<number>((resolve) =>
      c.once("close", (code) => resolve(code)),
    );
    c.send(JSON.stringify({ type: "join", roomId }));

    const errMsg = JSON.parse((await cErrPromise).data.toString("utf8"));
    expect(errMsg).toEqual({ type: "error", code: "ROOM_FULL" });
    expect(await cClosePromise).toBe(1008);
  });

  it("enforces payload size cap and rate limit", async () => {
    const relay = createRelayServer({ maxMsgsPerWindow: 4, rateWindowMs: 1_000 });
    const port = await relay.listen(0);
    cleanups.push(() => relay.close());

    const roomId = randomRoomId();
    const a = await connectClient(port);
    const b = await connectClient(port);
    cleanups.push(async () => {
      a.close();
      b.close();
    });

    const aJoin = nextMessage(a);
    const aPeerJoined = new Promise<{ data: Buffer; isBinary: boolean }>((resolve) => {
      let count = 0;
      a.on("message", function handler(data, isBinary) {
        count++;
        if (count === 2) {
          a.off("message", handler);
          resolve({
            data: Buffer.isBuffer(data) ? data : Buffer.from(data as ArrayBuffer),
            isBinary,
          });
        }
      });
    });
    a.send(JSON.stringify({ type: "join", roomId }));
    await aJoin;

    const bJoin = nextMessage(b);
    b.send(JSON.stringify({ type: "join", roomId }));
    await Promise.all([bJoin, aPeerJoined]);

    // Exceed maxMsgsPerWindow=4 (1 join already counted + 4 binary sends => 4th send hits limit)
    const errPromise = nextMessage(a);
    for (let i = 0; i < 4; i++) {
      a.send(Buffer.from([0x03, i]), { binary: true });
    }
    const err = JSON.parse((await errPromise).data.toString("utf8"));
    expect(err).toEqual({ type: "error", code: "RATE_LIMIT" });

    // Oversized binary payload (> MAX_FRAME_BYTES) terminates connection
    const oversized = Buffer.alloc(LIMITS.MAX_FRAME_BYTES + 1);
    const bClose = new Promise<void>((resolve) => b.once("close", () => resolve()));
    b.send(oversized, { binary: true });
    await bClose;
  });

  it("expires rooms after TTL", async () => {
    const relay = createRelayServer({ ttlMs: 60 });
    const port = await relay.listen(0);
    cleanups.push(() => relay.close());

    const roomId = randomRoomId();
    const a = await connectClient(port);
    cleanups.push(async () => a.close());

    const aJoin = nextMessage(a);
    const aClose = new Promise<number>((resolve) =>
      a.once("close", (code) => resolve(code)),
    );
    a.send(JSON.stringify({ type: "join", roomId }));
    await aJoin;

    expect(await aClose).toBe(1000);
    expect(relay.roomCount()).toBe(0);
  });
});
