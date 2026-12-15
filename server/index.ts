import fs from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { WebSocket, WebSocketServer, type RawData } from "ws";
import {
  LIMITS,
  isValidRoomId,
  type ClientControlMsg,
  type PeerRole,
  type RelayErrorCode,
  type ServerControlMsg,
} from "../shared/protocol.js";

export interface RelayServerOptions {
  staticDir?: string;
  ttlMs?: number;
  maxMsgsPerWindow?: number;
  rateWindowMs?: number;
  maxRooms?: number;
  joinTimeoutMs?: number;
}

interface Room {
  peers: [WebSocket | null, WebSocket | null];
  timer: NodeJS.Timeout;
}

interface SocketMeta {
  roomId: string | null;
  slot: 0 | 1 | null;
  timestamps: number[];
  joinTimer: NodeJS.Timeout;
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

const SECURITY_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy":
    "default-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data:; style-src 'self'",
};

function sendJson(ws: WebSocket, msg: ServerControlMsg): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(msg));
  }
}

function sendErrorAndClose(ws: WebSocket, code: RelayErrorCode): void {
  sendJson(ws, { type: "error", code });
  ws.close(1008, code);
}

function rawDataByteLength(data: RawData): number {
  if (Buffer.isBuffer(data)) return data.byteLength;
  if (Array.isArray(data)) {
    return data.reduce((sum, buf) => sum + buf.byteLength, 0);
  }
  return data.byteLength;
}

function rawDataToString(data: RawData): string {
  if (Buffer.isBuffer(data)) return data.toString("utf8");
  if (Array.isArray(data)) return Buffer.concat(data).toString("utf8");
  return Buffer.from(data).toString("utf8");
}

function applySecurityHeaders(res: ServerResponse): void {
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(key, value);
  }
}

function serveStaticFile(
  req: IncomingMessage,
  res: ServerResponse,
  resolvedStaticDir: string | null,
): void {
  applySecurityHeaders(res);

  if (req.method !== "GET" && req.method !== "HEAD") {
    res.statusCode = 405;
    res.end();
    return;
  }

  const urlPath = (req.url ?? "/").split("?")[0] ?? "/";
  if (urlPath === "/health") {
    res.statusCode = 200;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.end('{"ok":true}');
    return;
  }

  if (!resolvedStaticDir) {
    res.statusCode = 404;
    res.end();
    return;
  }

  const relPath = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
  const target = path.resolve(resolvedStaticDir, relPath);
  if (
    target !== path.join(resolvedStaticDir, "index.html") &&
    !target.startsWith(resolvedStaticDir + path.sep)
  ) {
    res.statusCode = 403;
    res.end();
    return;
  }

  fs.readFile(target, (err, content) => {
    if (err) {
      res.statusCode = 404;
      res.end();
      return;
    }
    const ext = path.extname(target);
    res.statusCode = 200;
    res.setHeader("Content-Type", MIME_TYPES[ext] ?? "application/octet-stream");
    res.end(req.method === "HEAD" ? undefined : content);
  });
}

export function createRelayServer(options: RelayServerOptions = {}) {
  const ttlMs = options.ttlMs ?? LIMITS.ROOM_TTL_MS;
  const maxMsgs = options.maxMsgsPerWindow ?? LIMITS.RATE_MAX_MSGS;
  const rateWindowMs = options.rateWindowMs ?? LIMITS.RATE_WINDOW_MS;
  const maxRooms = options.maxRooms ?? LIMITS.MAX_ROOMS;
  const joinTimeoutMs = options.joinTimeoutMs ?? 10_000;
  const resolvedStaticDir =
    options.staticDir && fs.existsSync(options.staticDir)
      ? path.resolve(options.staticDir)
      : null;

  const rooms = new Map<string, Room>();
  const sockets = new WeakMap<WebSocket, SocketMeta>();

  const server = http.createServer((req, res) => {
    serveStaticFile(req, res, resolvedStaticDir);
  });

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: LIMITS.MAX_FRAME_BYTES,
  });

  function destroyRoom(roomId: string): void {
    const room = rooms.get(roomId);
    if (!room) return;
    clearTimeout(room.timer);
    rooms.delete(roomId);
    for (const peer of room.peers) {
      if (peer && peer.readyState === WebSocket.OPEN) {
        peer.close(1000, "ROOM_EXPIRED");
      }
    }
  }

  function detachSocket(ws: WebSocket): void {
    const meta = sockets.get(ws);
    if (!meta) return;
    clearTimeout(meta.joinTimer);
    if (!meta.roomId || meta.slot === null) return;

    const roomId = meta.roomId;
    const slot = meta.slot;
    meta.roomId = null;
    meta.slot = null;

    const room = rooms.get(roomId);
    if (!room) return;
    if (room.peers[slot] === ws) {
      room.peers[slot] = null;
    }

    const other = room.peers[slot === 0 ? 1 : 0];
    if (other) {
      sendJson(other, { type: "peer_left" });
    } else {
      clearTimeout(room.timer);
      rooms.delete(roomId);
    }
  }

  function isRateLimited(meta: SocketMeta): boolean {
    const now = Date.now();
    const cutoff = now - rateWindowMs;
    while (meta.timestamps.length > 0 && meta.timestamps[0]! <= cutoff) {
      meta.timestamps.shift();
    }
    if (meta.timestamps.length >= maxMsgs) {
      return true;
    }
    meta.timestamps.push(now);
    return false;
  }

  wss.on("connection", (ws: WebSocket) => {
    const joinTimer = setTimeout(() => {
      const meta = sockets.get(ws);
      if (meta && !meta.roomId) {
        ws.close(1008, "JOIN_TIMEOUT");
      }
    }, joinTimeoutMs);
    joinTimer.unref();

    sockets.set(ws, {
      roomId: null,
      slot: null,
      timestamps: [],
      joinTimer,
    });

    ws.on("message", (data: RawData, isBinary: boolean) => {
      const meta = sockets.get(ws);
      if (!meta) return;

      if (isRateLimited(meta)) {
        sendErrorAndClose(ws, "RATE_LIMIT");
        return;
      }

      if (!isBinary) {
        if (meta.roomId !== null) {
          sendErrorAndClose(ws, "INVALID_MSG");
          return;
        }
        if (rawDataByteLength(data) > LIMITS.MAX_CONTROL_BYTES) {
          sendErrorAndClose(ws, "PAYLOAD_TOO_LARGE");
          return;
        }
        let parsed: ClientControlMsg;
        try {
          parsed = JSON.parse(rawDataToString(data)) as ClientControlMsg;
        } catch {
          sendErrorAndClose(ws, "INVALID_MSG");
          return;
        }
        if (
          !parsed ||
          parsed.type !== "join" ||
          typeof parsed.roomId !== "string" ||
          !isValidRoomId(parsed.roomId)
        ) {
          sendErrorAndClose(ws, "INVALID_MSG");
          return;
        }

        let room = rooms.get(parsed.roomId);
        if (!room) {
          if (rooms.size >= maxRooms) {
            sendErrorAndClose(ws, "RATE_LIMIT");
            return;
          }
          const timer = setTimeout(() => destroyRoom(parsed.roomId), ttlMs);
          timer.unref();
          room = { peers: [null, null], timer };
          rooms.set(parsed.roomId, room);
        }

        let slot: 0 | 1;
        if (room.peers[0] === null) {
          slot = 0;
        } else if (room.peers[1] === null) {
          slot = 1;
        } else {
          sendErrorAndClose(ws, "ROOM_FULL");
          return;
        }

        clearTimeout(meta.joinTimer);
        room.peers[slot] = ws;
        meta.roomId = parsed.roomId;
        meta.slot = slot;

        const role: PeerRole = slot === 0 ? "A" : "B";
        const other = room.peers[slot === 0 ? 1 : 0];
        sendJson(ws, { type: "joined", role, peerPresent: other !== null });
        if (other) {
          sendJson(other, { type: "peer_joined" });
        }
        return;
      }

      if (meta.roomId === null || meta.slot === null) {
        sendErrorAndClose(ws, "INVALID_MSG");
        return;
      }
      if (rawDataByteLength(data) > LIMITS.MAX_FRAME_BYTES) {
        sendErrorAndClose(ws, "PAYLOAD_TOO_LARGE");
        return;
      }

      const room = rooms.get(meta.roomId);
      if (!room) return;
      const other = room.peers[meta.slot === 0 ? 1 : 0];
      if (other && other.readyState === WebSocket.OPEN) {
        if (other.bufferedAmount > 4 * 1024 * 1024) {
          sendErrorAndClose(ws, "RATE_LIMIT");
          return;
        }
        other.send(data, { binary: true });
      }
    });

    ws.on("close", () => detachSocket(ws));
    ws.on("error", () => detachSocket(ws));
  });

  server.on("upgrade", (req, socket, head) => {
    const pathname = (req.url ?? "").split("?")[0];
    if (pathname !== "/ws") {
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  });

  return {
    server,
    wss,
    roomCount: () => rooms.size,
    listen(port = 3000): Promise<number> {
      return new Promise((resolve) => {
        server.listen(port, () => {
          const addr = server.address();
          resolve(typeof addr === "object" && addr ? addr.port : port);
        });
      });
    },
    close(): Promise<void> {
      for (const roomId of [...rooms.keys()]) {
        destroyRoom(roomId);
      }
      return new Promise((resolve) => {
        wss.close(() => {
          server.close(() => resolve());
        });
      });
    },
  };
}

const isEntry =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntry) {
  const port = Number(process.env.PORT ?? 3000);
  const staticDir =
    process.env.NODE_ENV === "production"
      ? path.resolve(process.cwd(), "dist")
      : undefined;
  const relay = createRelayServer({ staticDir });
  relay.listen(port).then((boundPort) => {
    console.log(`Portal relay listening on port ${boundPort}`);
  });
}
