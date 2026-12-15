import { LIMITS, type ServerControlMsg } from "../../shared/protocol.js";

export interface RelayHandlers {
  onJoined: (msg: Extract<ServerControlMsg, { type: "joined" }>) => void;
  onPeerJoined: () => void;
  onPeerLeft: () => void;
  onBinaryFrame: (frame: Uint8Array) => void;
  onError: (message: string) => void;
  onClose: () => void;
}

export class RelayClient {
  private ws: WebSocket | null = null;
  private closed = false;

  constructor(
    private readonly roomId: string,
    private readonly handlers: RelayHandlers,
  ) {}

  connect(): void {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/ws`;
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    this.ws = ws;

    ws.addEventListener("open", () => {
      if (this.closed) {
        ws.close(1000);
        return;
      }
      ws.send(JSON.stringify({ type: "join", roomId: this.roomId }));
    });

    ws.addEventListener("message", (event) => {
      if (this.closed) return;

      if (typeof event.data === "string") {
        if (event.data.length > LIMITS.MAX_CONTROL_BYTES) {
          this.handlers.onError("Oversized control message");
          this.close();
          return;
        }
        let msg: ServerControlMsg;
        try {
          msg = JSON.parse(event.data) as ServerControlMsg;
        } catch {
          this.handlers.onError("Malformed server message");
          this.close();
          return;
        }
        switch (msg.type) {
          case "joined":
            this.handlers.onJoined(msg);
            break;
          case "peer_joined":
            this.handlers.onPeerJoined();
            break;
          case "peer_left":
            this.handlers.onPeerLeft();
            break;
          case "error":
            this.handlers.onError(`Relay error: ${msg.code}`);
            this.close();
            break;
        }
        return;
      }

      if (event.data instanceof ArrayBuffer) {
        if (event.data.byteLength > LIMITS.MAX_FRAME_BYTES) {
          this.handlers.onError("Oversized binary frame");
          this.close();
          return;
        }
        this.handlers.onBinaryFrame(new Uint8Array(event.data));
      }
    });

    ws.addEventListener("error", () => {
      if (!this.closed) {
        this.handlers.onError("WebSocket connection error");
      }
    });

    ws.addEventListener("close", () => {
      if (!this.closed) {
        this.closed = true;
        this.ws = null;
        this.handlers.onClose();
      }
    });
  }

  sendBinary(bytes: Uint8Array): void {
    if (this.closed || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error("Relay is not connected");
    }
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    this.ws.send(copy);
  }

  async waitForBackpressure(maxBufferedBytes = 1_048_576): Promise<void> {
    while (
      !this.closed &&
      this.ws &&
      this.ws.readyState === WebSocket.OPEN &&
      this.ws.bufferedAmount > maxBufferedBytes
    ) {
      await new Promise((r) => setTimeout(r, 15));
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.ws) {
      this.ws.close(1000, "CLIENT_CLOSED");
      this.ws = null;
    }
  }
}
