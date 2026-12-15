export const FRAME_TAG = {
  HELLO_A: 0x01,
  HELLO_B: 0x02,
  ENC_DATA: 0x03,
} as const;

export const INNER_TAG = {
  TEXT_SYNC: 0x10,
  FILE_META: 0x20,
  FILE_CHUNK: 0x21,
  FILE_DONE: 0x22,
  FILE_CANCEL: 0x23,
  PING_CONFIRM: 0x30,
} as const;

export const LIMITS = {
  ROOM_ID_BYTES: 16,
  ROOM_TTL_MS: 600_000,
  MAX_PEERS: 2,
  MAX_FRAME_BYTES: 262_208,
  CHUNK_BYTES: 245_760,
  MAX_FILE_BYTES: 262_144_000,
  MAX_CONTROL_BYTES: 256,
  RATE_MAX_MSGS: 120,
  RATE_WINDOW_MS: 1_000,
  MAX_ROOMS: 10_000,
} as const;

export type PeerRole = "A" | "B";

export type RelayErrorCode =
  | "ROOM_FULL"
  | "RATE_LIMIT"
  | "INVALID_MSG"
  | "PAYLOAD_TOO_LARGE";

export type ClientControlMsg = {
  type: "join";
  roomId: string;
};

export type ServerControlMsg =
  | { type: "joined"; role: PeerRole; peerPresent: boolean }
  | { type: "peer_joined" }
  | { type: "peer_left" }
  | { type: "error"; code: RelayErrorCode };

export type FileMeta = {
  fileId: string;
  name: string;
  size: number;
  chunkSize: number;
  totalChunks: number;
};

const ROOM_ID_RE = /^[A-Za-z0-9_-]{22}$/;

export function isValidRoomId(id: string): boolean {
  return ROOM_ID_RE.test(id);
}
