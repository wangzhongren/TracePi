// 第四阶段 · 独立测试页的只读结果流。仅推送该任务的结果；客户端发来的数据帧
// 一律忽略（只处理关闭与 ping），服务器不接收脚本、进程操作或文件路径。
import type { IncomingMessage, Server } from "node:http";
import type { Duplex } from "node:stream";
import { createHash } from "node:crypto";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME = 64 * 1024;

export function encodeFrame(opcode: number, payload: Buffer | string): Buffer {
  const data = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  const length = data.length;
  let header: Buffer;
  if (length < 126) {
    header = Buffer.alloc(2);
    header[1] = length;
  } else if (length < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(length, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(length), 2);
  }
  header[0] = 0x80 | opcode;
  return Buffer.concat([header, data]);
}

export function parseFrames(buffer: Buffer): { frames: { opcode: number; payload: Buffer }[]; rest: Buffer } {
  const frames: { opcode: number; payload: Buffer }[] = [];
  let offset = 0;
  while (buffer.length - offset >= 2) {
    const first = buffer[offset];
    const second = buffer[offset + 1];
    const opcode = first & 0x0f;
    const masked = (second & 0x80) !== 0;
    let length = second & 0x7f;
    let pointer = offset + 2;
    if (length === 126) {
      if (buffer.length < pointer + 2) break;
      length = buffer.readUInt16BE(pointer);
      pointer += 2;
    } else if (length === 127) {
      if (buffer.length < pointer + 8) break;
      length = Number(buffer.readBigUInt64BE(pointer));
      pointer += 8;
    }
    if (length > MAX_FRAME) {
      frames.push({ opcode: 8, payload: Buffer.alloc(0) });
      return { frames, rest: Buffer.alloc(0) };
    }
    let mask: Buffer | undefined;
    if (masked) {
      if (buffer.length < pointer + 4) break;
      mask = buffer.subarray(pointer, pointer + 4);
      pointer += 4;
    }
    if (buffer.length < pointer + length) break;
    const payload = Buffer.from(buffer.subarray(pointer, pointer + length));
    if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
    frames.push({ opcode, payload });
    offset = pointer + length;
  }
  return { frames, rest: buffer.subarray(offset) };
}

type Client = { socket: Duplex; caseId: string; closed: boolean };

export type TestStream = {
  publish: (caseId: string) => void;
  close: () => void;
  clientCount: () => number;
};

export function attachTestStream(options: {
  server: Server;
  path: string;
  authorize: (url: URL, req: IncomingMessage) => { ok: true; caseId: string } | { ok: false; reason: string };
  snapshot: (caseId: string) => unknown;
}): TestStream {
  const clients = new Set<Client>();
  const byCase = new Map<string, Set<Client>>();

  const reject = (socket: Duplex, status: number, reason: string) => {
    try {
      socket.write(
        "HTTP/1.1 " + status + " " + reason + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
      );
    } catch {
      /* Socket already gone. */
    }
    socket.destroy();
  };

  const send = (client: Client, text: string) => {
    if (client.closed) return;
    try {
      client.socket.write(encodeFrame(0x1, text));
    } catch {
      drop(client);
    }
  };

  const drop = (client: Client) => {
    if (client.closed) return;
    client.closed = true;
    clients.delete(client);
    const set = byCase.get(client.caseId);
    if (set) {
      set.delete(client);
      if (!set.size) byCase.delete(client.caseId);
    }
    try {
      client.socket.destroy();
    } catch {
      /* Ignore. */
    }
  };

  const deliver = (client: Client) => {
    let data: unknown;
    try {
      data = options.snapshot(client.caseId);
    } catch {
      send(client, JSON.stringify({ type: "error", message: "任务记录不可用。" }));
      return;
    }
    send(client, JSON.stringify({ type: "results", data }));
  };

  const ping = setInterval(() => {
    for (const client of clients) {
      if (client.closed) continue;
      try {
        client.socket.write(encodeFrame(0x9, ""));
      } catch {
        drop(client);
      }
    }
  }, 25000);
  ping.unref?.();

  options.server.on("upgrade", (req: IncomingMessage, socket: Duplex) => {
    let url: URL;
    try {
      url = new URL(req.url ?? "/", "http://127.0.0.1");
    } catch {
      return reject(socket, 400, "Bad Request");
    }
    if (url.pathname !== options.path) return reject(socket, 404, "Not Found");
    const verdict = options.authorize(url, req);
    if (!verdict.ok) return reject(socket, 403, "Forbidden");
    const key = req.headers["sec-websocket-key"];
    if (typeof key !== "string" || !key) return reject(socket, 400, "Bad Request");
    const accept = createHash("sha1")
      .update(key + GUID)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
        accept +
        "\r\n\r\n",
    );
    (socket as { setNoDelay?: (on: boolean) => void }).setNoDelay?.(true);
    const client: Client = { socket, caseId: verdict.caseId, closed: false };
    clients.add(client);
    let set = byCase.get(client.caseId);
    if (!set) byCase.set(client.caseId, (set = new Set()));
    set.add(client);
    let pending: Buffer = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk]);
      if (pending.length > MAX_FRAME * 4) return drop(client);
      const { frames, rest } = parseFrames(pending);
      pending = rest;
      for (const frame of frames) {
        if (frame.opcode === 8) {
          // Close: echo and end. Read-only service never accepts commands.
          try {
            socket.write(encodeFrame(0x8, frame.payload.subarray(0, 2)));
          } catch {
            /* Ignore. */
          }
          drop(client);
          return;
        }
        if (frame.opcode === 9) {
          try {
            socket.write(encodeFrame(0xa, frame.payload));
          } catch {
            drop(client);
            return;
          }
        }
        // Any other frame (text/binary/pong) is ignored: the stream is read-only.
      }
    });
    socket.on("error", () => drop(client));
    socket.on("close", () => drop(client));
    socket.on("end", () => drop(client));
    deliver(client);
  });

  return {
    publish(caseId: string) {
      const set = byCase.get(caseId);
      if (!set) return;
      for (const client of [...set]) deliver(client);
    },
    close() {
      clearInterval(ping);
      for (const client of [...clients]) drop(client);
    },
    clientCount: () => clients.size,
  };
}
