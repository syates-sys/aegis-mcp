/**
 * Dual-mode JSON-RPC stdio stream framer.
 * Transparently supports both:
 *   1. Newline-delimited JSON-RPC (`{...}\n`)
 *   2. LSP / MCP `Content-Length: N\r\n\r\n{...}` framing
 */
const MAX_FRAME_BYTES = 16 * 1024 * 1024; // 16 MiB DoS cap

export class JsonRpcStreamFramer {
  private buffer = Buffer.alloc(0);
  private sawContentLength = false;

  constructor(private readonly onMessage: (rawJson: string, useContentLength: boolean) => void) {}

  get prefersContentLength(): boolean {
    return this.sawContentLength;
  }

  push(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    if (this.buffer.length > MAX_FRAME_BYTES * 2) {
      this.buffer = Buffer.alloc(0);
      return;
    }
    this.drain(false);
  }

  end(): void {
    this.drain(true);
  }

  private drain(flushRemainder: boolean): void {
    while (this.buffer.length > 0) {
      let offset = 0;
      while (
        offset < this.buffer.length &&
        (this.buffer[offset] === 0x20 ||
          this.buffer[offset] === 0x09 ||
          this.buffer[offset] === 0x0a ||
          this.buffer[offset] === 0x0d)
      ) {
        offset++;
      }
      if (offset > 0) this.buffer = this.buffer.subarray(offset);
      if (this.buffer.length === 0) break;

      const probe = this.buffer.subarray(0, 16).toString("latin1").toLowerCase();
      // Wait for more bytes if a partial "Content-Length:" / "Content-Type:" header arrived across tiny chunks
      if (
        !flushRemainder &&
        probe.length < 15 &&
        ("content-length:".startsWith(probe) || "content-type:".startsWith(probe))
      ) {
        break;
      }
      if (probe.startsWith("content-length:") || probe.startsWith("content-type:")) {
        this.sawContentLength = true;
        const crlfIdx = this.buffer.indexOf("\r\n\r\n");
        const lfIdx = this.buffer.indexOf("\n\n");
        let sepIdx = -1;
        let sepLen = 4;
        if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx < lfIdx)) {
          sepIdx = crlfIdx;
          sepLen = 4;
        } else if (lfIdx !== -1) {
          sepIdx = lfIdx;
          sepLen = 2;
        }
        if (sepIdx === -1) break;
        const headerText = this.buffer.subarray(0, sepIdx).toString("latin1");
        const m = headerText.match(/content-length:\s*(\d+)/i);
        if (!m) {
          this.buffer = this.buffer.subarray(sepIdx + sepLen);
          continue;
        }
        const contentLen = Number(m[1]);
        if (!Number.isSafeInteger(contentLen) || contentLen < 0 || contentLen > MAX_FRAME_BYTES) {
          this.buffer = Buffer.alloc(0);
          break;
        }
        const bodyStart = sepIdx + sepLen;
        if (this.buffer.length < bodyStart + contentLen) break;
        const rawJson = this.buffer.subarray(bodyStart, bodyStart + contentLen).toString("utf8");
        this.buffer = this.buffer.subarray(bodyStart + contentLen);
        this.onMessage(rawJson, true);
      } else {
        const nlIdx = this.buffer.indexOf(0x0a);
        if (nlIdx === -1) {
          if (flushRemainder) {
            const line = this.buffer.toString("utf8").trim();
            this.buffer = Buffer.alloc(0);
            if (line) this.onMessage(line, false);
          }
          break;
        }
        const line = this.buffer.subarray(0, nlIdx).toString("utf8").trim();
        this.buffer = this.buffer.subarray(nlIdx + 1);
        if (line) this.onMessage(line, false);
      }
    }
  }
}

export function encodeJsonRpcFrame(payload: unknown, useContentLength: boolean): string {
  const body = JSON.stringify(payload);
  if (useContentLength) {
    const len = Buffer.byteLength(body, "utf8");
    return `Content-Length: ${len}\r\n\r\n${body}`;
  }
  return `${body}\n`;
}
