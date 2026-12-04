/* Minimal explicit-FTPS client for backup storage: AUTH TLS on port 21, encrypted data (PROT P), passive mode, binary.
   Only what backups need: make folders, upload a piece, download pieces, delete a file.
   Runs on Cloudflare's TCP sockets (cloudflare:sockets); tests pass a Node implementation of the same interface.
   Relative imports only: worker.ts (cron) bundles this outside Next. */

export type SocketLike = {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  opened: Promise<unknown>;
  close(): Promise<void>;
  startTls(): SocketLike;
};
export type Connect = (address: { hostname: string; port: number }, options: { secureTransport: "on" | "starttls" }) => SocketLike;
export type FtpsLogin = { host: string; port: number; user: string; password: string };

let override: Connect | undefined;
export const useConnect = (c: Connect | undefined) => (override = c); // tests

async function getConnect(): Promise<Connect> {
  if (override) return override;
  // left as-is by the Next bundler; workerd provides the module
  const mod = await import(/* webpackIgnore: true */ /* turbopackIgnore: true */ "cloudflare:sockets");
  return mod.connect as unknown as Connect;
}

const enc = new TextEncoder();
const REPLY_TIMEOUT = 60_000;

export class FtpError extends Error {
  code?: number;
  constructor(message: string, code?: number) {
    super(message);
    this.code = code;
  }
}

type Reply = { code: number; text: string };

class Control {
  private buf = "";
  private dec = new TextDecoder();
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private writer: WritableStreamDefaultWriter<Uint8Array>;
  readonly socket: SocketLike;
  constructor(socket: SocketLike) {
    this.socket = socket;
    this.reader = socket.readable.getReader();
    this.writer = socket.writable.getWriter();
  }
  release() {
    this.reader.releaseLock();
    this.writer.releaseLock();
  }
  private async line() {
    for (;;) {
      const i = this.buf.indexOf("\n");
      if (i >= 0) {
        const line = this.buf.slice(0, i).replace(/\r$/, "");
        this.buf = this.buf.slice(i + 1);
        return line;
      }
      const { value, done } = await this.reader.read();
      if (done) throw new FtpError("The FTP server closed the connection");
      this.buf += this.dec.decode(value, { stream: true });
    }
  }
  // "123 text" or a multi-line "123-…" block ending in "123 …"
  async reply(timeout = REPLY_TIMEOUT): Promise<Reply> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const read = (async () => {
      let first = await this.line();
      while (!/^\d{3}[ -]/.test(first)) first = await this.line();
      const lines = [first];
      if (first[3] === "-") {
        for (;;) {
          const l = await this.line();
          lines.push(l);
          if (l.startsWith(`${first.slice(0, 3)} `)) break;
        }
      }
      return { code: Number(first.slice(0, 3)), text: lines.join("\n") };
    })();
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new FtpError("The FTP server stopped answering")), timeout);
    });
    try {
      return await Promise.race([read, late]);
    } finally {
      clearTimeout(timer);
    }
  }
  async send(command: string) {
    await this.writer.write(enc.encode(`${command}\r\n`));
  }
  async cmd(command: string) {
    await this.send(command);
    return this.reply();
  }
}

const shown = (cmd: string) => (cmd.startsWith("PASS ") ? "PASS" : cmd);

function expect(r: Reply, cmd: string, ...ok: number[]) {
  if (!ok.includes(r.code)) throw new FtpError(`FTP server refused ${shown(cmd)}: ${r.text.split("\n").pop()}`, r.code);
  return r;
}

export class FtpsSession {
  private c: Control;
  private login: FtpsLogin;
  private connect: Connect;
  private constructor(c: Control, login: FtpsLogin, connect: Connect) {
    this.c = c;
    this.login = login;
    this.connect = connect;
  }

  static async open(login: FtpsLogin) {
    const connect = await getConnect();
    const plain = connect({ hostname: login.host, port: login.port }, { secureTransport: "starttls" });
    let c = new Control(plain);
    try {
      expect(await c.reply(30_000), "connect", 220);
      expect(await c.cmd("AUTH TLS"), "AUTH TLS", 234);
      c.release();
      c = new Control(plain.startTls());
      const user = expect(await c.cmd(`USER ${login.user}`), "USER", 230, 331);
      if (user.code === 331) {
        const pass = await c.cmd(`PASS ${login.password}`);
        if (pass.code === 530) throw new FtpError("The FTP server refused the login (530): check the username and password.", 530);
        expect(pass, "PASS", 230, 202);
      }
      expect(await c.cmd("PBSZ 0"), "PBSZ 0", 200);
      expect(await c.cmd("PROT P"), "PROT P", 200);
      expect(await c.cmd("TYPE I"), "TYPE I", 200);
    } catch (e) {
      await c.socket.close().catch(() => {});
      throw e;
    }
    return new FtpsSession(c, login, connect);
  }

  async close() {
    await this.c.cmd("QUIT").catch(() => {});
    await this.c.socket.close().catch(() => {});
  }

  // each folder on the way; "already there" (550) is fine
  async mkdirs(path: string) {
    const parts = path.split("/").filter(Boolean);
    for (let i = 1; i <= parts.length; i++) {
      const r = await this.c.cmd(`MKD ${parts.slice(0, i).join("/")}`);
      if (r.code !== 257 && r.code !== 550 && r.code !== 521) expect(r, "MKD", 257);
    }
  }

  // free bytes on the server (the AVBL extension, which Hetzner Storage Boxes have); null = not supported
  async available() {
    const r = await this.c.cmd("AVBL");
    const n = r.code === 213 ? Number(r.text.match(/^213 (\d+)/m)?.[1]) : NaN;
    return Number.isFinite(n) ? n : null;
  }

  async delete(path: string) {
    expect(await this.c.cmd(`DELE ${path}`), "DELE", 250);
  }

  // passive data connection, TLS from the start (PROT P). Ask EPSV first, PASV for older servers.
  // Always dials the control host: a server behind NAT may report an internal address in PASV.
  private async data() {
    let r = await this.c.cmd("EPSV");
    let port: number | undefined;
    if (r.code === 229) port = Number(r.text.match(/\(\|\|\|(\d+)\|\)/)?.[1]);
    else {
      r = expect(await this.c.cmd("PASV"), "PASV", 227);
      const n = r.text.match(/(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)/);
      if (n) port = Number(n[5]) * 256 + Number(n[6]);
    }
    if (!port) throw new FtpError(`FTP server gave no data port: ${r.text}`);
    return this.connect({ hostname: this.login.host, port }, { secureTransport: "on" });
  }

  private async done(cmd: string) {
    const r = await this.c.reply(5 * 60_000); // after a big transfer the server may still be writing to disk
    if (r.code !== 226 && r.code !== 250 && (r.code === 522 || /session/i.test(r.text))) throw new FtpError(`FTP server refused the encrypted data connection (${r.text}). It may require TLS session reuse, which Cloudflare can't do; use WebDAV instead.`, r.code);
    expect(r, cmd, 226, 250);
  }

  async upload(path: string, body: ReadableStream<Uint8Array>) {
    const data = await this.data();
    // STOR before touching the data socket: some servers only start TLS on it after the command
    const start = await this.c.cmd(`STOR ${path}`);
    if (start.code !== 150 && start.code !== 125) {
      await data.close().catch(() => {});
      await body.cancel().catch(() => {});
      expect(start, "STOR", 150, 125);
    }
    await body.pipeTo(data.writable);
    await this.done("STOR");
  }

  // pipes the file into `out` without closing it, so several files can follow each other
  async download(path: string, out: WritableStream<Uint8Array>) {
    const data = await this.data();
    const start = await this.c.cmd(`RETR ${path}`);
    if (start.code !== 150 && start.code !== 125) {
      await data.close().catch(() => {});
      expect(start, "RETR", 150, 125);
    }
    await data.readable.pipeTo(out, { preventClose: true });
    await this.done("RETR");
  }
}
