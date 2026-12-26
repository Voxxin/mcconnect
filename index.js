import net from "node:net";
import crypto from "node:crypto";

const PROTOCOL = {
  TRANSFER: 766, // 1.20.5: transfers, should_authenticate
  SESSION_ID: 776, // 26.2
  X25519: 778, // 26.4
};
const KEY_SERVER_ID = "server";
const FIXED_SALT = Buffer.alloc(24);
[3195254534265565831n, 8302438179253405948n, 6794457759077931664n].forEach(
  (n, i) => FIXED_SALT.writeBigInt64BE(n, i * 8),
);
const COLORS = [
  "black", "dark_blue", "dark_green", "dark_aqua", "dark_red", "dark_purple",
  "gold", "gray", "dark_gray", "blue", "green", "aqua", "red",
  "light_purple", "yellow", "white",
];

// --- 26.4 key exchange ---

/** Mirrors java.util.Random(Arrays.hashCode(digest)), returning both IVs. */
function deriveIvs(digest) {
  let hash = 1;
  for (const byte of digest) hash = (Math.imul(31, hash) + ((byte << 24) >> 24)) | 0;

  const mask = (1n << 48n) - 1n;
  let state = (BigInt(hash) ^ 0x5deece66dn) & mask;
  const out = Buffer.alloc(32);
  for (let i = 0; i < out.length; i += 4) {
    state = (state * 0x5deece66dn + 0xbn) & mask;
    out.writeInt32LE(Number(BigInt.asIntN(32, state >> 16n)), i);
  }
  return [out.subarray(0, 16), out.subarray(16)];
}

function deriveSessionKeys({ privateKey, serverDer, clientDer, username, salt, protocolVersion }) {
  const publicKey = crypto.createPublicKey({ key: clientDer, format: "der", type: "spki" });
  if (publicKey.asymmetricKeyType !== "x25519") throw new Error("Not an X25519 key");

  const shared = crypto.diffieHellman({ privateKey, publicKey });
  const hkdfSalt = Buffer.concat([salt, FIXED_SALT]);
  const names = `a=${KEY_SERVER_ID};b=${username}`;
  const derive = (label, length) =>
    Buffer.from(crypto.hkdfSync("sha256", shared, hkdfSalt, label, length));
  const hmac = (key, parts) =>
    crypto.createHmac("sha256", key).update(Buffer.concat(parts)).digest();

  const version = Buffer.alloc(4);
  version.writeInt32BE(protocolVersion);
  const plus = Buffer.from("+");

  const digest = hmac(derive(`verify;${names}`, 32), [
    version, plus, salt, plus, Buffer.from([1]), // 1 = should authenticate
    plus, Buffer.from(KEY_SERVER_ID), plus, serverDer,
    plus, Buffer.from(username), plus, clientDer,
  ]);
  const auth = hmac(derive(`authenticate;${names}`, 32), [serverDer, plus, clientDer]);
  const [toClientIv, toServerIv] = deriveIvs(digest);
  const params = `${names};protocol=${protocolVersion}`;

  return {
    digest,
    // base32hex of the first 25 bytes (40 chars, no padding)
    serverId: BigInt(`0x${auth.toString("hex", 0, 25)}`).toString(32).toUpperCase().padStart(40, "0"),
    outbound: { key: derive(`a_to_b;${params}`, 16), iv: toClientIv },
    inbound: { key: derive(`b_to_a;${params}`, 16), iv: toServerIv },
  };
}

// --- Encoding ---

/** Returns null if the buffer ends before the VarInt does. */
function readVarInt(buffer, offset = 0) {
  let value = 0;
  for (let size = 0; size < 5; size++) {
    const byte = buffer[offset + size];
    if (byte === undefined) return null;
    value |= (byte & 0x7f) << (7 * size);
    if (!(byte & 0x80)) return { value, size: size + 1 };
  }
  throw new Error("VarInt too big");
}

function varInt(value) {
  const bytes = [];
  do {
    const byte = value & 0x7f;
    value >>>= 7;
    bytes.push(value ? byte | 0x80 : byte);
  } while (value);
  return Buffer.from(bytes);
}

const byteArray = (data) => Buffer.concat([varInt(data.length), data]);
const string = (text) => byteArray(Buffer.from(text, "utf8"));
const bool = (value) => Buffer.from([value ? 1 : 0]);

class Reader {
  constructor(buffer) {
    this.buffer = buffer;
    this.offset = 0;
  }

  get remaining() {
    return this.buffer.length - this.offset;
  }

  varInt() {
    const result = readVarInt(this.buffer, this.offset);
    if (!result) throw new Error("Truncated packet");
    this.offset += result.size;
    return result.value;
  }

  bytes(length) {
    return this.buffer.subarray(this.offset, (this.offset += length));
  }

  byteArray() {
    return this.bytes(this.varInt());
  }

  string() {
    return this.byteArray().toString("utf8");
  }
}

/** Encodes a Mojang game profile for the Login Success packet. */
function gameProfile({ id, name, properties = [] }, protocolVersion) {
  const parts = [
    Buffer.from(id.replace(/-/g, ""), "hex"),
    string(name),
    varInt(properties.length),
  ];

  for (const { name, value, signature } of properties) {
    parts.push(string(name), string(value), bool(signature));
    if (signature) parts.push(string(signature));
  }

  // strict_error_handling (1.20.5 to 1.21.1)
  if (protocolVersion === 766 || protocolVersion === 767) parts.push(bool(false));
  if (protocolVersion >= PROTOCOL.SESSION_ID) parts.push(crypto.randomBytes(16));
  // options byte: no compression
  if (protocolVersion >= PROTOCOL.X25519) parts.push(bool(false));

  return Buffer.concat(parts);
}

// --- Connection ---

class Connection {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.state = "handshake"; // handshake | status | login | configuration
    this.protocolVersion = 0;
    this.serverAddress = "";
    this.verificationToken = null;
    this.keyExchange = null;
    this.pendingKeys = null;
    this.queue = Promise.resolve();
    this.username = null;
    this.gameProfile = null;
    this.cipher = null;
    this.decipher = null;
    this.redirectTarget = null;
  }

  append(data) {
    if (this.decipher) data = this.decipher.update(data);
    this.buffer = Buffer.concat([this.buffer, data]);
  }

  consume(size) {
    this.buffer = this.buffer.slice(size);
  }

  write(data) {
    if (this.cipher) data = this.cipher.update(data);
    this.socket.write(data);
  }
}

// --- MCConnect ---

/**
 * Lightweight Minecraft protocol server (1.7+ → latest).
 *
 * Handles handshake, status/ping, login, Mojang authentication,
 * encryption, and server transfers. Does not simulate gameplay.
 *
 * @example
 * const server = new MCConnect(25565)
 *   .onMOTD((protocol) => ({
 *     version: { name: "1.21", protocol },
 *     players: { max: 100, online: 0 },
 *     description: { text: "Hello world" },
 *   }))
 *   .onConnect((profile) => {
 *     console.log(`${profile.name} connected`);
 *     return "Server under maintenance.";
 *   });
 */
export default class MCConnect {
  #keys;
  #server;
  #motdHandler = null;
  #connectHandler = null;
  #redirectHandler = null;
  #pingMode = "online";
  #pingHandler = null;

  /** @param {number} [port=25565] */
  constructor(port = 25565) {
    this.#keys = crypto.generateKeyPairSync("rsa", {
      modulusLength: 1024,
      publicExponent: 65537,
      publicKeyEncoding: { type: "spki", format: "der" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    this.#server = net.createServer((socket) => this.#handleConnection(socket));
    this.#server.listen(port);
  }

  // --- Public API ---

  /**
   * Sets the server list status/MOTD handler.
   * @param {(protocolVersion: number) => object} handler
   * @returns {this}
   */
  onMOTD(handler) {
    this.#motdHandler = handler;
    return this;
  }

  /**
   * Called after successful Mojang authentication. Return a text component
   * to disconnect the client with a custom message.
   * @param {(profile: object, protocolVersion: number, serverAddress: string) => object|string|null} handler
   * @returns {this}
   */
  onConnect(handler) {
    this.#connectHandler = handler;
    return this;
  }

  /**
   * Called after authentication. Return `{ host, port }` to transfer the
   * client to another server (requires client protocol 766+), or `null`
   * to fall through to `onConnect`.
   * @param {(profile: object, protocolVersion: number, serverAddress: string) => {host: string, port: number, serverAddress: string}|null} handler
   * @returns {this}
   */
  onRedirect(handler) {
    this.#redirectHandler = handler;
    return this;
  }

  /**
   * @param {"online"|"pinging"} mode  `online` = immediate, `pinging` = 3–5s delay
   * @returns {this}
   */
  setPingMode(mode) {
    if (mode !== "online" && mode !== "pinging")
      throw new Error('Ping mode must be "online" or "pinging"');
    this.#pingMode = mode;
    return this;
  }

  /**
   * Custom ping handler. Return `"online"` or `"pinging"`.
   * @param {(payload: Buffer, protocolVersion: number, serverAddress: string) => "online"|"pinging"} handler
   * @returns {this}
   */
  onPing(handler) {
    this.#pingHandler = handler;
    return this;
  }

  /** @returns {Promise<void>} */
  close() {
    return new Promise((resolve) => this.#server.close(resolve));
  }

  // --- Connection handling ---

  #handleConnection(socket) {
    const connection = new Connection(socket);

    // Queue chunks so an await (Mojang) can't interleave packet handling
    socket.on("data", (data) => {
      connection.queue = connection.queue
        .then(() => {
          connection.append(data);
          return this.#process(connection);
        })
        .catch((err) => {
          console.error("Packet error:", err);
          this.#disconnect(connection, "Internal error");
        });
    });

    socket.on("error", (err) => {
      if (!/ECONNRESET|socket/.test(err.message)) {
        console.error("Connection error:", err);
      }
    });
  }

  async #process(connection) {
    let packet;
    while ((packet = this.#nextPacket(connection))) {
      await this.#handle(packet, connection);
    }
  }

  /** Takes one complete packet off the buffer, or returns null. */
  #nextPacket(connection) {
    const length = readVarInt(connection.buffer);
    if (!length) return null;
    const end = length.size + length.value;
    if (connection.buffer.length < end) return null;
    const reader = new Reader(connection.buffer.subarray(length.size, end));
    connection.consume(end);
    return { id: reader.varInt(), reader };
  }

  #handle({ id, reader }, connection) {
    switch (`${connection.state}:${id}`) {
      case "handshake:0":
        return this.#handshake(reader, connection);
      case "status:0":
        return this.#sendStatus(connection);
      case "status:1":
        return this.#ping(reader, connection);
      case "login:0":
        return this.#loginStart(reader, connection);
      case "login:1":
        return connection.protocolVersion >= PROTOCOL.X25519
          ? this.#keyResponse(reader, connection)
          : this.#encryptionResponse(reader, connection);
      case "login:3":
        return this.#loginAcknowledged(connection);
      case "login:5":
        return this.#optionsApplied(connection);
    }
  }

  /** Runs a user handler, logging instead of throwing. */
  #safely(label, handler, ...args) {
    try {
      return handler?.(...args);
    } catch (e) {
      console.error(`${label} handler error:`, e);
    }
  }

  // --- Handshake ---

  #handshake(reader, connection) {
    connection.protocolVersion = reader.varInt();
    connection.serverAddress = reader.string();
    reader.bytes(2); // port
    const nextState = reader.varInt();

    if (nextState === 1) connection.state = "status";
    else if (nextState === 2 || nextState === 3) connection.state = "login";
    else this.#disconnect(connection, "Bad handshake");
  }

  // --- Status ---

  #sendStatus(connection) {
    const { protocolVersion } = connection;
    const response = {
      version: { name: "1.21", protocol: protocolVersion },
      players: { max: 0, online: 0, sample: [] },
      description: { text: "Minecraft Server" },
      ...(this.#motdHandler?.(protocolVersion) ?? {}),
    };
    response.description = this.#normalizeDescription(response.description);
    this.#send(connection, 0x00, string(JSON.stringify(response)));
  }

  #ping(reader, connection) {
    const payload = reader.bytes(reader.remaining);
    const mode = this.#pingHandler
      ? (this.#safely("Ping", this.#pingHandler, payload,
          connection.protocolVersion, connection.serverAddress) ?? this.#pingMode)
      : this.#pingMode;

    const pong = (data) => {
      if (!connection.socket.destroyed) this.#send(connection, 0x01, data);
    };
    if (mode === "online") pong(payload);
    else setTimeout(pong, 3000 + Math.random() * 2000, Buffer.alloc(8));
  }

  // --- Login ---

  #loginStart(reader, connection) {
    connection.username = reader.string();
    const { protocolVersion } = connection;

    if (protocolVersion >= PROTOCOL.X25519) {
      const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
      const serverDer = publicKey.export({ type: "spki", format: "der" });
      const salt = crypto.randomBytes(8);
      connection.keyExchange = { privateKey, serverDer, salt };
      return this.#send(connection, 0x01,
        salt, string(KEY_SERVER_ID), byteArray(serverDer), bool(true));
    }

    connection.verificationToken = crypto.randomBytes(4);
    this.#send(connection, 0x01,
      string(""),
      byteArray(this.#keys.publicKey),
      byteArray(connection.verificationToken),
      // should_authenticate
      ...(protocolVersion >= PROTOCOL.TRANSFER ? [bool(true)] : []),
    );
  }

  /** RSA login, used before 26.4. */
  async #encryptionResponse(reader, connection) {
    const decrypt = (data) =>
      crypto.privateDecrypt(
        { key: this.#keys.privateKey, padding: crypto.constants.RSA_PKCS1_PADDING },
        data,
      );
    const secret = decrypt(reader.byteArray());

    if (reader.remaining) {
      const token = reader.byteArray();
      if (token.length && !decrypt(token).equals(connection.verificationToken)) {
        return this.#disconnect(connection, "Bad token");
      }
    }

    if (!(await this.#authenticate(connection, this.#hash(secret)))) return;

    const aes = { key: secret, iv: secret };
    this.#enableEncryption(connection, aes, aes);
    this.#finishLogin(connection);
  }

  /** X25519 login, used from 26.4. */
  async #keyResponse(reader, connection) {
    const exchange = connection.keyExchange;
    if (!exchange) return this.#disconnect(connection, "Unexpected key packet");
    connection.keyExchange = null;

    const clientDer = reader.byteArray();
    const signature = reader.bytes(32);
    const keys = deriveSessionKeys({
      ...exchange,
      clientDer,
      username: connection.username,
      protocolVersion: connection.protocolVersion,
    });

    if (signature.length !== 32 || !crypto.timingSafeEqual(signature, keys.digest)) {
      return this.#disconnect(connection, "Bad signature");
    }

    if (!(await this.#authenticate(connection, keys.serverId))) return;

    connection.pendingKeys = keys;
    this.#send(connection, 0x06, bool(true)); // apply_options: encryption
  }

  #optionsApplied(connection) {
    const keys = connection.pendingKeys;
    if (!keys) return;
    connection.pendingKeys = null;
    this.#enableEncryption(connection, keys.outbound, keys.inbound);
    this.#finishLogin(connection);
  }

  /** Loads the profile from Mojang. Disconnects and returns false on failure. */
  async #authenticate(connection, serverId) {
    const query = new URLSearchParams({ username: connection.username, serverId });
    try {
      const res = await fetch(
        `https://sessionserver.mojang.com/session/minecraft/hasJoined?${query}`,
      );
      if (res.status !== 200) throw new Error(`Mojang API: ${res.status}`);
      connection.gameProfile = await res.json();
      return true;
    } catch {
      this.#disconnect(connection, "Authentication failed");
      return false;
    }
  }

  #finishLogin(connection) {
    const { protocolVersion, serverAddress } = connection;
    const args = [connection.gameProfile, protocolVersion, serverAddress];

    if (protocolVersion >= PROTOCOL.TRANSFER) {
      const target = this.#safely("Redirect", this.#redirectHandler, ...args);
      if (target?.host && typeof target.port === "number") {
        connection.redirectTarget = target;
        return this.#send(connection, 0x02,
          gameProfile(connection.gameProfile, protocolVersion));
      }
    }

    const message = this.#safely("Connect", this.#connectHandler, ...args);
    this.#disconnect(connection, message ?? "Disconnected.");
  }

  #loginAcknowledged(connection) {
    connection.state = "configuration";
    const target = connection.redirectTarget;
    if (!target) return;

    const is264 = connection.protocolVersion >= PROTOCOL.X25519;
    this.#send(connection, is264 ? 0x0c : 0x0b,
      string(target.host),
      varInt(target.port),
      ...(is264 ? [varInt(0)] : []), // empty property map
    );
    this.#close(connection);
  }

  // --- Crypto ---

  /** Minecraft's signed hex SHA-1 (the server ID is empty). */
  #hash(secret) {
    const hex = crypto.createHash("sha1")
      .update(secret)
      .update(this.#keys.publicKey)
      .digest("hex");
    return BigInt.asIntN(160, BigInt(`0x${hex}`)).toString(16);
  }

  #enableEncryption(connection, outbound, inbound) {
    connection.cipher = crypto.createCipheriv("aes-128-cfb8", outbound.key, outbound.iv);
    connection.decipher = crypto.createDecipheriv("aes-128-cfb8", inbound.key, inbound.iv);
  }

  // --- Send / Disconnect ---

  #send(connection, id, ...parts) {
    connection.write(byteArray(Buffer.concat([varInt(id), ...parts])));
  }

  #disconnect(connection, reason) {
    const json = JSON.stringify(this.#normalizeDescription(reason));
    this.#send(connection, 0x00, string(json));
    this.#close(connection);
  }

  #close(connection) {
    setTimeout(() => connection.socket.end(), 100);
  }

  // --- Description normalization ---

  #normalizeDescription(description) {
    if (!description) return { text: "Minecraft Server" };
    if (typeof description === "string")
      return this.#parseColorCodes(description);

    const normalized = { text: "", ...description };

    if (
      normalized.color?.startsWith?.("#") &&
      !/^#[0-9A-Fa-f]{6}$/.test(normalized.color)
    ) {
      normalized.color = "white";
    }

    if (this.#countNewlines(normalized) > 1)
      return this.#limitNewlines(normalized, true);
    return normalized;
  }

  #parseColorCodes(input) {
    const parts = [];
    let current = { text: "" };

    for (let i = 0; i < input.length; i++) {
      if (input[i] === "§" && i + 1 < input.length) {
        if (current.text) parts.push(current);
        const code = input[++i].toLowerCase();
        const color = /[0-9a-f]/.test(code) && COLORS[parseInt(code, 16)];
        current = { text: "", ...(color && { color }) };
      } else {
        current.text += input[i];
      }
    }

    if (current.text) parts.push(current);
    return parts.length === 1 ? parts[0] : { text: "", extra: parts };
  }

  #countNewlines(component) {
    if (typeof component === "string")
      return (component.match(/\n/g) ?? []).length;
    let count = (component.text?.match?.(/\n/g) ?? []).length;
    if (Array.isArray(component.extra))
      count += component.extra.reduce((n, c) => n + this.#countNewlines(c), 0);
    return count;
  }

  #limitNewlines(component, allowFirst = true) {
    if (typeof component === "string") {
      if (!allowFirst) return component.replace(/\n/g, " ");
      const parts = component.split("\n");
      return parts.length <= 2
        ? component
        : `${parts[0]}\n${parts.slice(1).join(" ")}`;
    }
    const result = { ...component };
    if (result.text) {
      result.text = this.#limitNewlines(result.text, allowFirst);
      if (result.text.includes("\n")) allowFirst = false;
    }
    if (Array.isArray(result.extra))
      result.extra = result.extra.map((c) =>
        this.#limitNewlines(c, allowFirst),
      );
    return result;
  }
}