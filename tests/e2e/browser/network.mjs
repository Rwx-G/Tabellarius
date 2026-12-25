// The rest of the world, as the browsers see it: every name has an address,
// every address answers on the ports of the web, and all that is asked is
// written down, whatever its address and its port.
import { createSocket } from "node:dgram";
import { constants, openSync, readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { Socket } from "node:net";
import { networkInterfaces } from "node:os";
import { createInterface } from "node:readline";

const ADDRESS_OF_THE_WORLD = "192.0.2.1";
const TYPE_A = 1;

/** The name and the type a DNS query asks for, and where the question ends. */
function question(query) {
  const labels = [];
  let at = 12;
  while (query[at] !== 0) {
    labels.push(query.toString("latin1", at + 1, at + 1 + query[at]));
    at += query[at] + 1;
  }
  return { name: labels.join(".").toLowerCase(), type: query.readUInt16BE(at + 1), end: at + 5 };
}

/** The answer to `query`: `address`, or that there is nothing of this type. */
function answer(query, { type, end }, address) {
  const head = Buffer.from(query.subarray(0, end));
  head.writeUInt16BE(0x8580, 2);
  const has = type === TYPE_A;
  head.writeUInt16BE(has ? 1 : 0, 6);
  head.writeUInt32BE(0, 8);
  // Of no time to live, so that a name is asked for each time.
  const record = [0xc0, 12, 0, TYPE_A, 0, 1, 0, 0, 0, 0, 0, 4, ...address.split(".").map(Number)];
  return has ? Buffer.concat([head, Buffer.from(record)]) : head;
}

/**
 * Starts the nameserver and the servers of every other address. `ours` has the
 * addresses of the names that are not of the rest of the world, and `shown` the
 * page of each site this container is, by its name. Such a site has the address
 * of the container: Chromium lets no page of the Internet, nor one that was
 * handed to it, open a frame of a private address, which the server has here.
 * `expected` has the other places the browsers may turn to, as `address:port`.
 * Gives a function that returns what was asked since it was last called.
 */
export async function startTheWorld(ours, shown, expected) {
  let seen = [];
  const interfaces = Object.values(networkInterfaces()).flat();
  const own = interfaces.find(({ family, internal }) => family === "IPv4" && !internal).address;
  const names = createSocket("udp4");
  names.on("message", (query, peer) => {
    const asked = question(query);
    const address = shown.has(asked.name) ? own : ours[asked.name];
    if (!address) seen.push({ kind: "name", what: asked.name });
    names.send(answer(query, asked, address ?? ADDRESS_OF_THE_WORLD), peer.port, peer.address);
  });
  await new Promise((bound) => names.bind(53, "127.0.0.1", bound));

  // What tcpdump saw: every connection that starts, and every datagram.
  const known = new Set([...expected, `${own}:443`, "127.0.0.1:53"]);
  // As a socket: a thread that reads a file which gives nothing more would keep
  // the process from ending. Open for both ways, it has no end.
  const ways = constants.O_RDWR | constants.O_NONBLOCK;
  const input = new Socket({ fd: openSync("/tmp/wire", ways), readable: true, writable: false });
  const wire = createInterface({ input });
  let isWatched = false;
  wire.on("line", (line) => {
    const place = / IP6? \S+ > (\S+)\.(\d+): /.exec(line);
    if (!place) return;
    isWatched = true;
    const [, address, port] = place;
    const what = address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
    const isAnswer = / IP6? 127\.0\.0\.1\.53 > /.test(line);
    // It passes the loopback twice, out and in.
    const isTold = seen.some((event) => event.kind === "connection" && event.what === what);
    if (!known.has(what) && !isAnswer && !isTold) seen.push({ kind: "connection", what });
  });

  const answered = (scheme) => (request, response) => {
    const url = `${scheme}://${request.headers.host}${request.url}`;
    const { method, headers } = request;
    if (scheme === "https" && request.url === "/" && shown.has(request.headers.host)) {
      seen.push({ kind: "page", what: url, method, headers, body: "" });
      response.setHeader("content-type", "text/html; charset=utf-8");
      response.end(shown.get(request.headers.host));
      return;
    }
    let body = "";
    request.on("data", (bytes) => (body += bytes));
    request.on("end", () => seen.push({ kind: "request", what: url, method, headers, body }));
    const isScript = /\.js$/.test(request.url);
    response.setHeader("content-type", isScript ? "text/javascript" : "text/html");
    response.setHeader("access-control-allow-origin", "*");
    response.end(isScript ? "alert('a script came from outside')" : "<!DOCTYPE html>elsewhere");
  };
  const key = { key: readFileSync("/tmp/anywhere.key"), cert: readFileSync("/tmp/anywhere.pem") };
  for (const [port, server] of [
    [80, http.createServer(answered("http"))],
    [443, https.createServer(key, answered("https"))],
  ]) {
    server.on("connection", (socket) => socket.on("error", () => {}));
    server.on("tlsClientError", () => {});
    await new Promise((bound) => server.listen(port, "::", bound));
  }
  // Nothing is seen of a watch that does not run.
  const deadline = Date.now() + 10_000;
  while (!isWatched) {
    if (Date.now() > deadline) throw new Error(readFileSync("/tmp/wire.log", "utf8"));
    await new Promise((done) => createSocket("udp4").send("?", 9, ADDRESS_OF_THE_WORLD, done));
    await new Promise((done) => setTimeout(done, 100));
  }
  seen = [];
  return () => {
    const before = seen;
    seen = [];
    return before;
  };
}
