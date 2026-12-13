// Constructing a `Transport` never blocks on the network (grpc-js dials
// lazily), so these check the "should this even try to connect" decision
// on its own, without a server behind it.

import assert from "node:assert/strict";
import { test } from "node:test";

import { EventEmitter } from "node:events";

import { Direct, Transport, renewIn } from "../dist/transport.js";

/** Constructs a transport and closes the channel it opened. */
function transport(options) {
  const t = new Transport(options);
  t.close();
  return t;
}

test("an api key over a bare endpoint with no scheme is refused", () => {
  assert.throws(
    () => transport({ endpoint: "orchestrator.example.com:7070", apiKey: "secret" }),
    /plaintext/,
  );
});

test("an api key to localhost is fine with no tls option", () => {
  assert.doesNotThrow(() =>
    transport({ endpoint: "localhost:7070", apiKey: "secret" }),
  );
  assert.doesNotThrow(() =>
    transport({ endpoint: "127.0.0.1:7070", apiKey: "secret" }),
  );
});

test("an explicit tls choice is always honoured, api key or not", () => {
  assert.doesNotThrow(() =>
    transport({
      endpoint: "orchestrator.example.com:7070",
      apiKey: "secret",
      tls: false,
    }),
  );
  assert.doesNotThrow(() =>
    transport({
      endpoint: "orchestrator.example.com:7070",
      apiKey: "secret",
      tls: true,
    }),
  );
});

test("an explicit http scheme is treated as the caller's own choice", () => {
  assert.doesNotThrow(() =>
    transport({ endpoint: "http://orchestrator.example.com:7070", apiKey: "secret" }),
  );
});

test("an https endpoint needs no api-key opt-in", () => {
  assert.doesNotThrow(() =>
    transport({ endpoint: "https://orchestrator.example.com", apiKey: "secret" }),
  );
});

test("no api key at all is never refused, plaintext or not", () => {
  assert.doesNotThrow(() =>
    transport({ endpoint: "orchestrator.example.com:7070" }),
  );
});

test("the route decides where exec and files go", () => {
  const direct = new Transport({ endpoint: "localhost:7070" });
  assert.notEqual(direct.route("sbx_a"), direct);
  const relayed = new Transport({ endpoint: "localhost:7070", route: "orchestrator" });
  assert.equal(relayed.route("sbx_a"), relayed);
  direct.close();
  relayed.close();
});

test("an unknown route is refused", () => {
  assert.throws(() => new Transport({ endpoint: "localhost:7070", route: "sideways" }));
});

test("a token is renewed 30 s before it expires, or halfway through a shorter life", () => {
  assert.equal(renewIn(300_000, 0), 270_000);
  assert.equal(renewIn(20_000, 0), 10_000);
  assert.equal(renewIn(1_000, 2_000), 0);
});

/** A Direct over a fake orchestrator that issues short tokens, and what its stream is sent. */
function renewing() {
  let issued = 0;
  const writes = [];
  const call = Object.assign(new EventEmitter(), {
    write: (message) => writes.push(message),
    end: () => writes.push("end"),
    cancel: () => {},
  });
  const transport = {
    timeoutMs: 1_000,
    unary: async () => ({
      endpoint: "http://node:7073",
      token: `token-${issued++}`,
      expiresAtUnixMs: Date.now() + 200,
      sandboxId: "sbx_a",
    }),
    nodeClient: () => ({ Exec: () => call }),
  };
  return { direct: new Direct(transport, "sbx_a"), call, writes };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test("an open direct stream is sent a fresh token before the one in force expires", async () => {
  const { direct, call, writes } = renewing();
  const stream = direct.duplex("Exec");
  stream.write({ start: { sandboxId: "sbx_a" } });
  await sleep(350);
  const renewals = writes.filter((message) => message.renew).map((message) => message.renew.token);
  assert.deepEqual(renewals.slice(0, 2), ["token-1", "token-2"]);
  call.emit("status", {});
});

test("a stream whose request side is ended is not renewed", async () => {
  const { direct, writes } = renewing();
  const stream = direct.duplex("Exec");
  stream.write({ start: { sandboxId: "sbx_a" } });
  stream.end();
  await sleep(250);
  assert.equal(writes.filter((message) => message.renew).length, 0);
});
