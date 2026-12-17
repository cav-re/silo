// Builds: the tag and build a listing names, and the build a sandbox records.

import assert from "node:assert/strict";
import { test } from "node:test";

import { toSandboxInfo } from "../dist/sandbox.js";
import { TemplateBuilder, toTemplateInfo } from "../dist/template.js";
import { fakeBurrow } from "./helpers.mjs";

const digest = `sha256:${"ab".repeat(32)}`;

test("a listing names the tag and the build it resolves to", () => {
  const info = toTemplateInfo({ name: "t", tag: "v1", digest, status: "ready" });
  assert.deepEqual([info.tag, info.digest, info.status], ["v1", digest, "ready"]);
  assert.equal(toSandboxInfo({ id: "s", buildDigest: digest }).buildDigest, digest);
});

test("a disk import names the disk, its node, its OS and the TPM", () => {
  const request = new TemplateBuilder()
    .fromDisk("win.raw", "node_a", { guestOs: "windows", tpm: true })
    .toRequest("win11", {});
  assert.deepEqual(
    [request.from, request.fromDisk, request.nodeId, request.guestOs, request.isAgentInstalled, request.isTpm],
    ["", "win.raw", "node_a", "windows", false, true],
  );
});

test("a Windows build names the edition and its options", () => {
  const request = new TemplateBuilder()
    .fromTemplate("base")
    .fromWindows("win11-iot-ltsc", {
      isoUrl: "https://example.com/win11.iso",
      isoSha256: "ab".repeat(32),
      productKey: "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
      rdp: true,
      autologon: true,
      tpm: true,
      display: { width: 1920, height: 1080 },
    })
    .toRequest("win11", { diskMib: 65536 });
  assert.equal(request.from, "");
  assert.equal(request.nodeId, "");
  assert.deepEqual(
    [request.windows.edition, request.windows.isoUrl, request.windows.productKey],
    ["win11-iot-ltsc", "https://example.com/win11.iso", "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"],
  );
  assert.deepEqual([request.windows.isRdpEnabled, request.windows.isAutologon], [true, true]);
  assert.deepEqual([request.isTpm, request.diskMib], [true, 65536]);
  assert.deepEqual(request.display, { width: 1920, height: 1080 });

  const fromFile = new TemplateBuilder()
    .fromWindows("server-2022", { isoFile: "server.iso", node: "node_a" })
    .toRequest("win2022", {});
  assert.deepEqual([fromFile.windows.isoFile, fromFile.nodeId], ["server.iso", "node_a"]);
  assert.equal(
    new TemplateBuilder().fromWindows("server-2022").fromImage("alpine").toRequest("t", {}).windows,
    undefined,
  );
});

test("a Linux disk import can install the agent, and a listing names the kind", () => {
  const request = new TemplateBuilder()
    .fromDisk("noble.raw", "node_a", { guestOs: "linux", installAgent: true })
    .toRequest("noble", {});
  assert.deepEqual(
    [request.guestOs, request.isAgentInstalled, request.boot],
    ["linux", true, ""],
  );
  const info = toTemplateInfo({ name: "noble", guestOs: "linux", kind: "disk", boot: "kernel" });
  assert.deepEqual([info.guestOs, info.kind, info.boot], ["linux", "disk", "kernel"]);
});

test("a Linux disk import names its boot method", () => {
  const request = new TemplateBuilder()
    .fromDisk("noble.raw", "node_a", { guestOs: "linux", boot: "firmware" })
    .toRequest("noble", { hypervisor: "cloud-hypervisor" });
  assert.deepEqual([request.boot, request.hypervisor], ["firmware", "cloud-hypervisor"]);
});

test("a disk import asks for a display and a sandbox reports it", () => {
  const request = new TemplateBuilder()
    .fromDisk("win.raw", "node_a", { guestOs: "windows", display: { width: 1280, height: 800 } })
    .toRequest("win22", {});
  assert.deepEqual(request.display, { width: 1280, height: 800 });
  assert.equal(
    new TemplateBuilder().fromDisk("win.raw", "node_a", { guestOs: "windows" }).toRequest("win22", {}).display,
    undefined,
  );
  assert.deepEqual(toSandboxInfo({ id: "s", display: { width: 1920, height: 1080 } }).display, {
    width: 1920,
    height: 1080,
  });
  assert.equal(toSandboxInfo({ id: "s" }).display, null);
});

test("an image build asks for a display", () => {
  const request = new TemplateBuilder()
    .fromImage("debian:12")
    .withDisplay({ width: 1024, height: 768 })
    .toRequest("desk", {});
  assert.deepEqual([request.fromImage, request.display], ["debian:12", { width: 1024, height: 768 }]);
});

test("a build asks for the labels its node must carry", () => {
  const builder = new TemplateBuilder().fromTemplate("node").runCmd("npm ci");
  assert.deepEqual(builder.toRequest("app", { nodeLabels: { role: "build" } }).nodeLabels, { role: "build" });
  assert.deepEqual(builder.toRequest("app", {}).nodeLabels, {});
});

test("a build names its registry secrets once each", () => {
  const builder = new TemplateBuilder().fromImage("ghcr.io/acme/app:1", { registrySecret: "ghcr" });
  const request = builder.toRequest("app", { lessee: "acme", registrySecrets: ["ghcr", "quay"] });
  assert.deepEqual(request.registrySecrets, ["ghcr", "quay"]);
  assert.equal(request.lessee, "acme");
  assert.deepEqual(builder.fromTemplate("base").toRequest("app", {}).registrySecrets, []);
});

test("a registry secret is stored as a registry credential", async () => {
  const calls = [];
  const burrow = fakeBurrow({
    unary: async (method, request) => {
      calls.push([method, request]);
      return {};
    },
  });
  await burrow.setRegistrySecret(
    "ghcr",
    { registry: "ghcr.io", username: "bot", password: "tok" },
    { lessee: "acme" },
  );
  const [method, request] = calls[0];
  assert.equal(method, "SetSecret");
  assert.equal(request.isRegistryCredential, true);
  assert.equal(request.lessee, "acme");
  assert.deepEqual(JSON.parse(request.value), { registry: "ghcr.io", username: "bot", password: "tok" });
});
