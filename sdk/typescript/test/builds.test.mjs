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

test("one image reference is an image and several a Kit set", () => {
  const request = new TemplateBuilder().fromImage("alpine:3.20").toRequest("t", {});
  assert.deepEqual(request.image, { refs: ["alpine:3.20"], registrySecrets: [] });
  for (const other of ["disk", "template", "ipsw", "windows"]) assert.equal(request[other], undefined);
  const kits = new TemplateBuilder()
    .fromImage(["kit/a:1", "kit/b:1"], { registrySecrets: ["ghcr", "quay"] })
    .toRequest("t", { lessee: "acme" });
  assert.deepEqual(kits.image, { refs: ["kit/a:1", "kit/b:1"], registrySecrets: ["ghcr", "quay"] });
  assert.equal(kits.lessee, "acme");
});

test("a disk file names its node and a disk URL none", () => {
  const request = new TemplateBuilder()
    .fromDisk("win.raw", { node: "node_a", guestOs: "windows", sha256: "ab".repeat(32) })
    .toRequest("win11", { tpm: true });
  assert.deepEqual(request.disk, {
    file: "win.raw",
    url: "",
    sha256: "ab".repeat(32),
    guestOs: "windows",
    boot: "",
    isAgentInstalled: false,
  });
  assert.deepEqual([request.nodeId, request.isTpm], ["node_a", true]);
  const url = new TemplateBuilder()
    .fromDisk("https://example.com/noble.qcow2", { guestOs: "linux", boot: "firmware", agentInstalled: true })
    .toRequest("noble", {});
  assert.deepEqual(
    [url.disk.url, url.disk.file, url.nodeId, url.disk.boot, url.disk.isAgentInstalled],
    ["https://example.com/noble.qcow2", "", "", "firmware", true],
  );
});

test("a disk without the node its file needs is refused", () => {
  for (const [source, node] of [
    ["noble.raw", ""],
    ["https://example.com/noble.raw", "node_a"],
    ["http://example.com/noble.raw", ""],
  ]) {
    assert.throws(
      () => new TemplateBuilder().fromDisk(source, { node, guestOs: "linux" }),
      (err) => err.code === "invalid_argument",
    );
  }
});

test("a template source names the template", () => {
  const request = new TemplateBuilder().fromTemplate("python:3.12").runCmd("true").toRequest("t", {});
  assert.deepEqual(request.template, { name: "python:3.12" });
  assert.deepEqual(request.steps, [{ run: "true" }]);
});

test("a restore image is a path or the latest", () => {
  assert.deepEqual(new TemplateBuilder().fromIpsw("latest").toRequest("t", {}).ipsw, {
    path: "",
    isLatest: true,
  });
  assert.deepEqual(new TemplateBuilder().fromIpsw("/Users/build/macos.ipsw").toRequest("t", {}).ipsw, {
    path: "/Users/build/macos.ipsw",
    isLatest: false,
  });
});

test("a Windows build names the edition and its options", () => {
  const request = new TemplateBuilder()
    .fromWindows("win11-iot-ltsc", {
      iso: "https://example.com/win11.iso",
      sha256: "ab".repeat(32),
      installImage: "IoT Enterprise LTSC",
      productKey: "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
      adminPassword: "pw",
      rdp: true,
      autologon: true,
    })
    .toRequest("win11", { diskMib: 65536 });
  assert.deepEqual(request.windows, {
    edition: "win11-iot-ltsc",
    isoUrl: "https://example.com/win11.iso",
    isoFile: "",
    isoSha256: "ab".repeat(32),
    installImage: "IoT Enterprise LTSC",
    productKey: "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
    adminPassword: "pw",
    isRdp: true,
    isAutologon: true,
  });
  assert.deepEqual([request.diskMib, request.nodeId], [65536, ""]);
  const fromFile = new TemplateBuilder()
    .fromWindows("server-2022", { iso: "server.iso", node: "node_a" })
    .toRequest("win2022", {});
  assert.deepEqual(
    [fromFile.windows.isoFile, fromFile.windows.isoUrl, fromFile.nodeId],
    ["server.iso", "", "node_a"],
  );
  for (const options of [{ iso: "server.iso" }, { node: "node_a" }]) {
    assert.throws(
      () => new TemplateBuilder().fromWindows("server-2022", options),
      (err) => err.code === "invalid_argument",
    );
  }
});

test("the last source wins", () => {
  const request = new TemplateBuilder()
    .fromWindows("server-2022", { iso: "server.iso", node: "node_a" })
    .fromImage("alpine", { registrySecrets: ["ghcr"] })
    .fromTemplate("base")
    .toRequest("t", {});
  assert.deepEqual(request.template, { name: "base" });
  assert.deepEqual([request.windows, request.image, request.nodeId], [undefined, undefined, ""]);
});

test("build options size the build machine and shape the template", () => {
  const request = new TemplateBuilder().fromImage("debian:12").toRequest("desk", {
    buildVcpus: 4,
    buildMemoryMib: 8192,
    diskMib: 20480,
    hypervisor: "cloud-hypervisor",
    kernel: "ch-linux",
    display: { width: 1024, height: 768 },
    tpm: true,
    systemd: true,
    hostCpu: true,
    allowDomains: ["deb.debian.org"],
  });
  assert.deepEqual(
    [request.buildVcpus, request.buildMemMib, request.diskMib, request.hypervisor, request.kernel],
    [4, 8192, 20480, "cloud-hypervisor", "ch-linux"],
  );
  assert.deepEqual(request.display, { width: 1024, height: 768 });
  assert.deepEqual([request.isTpm, request.isSystemd, request.isHostCpu], [true, true, true]);
  assert.deepEqual(request.allowDomains, ["deb.debian.org"]);
  const plain = new TemplateBuilder().fromImage("debian:12").toRequest("desk", {});
  assert.deepEqual(
    [plain.display, plain.buildVcpus, plain.buildMemMib, plain.isHostCpu],
    [undefined, 0, 0, false],
  );
});

test("a listing names the kind, OS, boot method and hypervisor", () => {
  const info = toTemplateInfo({
    name: "noble",
    guestOs: "linux",
    kind: "disk",
    boot: "kernel",
    hypervisor: "firecracker",
  });
  assert.deepEqual(
    [info.guestOs, info.kind, info.boot, info.hypervisor],
    ["linux", "disk", "kernel", "firecracker"],
  );
});

test("a sandbox reports its display", () => {
  assert.deepEqual(toSandboxInfo({ id: "s", display: { width: 1920, height: 1080 } }).display, {
    width: 1920,
    height: 1080,
  });
  assert.equal(toSandboxInfo({ id: "s" }).display, null);
});

test("a build asks for the labels its node must carry", () => {
  const builder = new TemplateBuilder().fromTemplate("node").runCmd("npm ci");
  assert.deepEqual(builder.toRequest("app", { nodeLabels: { role: "build" } }).nodeLabels, { role: "build" });
  assert.deepEqual(builder.toRequest("app", {}).nodeLabels, {});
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
