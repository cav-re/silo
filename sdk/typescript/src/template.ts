import { Buffer } from "node:buffer";

import { withClient, withConnection } from "./client.js";
import { BurrowError } from "./errors.js";
import type { ConnectionOptions, TransportOptions } from "./transport.js";
import type { CallOptions, DisplayResolution, KernelInfo } from "./types.js";
import { toKernelInfo } from "./wire.js";

/** One step of a template build. */
export interface BuildStep {
  run: string;
}

export interface BuildOptions extends CallOptions {
  /**
   * vCPUs of the build machine. They size the build only, never a sandbox of
   * the template: each create names its own shape. Zero is 1 for steps, 4 for
   * a Windows install and the restore image's minimum for a macOS install.
   */
  buildVcpus?: number;
  /**
   * Memory of the build machine, in MiB. It sizes the build only, never a
   * sandbox of the template. Zero is 1024 for steps, 6144 for a Windows
   * install and the restore image's minimum for a macOS install.
   */
  buildMemoryMib?: number;
  /**
   * The template's disk in MiB, which every sandbox's root disk starts from.
   * Zero is the base's plus 1024 for steps, 65536 for a macOS install, which
   * needs 28672, and 32768 for a Windows install, which needs as much.
   */
  diskMib?: number;
  /**
   * Hypervisor every sandbox from the template runs under: `"firecracker"`,
   * `"cloud-hypervisor"` or `"vz"`. Empty is the base template's, else the
   * first hypervisor offering the template's boot method.
   */
  hypervisor?: string;
  /**
   * Guest kernel the template's sandboxes boot, by the node's name for it
   * ({@link NodeInfo.kernels}). Empty is the base template's, else the node's
   * default for the hypervisor.
   */
  kernel?: string;
  /**
   * Gives each sandbox a display of this resolution, with a keyboard and a
   * tablet. A Linux template then needs a kernel with virtio-gpu and
   * virtio-input, which the node picks when `kernel` is empty. Omitted builds
   * a headless template, or keeps the display of a template source.
   */
  display?: DisplayResolution;
  /**
   * Gives each sandbox a TPM 2.0 of its own, as Windows 11 expects. Taken
   * with {@link TemplateBuilder.fromDisk} and {@link TemplateBuilder.fromWindows}.
   */
  tpm?: boolean;
  /**
   * Boot the image's own systemd under the agent instead of the agent alone.
   * Everything created from the template keeps the mode. Taken with
   * {@link TemplateBuilder.fromImage} and {@link TemplateBuilder.fromTemplate};
   * the image has to ship systemd.
   */
  systemd?: boolean;
  /**
   * Shows the template's sandboxes their node's own CPU rather than the
   * pool's CPU baseline, so their saved memory restores only on a node with
   * the same CPU. Everything built on the template keeps it.
   */
  hostCpu?: boolean;
  /**
   * Domains the build machine may reach while steps run. Omitted means
   * unrestricted, because a build that installs packages needs the network.
   */
  allowDomains?: string[];
  /**
   * The lessee the build runs for: its VM holds a slot on a node leased to
   * this lessee while it runs. A macOS build requires one.
   */
  lessee?: string;
  /**
   * Labels the node running the build must carry, all of them, matched
   * exactly. The template it makes is not bound to them: every sandbox
   * created from it is placed by its own labels.
   */
  nodeLabels?: Record<string, string>;
  /** Called for every build log line. */
  onBuildLogs?: (log: BuildLogEvent) => void;
}

export type BuildLogEvent =
  | { type: "step"; command: string }
  | { type: "stdout"; data: string }
  | { type: "stderr"; data: string }
  | { type: "done"; template: string; sizeBytes: number; digest: string };

/** What a finished build reports. */
export interface BuildResult {
  template: string;
  sizeBytes: number;
  /** The build, `sha256:<hex>`. Create from exactly this build with `${template}@${digest}`. */
  digest: string;
}

export interface TemplateInfo {
  name: string;
  sizeBytes: number;
  /** True when it has a ready warm snapshot at some shape: creates asking for that vCPU and memory size restore it instead of booting. */
  warm: boolean;
  /** Imported from Sandbox Kits: creates run their lifecycle. */
  kit: boolean;
  /** Sandboxes from it run systemd under the agent. */
  systemd: boolean;
  /** `linux`, `windows` or `macos`. */
  guestOs: string;
  /**
   * `image`: built from a container image, booted on the node's kernel with
   * the agent as init. `disk`: a whole operating system on its own disk.
   */
  kind: string;
  /**
   * How its sandboxes boot, the same under every hypervisor: `kernel`, the
   * node's kernel; `firmware`, UEFI firmware starting the disk's own
   * bootloader and kernel; `macos`, the macOS boot loader.
   */
  boot: string;
  /** The hypervisor every sandbox from this template runs under. */
  hypervisor: string;
  /**
   * The kernel its sandboxes boot. `null` for a template booted from firmware
   * or installed whole (Windows, macOS).
   */
  kernel: KernelInfo | null;
  /** The tag this row is for; `""` for a build no tag points at yet. */
  tag: string;
  /** The build, `sha256:<hex>`; `""` for one still building. */
  digest: string;
  /** `building`, `ready` or `failed`. */
  status: string;
  /** A disk template's data disks, in the order its guests find them. */
  dataDisks: TemplateDataDisk[];
}

/** Prints build logs the way a build tool would. */
export function defaultBuildLogger(
  write: (line: string) => void = (line) => process.stdout.write(line),
): (log: BuildLogEvent) => void {
  return (log) => {
    switch (log.type) {
      case "step":
        write(`\n→ ${log.command}\n`);
        break;
      case "stdout":
      case "stderr":
        write(log.data);
        break;
      case "done":
        write(`\n✓ built ${log.template} (${(log.sizeBytes / 1e6).toFixed(1)} MB) ${log.digest}\n`);
        break;
    }
  };
}

/** Options of {@link TemplateBuilder.fromImage}. */
export interface ImageSourceOptions {
  /**
   * Secrets holding registry credentials, one per registry host, stored with
   * {@link Burrow.setRegistrySecret} for the build's lessee.
   */
  registrySecrets?: string[];
}

/** Options of {@link TemplateBuilder.fromDisk}. */
export interface DiskSourceOptions {
  /** The OS on the disk. Required. */
  guestOs: "linux" | "windows";
  /**
   * The node holding a disk file in its imports directory, or the disk an
   * `upload` names. Required with either, refused with a URL, an image or a
   * local disk.
   */
  node?: string;
  /** The disk's SHA-256, as hex, which a file or download is checked against. */
  sha256?: string;
  /** How the template boots: `"kernel"`, the default for Linux, or `"firmware"`. */
  boot?: "kernel" | "firmware";
  /** The disk already runs the agent as a service, so the node changes nothing on it. */
  agentInstalled?: boolean;
  /**
   * An OCI image holding the disk as the one file under `/disk`, as a
   * KubeVirt containerDisk does, in place of `source`.
   */
  image?: string;
  /**
   * A disk streamed to `node` with {@link Templates.importDisk}, by the name
   * it returned, in place of `source`.
   */
  upload?: string;
  /**
   * A raw or qcow2 file on this machine with no backing file, in place of
   * `source`, which the build streams to the node it is placed on before it
   * starts.
   */
  local?: string;
  /** Secrets holding registry credentials for `image` and data disk images. */
  registrySecrets?: string[];
  /**
   * Disks beside the boot disk, at most 8, in the order every sandbox's
   * guest finds them.
   */
  dataDisks?: DataDisk[];
}

/**
 * A data disk of a disk template. Each sandbox of the template gets its own
 * copy of it, after its boot disk and before any volume, kept with the
 * sandbox through suspends, snapshots, forks and moves. Name one of `file`,
 * `url`, `image`, `upload`, `local` and `sizeMib`.
 */
export interface DataDisk {
  /**
   * What the guest finds the disk by: lowercase letters, digits and `_`, at
   * most 20 characters. Omitted is `data<N>`, N its position from 1.
   */
  serial?: string;
  /** A file name in the imports directory of the build's node. */
  file?: string;
  /** An `https://` URL the node downloads the disk from. */
  url?: string;
  /** The SHA-256 of `file` or `url`, as hex. */
  sha256?: string;
  /** An OCI image holding the disk under `/disk`. */
  image?: string;
  /** A disk streamed to the build's node with {@link Templates.importDisk}. */
  upload?: string;
  /** A raw or qcow2 file on this machine, streamed to the build's node. */
  local?: string;
  /** An empty disk of this size in MiB. */
  sizeMib?: number;
}

/** A data disk of a template, as each sandbox's copy starts. */
export interface TemplateDataDisk {
  serial: string;
  sizeBytes: number;
}

/** Options of {@link Templates.importDisk}. */
export interface ImportDiskOptions extends CallOptions {
  /** The OS on the disk, which places the import as its build would be. */
  guestOs: "linux" | "windows";
  /** How the build reading it boots the template. */
  boot?: "kernel" | "firmware";
  /** The hypervisor the build reading it runs under. */
  hypervisor?: string;
  /** The node to send it to; omitted places it. */
  node?: string;
  /** The lessee whose node it goes to. */
  lessee?: string;
  /** Labels the node it goes to carries. */
  nodeLabels?: Record<string, string>;
}

/** A disk streamed to a node with {@link Templates.importDisk}. */
export interface ImportedDisk {
  /** The node holding it, which a build naming it runs on. */
  nodeId: string;
  /** The name a build gives as `upload`. */
  upload: string;
}

/** Options of {@link TemplateBuilder.fromWindows}. */
export interface WindowsSourceOptions {
  /** Another installer ISO of the edition: an `https://` URL, or a file name in the imports directory of `node`. */
  iso?: string;
  /** The installer's SHA-256, as hex, which a download is verified against and kept by. */
  sha256?: string;
  /** The node holding an ISO file in its imports directory. Required with a file, refused otherwise. */
  node?: string;
  /** The image in the installer's install.wim to install: its exact name, or the first whose name contains this. */
  installImage?: string;
  /** A product key for Setup, as XXXXX-XXXXX-XXXXX-XXXXX-XXXXX. */
  productKey?: string;
  /** The built-in Administrator's password. Empty has the node generate one and print it once. */
  adminPassword?: string;
  /** Turns Remote Desktop on and opens its firewall rule. */
  rdp?: boolean;
  /** Logs Administrator on at every boot. */
  autologon?: boolean;
}

type Source =
  | { image: { refs: string[]; registrySecrets: string[] } }
  | {
      disk: {
        file: string;
        url: string;
        sha256: string;
        guestOs: string;
        boot: string;
        isAgentInstalled: boolean;
        image: string;
        upload: string;
        registrySecrets: string[];
        dataDisks: WireDataDisk[];
      };
    }
  | { template: { name: string } }
  | { ipsw: { path: string; isLatest: boolean } }
  | {
      windows: {
        edition: string;
        isoUrl: string;
        isoFile: string;
        isoSha256: string;
        installImage: string;
        productKey: string;
        adminPassword: string;
        isRdp: boolean;
        isAutologon: boolean;
      };
    };

/**
 * Splits `location` into an HTTPS URL or a file name in the imports directory
 * of `node`, which a file requires.
 */
function splitLocation(location: string, node: string, what: string): { url: string; file: string } {
  if (location.startsWith("https://")) {
    if (node) throw invalid(`${what} at a URL takes no node`);
    return { url: location, file: "" };
  }
  if (location.includes("://")) throw invalid(`${what} URL must use https`);
  if (location && !node) {
    throw invalid(`${what} file needs node: the node holding it in its imports directory`);
  }
  if (node && !location) throw invalid(`node is taken only with ${what} file`);
  return { url: "", file: location };
}

interface WireDataDisk {
  serial: string;
  file: string;
  url: string;
  sha256: string;
  image: string;
  upload: string;
  sizeMib: number;
}

function invalid(message: string): BurrowError {
  return new BurrowError(message, "invalid_argument");
}

/**
 * Describes a template as one source, set by a `from*` method, plus the steps
 * run on it.
 *
 * Steps run in a build machine and its resulting filesystem becomes the
 * template, so anything a command can do is available: there is no separate
 * build language to learn. Each `from*` call replaces the source before it.
 *
 * ```ts
 * const template = Template()
 *   .fromImage("alpine:3.20")
 *   .runCmd("apk add --no-cache python3 py3-pip")
 *   .pipInstall(["cowsay", "requests"]);
 *
 * await Template.build(template, "python-tools", {
 *   onBuildLogs: defaultBuildLogger(),
 * });
 * ```
 */
export class TemplateBuilder {
  private source: Source | undefined;
  private node = "";
  private readonly steps: BuildStep[] = [];
  /** @internal Disks on this machine the build streams to its node first: the boot disk's path, and each data disk's by position. */
  local: { boot?: string; data: Map<number, string> } = { data: new Map() };

  /**
   * Builds from OCI images, as an `image` template. One reference, such as
   * `"python:3.12-slim"` or `"ghcr.io/org/tool@sha256:..."`, is an image;
   * several are a Docker Sandbox Kit set, whose layers are overlaid in
   * dependency order and whose lifecycle each create runs.
   *
   * The image's layers become the root filesystem and the agent is installed
   * as init, so the image's environment and working directory carry over but
   * nothing belonging to a container runtime (entrypoint, user, signal
   * handling) does.
   */
  fromImage(refOrRefs: string | string[], options: ImageSourceOptions = {}): this {
    const refs = Array.isArray(refOrRefs) ? [...refOrRefs] : [refOrRefs];
    return this.setSource({ image: { refs, registrySecrets: options.registrySecrets ?? [] } });
  }

  /**
   * Keeps an installed operating system's disk, raw or qcow2, as a `disk`
   * template.
   *
   * `source` is an `https://` URL the node downloads the disk from, or the
   * disk's file name in the imports directory under `node`'s data directory,
   * which then requires `node`. In its place, with `source` empty, the disk
   * is `image`, `upload` or `local`. `boot` is how the template boots, the
   * same under every hypervisor: `"kernel"`, the default for Linux, boots the
   * node's kernel (the build's `kernel`) on the disk's ext4, XFS or Btrfs
   * root partition with the image's own init; `"firmware"` boots UEFI
   * firmware, which starts the disk's own bootloader and kernel, needs Cloud
   * Hypervisor, and is the only boot method for Windows.
   *
   * Unless `agentInstalled` states that the disk already runs the agent, a
   * Linux disk gets the node's agent: delivered at each boot on the
   * `"kernel"` boot method, or installed into an ext4 root on `"firmware"`.
   * A Windows disk gets it installed as the `burrow-guest` service.
   * `dataDisks` are disks beside the boot disk. The template takes no steps.
   */
  fromDisk(source: string, options: DiskSourceOptions): this {
    const node = options.node ?? "";
    const named = [source, options.image, options.upload, options.local].filter(Boolean).length;
    if (named !== 1) throw invalid("a disk source names one of source, image, upload and local");
    if (options.upload && !node) throw invalid("an upload is on the node it was imported to: give node");
    if (options.local && node) {
      throw invalid("a local disk is streamed to the node the build is placed on; it takes no node");
    }
    const { url, file } = source ? splitLocation(source, node, "a disk") : { url: "", file: "" };
    const data = new Map<number, string>();
    const dataDisks = (options.dataDisks ?? []).map((disk, index): WireDataDisk => {
      const given = [disk.file, disk.url, disk.image, disk.upload, disk.local, disk.sizeMib];
      if (given.filter(Boolean).length !== 1) {
        throw invalid(`data disk ${index + 1} names one of file, url, image, upload, local and sizeMib`);
      }
      if (disk.url && !disk.url.startsWith("https://")) {
        throw invalid(`data disk ${index + 1}'s url must use https`);
      }
      if (disk.local) data.set(index, disk.local);
      return {
        serial: disk.serial ?? "",
        file: disk.file ?? "",
        url: disk.url ?? "",
        sha256: disk.sha256 ?? "",
        image: disk.image ?? "",
        upload: disk.upload ?? "",
        sizeMib: disk.sizeMib ?? 0,
      };
    });
    if ((options.dataDisks ?? []).some((disk) => disk.file || disk.upload) && !node) {
      throw invalid("a data disk file or upload is on the build's node: give node");
    }
    this.setSource(
      {
        disk: {
          file,
          url,
          sha256: options.sha256 ?? "",
          guestOs: options.guestOs,
          boot: options.boot ?? "",
          isAgentInstalled: options.agentInstalled ?? false,
          image: options.image ?? "",
          upload: options.upload ?? "",
          registrySecrets: options.registrySecrets ?? [],
          dataDisks,
        },
      },
      node,
    );
    this.local = { boot: options.local, data };
    return this;
  }

  /**
   * Builds on another template: `name`, `name:tag`, `name@sha256:<hex>` or
   * `sha256:<hex>`, where the hex may be a unique start of at least 12 digits.
   * Its kind, OS, boot method, hypervisor, kernel and display carry over
   * unless the build names others.
   */
  fromTemplate(name: string): this {
    return this.setSource({ template: { name } });
  }

  /**
   * Installs macOS from a restore image on a Mac node, as a `vz` template:
   * the restore image's absolute path on that node, or `"latest"`, which the
   * node downloads from Apple and keeps. The template takes no steps; build
   * on it with {@link fromTemplate} to add some.
   */
  fromIpsw(source: string): this {
    return this.setSource({
      ipsw: source === "latest" ? { path: "", isLatest: true } : { path: source, isLatest: false },
    });
  }

  /**
   * Installs Windows on a node from Microsoft's installer and keeps the
   * installed disk as a Cloud Hypervisor `disk` template. `edition` is one of
   * `"server-2022"`, `"server-2025"`, `"win11-enterprise"`, `"win11-ltsc"`,
   * `"win11-iot-ltsc"` and `"win11-iot-ltsc-arm64"`; the node downloads
   * Microsoft's evaluation media for it unless `iso` names another installer
   * of the edition. The template takes no steps.
   */
  fromWindows(edition: string, options: WindowsSourceOptions = {}): this {
    const node = options.node ?? "";
    const { url, file } = splitLocation(options.iso ?? "", node, "an installer ISO");
    return this.setSource(
      {
        windows: {
          edition,
          isoUrl: url,
          isoFile: file,
          isoSha256: options.sha256 ?? "",
          installImage: options.installImage ?? "",
          productKey: options.productKey ?? "",
          adminPassword: options.adminPassword ?? "",
          isRdp: options.rdp ?? false,
          isAutologon: options.autologon ?? false,
        },
      },
      node,
    );
  }

  private setSource(source: Source, node = ""): this {
    this.source = source;
    this.node = node;
    this.local = { data: new Map() };
    return this;
  }

  /** Runs a shell command. */
  runCmd(...commands: string[]): this {
    for (const command of commands) {
      if (command.trim()) this.steps.push({ run: command });
    }
    return this;
  }

  /** Installs Python packages with pip. */
  pipInstall(packages: string[] | string): this {
    const list = toList(packages);
    return list.length ? this.runCmd(`pip install --no-cache-dir ${list.join(" ")}`) : this;
  }

  /** Installs Node packages globally, so they are on `PATH` for sandboxes. */
  npmInstall(packages: string[] | string): this {
    const list = toList(packages);
    return list.length ? this.runCmd(`npm install -g ${list.join(" ")}`) : this;
  }

  /** Installs system packages with apt. */
  aptInstall(packages: string[] | string): this {
    const list = toList(packages);
    if (!list.length) return this;
    return this.runCmd(
      `apt-get update && apt-get install -y --no-install-recommends ${list.join(" ")} && rm -rf /var/lib/apt/lists/*`,
    );
  }

  /** Installs system packages with apk (Alpine). */
  apkInstall(packages: string[] | string): this {
    const list = toList(packages);
    return list.length ? this.runCmd(`apk add --no-cache ${list.join(" ")}`) : this;
  }

  /** Writes a file into the image. */
  writeFile(path: string, contents: string): this {
    // Base64 so quotes, newlines and shell metacharacters survive the command.
    const encoded = Buffer.from(contents, "utf8").toString("base64");
    return this.runCmd(
      `mkdir -p "$(dirname ${quote(path)})" && echo ${quote(encoded)} | base64 -d > ${quote(path)}`,
    );
  }

  /** Creates a directory in the image. */
  mkdir(path: string): this {
    return this.runCmd(`mkdir -p ${quote(path)}`);
  }

  /** The steps this template will run, in order. */
  get plan(): ReadonlyArray<BuildStep> {
    return this.steps;
  }

  /** @internal The `BuildTemplateRequest` this builder describes. */
  toRequest(name: string, options: BuildOptions) {
    if (!this.source) {
      throw invalid(
        "a template build needs a base: call fromImage, fromDisk, fromTemplate, fromIpsw or fromWindows",
      );
    }
    return {
      name,
      ...this.source,
      steps: this.steps,
      allowDomains: options.allowDomains ?? [],
      buildVcpus: options.buildVcpus ?? 0,
      buildMemMib: options.buildMemoryMib ?? 0,
      diskMib: options.diskMib ?? 0,
      hypervisor: options.hypervisor ?? "",
      kernel: options.kernel ?? "",
      display: options.display,
      isTpm: options.tpm ?? false,
      isSystemd: options.systemd ?? false,
      isHostCpu: options.hostCpu ?? false,
      lessee: options.lessee ?? "",
      nodeLabels: options.nodeLabels ?? {},
      nodeId: this.node,
    };
  }
}

/** @internal One `BuildLog` message as a {@link BuildLogEvent}. */
export function toBuildEvent(raw: any): BuildLogEvent | undefined {
  if (raw.step) return { type: "step", command: raw.step };
  if (raw.stdout?.length) {
    return { type: "stdout", data: Buffer.from(raw.stdout).toString("utf8") };
  }
  if (raw.stderr?.length) {
    return { type: "stderr", data: Buffer.from(raw.stderr).toString("utf8") };
  }
  if (raw.done) {
    return {
      type: "done",
      template: raw.done.template,
      sizeBytes: Number(raw.done.sizeBytes ?? 0),
      digest: raw.done.digest ?? "",
    };
  }
  return undefined;
}

/** @internal One `TemplateInfo` message. */
export function toTemplateInfo(raw: any): TemplateInfo {
  return {
    name: raw.name,
    sizeBytes: Number(raw.sizeBytes ?? 0),
    warm: Boolean(raw.isWarm),
    kit: Boolean(raw.isKit),
    systemd: Boolean(raw.isSystemd),
    guestOs: raw.guestOs ?? "",
    kind: raw.kind ?? "",
    boot: raw.boot ?? "",
    hypervisor: raw.hypervisor ?? "",
    kernel: toKernelInfo(raw.kernel),
    tag: raw.tag ?? "",
    digest: raw.digest ?? "",
    status: raw.status ?? "",
    dataDisks: (raw.dataDisks ?? []).map((disk: any) => ({
      serial: disk.serial ?? "",
      sizeBytes: Number(disk.sizeBytes ?? 0),
    })),
  };
}

/** The span of a disk read at once, and the granularity at which zeros are left unsent. */
const CHUNK = 1 << 20;
const BLOCK = 64 << 10;

/**
 * @internal The ImportDisk inputs streaming the file at `path`: its start,
 * the blocks of it holding anything but zeros, and its size.
 */
export async function* diskInputs(path: string, build: any): AsyncGenerator<any> {
  const { open } = await import("node:fs/promises");
  const file = await open(path, "r");
  try {
    const { size } = await file.stat();
    yield { start: { build, sizeBytes: size } };
    let offset = 0;
    for (;;) {
      const chunk = Buffer.alloc(CHUNK);
      const { bytesRead } = await file.read(chunk, 0, CHUNK, offset);
      if (bytesRead === 0) break;
      let run: number | undefined;
      for (let at = 0; at < bytesRead; at += BLOCK) {
        const block = chunk.subarray(at, Math.min(at + BLOCK, bytesRead));
        const hasData = block.some((byte) => byte !== 0);
        if (hasData && run === undefined) run = at;
        if (!hasData && run !== undefined) {
          yield { chunk: { offset: offset + run, data: chunk.subarray(run, at) } };
          run = undefined;
        }
      }
      if (run !== undefined) {
        yield { chunk: { offset: offset + run, data: chunk.subarray(run, bytesRead) } };
      }
      offset += bytesRead;
      if (bytesRead < CHUNK) break;
    }
    yield { end: { sizeBytes: offset } };
  } finally {
    await file.close();
  }
}

/** @internal The build an import is placed by: `request`, its disk source naming no disk. */
export function placement(request: any): any {
  return {
    ...request,
    disk: {
      guestOs: request.disk.guestOs,
      boot: request.disk.boot,
      isAgentInstalled: request.disk.isAgentInstalled,
    },
  };
}

function toList(packages: string[] | string): string[] {
  return (Array.isArray(packages) ? packages : [packages]).filter(Boolean);
}

function quote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

interface TemplateFactory {
  (): TemplateBuilder;
  /**
   * Builds a template and publishes it under `name`. `timeoutMs` is the
   * build's deadline, 30 minutes by default.
   */
  build(
    template: TemplateBuilder,
    name: string,
    options?: BuildOptions & ConnectionOptions,
  ): Promise<BuildResult>;
  /** Lists the templates available across the fleet. */
  list(options?: TransportOptions & CallOptions): Promise<TemplateInfo[]>;
  /** Deletes a template. */
  delete(name: string, options?: TransportOptions & CallOptions): Promise<void>;
}

const factory = (() => new TemplateBuilder()) as TemplateFactory;

factory.build = (template, name, options = {}) =>
  withConnection(options, (burrow) => burrow.templates.build(template, name, options));

factory.list = (options = {}) =>
  withClient(options, (burrow) => burrow.templates.list(options));

factory.delete = (name, options = {}) =>
  withClient(options, (burrow) => burrow.templates.delete(name, options));

export const Template = factory;
