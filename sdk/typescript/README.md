# @cav-re/silo-sdk

The TypeScript SDK for [Cav Silo](https://cav.re/introduction/): zero-trust fast microVM sandboxes for untrusted code on your own hardware.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![npm](https://img.shields.io/npm/v/%40cav-re%2Fsilo-sdk?label=npm&cacheSeconds=3600)](https://www.npmjs.com/package/@cav-re/silo-sdk)

## Install

```sh
npm install @cav-re/silo-sdk
```

Node 18 or newer.

```ts
import { Sandbox } from "@cav-re/silo-sdk";

await using sandbox = await Sandbox.create({ template: "python" });
const { stdout } = await sandbox.execFile("echo", ["hello"]);
console.log(stdout); // "hello\n"
```

## Sponsors

Thanks to the following sponsors for helping fund Cav Silo's development.
To become a sponsor, write to `sponsor[at]cav.re`.

| Company | About |
| --- | --- |
| [BoxCompute](https://boxcompute.ai) | BoxCompute provides cloud computers for AI agents. Each agent gets its own Linux virtual machine that keeps running after you close the browser; connect tools such as Claude Code, Codex or Cursor, or describe a task to BoxCompute's built-in agent, which sets up the software, runs your app, and gives you a live preview link. |
| [berrybyte](https://berrybyte.net) | berrybyte hosts game servers for players and their friends. It runs more than twenty games, including Minecraft, Hytale, Rust, Palworld and Valheim, with one-click modpack installs, a browser dashboard, automatic off-site backups and DDoS protection, in US East, US West and EU Central. It also offers dedicated servers. |

## Documentation

The documentation is available at [cav.re](https://cav.re/sdk/typescript/overview/).

## License

The TypeScript SDK is licensed under the Apache License, Version 2.0, in [LICENSE](LICENSE), as is Cav Silo itself.
