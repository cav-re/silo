# pixec-burrow

The Python SDK for [Cav Silo](https://cav.re/introduction/): zero-trust fast microVM sandboxes for untrusted code on your own hardware.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/pixec-burrow?label=pypi&cacheSeconds=3600)](https://pypi.org/project/pixec-burrow/)

## Install

```sh
pip install pixec-burrow
```

Python 3.10 or newer.

```python
from burrow import Sandbox

with Sandbox.create(template="python").deleting() as sandbox:
    result = sandbox.run(["echo", "hello"], capture_output=True, text=True)
    print(result.stdout)  # "hello\n"
```

## Sponsors

Thanks to the following sponsors for helping fund Cav Silo's development.
To become a sponsor, write to `sponsor[at]cav.re`.

| Company | About |
| --- | --- |
| [BoxCompute](https://boxcompute.ai) | BoxCompute provides cloud computers for AI agents. Each agent gets its own Linux virtual machine that keeps running after you close the browser; connect tools such as Claude Code, Codex or Cursor, or describe a task to BoxCompute's built-in agent, which sets up the software, runs your app, and gives you a live preview link. |
| [berrybyte](https://berrybyte.net) | berrybyte hosts game servers for players and their friends. It runs more than twenty games, including Minecraft, Hytale, Rust, Palworld and Valheim, with one-click modpack installs, a browser dashboard, automatic off-site backups and DDoS protection, in US East, US West and EU Central. It also offers dedicated servers. |

## Documentation

The documentation is available at [cav.re](https://cav.re/sdk/python/overview/).

## License

The Python SDK is licensed under the MIT License, in [LICENSE](LICENSE). Cav Silo itself is licensed under the GNU Affero General Public License, version 3.
