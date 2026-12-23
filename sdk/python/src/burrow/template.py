"""Templates: build a reusable guest image from a source and steps."""

from __future__ import annotations

import base64
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from ._pb import api_pb2, common_pb2
from ._transport import Transport
from ._wire import kernel as to_kernel
from .errors import BurrowError
from .types import BuiltTemplate, TemplateInfo

# One build log event, as a dict: {"type": "step", "command": ...},
# {"type": "stdout"/"stderr", "data": ...} or
# {"type": "done", "template": ..., "size_bytes": ...}.
BuildLogEvent = Dict[str, Any]


def default_build_logger(
    write: Optional[Callable[[str], Any]] = None,
) -> Callable[[BuildLogEvent], None]:
    """Prints build logs the way a build tool would."""
    if write is None:
        write = sys.stdout.write

    def log(event: BuildLogEvent) -> None:
        if event["type"] == "step":
            write(f"\n→ {event['command']}\n")
        elif event["type"] in ("stdout", "stderr"):
            write(event["data"])
        elif event["type"] == "done":
            write(
                f"\n✓ built {event['template']} "
                f"({event['size_bytes'] / 1e6:.1f} MB) {event['digest']}\n"
            )

    return log


def _quote(value: str) -> str:
    quoted = value.replace("'", "'\\''")
    return f"'{quoted}'"


def _to_list(packages: Union[str, List[str]]) -> List[str]:
    return [p for p in ([packages] if isinstance(packages, str) else packages) if p]


def to_template_info(raw: api_pb2.TemplateInfo) -> TemplateInfo:
    return TemplateInfo(
        name=raw.name,
        size_bytes=raw.size_bytes,
        warm=raw.is_warm,
        kit=raw.is_kit,
        systemd=raw.is_systemd,
        guest_os=raw.guest_os,
        kind=raw.kind,
        boot=raw.boot,
        hypervisor=raw.hypervisor,
        kernel=to_kernel(raw.kernel),
        tag=raw.tag,
        digest=raw.digest,
        status=raw.status,
    )


def _invalid(message: str) -> BurrowError:
    return BurrowError(message, "invalid_argument")


def _split_location(location: str, node: str, what: str) -> Tuple[str, str]:
    """Splits `location` into (url, file): an HTTPS URL, or a file name in
    the imports directory of `node`, which a file requires."""
    if location.startswith("https://"):
        if node:
            raise _invalid(f"{what} at a URL takes no node")
        return location, ""
    if "://" in location:
        raise _invalid(f"{what} URL must use https")
    if location and not node:
        raise _invalid(f"{what} file needs node: the node holding it in its imports directory")
    if node and not location:
        raise _invalid(f"node is taken only with {what} file")
    return "", location


def build_template(
    transport: Transport,
    template: "TemplateBuilder",
    name: str,
    *,
    build_vcpus: int = 0,
    build_memory_mib: int = 0,
    disk_mib: int = 0,
    hypervisor: str = "",
    kernel: str = "",
    display: Optional[Tuple[int, int]] = None,
    tpm: bool = False,
    systemd: bool = False,
    host_cpu: bool = False,
    allow_domains: Optional[List[str]] = None,
    lessee: str = "",
    node_labels: Optional[Dict[str, str]] = None,
    on_build_logs: Optional[Callable[[BuildLogEvent], Any]] = None,
    timeout: float = 30 * 60.0,
) -> BuiltTemplate:
    """Runs a build over `transport` and reports what the server published."""
    result: Optional[BuiltTemplate] = None
    request = template._to_request(
        name,
        build_vcpus=build_vcpus,
        build_memory_mib=build_memory_mib,
        disk_mib=disk_mib,
        hypervisor=hypervisor,
        kernel=kernel,
        display=display,
        tpm=tpm,
        systemd=systemd,
        host_cpu=host_cpu,
        allow_domains=allow_domains,
        lessee=lessee,
        node_labels=node_labels,
    )
    for raw in transport.server_stream("BuildTemplate", request, timeout):
        event = _to_event(raw)
        if event is None:
            continue
        if on_build_logs:
            on_build_logs(event)
        if event["type"] == "done":
            result = BuiltTemplate(
                name=event["template"], size_bytes=event["size_bytes"], digest=event["digest"]
            )
    if result is None:
        raise BurrowError("build ended without producing an image", "internal")
    return result


class _Build:
    """`build` both ways: `template.build(name)` on a builder, and
    `Template.build(template, name)` on the class. Both open a connection of
    their own: `timeout` is the build's deadline, 30 minutes by default, and
    `call_timeout` the connection's default."""

    def __get__(self, builder: Optional["TemplateBuilder"], owner: Any) -> Callable[..., BuiltTemplate]:
        if builder is None:
            return _build_with_connection
        return lambda name, **options: _build_with_connection(builder, name, **options)


def _build_with_connection(
    template: "TemplateBuilder",
    name: str,
    *,
    endpoint: Optional[str] = None,
    api_key: Optional[str] = None,
    tls: Optional[bool] = None,
    call_timeout: Optional[float] = 60.0,
    route: Optional[str] = None,
    **options: Any,
) -> BuiltTemplate:
    from .client import Burrow

    with Burrow(
        endpoint=endpoint, api_key=api_key, tls=tls, timeout=call_timeout, route=route
    ) as burrow:
        return burrow.templates.build(template, name, **options)


class TemplateBuilder:
    """Describes a template as one source, set by a `from_*` method, plus
    the steps run on it.

    Steps run in a build machine and its resulting filesystem becomes the
    template, so anything a command can do is available: there is no separate
    build language to learn. Each `from_*` call replaces the source before it.

    ```python
    built = (
        Template()
        .from_template("python")
        .run_cmd("apk add --no-cache python3 py3-pip")
        .pip_install(["cowsay", "requests"])
        .build("python-tools", on_build_logs=default_build_logger())
    )
    ```
    """

    build = _Build()

    def __init__(self) -> None:
        # The oneof field the source fills, its message, and the node holding
        # a source file.
        self._source: Optional[Tuple[str, Any]] = None
        self._node = ""
        self._steps: List[str] = []

    def from_image(
        self,
        ref_or_refs: Union[str, List[str]],
        *,
        registry_secrets: Optional[List[str]] = None,
    ) -> "TemplateBuilder":
        """Builds from OCI images, as an `image` template. One reference, such
        as `"python:3.12-slim"` or `"ghcr.io/org/tool@sha256:..."`, is an
        image; several are a Docker Sandbox Kit set, whose layers are overlaid
        in dependency order and whose lifecycle each create runs.

        The image's layers become the root filesystem and the agent is
        installed as init, so the image's environment and working directory
        carry over but nothing belonging to a container runtime (entrypoint,
        user, signal handling) does.

        `registry_secrets` names secrets holding registry credentials, one per
        registry host, stored with `Burrow.set_registry_secret` for the
        build's lessee.
        """
        refs = [ref_or_refs] if isinstance(ref_or_refs, str) else list(ref_or_refs)
        self._set_source(
            "image",
            api_pb2.ImageSource(refs=refs, registry_secrets=registry_secrets or []),
        )
        return self

    def from_disk(
        self,
        source: str,
        *,
        guest_os: str,
        node: str = "",
        sha256: str = "",
        boot: str = "",
        agent_installed: bool = False,
    ) -> "TemplateBuilder":
        """Keeps an installed operating system's disk, raw or qcow2, as a
        `disk` template.

        `source` is an `https://` URL the node downloads the disk from, or the
        disk's file name in the imports directory under `node`'s data
        directory, which then requires `node`. `sha256` is the disk's digest
        as hex, which the disk is checked against. `guest_os` is `"linux"` or
        `"windows"`.

        `boot` is how the template boots, the same under every hypervisor:
        `"kernel"`, the default for Linux, boots the node's kernel (the build's
        `kernel`) on the disk's root partition with the image's own init;
        `"firmware"` boots UEFI firmware, which starts the disk's own
        bootloader and kernel, needs Cloud Hypervisor, and is the only boot
        method for Windows.

        `agent_installed` states that the disk already runs the agent as a
        service, so the node changes nothing on it. Otherwise the node
        installs its agent: into a Linux disk's root filesystem, or into a
        Windows disk as the `burrow-guest` service. The template takes no
        steps.
        """
        url, file = _split_location(source, node, "a disk")
        self._set_source(
            "disk",
            api_pb2.DiskSource(
                url=url,
                file=file,
                sha256=sha256,
                guest_os=guest_os,
                boot=boot,
                is_agent_installed=agent_installed,
            ),
            node,
        )
        return self

    def from_template(self, name: str) -> "TemplateBuilder":
        """Builds on another template: `name`, `name:tag`, `name@sha256:<hex>`
        or `sha256:<hex>`, where the hex may be a unique start of at least 12
        digits. Its kind, OS, boot method, hypervisor, kernel and display
        carry over unless the build names others."""
        self._set_source("template", api_pb2.TemplateSource(name=name))
        return self

    def from_ipsw(self, source: str) -> "TemplateBuilder":
        """Installs macOS from a restore image on a Mac node, as a `vz`
        template: the restore image's absolute path on that node, or
        `"latest"`, which the node downloads from Apple and keeps.

        The template takes no steps; build on it with `from_template` to add
        some.
        """
        self._set_source(
            "ipsw",
            api_pb2.IpswSource(is_latest=True)
            if source == "latest"
            else api_pb2.IpswSource(path=source),
        )
        return self

    def from_windows(
        self,
        edition: str,
        *,
        iso: str = "",
        sha256: str = "",
        node: str = "",
        install_image: str = "",
        product_key: str = "",
        admin_password: str = "",
        rdp: bool = False,
        autologon: bool = False,
    ) -> "TemplateBuilder":
        """Installs Windows on a node from Microsoft's installer and keeps
        the installed disk as a Cloud Hypervisor `disk` template.

        `edition` is one of `"server-2022"`, `"server-2025"`,
        `"win11-enterprise"`, `"win11-ltsc"`, `"win11-iot-ltsc"` and
        `"win11-iot-ltsc-arm64"`; the node downloads Microsoft's evaluation
        media for it. `iso` names another installer of the edition: an
        `https://` URL the node downloads, or a file name in the imports
        directory of `node`, which then requires `node`. `sha256` checks the
        installer and lets the node reuse a download.

        `install_image` picks the image in the installer's install.wim by
        name, `product_key` is passed to Setup, and `admin_password` is the
        Administrator's, which the node generates and prints once when it is
        empty. `rdp` turns Remote Desktop on and `autologon` logs
        Administrator on at every boot. The template takes no steps.
        """
        iso_url, iso_file = _split_location(iso, node, "an installer ISO")
        self._set_source(
            "windows",
            api_pb2.WindowsSource(
                edition=edition,
                iso_url=iso_url,
                iso_file=iso_file,
                iso_sha256=sha256,
                install_image=install_image,
                product_key=product_key,
                admin_password=admin_password,
                is_rdp=rdp,
                is_autologon=autologon,
            ),
            node,
        )
        return self

    def _set_source(self, field: str, message: Any, node: str = "") -> None:
        # One source per build: each `from_*` replaces the one before.
        self._source = (field, message)
        self._node = node

    def _to_request(
        self,
        name: str,
        *,
        build_vcpus: int = 0,
        build_memory_mib: int = 0,
        disk_mib: int = 0,
        hypervisor: str = "",
        kernel: str = "",
        display: Optional[Tuple[int, int]] = None,
        tpm: bool = False,
        systemd: bool = False,
        host_cpu: bool = False,
        allow_domains: Optional[List[str]] = None,
        lessee: str = "",
        node_labels: Optional[Dict[str, str]] = None,
    ) -> api_pb2.BuildTemplateRequest:
        if self._source is None:
            raise _invalid(
                "a template build needs a base: call from_image, from_disk, from_template, "
                "from_ipsw or from_windows"
            )
        field, source = self._source
        return api_pb2.BuildTemplateRequest(
            name=name,
            steps=[api_pb2.BuildStep(run=step) for step in self._steps],
            allow_domains=allow_domains or [],
            build_vcpus=build_vcpus,
            build_mem_mib=build_memory_mib,
            disk_mib=disk_mib,
            hypervisor=hypervisor,
            kernel=kernel,
            display=common_pb2.Display(width=display[0], height=display[1]) if display else None,
            is_tpm=tpm,
            is_systemd=systemd,
            is_host_cpu=host_cpu,
            lessee=lessee,
            node_labels=node_labels or {},
            node_id=self._node,
            **{field: source},
        )

    def run_cmd(self, *commands: str) -> "TemplateBuilder":
        """Runs a shell command."""
        for command in commands:
            if command.strip():
                self._steps.append(command)
        return self

    def pip_install(self, packages: Union[str, List[str]]) -> "TemplateBuilder":
        """Installs Python packages with pip."""
        names = _to_list(packages)
        if names:
            self.run_cmd(f"pip install --no-cache-dir {' '.join(names)}")
        return self

    def npm_install(self, packages: Union[str, List[str]]) -> "TemplateBuilder":
        """Installs Node packages globally, so they are on `PATH` for
        sandboxes."""
        names = _to_list(packages)
        if names:
            self.run_cmd(f"npm install -g {' '.join(names)}")
        return self

    def apt_install(self, packages: Union[str, List[str]]) -> "TemplateBuilder":
        """Installs system packages with apt."""
        names = _to_list(packages)
        if names:
            self.run_cmd(
                "apt-get update && apt-get install -y --no-install-recommends "
                f"{' '.join(names)} && rm -rf /var/lib/apt/lists/*"
            )
        return self

    def apk_install(self, packages: Union[str, List[str]]) -> "TemplateBuilder":
        """Installs system packages with apk (Alpine)."""
        names = _to_list(packages)
        if names:
            self.run_cmd(f"apk add --no-cache {' '.join(names)}")
        return self

    def write_file(self, path: str, contents: str) -> "TemplateBuilder":
        """Writes a file into the image."""
        # Base64 so quotes, newlines and shell metacharacters survive the
        # command.
        encoded = base64.b64encode(contents.encode("utf-8")).decode("ascii")
        return self.run_cmd(
            f'mkdir -p "$(dirname {_quote(path)})" && '
            f"echo {_quote(encoded)} | base64 -d > {_quote(path)}"
        )

    def mkdir(self, path: str) -> "TemplateBuilder":
        """Creates a directory in the image. Steps do not inherit a working
        directory, so `cd` inside the step that needs one."""
        return self.run_cmd(f"mkdir -p {_quote(path)}")

    @property
    def plan(self) -> List[str]:
        """The steps this template will run, in order."""
        return list(self._steps)


class Template(TemplateBuilder):
    """`Template()` starts a builder; `Template.list` and `Template.delete`
    talk to the fleet on a connection of their own."""

    @staticmethod
    def list(
        *,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        tls: Optional[bool] = None,
        timeout: Optional[float] = 60.0,
        route: Optional[str] = None,
    ) -> List[TemplateInfo]:
        """Lists the templates available across the fleet."""
        from .client import Burrow

        with Burrow(endpoint=endpoint, api_key=api_key, tls=tls, timeout=timeout, route=route) as burrow:
            return burrow.templates.list()

    @staticmethod
    def delete(
        name: str,
        *,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        tls: Optional[bool] = None,
        timeout: Optional[float] = 60.0,
        route: Optional[str] = None,
    ) -> None:
        """Deletes a template."""
        from .client import Burrow

        with Burrow(endpoint=endpoint, api_key=api_key, tls=tls, timeout=timeout, route=route) as burrow:
            burrow.templates.delete(name)


def _to_event(raw: api_pb2.BuildLog) -> Optional[BuildLogEvent]:
    kind = raw.WhichOneof("event")
    if kind == "step":
        return {"type": "step", "command": raw.step}
    if kind == "stdout" and raw.stdout:
        return {"type": "stdout", "data": raw.stdout.decode("utf-8", "replace")}
    if kind == "stderr" and raw.stderr:
        return {"type": "stderr", "data": raw.stderr.decode("utf-8", "replace")}
    if kind == "done":
        return {
            "type": "done",
            "template": raw.done.template,
            "size_bytes": raw.done.size_bytes,
            "digest": raw.done.digest,
        }
    return None
