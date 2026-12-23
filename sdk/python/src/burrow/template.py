"""Templates: build a reusable guest image from a source and steps."""

from __future__ import annotations

import base64
import os
import sys
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union

from ._pb import api_pb2, common_pb2
from ._transport import Transport
from ._wire import kernel as to_kernel
from .errors import BurrowError
from .types import BuiltTemplate, DataDisk, ImportedDisk, TemplateDataDisk, TemplateInfo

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
        data_disks=[
            TemplateDataDisk(serial=disk.serial, size_bytes=disk.size_bytes)
            for disk in raw.data_disks
        ],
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


# The span of a disk read at once, and the granularity at which zeros are
# left unsent, as the CLI streams a disk.
_CHUNK = 1 << 20
_BLOCK = 64 << 10


def _disk_inputs(path: str, build: api_pb2.BuildTemplateRequest) -> Iterator[api_pb2.ImportDiskInput]:
    """The ImportDisk inputs streaming the file at `path`: its start, the
    blocks of it holding anything but zeros, and its size."""
    yield api_pb2.ImportDiskInput(
        start=api_pb2.ImportDiskStart(build=build, size_bytes=os.path.getsize(path))
    )
    offset = 0
    with open(path, "rb") as disk:
        while True:
            chunk = disk.read(_CHUNK)
            if not chunk:
                break
            run = None
            for at in range(0, len(chunk), _BLOCK):
                has_data = any(chunk[at : at + _BLOCK])
                if has_data and run is None:
                    run = at
                elif not has_data and run is not None:
                    yield api_pb2.ImportDiskInput(
                        chunk=api_pb2.ImportDiskChunk(offset=offset + run, data=chunk[run:at])
                    )
                    run = None
            if run is not None:
                yield api_pb2.ImportDiskInput(
                    chunk=api_pb2.ImportDiskChunk(offset=offset + run, data=chunk[run:])
                )
            offset += len(chunk)
    yield api_pb2.ImportDiskInput(end=api_pb2.ImportDiskEnd(size_bytes=offset))


def _placement(request: api_pb2.BuildTemplateRequest) -> api_pb2.BuildTemplateRequest:
    """The build an import is placed by: `request`, its disk source naming
    no disk."""
    build = api_pb2.BuildTemplateRequest()
    build.CopyFrom(request)
    build.disk.CopyFrom(
        api_pb2.DiskSource(
            guest_os=request.disk.guest_os,
            boot=request.disk.boot,
            is_agent_installed=request.disk.is_agent_installed,
        )
    )
    return build


def import_disk(
    transport: Transport,
    path: str,
    build: api_pb2.BuildTemplateRequest,
    timeout: float,
) -> ImportedDisk:
    """Streams the raw or qcow2 file at `path` to the node `build` is placed
    on, or names, for that build to read."""
    response = transport.client_stream("ImportDisk", lambda: _disk_inputs(path, build), timeout)
    return ImportedDisk(node_id=response.node_id, upload=response.upload)


def _send_local_disks(
    transport: Transport,
    request: api_pb2.BuildTemplateRequest,
    local: Optional[str],
    local_data: Dict[int, str],
    timeout: float,
) -> None:
    """Streams the builder's local disks to one node and names each by its
    upload, the boot disk first."""
    if local:
        imported = import_disk(transport, local, _placement(request), timeout)
        request.disk.upload = imported.upload
        request.node_id = imported.node_id
    for index, path in sorted(local_data.items()):
        imported = import_disk(transport, path, _placement(request), timeout)
        request.disk.data_disks[index].upload = imported.upload
        request.node_id = imported.node_id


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
    _send_local_disks(transport, request, template._local, template._local_data, timeout)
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
        # Disks on this machine streamed to the build's node as it starts:
        # the boot disk's path, and each data disk's by its position.
        self._local: Optional[str] = None
        self._local_data: Dict[int, str] = {}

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
        source: str = "",
        *,
        guest_os: str,
        node: str = "",
        sha256: str = "",
        boot: str = "",
        agent_installed: bool = False,
        image: str = "",
        upload: str = "",
        local: str = "",
        registry_secrets: Optional[List[str]] = None,
        data_disks: Optional[List[DataDisk]] = None,
    ) -> "TemplateBuilder":
        """Keeps an installed operating system's disk, raw or qcow2, as a
        `disk` template.

        The disk is one of: `source`, an `https://` URL the node downloads
        the disk from or the disk's file name in the imports directory under
        `node`'s data directory, which then requires `node`; `image`, an OCI
        image holding the disk as the one file under `/disk`, as a KubeVirt
        containerDisk does, pulled with `registry_secrets`; `upload`, a disk
        streamed to `node` with `templates.import_disk`; or `local`, a raw or
        qcow2 file on this machine with no backing file, which the build
        streams to the node it is placed on before it starts. `sha256` is
        the digest, as hex, a file or download is checked against.
        `guest_os` is `"linux"` or `"windows"`.

        `boot` is how the template boots, the same under every hypervisor:
        `"kernel"`, the default for Linux, boots the node's kernel (the build's
        `kernel`) on the disk's ext4, XFS or Btrfs root partition with the
        image's own init; `"firmware"` boots UEFI firmware, which starts the
        disk's own bootloader and kernel, needs Cloud Hypervisor, and is the
        only boot method for Windows.

        `agent_installed` states that the disk already runs the agent as a
        service, so the node changes nothing on it. Otherwise a Linux disk
        gets the node's agent: delivered at each boot on the `"kernel"` boot
        method, or installed into an ext4 root on `"firmware"`. A Windows
        disk gets it installed as the `burrow-guest` service.

        `data_disks` are disks beside the boot disk, at most 8, in the order
        every sandbox's guest finds them; see `DataDisk`. A `file` or
        `upload` among them is on the build's node too. The template takes
        no steps.
        """
        if sum(1 for value in (source, image, upload, local) if value) != 1:
            raise _invalid("a disk source names one of source, image, upload and local")
        if upload and not node:
            raise _invalid("an upload is on the node it was imported to: give node")
        if local and node:
            raise _invalid(
                "a local disk is streamed to the node the build is placed on; it takes no node"
            )
        url, file = ("", "")
        if source:
            url, file = _split_location(source, node, "a disk")
        disks = list(data_disks or [])
        local_data: Dict[int, str] = {}
        wire = []
        for index, disk in enumerate(disks):
            given = (disk.file, disk.url, disk.image, disk.upload, disk.local, disk.size_mib)
            if sum(1 for value in given if value) != 1:
                raise _invalid(
                    f"data disk {index + 1} names one of file, url, image, upload, local "
                    "and size_mib"
                )
            if disk.url and not disk.url.startswith("https://"):
                raise _invalid(f"data disk {index + 1}'s url must use https")
            if disk.local:
                local_data[index] = disk.local
            wire.append(
                api_pb2.DataDiskSource(
                    serial=disk.serial,
                    file=disk.file,
                    url=disk.url,
                    sha256=disk.sha256,
                    image=disk.image,
                    upload=disk.upload,
                    size_mib=disk.size_mib,
                )
            )
        if any(disk.file or disk.upload for disk in disks) and not node:
            raise _invalid("a data disk file or upload is on the build's node: give node")
        self._set_source(
            "disk",
            api_pb2.DiskSource(
                url=url,
                file=file,
                sha256=sha256,
                guest_os=guest_os,
                boot=boot,
                is_agent_installed=agent_installed,
                image=image,
                upload=upload,
                registry_secrets=registry_secrets or [],
                data_disks=wire,
            ),
            node,
        )
        self._local = local or None
        self._local_data = local_data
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
        self._local = None
        self._local_data = {}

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
