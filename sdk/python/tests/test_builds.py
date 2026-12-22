"""Builds: the digest a build reports, and the tag and build a listing names."""

import pytest

from burrow import BurrowError, TemplateBuilder
from burrow._pb import api_pb2, common_pb2
from burrow.sandbox import _to_sandbox_info
from burrow.template import build_template, to_template_info

DIGEST = "sha256:" + "ab" * 32


class Streams:
    def server_stream(self, method, request, timeout):
        yield api_pb2.BuildLog(layer=api_pb2.BuildDone(template="t", digest="sha256:" + "cd" * 32))
        yield api_pb2.BuildLog(done=api_pb2.BuildDone(template="t", size_bytes=4, digest=DIGEST))


def test_a_build_reports_its_digest():
    built = build_template(Streams(), TemplateBuilder().from_image("alpine:3.20"), "t")
    assert (built.name, built.digest) == ("t", DIGEST)


class Recorder:
    def __init__(self):
        self.requests = []

    def server_stream(self, method, request, timeout):
        self.requests.append(request)
        yield api_pb2.BuildLog(done=api_pb2.BuildDone(template="win11", digest=DIGEST))


def built(builder, name="t", **options):
    recorder = Recorder()
    build_template(recorder, builder, name, **options)
    return recorder.requests[0]


def test_one_image_reference_is_an_image_and_several_a_kit_set():
    request = built(TemplateBuilder().from_image("alpine:3.20"))
    assert request.WhichOneof("source") == "image"
    assert list(request.image.refs) == ["alpine:3.20"]
    kits = built(
        TemplateBuilder().from_image(["kit/a:1", "kit/b:1"], registry_secrets=["ghcr", "quay"]),
        lessee="acme",
    )
    assert list(kits.image.refs) == ["kit/a:1", "kit/b:1"]
    assert list(kits.image.registry_secrets) == ["ghcr", "quay"]
    assert kits.lessee == "acme"


def test_a_disk_file_names_its_node_and_a_disk_url_none():
    request = built(
        TemplateBuilder().from_disk("win.raw", node="node_a", guest_os="windows", sha256="ab" * 32),
        tpm=True,
    )
    assert request.WhichOneof("source") == "disk"
    assert (request.disk.file, request.disk.url, request.node_id) == ("win.raw", "", "node_a")
    assert (request.disk.guest_os, request.disk.sha256, request.is_tpm) == ("windows", "ab" * 32, True)
    assert request.disk.is_agent_installed is False
    url = built(
        TemplateBuilder().from_disk(
            "https://example.com/noble.qcow2", guest_os="linux", boot="firmware", agent_installed=True
        )
    )
    assert (url.disk.url, url.disk.file, url.node_id) == ("https://example.com/noble.qcow2", "", "")
    assert (url.disk.boot, url.disk.is_agent_installed) == ("firmware", True)


@pytest.mark.parametrize(
    "source,node",
    [
        ("noble.raw", ""),
        ("https://example.com/noble.raw", "node_a"),
        ("http://example.com/noble.raw", ""),
    ],
)
def test_a_disk_without_the_node_its_file_needs_is_refused(source, node):
    with pytest.raises(BurrowError) as err:
        TemplateBuilder().from_disk(source, node=node, guest_os="linux")
    assert err.value.code == "invalid_argument"


def test_a_template_source_names_the_template():
    request = built(TemplateBuilder().from_template("python:3.12").run_cmd("true"))
    assert request.WhichOneof("source") == "template"
    assert request.template.name == "python:3.12"
    assert [step.run for step in request.steps] == ["true"]


def test_a_restore_image_is_a_path_or_the_latest():
    latest = built(TemplateBuilder().from_ipsw("latest"))
    assert latest.WhichOneof("source") == "ipsw"
    assert (latest.ipsw.is_latest, latest.ipsw.path) == (True, "")
    path = built(TemplateBuilder().from_ipsw("/Users/build/macos.ipsw"))
    assert (path.ipsw.is_latest, path.ipsw.path) == (False, "/Users/build/macos.ipsw")


def test_a_windows_build_names_the_edition_and_its_options():
    request = built(
        TemplateBuilder().from_windows(
            "win11-iot-ltsc",
            iso="https://example.com/win11.iso",
            sha256="ab" * 32,
            install_image="IoT Enterprise LTSC",
            product_key="AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
            admin_password="pw",
            rdp=True,
            autologon=True,
        ),
        disk_mib=65536,
    )
    assert request.WhichOneof("source") == "windows"
    windows = request.windows
    assert (windows.edition, windows.iso_url, windows.iso_file) == (
        "win11-iot-ltsc",
        "https://example.com/win11.iso",
        "",
    )
    assert (windows.iso_sha256, windows.install_image) == ("ab" * 32, "IoT Enterprise LTSC")
    assert (windows.product_key, windows.admin_password) == ("AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "pw")
    assert (windows.is_rdp, windows.is_autologon) == (True, True)
    assert (request.disk_mib, request.node_id) == (65536, "")
    from_file = built(TemplateBuilder().from_windows("server-2022", iso="server.iso", node="node_a"))
    assert (from_file.windows.iso_file, from_file.windows.iso_url, from_file.node_id) == (
        "server.iso",
        "",
        "node_a",
    )
    for options in ({"iso": "server.iso"}, {"node": "node_a"}):
        with pytest.raises(BurrowError) as err:
            TemplateBuilder().from_windows("server-2022", **options)
        assert err.value.code == "invalid_argument"


def test_the_last_source_wins():
    request = built(
        TemplateBuilder()
        .from_windows("server-2022", iso="server.iso", node="node_a")
        .from_image("alpine", registry_secrets=["ghcr"])
        .from_template("base")
    )
    assert request.WhichOneof("source") == "template"
    assert not request.HasField("windows") and not request.HasField("image")
    assert request.node_id == ""


def test_build_options_size_the_build_machine_and_shape_the_template():
    request = built(
        TemplateBuilder().from_image("debian:12"),
        build_vcpus=4,
        build_memory_mib=8192,
        disk_mib=20480,
        hypervisor="cloud-hypervisor",
        kernel="ch-linux",
        display=(1024, 768),
        tpm=True,
        systemd=True,
        host_cpu=True,
        allow_domains=["deb.debian.org"],
    )
    assert (request.build_vcpus, request.build_mem_mib, request.disk_mib) == (4, 8192, 20480)
    assert (request.hypervisor, request.kernel) == ("cloud-hypervisor", "ch-linux")
    assert (request.display.width, request.display.height) == (1024, 768)
    assert (request.is_tpm, request.is_systemd, request.is_host_cpu) == (True, True, True)
    assert list(request.allow_domains) == ["deb.debian.org"]
    plain = built(TemplateBuilder().from_image("debian:12"))
    assert not plain.HasField("display")
    assert (plain.build_vcpus, plain.build_mem_mib, plain.is_host_cpu) == (0, 0, False)


def test_a_listing_names_the_kind_os_boot_and_hypervisor():
    info = to_template_info(
        api_pb2.TemplateInfo(
            name="noble", guest_os="linux", kind="disk", boot="kernel", hypervisor="firecracker"
        )
    )
    assert (info.guest_os, info.kind, info.boot, info.hypervisor) == (
        "linux",
        "disk",
        "kernel",
        "firecracker",
    )


def test_a_sandbox_reports_its_display():
    raw = common_pb2.Sandbox(id="s", display=common_pb2.Display(width=1920, height=1080))
    assert _to_sandbox_info(raw).display == (1920, 1080)
    assert _to_sandbox_info(common_pb2.Sandbox(id="s")).display is None


def test_a_listing_names_the_tag_and_the_build_it_resolves_to():
    info = to_template_info(api_pb2.TemplateInfo(name="t", tag="v1", digest=DIGEST, status="ready"))
    assert (info.tag, info.digest, info.status) == ("v1", DIGEST, "ready")
    assert _to_sandbox_info(common_pb2.Sandbox(id="s", build_digest=DIGEST)).build_digest == DIGEST


def test_a_build_asks_for_the_labels_its_node_must_carry():
    request = built(
        TemplateBuilder().from_template("node").run_cmd("npm ci"), node_labels={"role": "build"}
    )
    assert dict(request.node_labels) == {"role": "build"}
    assert dict(built(TemplateBuilder().from_template("node")).node_labels) == {}


class Unary:
    def __init__(self):
        self.requests = []

    def unary(self, method, request, *args, **kwargs):
        self.requests.append((method, request))
        return api_pb2.SetSecretResponse()


def test_a_registry_secret_is_stored_as_a_registry_credential():
    import json

    from burrow import Burrow

    burrow = Burrow.__new__(Burrow)
    burrow._transport = Unary()
    burrow.set_registry_secret("ghcr", "ghcr.io", "bot", "tok", lessee="acme")
    method, request = burrow._transport.requests[0]
    assert method == "SetSecret"
    assert request.is_registry_credential and request.lessee == "acme"
    assert json.loads(request.value) == {"registry": "ghcr.io", "username": "bot", "password": "tok"}
