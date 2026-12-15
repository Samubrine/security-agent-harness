"""Safety properties of the app stack's compose.yaml (issue #69).

The lab's own guarantees are asserted in test_eval_metrics.py. These pin what the app deployment
must not loosen: it publishes only the web UI, on loopback unless told otherwise; it joins the
lab's network as an *external* network (so it cannot redefine it without `internal: true`); and
the SIEM collector, the one container with Docker socket access, gets no access by default.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
APP_COMPOSE = REPO_ROOT / "compose.yaml"
LAB_COMPOSE = REPO_ROOT / "lab" / "docker-compose.yml"
DOCKERFILE = REPO_ROOT / "docker" / "Dockerfile"


def _load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _services() -> dict[str, dict[str, Any]]:
    services = _load(APP_COMPOSE)["services"]
    assert set(services) == {"web", "queue", "scheduler", "siem"}
    return services


def test_only_web_publishes_a_port_and_it_defaults_to_loopback() -> None:
    services = _services()
    for name, service in services.items():
        if name != "web":
            assert not service.get("ports"), f"{name} must not publish a host port"
    ports = services["web"]["ports"]
    assert len(ports) == 1
    bind = re.match(r"^\$\{SAH_WEB_BIND:-(?P<default>[^}]+)\}:", ports[0])
    assert bind is not None, "the web port must be bound through SAH_WEB_BIND"
    assert bind.group("default") == "127.0.0.1", "the default bind must be loopback"


def test_labnet_is_joined_as_the_lab_projects_external_network() -> None:
    lab = _load(LAB_COMPOSE)
    assert lab["networks"]["labnet"]["internal"] is True
    expected = f"{lab['name']}_labnet"

    labnet = _load(APP_COMPOSE)["networks"]["labnet"]
    # External: this file can attach to the lab network but never (re)define it, so it cannot
    # create a labnet without `internal: true` or with different addressing.
    assert labnet == {"external": True, "name": expected}


def test_only_web_and_the_workers_join_labnet() -> None:
    for name, service in _services().items():
        networks = service.get("networks") or []
        if name == "siem":
            assert service.get("network_mode") == "host"
            assert not networks
        else:
            assert "labnet" in networks, f"{name} runs investigations and needs the targets"


def test_no_service_is_privileged_or_gains_capabilities() -> None:
    for name, service in _services().items():
        assert not service.get("privileged"), name
        assert not service.get("cap_add"), name
        assert service.get("pid") is None, name


def test_only_the_collector_sees_the_docker_socket_and_fails_closed() -> None:
    for name, service in _services().items():
        sockets = [v for v in service.get("volumes") or [] if "docker.sock" in str(v)]
        if name != "siem":
            assert not sockets, f"{name} must not get the Docker socket"
            continue
        assert sockets == ["/var/run/docker.sock:/var/run/docker.sock:ro"]
        # Without DOCKER_GID the collector joins `nogroup`, i.e. no socket access at all.
        assert service["group_add"] == ["${DOCKER_GID:-65534}"]
        authority = [v for v in service["volumes"] if str(v).startswith("authority:")]
        assert authority and all(str(v).endswith(":ro") for v in authority)


def test_lab_logs_are_mounted_read_only_everywhere() -> None:
    for name, service in _services().items():
        mounts = [v for v in service.get("volumes") or [] if "lab-logs" in str(v)]
        assert mounts, f"{name} needs the lab logs"
        assert all(str(v).endswith(":ro") for v in mounts), f"{name} mounts lab logs writable"


def test_the_image_runs_as_an_unprivileged_user() -> None:
    users = re.findall(r"^USER\s+(\S+)", DOCKERFILE.read_text(encoding="utf-8"), re.M)
    assert users and users[-1] not in {"root", "0"}


def test_lab_harness_authority_mount_handles_unset_home_and_xdg() -> None:
    lab = _load(LAB_COMPOSE)
    volumes = [str(v) for v in lab["services"]["lab-harness"]["volumes"]]
    authority_mounts = [v for v in volumes if ":/authority" in v]
    assert authority_mounts == [
        "${XDG_CONFIG_HOME:-${HOME:-${USERPROFILE:-}}/.config}/security-agent-harness:/authority:ro"
    ]
