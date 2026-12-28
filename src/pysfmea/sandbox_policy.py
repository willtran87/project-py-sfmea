"""Pure, typed sandbox command policy shared by execution providers."""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path, PurePosixPath
from typing import Callable, cast

_IMAGE_REFERENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$")
_DIGEST_IMAGE_REFERENCE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,511}@sha256:[0-9a-f]{64}$"
)
_CONTAINER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_MOUNT_FORBIDDEN_CHARS = frozenset({",", "=", '"'})


def _has_control_chars(value: str) -> bool:
    return any(ord(character) < 32 or ord(character) == 127 for character in value)


def validate_sandbox_image(image: str, *, require_digest: bool = False) -> str:
    """Validate an OCI image reference and reject flag or control-character injection."""

    if (
        not isinstance(image, str)
        or not image
        or image.startswith("-")
        or any(character.isspace() for character in image)
        or _has_control_chars(image)
    ):
        raise ValueError(
            "sandbox image must be a non-empty image reference without leading '-', "
            "whitespace, or control characters"
        )
    pattern = _DIGEST_IMAGE_REFERENCE_RE if require_digest else _IMAGE_REFERENCE_RE
    if not pattern.fullmatch(image):
        raise ValueError(
            "sandbox image must be a valid OCI image reference"
            + (" pinned by @sha256 digest" if require_digest else "")
        )
    return image


def _validate_container_name(container_name: str) -> str:
    if (
        not isinstance(container_name, str)
        or not container_name
        or container_name.startswith("-")
        or _has_control_chars(container_name)
        or not _CONTAINER_NAME_RE.fullmatch(container_name)
    ):
        raise ValueError(
            "sandbox container_name must be a safe container identifier not starting with '-'"
        )
    return container_name


def _validate_mount_path(path: Path, *, label: str) -> str:
    raw = str(path)
    if (
        not raw.strip()
        or raw.startswith("-")
        or ".." in path.parts
        or _has_control_chars(raw)
        or any(character in _MOUNT_FORBIDDEN_CHARS for character in raw)
    ):
        raise ValueError(
            f"sandbox {label} mount path must not contain ',', '=', '\"', '..' traversal, "
            "leading '-', or control characters"
        )
    return raw


def _validate_mount_target(target: str) -> str:
    if (
        not target.startswith("/")
        or any(character.isspace() for character in target)
        or _has_control_chars(target)
        or any(character in _MOUNT_FORBIDDEN_CHARS for character in target)
        or ".." in PurePosixPath(target).parts
    ):
        raise ValueError("sandbox mount target must be a clean absolute container path")
    return target


def _bind_mount(
    source: Path, target: str, *, label: str, readonly: bool = False
) -> str:
    src = _validate_mount_path(source, label=label)
    dst = _validate_mount_target(target)
    suffix = ",readonly" if readonly else ""
    return f"type=bind,src={src},dst={dst}{suffix}"


def resolve_sandbox_engine(engine: str) -> str:
    """Resolve an explicitly allowed local container engine without pulling software."""

    if engine not in {"auto", "docker", "podman"}:
        raise ValueError("sandbox engine must be auto, docker, or podman")
    names = ("docker", "podman") if engine == "auto" else (engine,)
    for name in names:
        resolved = shutil.which(name)
        if resolved:
            return resolved
    raise ValueError(
        "no Docker or Podman executable is available for sandbox execution"
    )


def _pytest_command(command: list[str]) -> bool:
    names = [Path(value).name.casefold() for value in command[:3]]
    return bool(
        names
        and (
            names[0] in {"pytest", "pytest.exe"}
            or (len(names) >= 3 and names[1:3] == ["-m", "pytest"])
        )
    )


def _sandbox_user() -> str:
    getuid = getattr(os, "getuid", None)
    getgid = getattr(os, "getgid", None)
    if os.name == "posix" and callable(getuid) and callable(getgid):
        uid = cast(Callable[[], int], getuid)()
        gid = cast(Callable[[], int], getgid)()
        return f"{uid}:{gid}"
    return "65534:65534"


def sandbox_command(
    *,
    engine_path: str,
    container_name: str,
    repository: Path,
    evidence_directory: Path,
    image: str,
    command_argv: list[str],
    cpus: float,
    memory_mb: int,
    pids_limit: int,
) -> list[str]:
    """Return a shell-free, network-denied, least-privilege container argv."""

    if (
        not isinstance(engine_path, str)
        or not engine_path.strip()
        or engine_path.startswith("-")
        or _has_control_chars(engine_path)
    ):
        raise ValueError(
            "sandbox engine_path must be a non-empty executable path not starting with '-'"
        )
    container_name = _validate_container_name(container_name)
    image = validate_sandbox_image(image)
    if not 0.1 <= cpus <= 8:
        raise ValueError("sandbox CPU limit must be from 0.1 through 8")
    if not 128 <= memory_mb <= 32768:
        raise ValueError("sandbox memory limit must be from 128 through 32768 MiB")
    if not 16 <= pids_limit <= 1024:
        raise ValueError("sandbox process limit must be from 16 through 1024")
    if not command_argv or not all(
        isinstance(value, str) and value and not _has_control_chars(value)
        for value in command_argv
    ):
        raise ValueError(
            "sandbox command argv must contain non-empty strings without control characters"
        )
    command = list(command_argv)
    entrypoint, *arguments = command
    if entrypoint.startswith("-") or any(
        character.isspace() for character in entrypoint
    ):
        raise ValueError(
            "sandbox command argv entrypoint must not start with '-' or contain whitespace"
        )
    if _pytest_command(command) and not any(
        value.startswith("--junitxml") for value in command
    ):
        arguments.append("--junitxml=/evidence/junit.xml")
    repository_mount = _bind_mount(
        repository, "/workspace", label="repository", readonly=True
    )
    evidence_mount = _bind_mount(
        evidence_directory, "/evidence", label="evidence_directory", readonly=False
    )
    engine_name = Path(engine_path).name.casefold()
    security = (
        ["--security-opt", "no-new-privileges"]
        if "podman" in engine_name
        else ["--security-opt", "no-new-privileges:true"]
    )
    pull = ["--pull=never"] if "podman" in engine_name else ["--pull", "never"]
    container_temp = PurePosixPath("/") / "tmp"
    return [
        engine_path,
        "run",
        *pull,
        "--name",
        container_name,
        "--rm",
        "--network",
        "none",
        "--ipc",
        "none",
        "--read-only",
        "--user",
        _sandbox_user(),
        "--cpus",
        str(cpus),
        "--memory",
        f"{memory_mb}m",
        "--pids-limit",
        str(pids_limit),
        "--cap-drop",
        "ALL",
        "--ulimit",
        "nofile=1024:1024",
        *security,
        "--mount",
        repository_mount,
        "--mount",
        evidence_mount,
        "--tmpfs",
        f"{container_temp}:rw,noexec,nosuid,nodev,size=268435456",
        "--env",
        f"HOME={container_temp}",
        "--env",
        "PYTHONDONTWRITEBYTECODE=1",
        "--env",
        "PYTHONUNBUFFERED=1",
        "--env",
        "PYSFMEA_APPROVED_SANDBOX=1",
        "--workdir",
        "/workspace",
        "--entrypoint",
        entrypoint,
        "--",
        image,
        *arguments,
    ]
