from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pysfmea.campaign_runner as campaign_runner
from pysfmea.sandbox_policy import (
    _sandbox_user,
    resolve_sandbox_engine,
    sandbox_command,
    validate_sandbox_image,
)


class SandboxPolicyTests(unittest.TestCase):
    def test_engine_resolution_is_allowlisted_and_fail_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "auto, docker, or podman"):
            resolve_sandbox_engine("shell")
        with mock.patch("pysfmea.sandbox_policy.shutil.which", return_value=None):
            with self.assertRaisesRegex(ValueError, "no Docker or Podman"):
                resolve_sandbox_engine("auto")
        with mock.patch(
            "pysfmea.sandbox_policy.shutil.which",
            side_effect=lambda value: "/usr/bin/podman" if value == "podman" else None,
        ):
            self.assertEqual(resolve_sandbox_engine("auto"), "/usr/bin/podman")

    def test_command_validation_rejects_unsafe_or_unbounded_inputs(self) -> None:
        base = {
            "engine_path": "/usr/bin/docker",
            "container_name": "sfmea-test",
            "repository": Path("/repo"),
            "evidence_directory": Path("/evidence"),
            "image": "python:3.14",
            "command_argv": ["pytest"],
            "cpus": 1.0,
            "memory_mb": 512,
            "pids_limit": 128,
        }
        for field, value, message in (
            (
                "engine_path",
                "",
                r"^sandbox engine_path must be a non-empty executable path not starting with '-'$",
            ),
            (
                "engine_path",
                "   ",
                r"^sandbox engine_path must be a non-empty executable path not starting with '-'$",
            ),
            (
                "engine_path",
                123,
                r"^sandbox engine_path must be a non-empty executable path not starting with '-'$",
            ),
            (
                "engine_path",
                "-docker",
                r"^sandbox engine_path must be a non-empty executable path not starting with '-'$",
            ),
            (
                "engine_path",
                "/usr/bin/docker\n",
                r"^sandbox engine_path must be a non-empty executable path not starting with '-'$",
            ),
            ("container_name", "", "container_name"),
            ("container_name", "--privileged", "container_name"),
            ("container_name", "bad name", "container_name"),
            ("image", "bad image", "image reference"),
            ("image", "--privileged", "image reference"),
            ("image", "-v", "image reference"),
            ("image", "--network=host", "image reference"),
            ("image", "python:3.14\n--privileged", "image reference"),
            ("image", "python:3.14,extra", "image reference"),
            ("cpus", 0.0, r"^sandbox CPU limit must be from 0\.1 through 8$"),
            ("cpus", 9.0, r"^sandbox CPU limit must be from 0\.1 through 8$"),
            (
                "memory_mb",
                64,
                r"^sandbox memory limit must be from 128 through 32768 MiB$",
            ),
            (
                "memory_mb",
                32769,
                r"^sandbox memory limit must be from 128 through 32768 MiB$",
            ),
            (
                "pids_limit",
                2,
                r"^sandbox process limit must be from 16 through 1024$",
            ),
            (
                "pids_limit",
                1025,
                r"^sandbox process limit must be from 16 through 1024$",
            ),
            (
                "command_argv",
                [],
                r"^sandbox command argv must contain non-empty strings without control characters$",
            ),
            (
                "command_argv",
                ["bad\x00arg"],
                r"^sandbox command argv must contain non-empty strings without control characters$",
            ),
            (
                "command_argv",
                ["python", "arg\nwith-newline"],
                r"^sandbox command argv must contain non-empty strings without control characters$",
            ),
            (
                "command_argv",
                ["--privileged"],
                r"^sandbox command argv entrypoint must not start with '-' or contain whitespace$",
            ),
            (
                "command_argv",
                ["-c", "id"],
                r"^sandbox command argv entrypoint must not start with '-' or contain whitespace$",
            ),
            (
                "command_argv",
                ["python 3"],
                r"^sandbox command argv entrypoint must not start with '-' or contain whitespace$",
            ),
            (
                "repository",
                Path("/repo,readonly=false"),
                r"^sandbox repository mount path must not contain ',', '=', '\"', '\.\.' traversal, leading '-', or control characters$",
            ),
            ("repository", Path("/repo=injected"), "sandbox repository mount path"),
            ("repository", Path('/repo"quoted'), "sandbox repository mount path"),
            ("repository", Path("/repo\nnewline"), "sandbox repository mount path"),
            ("repository", Path("/repo\x00nul"), "sandbox repository mount path"),
            ("repository", Path("/repo/../escape"), "sandbox repository mount path"),
            ("repository", Path("-repo"), "sandbox repository mount path"),
            (
                "evidence_directory",
                Path("/evidence,dst=/etc"),
                r"^sandbox evidence_directory mount path must not contain ',', '=', '\"', '\.\.' traversal, leading '-', or control characters$",
            ),
            (
                "evidence_directory",
                Path("/evidence=opt"),
                "sandbox evidence_directory mount path",
            ),
            (
                "evidence_directory",
                Path("/evidence\r\nbad"),
                "sandbox evidence_directory mount path",
            ),
        ):
            case = {**base, field: value}
            with (
                self.subTest(field=field, value=value),
                self.assertRaisesRegex(ValueError, message),
            ):
                sandbox_command(**case)  # type: ignore[arg-type]

    def test_command_accepts_exact_resource_boundaries_and_preserves_custom_junitxml(
        self,
    ) -> None:
        base = {
            "engine_path": "/usr/bin/docker",
            "container_name": "sfmea-test",
            "repository": Path("/repo"),
            "evidence_directory": Path("/evidence"),
            "image": "python:3.14",
            "command_argv": ["pytest", "--junitxml=/evidence/custom.xml"],
            "cpus": 0.1,
            "memory_mb": 128,
            "pids_limit": 16,
        }
        low = sandbox_command(**base)
        self.assertIn("0.1", low)
        self.assertIn("128m", low)
        self.assertIn("16", low)
        self.assertEqual(
            low[low.index("--") + 1 :],
            ["python:3.14", "--junitxml=/evidence/custom.xml"],
        )

        high = sandbox_command(
            **{**base, "cpus": 8, "memory_mb": 32768, "pids_limit": 1024}
        )
        self.assertIn("8", high)
        self.assertIn("32768m", high)
        self.assertIn("1024", high)

    def test_validate_sandbox_image_enforces_digest_and_rejects_flags(self) -> None:
        pinned = "registry.example:5000/org/runner@sha256:" + "a" * 64
        self.assertEqual(
            validate_sandbox_image(pinned, require_digest=True),
            pinned,
        )
        for bad in (
            "--privileged@sha256:" + "a" * 64,
            "-flag",
            "python:3.14",
            "runner@sha256:" + "g" * 64,
        ):
            with (
                self.subTest(image=bad),
                self.assertRaisesRegex(ValueError, "image reference"),
            ):
                validate_sandbox_image(bad, require_digest=True)

    def test_campaign_runner_blocks_flag_and_mount_injection_and_inspects_image(
        self,
    ) -> None:
        pinned = "runner@sha256:" + "a" * 64
        with (
            mock.patch.object(
                campaign_runner,
                "resolve_sandbox_engine",
                return_value="/usr/bin/docker",
            ),
            mock.patch.object(campaign_runner.subprocess, "run") as run_mock,
        ):
            with self.assertRaisesRegex(ValueError, "image reference"):
                campaign_runner._run_container(
                    source=Path("/repo"),
                    evidence=Path("/evidence"),
                    image="--privileged@sha256:" + "a" * 64,
                    command=["python", "run.py"],
                    cpus=1.0,
                    memory_mb=512,
                    timeout_seconds=60,
                    engine="docker",
                    label="benchmark",
                )
            with self.assertRaisesRegex(ValueError, "mount path"):
                campaign_runner._run_container(
                    source=Path("/repo,readonly=false"),
                    evidence=Path("/evidence"),
                    image=pinned,
                    command=["python", "run.py"],
                    cpus=1.0,
                    memory_mb=512,
                    timeout_seconds=60,
                    engine="docker",
                    label="benchmark",
                )
            run_mock.assert_not_called()

            run_mock.side_effect = [
                SimpleNamespace(returncode=0, stdout="sha256:local\n", stderr=""),
                SimpleNamespace(returncode=0, stdout="ok", stderr=""),
            ]
            code, stdout, _stderr, _start, _end, runner = (
                campaign_runner._run_container(
                    source=Path("/repo"),
                    evidence=Path("/evidence"),
                    image=pinned,
                    command=["python", "run.py"],
                    cpus=1.0,
                    memory_mb=512,
                    timeout_seconds=60,
                    engine="docker",
                    label="benchmark",
                )
            )
            self.assertEqual(code, 0)
            self.assertEqual(stdout, "ok")
            self.assertEqual(runner, "docker")
            self.assertEqual(
                run_mock.call_args_list[0].args[0],
                [
                    "/usr/bin/docker",
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}}",
                    "--",
                    pinned,
                ],
            )
            run_argv = run_mock.call_args_list[1].args[0]
            self.assertEqual(run_argv[run_argv.index("--") + 1], pinned)

    def test_docker_and_podman_commands_enforce_policy_and_sandbox_marker(self) -> None:
        repo = Path("/repo")
        evidence = Path("/evidence")
        user = _sandbox_user()
        docker = sandbox_command(
            engine_path="/usr/bin/docker",
            container_name="sfmea-test",
            repository=repo,
            evidence_directory=evidence,
            image="python:3.14",
            command_argv=["python", "-m", "pytest"],
            cpus=1.0,
            memory_mb=512,
            pids_limit=128,
        )
        podman = sandbox_command(
            engine_path="/usr/bin/PODMAN",
            container_name="sfmea-test",
            repository=repo,
            evidence_directory=evidence,
            image="python:3.14",
            command_argv=["python", "check.py"],
            cpus=1.0,
            memory_mb=512,
            pids_limit=128,
        )
        self.assertEqual(
            docker,
            [
                "/usr/bin/docker",
                "run",
                "--pull",
                "never",
                "--name",
                "sfmea-test",
                "--rm",
                "--network",
                "none",
                "--ipc",
                "none",
                "--read-only",
                "--user",
                user,
                "--cpus",
                "1.0",
                "--memory",
                "512m",
                "--pids-limit",
                "128",
                "--cap-drop",
                "ALL",
                "--ulimit",
                "nofile=1024:1024",
                "--security-opt",
                "no-new-privileges:true",
                "--mount",
                f"type=bind,src={repo},dst=/workspace,readonly",
                "--mount",
                f"type=bind,src={evidence},dst=/evidence",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=268435456",
                "--env",
                "HOME=/tmp",
                "--env",
                "PYTHONDONTWRITEBYTECODE=1",
                "--env",
                "PYTHONUNBUFFERED=1",
                "--env",
                "PYSFMEA_APPROVED_SANDBOX=1",
                "--workdir",
                "/workspace",
                "--entrypoint",
                "python",
                "--",
                "python:3.14",
                "-m",
                "pytest",
                "--junitxml=/evidence/junit.xml",
            ],
        )
        self.assertEqual(
            podman,
            [
                "/usr/bin/PODMAN",
                "run",
                "--pull=never",
                "--name",
                "sfmea-test",
                "--rm",
                "--network",
                "none",
                "--ipc",
                "none",
                "--read-only",
                "--user",
                user,
                "--cpus",
                "1.0",
                "--memory",
                "512m",
                "--pids-limit",
                "128",
                "--cap-drop",
                "ALL",
                "--ulimit",
                "nofile=1024:1024",
                "--security-opt",
                "no-new-privileges",
                "--mount",
                f"type=bind,src={repo},dst=/workspace,readonly",
                "--mount",
                f"type=bind,src={evidence},dst=/evidence",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=268435456",
                "--env",
                "HOME=/tmp",
                "--env",
                "PYTHONDONTWRITEBYTECODE=1",
                "--env",
                "PYTHONUNBUFFERED=1",
                "--env",
                "PYSFMEA_APPROVED_SANDBOX=1",
                "--workdir",
                "/workspace",
                "--entrypoint",
                "python",
                "--",
                "python:3.14",
                "check.py",
            ],
        )


if __name__ == "__main__":
    unittest.main()
