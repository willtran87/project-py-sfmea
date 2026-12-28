from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pysfmea.campaign_runner as campaign_runner
from pysfmea.sandbox_policy import (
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
            ("engine_path", "", "engine_path"),
            ("engine_path", "-docker", "engine_path"),
            ("engine_path", "/usr/bin/docker\n", "engine_path"),
            ("container_name", "", "container_name"),
            ("container_name", "--privileged", "container_name"),
            ("container_name", "bad name", "container_name"),
            ("image", "bad image", "image reference"),
            ("image", "--privileged", "image reference"),
            ("image", "-v", "image reference"),
            ("image", "--network=host", "image reference"),
            ("image", "python:3.14\n--privileged", "image reference"),
            ("image", "python:3.14,extra", "image reference"),
            ("cpus", 0.0, "CPU limit"),
            ("memory_mb", 64, "memory limit"),
            ("pids_limit", 2, "process limit"),
            ("command_argv", [], "command argv"),
            ("command_argv", ["bad\x00arg"], "command argv"),
            ("command_argv", ["python", "arg\nwith-newline"], "command argv"),
            ("command_argv", ["--privileged"], "entrypoint"),
            ("command_argv", ["-c", "id"], "entrypoint"),
            ("command_argv", ["python 3"], "entrypoint"),
            ("repository", Path("/repo,readonly=false"), "mount path"),
            ("repository", Path("/repo=injected"), "mount path"),
            ("repository", Path('/repo"quoted'), "mount path"),
            ("repository", Path("/repo\nnewline"), "mount path"),
            ("repository", Path("/repo\x00nul"), "mount path"),
            ("repository", Path("/repo/../escape"), "mount path"),
            ("repository", Path("-repo"), "mount path"),
            ("evidence_directory", Path("/evidence,dst=/etc"), "mount path"),
            ("evidence_directory", Path("/evidence=opt"), "mount path"),
            ("evidence_directory", Path("/evidence\r\nbad"), "mount path"),
        ):
            case = {**base, field: value}
            with (
                self.subTest(field=field, value=value),
                self.assertRaisesRegex(ValueError, message),
            ):
                sandbox_command(**case)  # type: ignore[arg-type]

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
        common = {
            "container_name": "sfmea-test",
            "repository": Path("/repo"),
            "evidence_directory": Path("/evidence"),
            "image": "python:3.14",
            "command_argv": ["python", "-m", "pytest"],
            "cpus": 1.0,
            "memory_mb": 512,
            "pids_limit": 128,
        }
        docker = sandbox_command(engine_path="/usr/bin/docker", **common)
        podman = sandbox_command(
            engine_path="/usr/bin/podman",
            **{**common, "command_argv": ["python", "check.py"]},
        )
        self.assertIn("--pull", docker)
        self.assertIn("never", docker)
        self.assertIn("--pull=never", podman)
        self.assertIn("no-new-privileges:true", docker)
        self.assertIn("no-new-privileges", podman)
        self.assertIn("PYSFMEA_APPROVED_SANDBOX=1", docker)
        self.assertIn("--junitxml=/evidence/junit.xml", docker)
        self.assertNotIn("--junitxml=/evidence/junit.xml", podman)
        self.assertEqual(docker[docker.index("--") + 1], "python:3.14")
        self.assertEqual(podman[podman.index("--") + 1], "python:3.14")


if __name__ == "__main__":
    unittest.main()
