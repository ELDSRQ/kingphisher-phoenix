"""Mac access guards use owned fixture keys/processes, never active SSH accounts.

This file can run directly with stdlib unittest when the project venv is absent.
Fixture directories are retained rather than cleaning qualification material.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts/operator/mac-demo"


class MacDemoAccessTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="kp-mac-access-"))
        self.identity = self.folder / "dedicated-key"
        self.env = dict(os.environ, KP_SSH_IDENTITY=str(self.identity))

    def key(self, path):
        subprocess.run(  # noqa: S603 - owned fixture identity, no network or account changes
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
            check=True,
            capture_output=True,
        )

    def prepare(self, *args):
        return subprocess.run(  # noqa: S603 - locally authored read-only/default fixture operation
            ["/bin/bash", str(SCRIPTS / "prepare-access.command"), *args],
            env=self.env,
            input="\n\n",
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_show_does_not_create_missing_identity(self):
        result = self.prepare()
        self.assertEqual(result.returncode, 3)
        self.assertFalse(self.identity.exists())
        self.assertFalse(Path(str(self.identity) + ".pub").exists())

    def test_explicit_create_and_repeat_preserve_existing_identity(self):
        first = self.prepare("--create")
        self.assertEqual(first.returncode, 0, first.stderr)
        before = self.identity.read_bytes()
        public_before = Path(str(self.identity) + ".pub").read_bytes()
        second = self.prepare("--create")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.identity.read_bytes(), before)
        self.assertEqual(Path(str(self.identity) + ".pub").read_bytes(), public_before)
        self.assertTrue(second.stdout.startswith("ssh-ed25519 "))
        self.assertNotIn("PRIVATE KEY", second.stdout)

    def test_orphan_public_key_blocks_creation_without_overwrite(self):
        public = Path(str(self.identity) + ".pub")
        public.write_text("preserved orphan public file\n")
        result = self.prepare("--create")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.identity.exists())
        self.assertEqual(public.read_text(), "preserved orphan public file\n")

    def test_mismatched_public_and_private_keys_are_preserved(self):
        self.key(self.identity)
        other = self.folder / "other-key"
        self.key(other)
        public = Path(str(self.identity) + ".pub")
        public.write_bytes(Path(str(other) + ".pub").read_bytes())
        before = self.identity.read_bytes(), public.read_bytes()
        result = self.prepare("--create")
        self.assertEqual(result.returncode, 2)
        self.assertEqual((self.identity.read_bytes(), public.read_bytes()), before)
        self.assertNotIn("ssh-ed25519 ", result.stdout)

    def test_private_without_public_is_preserved_and_refused(self):
        original = self.folder / "original-key"
        self.key(original)
        shutil.copyfile(original, self.identity)
        self.identity.chmod(0o600)
        before = self.identity.read_bytes()
        result = self.prepare("--show")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.identity.read_bytes(), before)
        self.assertEqual(result.stdout, "")
        self.assertFalse(Path(str(self.identity) + ".pub").exists())

    def test_dangling_public_symlink_blocks_creation(self):
        public = Path(str(self.identity) + ".pub")
        target = self.folder / "absent-target"
        public.symlink_to(target)
        result = self.prepare("--create")
        self.assertEqual(result.returncode, 2)
        self.assertTrue(public.is_symlink())
        self.assertFalse(target.exists())
        self.assertFalse(self.identity.exists())

    def test_symlink_is_refused_without_touching_target(self):
        target = self.folder / "preserved-target"
        target.write_text("preserved\n")
        self.identity.symlink_to(target)
        result = self.prepare("--create")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(target.read_text(), "preserved\n")
        self.assertTrue(self.identity.is_symlink())

    def launcher_fixture(self):
        """Run the actual Bash lifecycle with harmless command fixtures."""
        self.key(self.identity)
        args_file = self.folder / "ssh-args.json"
        stopped = self.folder / "owned-ssh-stopped"
        ready = self.folder / "owned-ssh-ready"
        bin_dir = self.folder / "fixture-bin"
        bin_dir.mkdir()
        replacements = {}
        for name, body in {
            "uname": "#!/bin/sh\necho Darwin\n",
            "lsof": '#!/bin/sh\n[ "$2" = "-iTCP:$KP_FIXTURE_OCCUPIED" ]\n',
            "ssh": f"#!{sys.executable}\n"
            "import json, pathlib, signal, sys, time\n"
            f"pathlib.Path({str(args_file)!r}).write_text(json.dumps(sys.argv[1:]))\n"
            "if 'ForkAfterAuthentication=no' not in sys.argv: sys.exit(23)\n"
            "def stop(*_):\n"
            f"    pathlib.Path({str(stopped)!r}).write_text('stopped')\n"
            "    sys.exit(0)\n"
            "signal.signal(signal.SIGTERM, stop)\n"
            f"pathlib.Path({str(ready)!r}).write_text('ready')\n"
            "while True: time.sleep(0.1)\n",
            "curl": f"#!{sys.executable}\n"
            "import pathlib, sys, time\n"
            "for _ in range(100):\n"
            f"    if pathlib.Path({str(ready)!r}).exists(): sys.exit(0)\n"
            "    time.sleep(0.01)\n"
            "sys.exit(1)\n",
        }.items():
            tool = bin_dir / name
            tool.write_text(body)
            tool.chmod(0o700)
            replacements[name] = str(tool)
        source = (SCRIPTS / "Open-KingPhisher.command").read_text()
        for original, replacement in (
            ("/usr/bin/ssh", replacements["ssh"]),
            ("/usr/sbin/lsof", replacements["lsof"]),
            ("/usr/bin/curl", replacements["curl"]),
        ):
            source = source.replace(original, replacement)
        launcher = self.folder / "launcher.command"
        launcher.write_text(source)
        self.env.update(
            PATH=str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            KP_LOCAL_OPERATOR_PORT="19900",
            KP_LOCAL_TRACKING_PORT="19901",
            KP_LOCAL_INBOX_PORT="19925",
            KP_FIXTURE_OCCUPIED="",
        )
        return launcher, args_file, stopped

    def launch(self, launcher):
        return subprocess.run(  # noqa: S603 - fixture copy; SSH/curl/lsof are owned harmless stubs
            ["/bin/bash", str(launcher), "--check"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_check_forwards_only_loopback_targets_and_closes_owned_child(self):
        launcher, args_file, stopped = self.launcher_fixture()
        result = self.launch(launcher)
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(args_file.read_text())
        self.assertEqual(
            [args[i + 1] for i, value in enumerate(args) if value == "-L"],
            ["127.0.0.1:19900:127.0.0.1:8000", "127.0.0.1:19901:127.0.0.1:8001", "127.0.0.1:19925:127.0.0.1:8025"],
        )
        for option in (
            "StrictHostKeyChecking=yes",
            "ControlMaster=no",
            "ControlPath=none",
            "ForkAfterAuthentication=no",
        ):
            self.assertIn(option, args)
        self.assertTrue(stopped.exists(), "--check must reap its own foreground SSH child")

    def test_occupied_port_refuses_before_starting_ssh(self):
        launcher, args_file, stopped = self.launcher_fixture()
        self.env["KP_FIXTURE_OCCUPIED"] = "19900"
        result = self.launch(launcher)
        self.assertEqual(result.returncode, 1)
        self.assertIn("leave that process running", result.stderr)
        self.assertFalse(args_file.exists())
        self.assertFalse(stopped.exists())

    def test_effective_ssh_config_excludes_unrelated_user_forwards(self):
        launcher, args_file, _stopped = self.launcher_fixture()
        result = self.launch(launcher)
        self.assertEqual(result.returncode, 0, result.stderr)
        inherited = self.folder / "unrelated-ssh-config"
        inherited.write_text(
            "Host *\n  LocalForward 0.0.0.0:29999 127.0.0.1:29998\n  RemoteForward 0.0.0.0:29997 127.0.0.1:29996\n"
        )
        # -G computes configuration without connecting. The launcher's own
        # isolation must override a caller's previously selected config file.
        effective = subprocess.run(  # noqa: S603 - no-network configuration expansion with owned fixture
            ["/usr/bin/ssh", "-G", "-F", str(inherited), *json.loads(args_file.read_text())],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(effective.returncode, 0, effective.stderr)
        local = [line for line in effective.stdout.splitlines() if line.startswith("localforward ")]
        remote = [line for line in effective.stdout.splitlines() if line.startswith("remoteforward ")]
        self.assertEqual(len(local), 3, local)
        self.assertEqual(remote, [])
        self.assertNotIn("29999", effective.stdout)
        self.assertNotIn("29997", effective.stdout)


if __name__ == "__main__":
    unittest.main()
