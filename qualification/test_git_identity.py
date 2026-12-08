import os
import pwd
import subprocess
import tempfile
import unittest
from pathlib import Path
from build_report import git

class GitIdentityTests(unittest.TestCase):
    def make_checkout(self, root):
        root.mkdir()
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        (root / "tracked").write_text("baseline\n")
        subprocess.run(["git", "-C", str(root), "add", "tracked"], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.name=CI", "-c",
                        "user.email=ci@example.invalid", "commit", "-qm", "baseline"], check=True)
        return git(root, "rev-parse", "HEAD"), git(root, "rev-parse", "HEAD^{tree}")

    def test_same_owner_and_dirty_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "source"
            commit, tree = self.make_checkout(root)
            self.assertRegex(commit, r"^[0-9a-f]{40}$")
            self.assertRegex(tree, r"^[0-9a-f]{40}$")
            self.assertEqual(git(root, "status", "--porcelain", "--untracked-files=no"), "")
            (root / "tracked").write_text("modified\n")
            self.assertTrue(git(root, "status", "--porcelain", "--untracked-files=no"))

    @unittest.skipUnless(os.geteuid() == 0, "Requires root to reproduce CI ownership change")
    def test_changed_checkout_owner(self):
        with tempfile.TemporaryDirectory() as d:
            parent = Path(d)
            parent.chmod(0o755)
            root = parent / "source"
            commit, tree = self.make_checkout(root)
            owner = pwd.getpwnam("nobody")
            for path in [root, *root.rglob("*")]:
                os.chown(path, owner.pw_uid, owner.pw_gid)
            env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
            old = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], env=env,
                                 capture_output=True, text=True)
            self.assertNotEqual(old.returncode, 0)
            self.assertIn("dubious ownership", old.stderr)
            self.assertEqual(git(root, "rev-parse", "HEAD"), commit)
            self.assertEqual(git(root, "rev-parse", "HEAD^{tree}"), tree)
            self.assertEqual(git(root, "status", "--porcelain", "--untracked-files=no"), "")
            (root / "tracked").write_text("modified\n")
            self.assertTrue(git(root, "status", "--porcelain", "--untracked-files=no"))
            os.chown(root / ".git", 0, 0)
            with self.assertRaisesRegex(ValueError, "owner mismatch"):
                git(root, "rev-parse", "HEAD")

    def test_missing_and_linked_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "source"
            root.mkdir()
            with self.assertRaisesRegex(ValueError, "Invalid Git metadata"):
                git(root, "rev-parse", "HEAD")
            target = Path(d) / "elsewhere"
            target.mkdir()
            (root / ".git").symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "Invalid Git metadata"):
                git(root, "rev-parse", "HEAD")
