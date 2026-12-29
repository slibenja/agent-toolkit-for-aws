"""Behavioural tests for the workspace packaging step of the Security Agent skills.

Each test runs the "Zip the workspace" bash block exactly as SKILL.md publishes it, on a
synthetic workspace, and inspects the archive it produces.

Run: python3 -m unittest discover -s plugins/aws-agents-for-devsecops/tests -v
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"
SKILLS = (
    "scanning-with-aws-security-agent",
    "diff-scanning-with-aws-security-agent",
    "threat-modeling-with-aws-security-agent",
)
WORKSPACE_PLACEHOLDER = "<absolute-workspace-path>"
ARCHIVE_PLACEHOLDER = "/tmp/source.zip"
OUTSIDE_TEXT = "OUTSIDE-WORKSPACE-CONTENT"


def packaging_block(skill: str) -> str:
    """Return the bash block of the skill's "Zip the workspace" step."""
    text = (SKILLS_DIR / skill / "SKILL.md").read_text(encoding="utf-8")
    start = text.index("**Zip the workspace")
    match = re.compile(r"```bash\n(.*?)\n[ \t]*```", re.S).search(text, start)
    if match is None:
        raise AssertionError(f"{skill}: no bash block after 'Zip the workspace'")
    return textwrap.dedent(match.group(1))


def without_size_check(block: str) -> str:
    return "\n".join(line for line in block.splitlines() if "ZIP_BYTES" not in line)


class PackagingTestBase(unittest.TestCase):
    skill = SKILLS[0]
    use_git = True

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pkg-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # Keep the runner's own git config and global excludes out of the result.
        self.env = dict(os.environ)
        self.env.update(
            HOME=str(self.tmp / "home"),
            XDG_CONFIG_HOME=str(self.tmp / "home" / ".config"),
            GIT_CONFIG_NOSYSTEM="1",
        )
        (self.tmp / "home").mkdir()
        self.outside = self.tmp / "outside"
        self.ws = self.tmp / "ws"
        self.archive = self.tmp / "out" / "source.zip"
        self.archive.parent.mkdir()
        self._build_workspace()

    def _write(self, rel: str, text: str) -> None:
        path = self.ws / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _git(self, *args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
            cwd=self.ws, env=self.env, check=True, capture_output=True,
        )

    def _build_workspace(self) -> None:
        (self.outside / "dir").mkdir(parents=True)
        (self.outside / "secret.txt").write_text(OUTSIDE_TEXT, encoding="utf-8")
        (self.outside / "dir" / "f.txt").write_text(OUTSIDE_TEXT, encoding="utf-8")
        (self.outside / "dir" / "t.txt").write_text(OUTSIDE_TEXT, encoding="utf-8")

        self.ws.mkdir()
        self._write(".gitignore", ".env\n")
        self._write("README.md", "readme")
        self._write("src/app.py", "print('app')")
        self._write("dir with space/a b.txt", "spaced")
        self._write("[.]env", "literal bracket name")
        self._write(".env", "ROOT_SECRET=1")
        self._write("sub/.env", "NESTED_SECRET=1")
        self._write("sub/.gitignore", "local.cfg\n")
        self._write("sub/local.cfg", "nested ignored")
        self._write("sub/keep.py", "keep")
        self._write("realdir/t.txt", "was a real dir")
        (self.ws / "link.txt").symlink_to(self.outside / "secret.txt")
        (self.ws / "linkdir").symlink_to(self.outside / "dir")
        (self.ws / "inlink.md").symlink_to("README.md")
        # Names that zip -@ would read as another path: it cuts a line at a carriage
        # return, and a newline splits one name into two.
        self._write(".env\rx", "carriage return alias")
        self._write("link.txt\r", "carriage return alias")
        self._write("x\n.env", "newline alias")

        if self.use_git:
            self._git("init", "-q")
            self._git("add", "-A")
            self._git("commit", "-qm", "init")
        self._write("untracked.txt", "untracked, not ignored")
        self._write("node_modules/m.js", "dependency")
        self._write("x.pyc", "bytecode")
        # A tracked directory replaced by a link that leaves the workspace.
        shutil.rmtree(self.ws / "realdir")
        (self.ws / "realdir").symlink_to(self.outside / "dir")

    def package(self) -> dict[str, bytes]:
        script = packaging_block(self.skill)
        script = script.replace(WORKSPACE_PLACEHOLDER, str(self.ws))
        script = script.replace(ARCHIVE_PLACEHOLDER, str(self.archive))
        result = subprocess.run(
            ["bash", "-c", script], env=self.env, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with zipfile.ZipFile(self.archive) as zf:
            return {name: zf.read(name) for name in zf.namelist()}


class GitWorkspaceTests(PackagingTestBase):
    def test_ignored_root_file_is_skipped(self) -> None:
        self.assertNotIn(".env", self.package())

    def test_ignored_nested_files_are_skipped(self) -> None:
        entries = self.package()
        self.assertNotIn("sub/.env", entries)  # root rule, nested path
        self.assertNotIn("sub/local.cfg", entries)  # nested .gitignore

    def test_outside_symlinks_are_not_followed_or_stored(self) -> None:
        entries = self.package()
        for name in ("link.txt", "linkdir", "linkdir/f.txt", "realdir", "realdir/t.txt", "realdir/f.txt"):
            self.assertNotIn(name, entries)
        for name, data in entries.items():
            self.assertNotIn(OUTSIDE_TEXT.encode(), data, name)

    def test_inside_files_are_included(self) -> None:
        entries = self.package()
        expected = {
            ".gitignore": b".env\n",
            "README.md": b"readme",
            "src/app.py": b"print('app')",
            "dir with space/a b.txt": b"spaced",
            "[.]env": b"literal bracket name",
            "sub/.gitignore": b"local.cfg\n",
            "sub/keep.py": b"keep",
            "untracked.txt": b"untracked, not ignored",
        }
        for name, data in expected.items():
            self.assertEqual(entries.get(name), data, name)

    def test_control_character_names_cannot_alias_other_files(self) -> None:
        entries = self.package()
        for name in (".env", "link.txt", "x", ".env\rx", "link.txt\r", "x\n.env"):
            self.assertNotIn(name, entries)
        for name in entries:
            self.assertFalse(any(ord(c) < 32 or ord(c) == 127 for c in name), repr(name))

    def test_inside_symlink_is_skipped(self) -> None:
        self.assertNotIn("inlink.md", self.package())

    def test_fixed_exclusions_still_apply(self) -> None:
        entries = self.package()
        self.assertNotIn("node_modules/m.js", entries)
        self.assertNotIn("x.pyc", entries)

    def test_stale_archive_is_replaced(self) -> None:
        with zipfile.ZipFile(self.archive, "w") as zf:
            zf.writestr(".env", "left over from an earlier run")
        self.assertNotIn(".env", self.package())


class NonGitWorkspaceTests(GitWorkspaceTests):
    use_git = False


class DiffScanTests(GitWorkspaceTests):
    skill = SKILLS[1]


class ThreatModelTests(GitWorkspaceTests):
    skill = SKILLS[2]


class ParityTests(unittest.TestCase):
    def test_all_skills_package_the_same_way(self) -> None:
        reference = without_size_check(packaging_block(SKILLS[0]))
        for skill in SKILLS[1:]:
            self.assertEqual(without_size_check(packaging_block(skill)), reference, skill)


if __name__ == "__main__":
    unittest.main()
