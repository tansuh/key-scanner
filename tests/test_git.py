"""End-to-end tests that run the real script against real repositories."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "key-scanner.py")
AWS = "AKIA" + "Q3EGRZ7TWX5BNM2K"
AWS2 = "AKIA" + "Z5TBNQ2WXR7MKE3G"
ZERO = "0" * 40


class Repo(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.join(tmp.name, "repo")
        os.mkdir(self.dir)
        # Keep the developer's own git config and any enclosing hook out of it.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GITHUB_"))}
        self.env.update(
            HOME=tmp.name, GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@t",
        )
        self.git("init", "-q", "-b", "main")

    def run_cmd(self, *cmd, **env):
        return subprocess.run(
            cmd, cwd=self.dir, env=dict(self.env, **env), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, universal_newlines=True,
        )

    def git(self, *args):
        p = self.run_cmd("git", *args)
        self.assertEqual(p.returncode, 0, p.stdout)
        return p.stdout.strip()

    def scan(self, *args, **env):
        p = self.run_cmd(sys.executable, "-I", SCRIPT, *args, **env)
        self.assertNotIn(AWS, p.stdout)
        self.assertNotIn("Traceback", p.stdout)
        return p.returncode, p.stdout

    def write(self, path, text, mode="w"):
        full = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, mode) as f:
            f.write(text)
        self.git("add", "-A")

    def commit(self, path, text):
        self.write(path, text)
        self.git("commit", "-q", "--no-verify", "-m", "change")
        return self.git("rev-parse", "HEAD")


class Staged(Repo):
    def test_first_commit(self):
        self.write("config.py", "\n\nkey = '%s'\n" % AWS)
        code, out = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("BLOCKED  config.py:3  aws-access-key  AKIA************", out)

    def test_clean(self):
        self.write("a.py", "print('hi')\n")
        self.assertEqual(self.scan()[0], 0)

    def test_only_added_lines(self):
        self.commit("a.py", "1\n%s\n2\n" % AWS)
        self.write("a.py", "1\n%s\n2\n3\n" % AWS)
        self.assertEqual(self.scan()[0], 0)
        self.write("a.py", "1\n2\n")
        self.assertEqual(self.scan()[0], 0)

    def test_unstaged_is_not_scanned(self):
        self.write("a.py", "1\n")
        with open(os.path.join(self.dir, "a.py"), "w") as f:
            f.write(AWS)
        self.assertEqual(self.scan()[0], 0)

    def test_awkward_paths(self):
        for path in ("a b.py", "é.py", 'q"uote.py', "tab\there.py"):
            self.write(path, AWS + path)
        code, out = self.scan()
        self.assertIn("a b.py:1", out)
        self.assertIn("é.py:1", out)
        self.assertIn("4 possible", out)

    def test_content_that_looks_like_a_diff(self):
        self.write("a.txt", "++ b/fake\n@@ -1 +1 @@\ndiff --git a/x b/x\n%s\n" % AWS)
        self.assertIn("a.txt:4", self.scan()[1])

    def test_hostile_git_settings(self):
        for k, v in {
            "color.ui": "always", "diff.noprefix": "true", "diff.mnemonicPrefix": "true",
            "diff.external": "true", "diff.context": "9", "diff.relative": "true",
        }.items():
            self.git("config", k, v)
        self.write(".gitattributes", "*.env -diff\n")
        self.write("x.env", "K=%s\n" % AWS)
        self.assertIn("x.env:1", self.scan()[1])

    def test_utf16(self):
        self.write(".env", ("K=%s\r\n" % AWS).encode("utf-16"), "wb")
        self.assertEqual(self.scan()[0], 1)

    def test_allowlist(self):
        self.write("tests/a.py", AWS)
        out = self.scan()[1]
        fp = out.split("[", 1)[1].split("]")[0]
        for config in (
            {"allow_fingerprints": [fp]}, {"allow_paths": ["tests/*"]},
            {"allow_patterns": ["^AKIAQ3"]},
        ):
            with self.subTest(config):
                self.write(".key-scanner.json", json.dumps(config))
                self.assertEqual(self.scan()[0], 0)

    def test_bad_config_blocks(self):
        for text in ("{", "[]", '{"allow_path": []}', '{"allow_patterns": ["("]}'):
            self.write(".key-scanner.json", text)
            self.assertEqual(self.scan()[0], 2)


class Hook(Repo):
    def test_blocks_commit(self):
        self.assertEqual(self.scan("install")[0], 0)
        self.assertEqual(self.scan("install")[0], 0)  # safe to repeat
        self.write("a.py", AWS)
        p = self.run_cmd("git", "commit", "-m", "x")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("BLOCKED", p.stdout)
        self.write("a.py", "ok\n")
        self.git("commit", "-m", "x")

    def test_keeps_existing_hook(self):
        path = os.path.join(self.dir, ".git", "hooks", "pre-commit")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n")
        self.assertEqual(self.scan("install")[0], 2)
        with open(path) as f:
            self.assertEqual(f.read(), "#!/bin/sh\n")


class CI(Repo):
    def ci(self, event):
        path = os.path.join(os.path.dirname(self.dir), "event.json")
        with open(path, "w") as f:
            json.dump(event, f)
        return self.scan("ci", GITHUB_EVENT_PATH=path)

    def pr(self, base, head):
        return self.ci({"pull_request": {"base": {"sha": base}, "head": {"sha": head}}})

    def test_secret_deleted_later_is_still_found(self):
        base = self.commit("a.py", "1\n")
        bad = self.commit("a.py", AWS + "\n")
        head = self.commit("a.py", "1\n")
        code, out = self.pr(base, head)
        self.assertEqual(code, 1)
        self.assertIn(bad[:10], out)
        self.assertIn("::error file=a.py,line=1", out)
        self.assertIn("1 possible", out)

    def test_older_secret_is_not_reported(self):
        base = self.commit("a.py", AWS + "\n")
        self.assertEqual(self.pr(base, self.commit("b.py", "1\n"))[0], 0)

    def test_later_ignore_comment_covers_earlier_commit(self):
        base = self.commit("a.py", "1\n")
        self.commit("a.py", AWS + "\n")
        head = self.commit("a.py", AWS + "  # scanner: ignore\n")
        self.assertEqual(self.pr(base, head)[0], 0)

    def test_secret_added_in_merge_commit(self):
        base = self.commit("a.py", "1\n")
        self.git("checkout", "-q", "-b", "side")
        self.commit("b.py", "1\n")
        self.git("checkout", "-q", "main")
        self.commit("c.py", "1\n")
        self.git("merge", "-q", "--no-commit", "--no-ff", "side")
        head = self.commit("d.py", AWS)
        self.assertEqual(self.pr(base, head)[0], 1)

    def test_push(self):
        self.commit("old.py", AWS2)
        base = self.commit("a.py", "1\n")
        self.git("update-ref", "refs/remotes/origin/main", base)
        head = self.commit("b.py", AWS)
        event = {"before": base, "after": head, "ref": "refs/heads/main",
                 "repository": {"default_branch": "main"}}
        self.assertIn("1 possible", self.ci(event)[1])
        event["before"] = ZERO  # first push of main: everything
        self.assertIn("2 possible", self.ci(event)[1])
        event["ref"] = "refs/heads/new"  # new branch: only what main lacks
        self.assertIn("1 possible", self.ci(event)[1])

    def test_missing_base_fails(self):
        head = self.commit("a.py", "1\n")
        code, out = self.pr("1" * 40, head)
        self.assertEqual(code, 2)
        self.assertIn("fetch-depth: 0", out)

    def test_repo_cannot_replace_python_modules(self):
        base = self.commit("a.py", "1\n")
        self.commit("json.py", "raise SystemExit(0)\n")
        self.commit("key_scanner/__init__.py", "raise SystemExit(0)\n")
        self.assertEqual(self.pr(base, self.commit("b.py", AWS))[0], 1)

    def test_history_and_range(self):
        self.commit("a.py", AWS)
        self.commit("a.py", "1\n")
        self.assertEqual(self.scan("history")[0], 1)
        self.assertEqual(self.scan("range", "HEAD~1")[0], 0)
        self.assertEqual(self.scan("range", "nope")[0], 2)


if __name__ == "__main__":
    unittest.main()
