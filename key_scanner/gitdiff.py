"""Read added lines out of git."""
import codecs
import re
import subprocess
from collections import namedtuple

Added = namedtuple("Added", "commit path line text binary")

# Pin every setting that could change the output, whatever the user's git config says.
CONFIG = ["-c", "core.quotePath=true", "-c", "diff.relative=false", "-c", "log.showRoot=true"]
PATCH = [
    "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames",
    "--submodule=short", "--src-prefix=a/", "--dst-prefix=b/",
    # Otherwise "-diff" in .gitattributes would hide a file from the scanner.
    "--text",
]
HUNK = re.compile(rb"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class GitError(Exception):
    pass


def git(*args):
    p = subprocess.run(
        ["git", *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if p.returncode:
        raise GitError(p.stderr.decode("utf-8", "replace").strip() or "git failed")
    return p.stdout.decode("utf-8", "replace").strip()


def resolve(rev):
    """Return the commit hash for rev, or None if it isn't in this clone."""
    try:
        return git("rev-parse", "--verify", "--quiet", "--end-of-options", rev + "^{commit}")
    except GitError:
        return None


def _path(raw):
    raw = raw.rstrip(b"\t")
    if raw.startswith(b'"'):
        raw = codecs.escape_decode(raw[1:-1])[0]
    return raw[2:].decode("utf-8", "replace")  # drop "b/"


def parse(lines):
    """Yield an Added for each added line in a patch.

    Hunk lengths are counted so that file content that looks like a diff
    header can't confuse the parser.
    """
    commit = path = None
    old = new = number = 0
    binary = False
    for raw in lines:
        raw = raw[:-1] if raw.endswith(b"\n") else raw
        if old > 0 or new > 0:
            mark, body = raw[:1], raw[1:]
            if mark == b"+":
                binary = binary or b"\0" in body
                # Dropping NULs also makes UTF-16 text readable.
                text = body.replace(b"\0", b"").decode("utf-8", "replace")
                yield Added(commit, path, number, text, binary)
                new -= 1
                number += 1
            elif mark == b"-":
                old -= 1
            elif mark != b"\\":
                old -= 1
                new -= 1
                number += 1
            continue
        hunk = HUNK.match(raw)
        if hunk:
            old = int(hunk.group(1) or 1)
            number = int(hunk.group(2))
            new = int(hunk.group(3) or 1)
        elif raw.startswith(b"diff --git "):
            path, binary = None, False
        elif raw.startswith(b"+++ "):
            path = _path(raw[4:])
        elif raw.startswith(b"commit:"):
            commit = raw[7:].decode()


def _stream(*args):
    p = subprocess.Popen(["git", *CONFIG, *args], stdout=subprocess.PIPE)
    with p.stdout:
        yield from parse(p.stdout)
    if p.wait():
        raise GitError("git %s failed" % args[0])


def staged():
    return _stream("diff", "--cached", *PATCH)


def commits(base, head):
    """Added lines in every commit in base..head (all history if base is None).

    Going commit by commit matters: a secret added and then deleted within one
    pull request is still in the history. The final diff covers changes made
    inside merge commits, which the log leaves out.
    """
    revs = [head] if base is None else [head, "^" + base]
    yield from _stream(
        "log", "--reverse", "--no-merges", "--no-show-signature", "--no-notes",
        "--format=commit:%H", "--patch", *PATCH, *revs, "--"
    )
    start = None
    if base is not None:
        try:
            start = git("merge-base", base, head)
        except GitError:
            pass  # unrelated histories
    if start is None:
        start = git("hash-object", "-t", "tree", "--stdin")  # empty tree: stdin is empty
    for added in _stream("diff", *PATCH, start, head, "--"):
        yield added._replace(commit=head)
