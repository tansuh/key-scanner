import argparse
import json
import os
import shlex
import stat
import sys
from collections import namedtuple

from . import gitdiff
from .config import FILENAME, Config, ConfigError
from .detect import fingerprint, is_noisy, mask, scan_line
from .gitdiff import GitError, git, resolve

Finding = namedtuple("Finding", "commit path line rule secret")
HOOK_MARK = "# installed by key-scanner"


def find(added_lines, config):
    """Scan added lines, dropping duplicates and anything allowed."""
    findings, ignored = {}, set()
    for a in added_lines:
        if a.path is None or config.allows_path(a.path):
            continue
        use_entropy = not (a.binary or is_noisy(a.path) or "\ufffd" in a.text)
        for m in scan_line(a.text, config.threshold, use_entropy):
            # The private-key "secret" is only its header, so tell them apart by line.
            key = (a.path, m.secret, a.line if m.rule == "private-key" else 0)
            if m.ignored:
                ignored.add(key)
            elif not config.allows_secret(m.secret):
                findings.setdefault(key, Finding(a.commit, a.path, a.line, m.rule, m.secret))
    # An ignore comment added in a later commit also covers the earlier ones.
    return [f for key, f in findings.items() if key not in ignored]


def printable(s):
    return "".join(c if c.isprintable() else "?" for c in s)


def annotation(f):
    path = printable(f.path)
    for char, code in (("%", "%25"), (":", "%3A"), (",", "%2C")):
        path = path.replace(char, code)
    return "::error file=%s,line=%d,title=Leaked secret::%s %s in commit %s" % (
        path, f.line, f.rule, mask(f.secret).replace("%", "%25"), f.commit[:10],
    )


def report(findings, pushed, github):
    for f in findings:
        where = " (commit %s)" % f.commit[:10] if f.commit else ""
        print("BLOCKED  %s:%d  %s  %s%s  [%s]" % (
            printable(f.path), f.line, f.rule, printable(mask(f.secret)), where,
            fingerprint(f.secret),
        ))
        if github:
            print(annotation(f))
    if not findings:
        print("key-scanner: no secrets found")
        return 0
    print("\n%d possible secret%s found." % (len(findings), "s" if len(findings) > 1 else ""))
    if pushed:
        print("These are already in Git history. Revoke and replace each real one;")
        print("deleting the line is not enough.")
    else:
        print("Move each real one to an environment variable or a secret manager.")
    print('False positive? Add "# scanner: ignore" to the line, or add the [fingerprint]')
    print("to allow_fingerprints in %s." % FILENAME)
    return 1


def need(rev):
    sha = resolve(rev)
    if sha is None:
        raise GitError(
            "commit %s is not in this clone (in GitHub Actions, set fetch-depth: 0 "
            "on actions/checkout)" % rev
        )
    return sha


def github_range():
    """Work out (base, head) from the GitHub event. A base of None means all history."""
    if git("rev-parse", "--is-shallow-repository") == "true":
        raise GitError("shallow clone: set fetch-depth: 0 on actions/checkout")
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path:
        raise GitError("GITHUB_EVENT_PATH is not set; the ci command only runs in GitHub Actions")
    with open(path, encoding="utf-8") as f:
        event = json.load(f)
    if "pull_request" in event:
        pr = event["pull_request"]
        return need(pr["base"]["sha"]), need(pr["head"]["sha"])
    if "merge_group" in event:
        return need(event["merge_group"]["base_sha"]), need(event["merge_group"]["head_sha"])
    if "before" in event and "after" in event:
        head = need("HEAD")
        base = resolve(event["before"])
        if base is None:  # new branch, or the old tip was force-pushed away
            default = event["repository"]["default_branch"]
            if event.get("ref") != "refs/heads/" + default:
                base = resolve("refs/remotes/origin/" + default)
        return base, head
    return None, need("HEAD")


def install():
    path = git("rev-parse", "--git-path", "hooks/pre-commit")
    if os.path.lexists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            if HOOK_MARK not in f.read():
                raise GitError("%s already exists; add this line to it yourself:\n  %s"
                               % (path, hook_command()))
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\n%s\nexec %s\n" % (HOOK_MARK, hook_command()))
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print("installed " + path)
    return 0


def hook_command():
    root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    return "python3 -I %s staged" % shlex.quote(os.path.join(root, "key-scanner.py"))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="key-scanner", description="Find leaked API keys in git.")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("staged", help="scan staged changes (default)")
    sub.add_parser("history", help="scan every commit reachable from HEAD")
    r = sub.add_parser("range", help="scan the commits in HEAD that are not in BASE")
    r.add_argument("base")
    r.add_argument("head", nargs="?", default="HEAD")
    sub.add_parser("ci", help="scan the commits behind the current GitHub Actions event")
    sub.add_parser("install", help="install the pre-commit hook in this repository")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")

    try:
        if args.command == "install":
            return install()
        config = Config.load(git("rev-parse", "--show-toplevel"))
        if args.command in (None, "staged"):
            added = gitdiff.staged()
        elif args.command == "history":
            added = gitdiff.commits(None, need("HEAD"))
        elif args.command == "range":
            added = gitdiff.commits(need(args.base), need(args.head))
        else:
            added = gitdiff.commits(*github_range())
        pushed = args.command not in (None, "staged")
        return report(find(added, config), pushed, args.command == "ci")
    except ConfigError as e:
        print("key-scanner: %s: %s" % (FILENAME, e), file=sys.stderr)
    except (GitError, OSError) as e:
        print("key-scanner: %s" % e, file=sys.stderr)
    return 2  # couldn't scan, so don't let anything through
