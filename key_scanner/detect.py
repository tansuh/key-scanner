"""Decide whether a single line of text contains a secret."""
import hashlib
import math
import os
import re
from collections import Counter, namedtuple

from .rules import RULES

Match = namedtuple("Match", "rule secret ignored")

DEFAULT_THRESHOLD = 4.0
KEYWORD_BONUS = 1.0  # added to the score when the variable name sounds secret
MIN_PASSWORD, MIN_KEYWORD, MIN_BARE, MAX_BARE = 8, 12, 16, 200

IGNORE = re.compile(r"(?:#|//|/\*|--|;|%)\s*scanner:\s*ignore\b", re.I)

# Files full of hashes: only the known-format rules run on these.
NOISY_NAMES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lock", "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock",
    "cargo.lock", "composer.lock", "gemfile.lock", "go.sum", "flake.lock",
    "packages.lock.json", "podfile.lock", "pubspec.lock", "mix.lock",
}
NOISY_SUFFIXES = (".min.js", ".min.css", ".map", ".svg", ".crt", ".cer", ".pub")

# Whitespace is bounded to keep very long lines fast.
ASSIGNMENT = re.compile(
    r"""(?<![\w.\-])([\w.\-]+)                      # name
        (?:
            ["']?\]?\s{0,20}(?::\s{0,20}[\w\[\]., |]{1,40}?)? # optional quote, optional type
            \s{0,20}(?::=|=>|={1,3}|:|>)\s{0,20}              # separator
          | ["']\s{0,20},\s{0,20}(?=["'])                     # setdefault("NAME", "value")
        )
        (?:(?:Bearer|Basic|Token)\s+)?
        (?:
            [rbuf]{0,2}(["'`])(?:(?:Bearer|Basic|Token)\s+)?([^"'`]{8,500})\2
          | ([^\s"'`,;<>(){}\[\]$\\&]{8,500})(?=[\s,;<}\]"'`&]|$)
        )""",
    re.X | re.I,
)
BARE_TOKEN = re.compile(r"[A-Za-z0-9+/_=\-]{%d,}" % MIN_BARE)

PASSWORD_WORDS = ("password", "passwd", "passphrase", "pwd")
SECRET_ENDINGS = PASSWORD_WORDS + (
    "token", "secret", "apikey", "accesskey", "secretkey", "privatekey",
)
SECRET_WORDS = {"key", "auth", "authorization", "credential", "credentials"}
PUBLIC_WORDS = {"public", "pub", "publishable"}
# "token_url" and "password_file" describe a secret; they don't hold one.
DESCRIBING_WORDS = {
    "file", "path", "url", "uri", "name", "id", "field", "type", "header",
    "prefix", "length", "endpoint", "label",
}

PLACEHOLDER = re.compile(
    r"example|placeholder|change[_-]?me|replace[_-]?me|redacted|dummy|x{4,}|\*{3,}"
    r"|your[_-]|1234567890|(.)\1{7,}",
    re.I,
)
TEMPLATE = re.compile(r"\$\{|\$\(|\{[^}]*\}|<[^>]*>|%\(|^\$[A-Za-z_]+$")
WEAK_WORD = re.compile(r"(?:my|your|the|test|db)?[_-]?(?:password|passwd|secret)[_-]?\d*", re.I)
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
HEX = re.compile(r"(?:0x)?[0-9a-f]+", re.I)
# Real words have lowercase runs of two or more letters, unlike "KqLmZv".
WORD = re.compile(r"(?:[A-Z]*(?:[a-z]{2,}[A-Z]+)*(?:[a-z]{2,})?|[a-z])\d{0,4}")

PATH_PART = re.compile(r"[a-z][a-z-]{2,}")

def entropy(s):
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values())


def mask(secret):
    """Keep just enough to recognise a secret, and hide its length."""
    return (secret[:4] if len(secret) >= 16 else "") + "*" * 12


def fingerprint(secret):
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:16]


def name_kind(name):
    """Return "password", "secret" or None for a variable name."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    words = [w for w in re.split(r"[\W_]+", spaced.lower()) if w]
    if not words or words[-1] in DESCRIBING_WORDS or PUBLIC_WORDS & set(words):
        return None
    if any(w.endswith(PASSWORD_WORDS) for w in words):
        return "password"
    if any(w in SECRET_WORDS or w.endswith(SECRET_ENDINGS) for w in words):
        return "secret"
    return None


def is_placeholder(value):
    return bool(PLACEHOLDER.search(value) or TEMPLATE.search(value)) or len(set(value)) <= 3


def looks_like_words(value):
    """True for identifiers, paths and versions such as src/userToken2.py."""
    return all(WORD.fullmatch(part) for part in re.split(r"[_\-./:=+@]+", value))


def _assigned_secret(name, value, quoted, threshold):
    kind = name_kind(name)
    if (
        kind is None
        or re.search(r"\s", value)
        or is_placeholder(value)
        or UUID.fullmatch(value)
        or re.match(r"[a-z][a-z0-9+.-]*://", value, re.I)
        or not re.search(r"[A-Za-z]", value)
    ):
        return False
    if kind == "password" and quoted:
        # Human-chosen passwords aren't random, so only ask for a digit.
        return (
            len(value) >= MIN_PASSWORD
            and re.search(r"\d", value) is not None
            and not WEAK_WORD.fullmatch(value)
        )
    if looks_like_words(value):
        return False
    minimum = MIN_PASSWORD if kind == "password" else MIN_KEYWORD
    if len(value) < minimum:
        return False
    # Short passwords can't reach the threshold: entropy is capped at log2(length).
    return entropy(value) + KEYWORD_BONUS >= min(threshold, math.log2(len(value)) + 0.5)


def _bare_secret(token, line, start, threshold):
    if len(token) > MAX_BARE or HEX.fullmatch(token) or UUID.fullmatch(token):
        return False
    if not all(re.search(c, token) for c in ("[a-z]", "[A-Z]", "[0-9]")):
        return False
    # Drop a number inside a name, as in InvalidBase64LengthDefect.
    joined = re.sub(r"(?<=[A-Za-z]{3})\d{1,4}(?=[A-Z][a-z]{2})", "", token)
    if re.match(r"sha\d+-", token) or is_placeholder(token) or looks_like_words(joined):
        return False
    if any(PATH_PART.fullmatch(part) for part in token.split("/")[:-1]):
        return False  # a path such as /var/folders/k1/30mswbxs7r
    before = line[:start]
    if before.endswith("base64,") or re.search(r"(?:ssh-\w+|ecdsa-[\w-]+)\s$", before):
        return False  # embedded files and SSH public keys
    if line.strip() == token and len(token) in (64, 76):
        return False  # body of a PEM block; private keys are caught by their header
    return entropy(token) >= threshold


def is_noisy(path):
    name = os.path.basename(path).lower()
    return name in NOISY_NAMES or name.endswith(NOISY_SUFFIXES)


def scan_line(line, threshold=DEFAULT_THRESHOLD, use_entropy=True):
    """Return the secrets on one line, at most one per stretch of text."""
    found, spans = [], []
    ignored = bool(IGNORE.search(line))

    def add(rule, secret, start, end):
        if not any(start < e and s < end for s, e in spans):
            spans.append((start, end))
            found.append(Match(rule, secret, ignored))

    for rule, pattern in RULES:
        for m in pattern.finditer(line):
            group = 1 if pattern.groups else 0
            if rule == "private-key" or not is_placeholder(m.group(group)):
                add(rule, m.group(group), *m.span(group))

    if use_entropy:
        for m in ASSIGNMENT.finditer(line):
            group = 3 if m.group(3) else 4
            if _assigned_secret(m.group(1), m.group(group), group == 3, threshold):
                kind = name_kind(m.group(1))
                add("hardcoded-" + kind, m.group(group), *m.span(group))
        for m in BARE_TOKEN.finditer(line):
            if _bare_secret(m.group(), line, m.start(), threshold):
                add("high-entropy-string", m.group(), *m.span())
    return found
