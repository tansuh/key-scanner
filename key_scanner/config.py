"""Load .key-scanner.json from the repository root."""
import fnmatch
import json
import os
import re

from .detect import DEFAULT_THRESHOLD, fingerprint

FILENAME = ".key-scanner.json"
LISTS = ("allow_paths", "allow_patterns", "allow_fingerprints")


class ConfigError(Exception):
    pass


class Config:
    def __init__(self, data=None):
        data = {} if data is None else data
        if not isinstance(data, dict):
            raise ConfigError("expected a JSON object")
        # A typo must not silently turn a setting off.
        unknown = set(data) - set(LISTS) - {"entropy_threshold"}
        if unknown:
            raise ConfigError("unknown setting: " + ", ".join(sorted(unknown)))
        for key in LISTS:
            value = data.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ConfigError(key + " must be a list of strings")
        self.threshold = data.get("entropy_threshold", DEFAULT_THRESHOLD)
        if isinstance(self.threshold, bool) or not isinstance(self.threshold, (int, float)):
            raise ConfigError("entropy_threshold must be a number")
        self.paths = data.get("allow_paths", [])
        self.fingerprints = set(data.get("allow_fingerprints", []))
        try:
            self.patterns = [re.compile(p) for p in data.get("allow_patterns", [])]
        except re.error as e:
            raise ConfigError("bad regex in allow_patterns: %s" % e)

    @classmethod
    def load(cls, root):
        path = os.path.join(root, FILENAME)
        if not os.path.exists(path):
            return cls()
        try:
            with open(path, encoding="utf-8") as f:
                return cls(json.load(f))
        except (ValueError, OSError) as e:
            raise ConfigError(str(e))

    def allows_path(self, path):
        return any(fnmatch.fnmatchcase(path, p) for p in self.paths)

    def allows_secret(self, secret):
        return fingerprint(secret) in self.fingerprints or any(
            p.search(secret) for p in self.patterns
        )
