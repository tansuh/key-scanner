# key-scanner

Stops API keys and passwords from being committed to Git. It runs in two places:

- a **pre-commit hook**, which blocks the commit on your machine
- a **GitHub Action**, which catches anything that skipped the hook (`git commit --no-verify`)

```
BLOCKED  config.py:12  aws-access-key  AKIA************  [0f3c…]
```

It needs Git and Python 3.9 or later, and nothing else.

## Pre-commit hook

Clone this repository somewhere permanent, then run this inside the project you want to protect:

```sh
python3 /path/to/key-scanner/key-scanner.py install
```

Or, if you use the [pre-commit](https://pre-commit.com) framework, add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/tansuh/key-scanner
    rev: <commit SHA>
    hooks:
      - id: key-scanner
```

## GitHub Action

```yaml
# .github/workflows/secrets.yml
name: Secrets
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # required: the scanner reads each commit
      - uses: tansuh/key-scanner@<commit SHA>
```

The Action checks every commit in the pull request or push, so it also finds a secret that was
added and then deleted. To stop such a pull request from being merged, make the check required in
your branch protection settings.

**If the Action finds a real secret, revoke and replace it.** It has already been pushed, so
deleting the line is not enough.

## What it looks for

1. **Known formats**, by regex: AWS, GitHub, GitLab, Anthropic, OpenAI, Stripe, Slack, Google, npm,
   PyPI, SendGrid, Twilio, Hugging Face, DigitalOcean, Shopify, JWTs, private keys, and passwords
   in URLs. See [`rules.py`](key_scanner/rules.py).
2. **Random-looking strings**, by entropy. The score goes up when the variable name suggests a
   secret, such as `api_key` or `clientSecret`.
3. **Hardcoded passwords**: a quoted value with a digit in it, assigned to a name like `db_password`.

It skips placeholders, UUIDs, Git hashes, file paths and ordinary identifiers. In lockfiles and
minified files, it only looks for known formats.

## False positives

Add a comment to the line:

```python
checksum = "..."  # scanner: ignore
```

Or add a `.key-scanner.json` to the root of your repository. Every setting is optional:

```json
{
  "entropy_threshold": 4.0,
  "allow_paths": ["tests/fixtures/*"],
  "allow_patterns": ["^test_"],
  "allow_fingerprints": ["0123456789abcdef"]
}
```

- `entropy_threshold`: raise it for fewer reports, lower it for more.
- `allow_paths`: globs for files to skip completely. `*` also matches `/`.
- `allow_patterns`: regexes tested against the secret itself.
- `allow_fingerprints`: the code in `[brackets]` at the end of a report line. It is a hash of the
  secret, so only use it for values that aren't real secrets.

A pull request can change these settings or add an ignore comment, so look out for that in review.

## Commands

| Command | Scans |
| --- | --- |
| `key-scanner.py staged` | staged changes (the default) |
| `key-scanner.py range BASE [HEAD]` | commits in `HEAD` that are not in `BASE` |
| `key-scanner.py history` | every commit; worth running once on an existing project |

The exit code is 0 if nothing was found, 1 if something was, and 2 if the scan couldn't run. The
hook and the Action both treat 2 as a failure.

## Limits

No scanner finds everything. This one misses passwords made only of letters (`correcthorse`),
secrets split across lines, and random strings with no telling name if they are short or are plain hex.

## Tests

```sh
python3 -m unittest discover
```
