"""Known secret formats. If a pattern has a group, group 1 is the secret."""
import re

# Not preceded by a letter or digit, so "xAKIA..." is ignored but "=AKIA..." is not.
_START = r"(?<![A-Za-z0-9])"
_END = r"(?![A-Za-z0-9])"


def _rule(name, pattern):
    return name, re.compile(_START + pattern)


RULES = [
    _rule("aws-access-key", r"(?:AKIA|ASIA)[0-9A-Z]{16}" + _END),
    _rule(
        "aws-secret-key",
        r"(?i:aws_?secret(?:_?access)?_?key)[\"']?\s*(?:=>|[:=])\s*[\"']?"
        r"([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
    ),
    _rule("github-token", r"gh[pousr]_[A-Za-z0-9_]{36,}"),
    _rule("github-fine-grained-token", r"github_pat_[A-Za-z0-9_]{60,}"),
    _rule("gitlab-token", r"glpat-[\w-]{20,}"),
    _rule("anthropic-key", r"sk-ant-[a-z0-9]+-[\w-]{20,}"),
    _rule("openai-key", r"sk-(?:proj|svcacct|admin)-[\w-]{20,}"),
    _rule("openai-key", r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}" + _END),
    _rule("stripe-key", r"[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    _rule("slack-token", r"xox[abeoprs]-[A-Za-z0-9-]{10,}"),
    _rule("slack-app-token", r"xapp-\d-[A-Za-z0-9-]{20,}"),
    _rule(
        "slack-webhook",
        r"https://hooks\.slack\.com/services/(T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,})",
    ),
    _rule("google-api-key", r"AIza[\w-]{35}(?![\w-])"),
    _rule("google-oauth-secret", r"GOCSPX-[\w-]{28}(?![\w-])"),
    _rule("npm-token", r"npm_[A-Za-z0-9]{36}" + _END),
    _rule("pypi-token", r"pypi-AgEIcHlwaS[\w-]{50,}"),
    _rule("sendgrid-key", r"SG\.[\w-]{22}\.[\w-]{43}(?![\w-])"),
    _rule("twilio-key", r"SK[0-9a-f]{32}" + _END),
    _rule("huggingface-token", r"hf_[A-Za-z0-9]{34}" + _END),
    _rule("digitalocean-token", r"do[opr]_v1_[a-f0-9]{64}" + _END),
    _rule("shopify-token", r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}" + _END),
    # The stricter start keeps "eyJ-eyJ-eyJ-..." from taking quadratic time.
    ("jwt", re.compile(r"(?<![\w-])eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}")),
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----")),
    (
        "url-password",
        re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{0,100}:([^\s:/@\"'<>]{6,200})@[\w.\[-]"),
    ),
]
