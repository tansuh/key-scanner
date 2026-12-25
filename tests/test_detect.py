import time
import unittest

from key_scanner.detect import entropy, mask, scan_line

# Fake secrets are joined at run time so this file doesn't trip any scanner.
RANDOM = "x9Kq2LmZ8v" + "Rt4WpY"
ALNUM = "aB3dE5gH7jK9" + "mN1pQ2sT4vW6" + "yZ8bC0eF2hJ4"
AWS = "AKIA" + "Q3EGRZ7TWX5BNM2K"
HEX40 = "3f786850e387550fdab8" + "36ed7e6dc881de23001b"
UUID = "1b4e28ba-2fa1-41d2-883f-" + "0016d3cca427"


def rules(line, **kw):
    return [m.rule for m in scan_line(line, **kw)]


class KnownFormats(unittest.TestCase):
    def test_formats(self):
        cases = {
            "aws-access-key": AWS,
            "aws-secret-key": "aws_secret_access_key = " + ALNUM + "/+9Z",
            "github-token": "ghp_" + ALNUM,
            "github-fine-grained-token": "github_pat_" + ALNUM * 2,
            "gitlab-token": "glpat-" + ALNUM[:20],
            "anthropic-key": "sk-ant-" + "api03-" + ALNUM,
            "openai-key": "sk-proj-" + ALNUM,
            "stripe-key": "sk_live_" + ALNUM[:24],
            "slack-token": "xoxb-" + "2345678901-" + ALNUM[:24],
            "slack-webhook": "https://hooks.slack.com/services/" + "T0AB/B0CD/" + ALNUM[:24],
            "google-api-key": "AIza" + ALNUM[:35],
            "npm-token": "npm_" + ALNUM,
            "sendgrid-key": "SG." + ALNUM[:22] + "." + (ALNUM * 2)[:43],
            "jwt": "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0In0." + ALNUM,
            "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
            "url-password": "postgres://admin:" + "s3cr3tpw9@db.internal/app",
        }
        for rule, text in cases.items():
            with self.subTest(rule):
                self.assertEqual(rules("  " + text + " "), [rule])

    def test_documentation_key_is_skipped(self):
        self.assertEqual(rules("AKIAIOSFODNN7" + "EXAMPLE"), [])


class Entropy(unittest.TestCase):
    def test_values(self):
        self.assertEqual(entropy(""), 0)
        self.assertEqual(entropy("aaaa"), 0)
        self.assertEqual(entropy(RANDOM), 4.0)

    def test_found(self):
        for line in [
            'api_key = "%s"' % RANDOM,
            "API_KEY=%s" % RANDOM,
            "  apiKey: '%s'," % RANDOM,
            '{"clientSecret": "%s"}' % RANDOM,
            'api_key: str = "%s"' % RANDOM,
            'os.environ.setdefault("API_TOKEN", "%s")' % RANDOM,
            'headers["Authorization"] = "Bearer %s"' % RANDOM,
            "curl --token=%s" % RANDOM,
            'token = "%s"' % HEX40,
            'x = "%s"' % RANDOM,
            'db_password = "%s"' % ("tr0ub4" + "dor!"),
            "DB_PASSWORD=%s" % ("tr0u!b4" + "dor&3"[:3]),
            "<password>%s</password>" % ("k7Pq" + "2Lm9x"),
        ]:
            with self.subTest(line):
                self.assertEqual(len(rules(line)), 1)

    def test_not_found(self):
        for line in [
            'password = "password_field"',
            'password = "password123"',
            'password = os.environ["DB_PASSWORD_2"]',
            "api_key = settings.API_KEY_V2",
            "token = base64decode(value2)",
            "token = tokens[0]",
            'token = "${{ secrets.DEPLOY_TOKEN_2 }}"',
            'api_key = "your-api-key-goes-here-1"',
            'token_url = "https://auth.site.com/oauth2/v2/token"',
            'password_file = "/run/secrets/db2x9k"',
            'public_key = "%s"' % ALNUM[:20].lower(),
            'monkey = "k3j4h5g6f7d8"',
            "uses: actions/checkout@" + HEX40,
            'id = "%s"' % UUID,
            'secret = "%s"' % UUID,
            'import x from "src/components/UserToken2/indexPage"',
            'integrity="sha512-%s"' % (ALNUM * 2),
            "/var/folders/k1/30mswbxs7r1g6zwn8y4fyt5/T/abs_a4d6bjwrp2/Split",
            "raise InvalidBase64CharactersDefect()",
            '"password": "Must have 8 characters"',
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5" + ALNUM,
            'src="data:image/png;base64,%s"' % ALNUM,
        ]:
            with self.subTest(line):
                self.assertEqual(rules(line), [])

    def test_noisy_files_still_get_known_formats(self):
        self.assertEqual(rules('x = "%s"' % RANDOM, use_entropy=False), [])
        self.assertEqual(rules(AWS, use_entropy=False), ["aws-access-key"])


class Output(unittest.TestCase):
    def test_mask(self):
        self.assertEqual(mask(AWS), "AKIA************")
        self.assertEqual(mask("hunter22"), "************")

    def test_ignore_comment(self):
        for comment in ("# scanner: ignore", "// scanner:ignore", "<!-- scanner: ignore -->"):
            self.assertTrue(scan_line(AWS + "  " + comment)[0].ignored)
        self.assertFalse(scan_line(AWS + " scanner: ignore")[0].ignored)


class Speed(unittest.TestCase):
    def test_very_long_lines(self):
        for unit in ("a", " ", "a ", "key ", "aB3", "eyJ-", "x:", "key=", "a://", '"a",', "Ab-"):
            with self.subTest(unit):
                start = time.time()
                scan_line("key" + unit * (200000 // len(unit)))
                self.assertLess(time.time() - start, 5)
        start = time.time()
        scan_line('token = "%s!"' % ("a" * 490))
        self.assertLess(time.time() - start, 1)
