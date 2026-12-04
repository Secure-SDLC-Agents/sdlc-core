import json
import time
import unittest

from hook_support import body, decision_of, event, run_hook

import secret_scan_on_write as hook  # noqa: E402  (hooks/ is on sys.path via hook_support)

UPPER16 = "Q3EGRIPJ7XWN5KZ2"
HEX16 = "0123456789abcdef"

# (kind, sample) pairs; every sample is assembled from fragments (see hook_support).
HIGH = [
    ("a private key", "-----BEGIN " + "RSA PRIVATE KEY" + "-----\n" + body(64) + "\n" + body(40) + "\n-----END " + "RSA PRIVATE KEY" + "-----\n"),
    ("an AWS access key ID", "key_id: " + "AK" + "IA" + UPPER16),
    ("an AWS secret access key", "aws_secret_access_key = " + body(40)),
    ("a GitHub token", "gh" + "p_" + body(36)),
    ("a GitHub token", "github" + "_pat_" + body(82)),
    ("a GitLab token", "gl" + "pat-" + body(20)),
    ("a Slack token", "xo" + "xb-" + "1234567890-" + body(24)),
    ("a Slack webhook URL", "https://hooks." + "slack.com/services/" + "T" + body(8) + "/B" + body(8) + "/" + body(24)),
    ("a Stripe live key", "sk" + "_live_" + body(24)),
    ("a Google API key", "AI" + "za" + body(35)),
    ("an Anthropic API key", "sk-" + "ant-api03-" + body(90)),
    ("an OpenAI API key", "sk-" + "proj-" + body(48)),
    ("an npm token", "np" + "m_" + body(36)),
    ("a PyPI token", "pypi" + "-AgEIcHlwaS5vcmc" + body(60)),
    ("a SendGrid API key", "SG" + "." + body(22) + "." + body(43)),
    ("a Docker Hub token", "dckr" + "_pat_" + body(27)),
    ("a Hugging Face token", "hf" + "_" + body(34)),
    ("a DigitalOcean token", "dop" + "_v1_" + HEX16 * 4),
]

HIGH_PLACEHOLDERS = [
    "AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
    "gh" + "p_" + "x" * 36,
    "sk" + "_live_" + "0" * 24,
    "PEM files start with -----BEGIN " + "PRIVATE KEY----- and end with the matching END line.",
]

MEDIUM = [
    ("a hard-coded credential", "pass" + 'word = "' + "Tr0ub4dor&3x" + '"'),
    ("a hard-coded credential", '{"api' + '_key": "' + body(32) + '"}'),
    ("a hard-coded credential", "services:\n  db:\n    environment:\n      POSTGRES_PASS" + "WORD: " + "s3cr3tVa1ue9\n"),
    ("a hard-coded credential", "jwt.sec" + "ret=" + "q8Lm2VxR7tYp"),
    ("a hard-coded credential", "DISCORD_TOK" + "EN=" + body(30)),
    ("a URL with an embedded password", "DATABASE_URL: postgres://app:" + "Zq8Lm2Vx" + "@db:5432/app"),
    ("a JSON Web Token", "ey" + "J" + body(20) + "." + "ey" + "J" + body(30) + "." + body(30)),
]

# Look-alikes the medium rules must let through (no prompt for ordinary code and config).
MEDIUM_ALLOWED = [
    "pass" + 'word = "' + "changeme123" + '"',
    "api" + '_key: "${API_KEY}"',
    "DB_PASS" + "WORD=${DB_PASSWORD}",
    "  api" + "Key: process.env.API_KEY,",
    "SECRET" + '_KEY = os.environ.get("SECRET_KEY")',
    "      secret" + "Name: app-secrets",
    "token" + "_file: /run/secrets/token",
    "pass" + 'wordField = "password"',
    "token" + 'izer = "bert-base-uncased"',
    "PASSWORD_MIN_LENGTH = 12",
    "  pass" + "word: string;",
    'url = f"postgresql://{user}:{pass' + 'word}@{host}/db"',
    "postgres://user:${DB_PASS}@db/app",
    '<input type="password" name="password">',
    "See https://example.invalid:8080/path for details.",
    "    secrets: inherit",
    "const user = { name, email };",
]


class ScanTest(unittest.TestCase):
    def test_high_confidence(self):
        for kind, sample in HIGH:
            with self.subTest(kind=kind):
                high, _ = hook.scan(f"config:\n  value: {sample}\n")
                self.assertIn(kind, high)

    def test_high_confidence_placeholders(self):
        for sample in HIGH_PLACEHOLDERS:
            with self.subTest(sample=sample[:12]):
                self.assertEqual(hook.scan(sample)[0], [])

    def test_medium_confidence(self):
        for kind, sample in MEDIUM:
            with self.subTest(kind=kind, sample=sample[:16]):
                high, medium = hook.scan(sample)
                self.assertEqual(high, [])
                self.assertIn(kind, medium)

    def test_medium_look_alikes(self):
        for sample in MEDIUM_ALLOWED:
            with self.subTest(sample=sample):
                self.assertEqual(hook.scan(sample), ([], []))

    def test_large_text_is_fast(self):
        lines = [f"const value{i} = compute({i}, 'label-{i}'); // ordinary code line" for i in range(15_000)]
        text = "\n".join(lines)  # about 1 MB
        started = time.monotonic()
        self.assertEqual(hook.scan(text), ([], []))
        self.assertLess(time.monotonic() - started, 1.0)

    def test_worst_case_text_stays_linear(self):
        """Inputs that made unbounded patterns backtrack for minutes; a timed-out hook fails open.

        The budget is two seconds at the 1 MB limit, so slow CI runners do not flake while a
        quadratic pattern (minutes) still fails. Ordinary text is covered by test_large_text_is_fast.
        """
        units = ["a.", "a-", "pass" + "word", "pass" + 'word="', "token.", "ey" + "J", "xo" + "xb-", "a://", "http://u:",
                 "-----BEGIN " + "PRIVATE KEY-----\n", "    key: value\n", "var a=b.c.d(e,f);x.y=function(t){return t.u.v};"]
        for unit in units:
            text = (unit * (hook.MAX_CHARS // len(unit) + 1))[: hook.MAX_CHARS]
            with self.subTest(unit=unit[:12]):
                started = time.monotonic()
                hook.scan(text)
                self.assertLess(time.monotonic() - started, 2.0)


class EvaluateTest(unittest.TestCase):
    token = "gh" + "p_" + body(36)

    def evaluate(self, tool, **arguments):
        return hook.evaluate(json.loads(event(tool, **arguments)))

    def test_every_write_tool_is_scanned(self):
        cases = [
            ("Write", {"file_path": "src/config.ts", "content": f"export const t = '{self.token}';"}),
            ("Edit", {"file_path": "src/config.ts", "old_string": "a", "new_string": self.token}),
            ("MultiEdit", {"file_path": "src/config.ts", "edits": [{"old_string": "a", "new_string": "b"}, {"old_string": "c", "new_string": self.token}]}),
            ("NotebookEdit", {"notebook_path": "nb.ipynb", "new_source": f"token = '{self.token}'"}),
        ]
        for tool, arguments in cases:
            with self.subTest(tool=tool):
                self.assertEqual(self.evaluate(tool, **arguments)[0], "deny")

    def test_reason_never_contains_the_value(self):
        decision, reason = self.evaluate("Write", file_path="app/.config", content=self.token)
        self.assertEqual(decision, "deny")
        self.assertNotIn(self.token, reason)
        self.assertNotIn(self.token[4:12], reason)
        self.assertIn("app/.config", reason)
        self.assertIn("a GitHub token", reason)

    def test_deny_wins_over_ask(self):
        content = "pass" + 'word = "' + "Tr0ub4dor&3x" + '"\n' + self.token
        self.assertEqual(self.evaluate("Write", file_path="x", content=content)[0], "deny")

    def test_medium_asks(self):
        verdict = self.evaluate("Write", file_path="x.yaml", content="POSTGRES_PASS" + "WORD: " + "s3cr3tVa1ue9")
        self.assertEqual(verdict[0], "ask")

    def test_clean_content_and_notebook_delete(self):
        self.assertIsNone(self.evaluate("Write", file_path="README.md", content="# Hello\n"))
        self.assertIsNone(self.evaluate("NotebookEdit", notebook_path="nb.ipynb", cell_id="c1", edit_mode="delete"))

    def test_too_large_asks(self):
        verdict = self.evaluate("Write", file_path="big.txt", content="a" * (hook.MAX_CHARS + 1))
        self.assertEqual(verdict[0], "ask")

    def test_malformed_tool_input_raises(self):
        for arguments in ({"content": 42}, {"edits": "nope"}, {"edits": [{"old_string": "a"}]}):
            with self.subTest(arguments=arguments):
                with self.assertRaises(ValueError):
                    self.evaluate("Write", file_path="x", **arguments)


class HookProcessTest(unittest.TestCase):
    def test_deny_output(self):
        content = "gh" + "p_" + body(36)
        out, elapsed = run_hook("secret_scan_on_write.py", event("Write", file_path="x.env.ts", content=content))
        self.assertEqual(decision_of(out), "deny")
        self.assertNotIn(content, json.dumps(out))
        self.assertLess(elapsed, 1.0)

    def test_clean_prints_nothing(self):
        out, _ = run_hook("secret_scan_on_write.py", event("Edit", file_path="a.ts", old_string="a", new_string="b"))
        self.assertEqual(out, {})

    def test_fails_closed(self):
        for payload in ("not json", "", event("Write", file_path="x", content=42)):
            with self.subTest(payload=payload[:20]):
                out, _ = run_hook("secret_scan_on_write.py", payload)
                self.assertEqual(decision_of(out), "ask")


if __name__ == "__main__":
    unittest.main()
