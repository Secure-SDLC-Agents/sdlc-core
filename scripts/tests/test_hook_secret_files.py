import json
import unittest

from hook_support import decision_of, event, run_hook

import _common  # noqa: E402  (hooks/ is on sys.path via hook_support)
import protect_secret_files as protect  # noqa: E402

SECRET_PATHS = [
    ".env",
    "/srv/app/.env.production",
    "config/.env.local",
    "deploy/prod.env",
    "C:\\Users\\dev\\app\\.env",
    "~/.ssh/id_ed25519",
    "/home/dev/.ssh/id_rsa",
    "certs/server.key",
    "tls/server.pem",
    "android/release.jks",
    "keystore.p12",
    "infra/terraform.tfvars",
    "infra/prod.auto.tfvars",
    "infra/vars.tfvars.json",
    "infra/terraform.tfstate",
    "infra/terraform.tfstate.backup",
    "~/.aws/credentials",
    "~/.kube/config",
    "/home/dev/.docker/config.json",
    "~/.ssh/deploy_key",
    "~/.ssh/",
    "~/.aws",
    "~/.gnupg/pubring.kbx",
    ".git-credentials",
    "~/.netrc",
    "~/.pgpass",
    "~/.pypirc",
    "downloads/deploy-user_credentials.csv",
    "accessKeys.csv",
    "client_secret_1234.json",
]

ALLOWED_PATHS = [
    ".env.example",
    "config/.env.sample",
    ".env.template",
    "infra/terraform.tfvars.example",
    "~/.ssh/id_rsa.pub",
    "~/.ssh/known_hosts",
    "~/.ssh/config",
    "~/.ssh/authorized_keys",
    "~/.aws/config",
    "k8s/config",
    "docker/config.json",
    ".envrc",
    "src/config/env.ts",
    "src/environments/environment.prod.ts",
    "src/auth/credentials.ts",
    "app/credentials.py",
    "docs/credentials.md",
    "src/keys.ts",
    "monkey.py",
    ".venv/bin/python",
    "README.md",
    "",
]


class SecretFileKindTest(unittest.TestCase):
    def test_secret_files(self):
        for path in SECRET_PATHS:
            with self.subTest(path=path):
                self.assertIsNotNone(_common.secret_file_kind(path))

    def test_look_alikes_are_allowed(self):
        for path in ALLOWED_PATHS:
            with self.subTest(path=path):
                self.assertIsNone(_common.secret_file_kind(path))


class GlobTest(unittest.TestCase):
    def test_globs_that_select_secret_files(self):
        for glob in (".env*", "**/.env.*", "*.env", "*.tfvars", "**/*.{ts,tfvars}", "*.tfstate*", "id_*", "*.pem", "*credentials*"):
            with self.subTest(glob=glob):
                self.assertIsNotNone(_common.glob_targets_secret_files(glob))

    def test_ordinary_and_broad_globs(self):
        for glob in ("*", "**/*", "*.*", "*.ts", "*.{ts,tsx}", "**/*.json", "*.csv", "*.py", ".env.example", "src/**/*.go"):
            with self.subTest(glob=glob):
                self.assertIsNone(_common.glob_targets_secret_files(glob))


class EvaluateTest(unittest.TestCase):
    def evaluate(self, tool, **arguments):
        return protect.evaluate(json.loads(event(tool, **arguments)))

    def test_every_tool_is_checked(self):
        cases = [
            ("Read", {"file_path": "/repo/.env"}),
            ("Edit", {"file_path": "infra/terraform.tfvars", "old_string": "a", "new_string": "b"}),
            ("Write", {"file_path": "certs/server.key", "content": "x"}),
            ("MultiEdit", {"file_path": ".env.local", "edits": []}),
            ("Grep", {"pattern": "KEY", "path": ".env"}),
            ("Grep", {"pattern": "KEY", "glob": ".env*"}),
            ("NotebookEdit", {"notebook_path": "notebooks/.env", "new_source": "x"}),
        ]
        for tool, arguments in cases:
            with self.subTest(tool=tool, arguments=arguments):
                verdict = self.evaluate(tool, **arguments)
                self.assertEqual(verdict[0], "deny")
                self.assertIn("safety rule 9", verdict[1])

    def test_allowed_calls(self):
        cases = [
            ("Read", {"file_path": ".env.example"}),
            ("Write", {"file_path": "src/app.ts", "content": "x"}),
            ("Grep", {"pattern": "TODO", "path": "src", "glob": "*.ts"}),
            ("Grep", {"pattern": "TODO"}),
            ("NotebookEdit", {"notebook_path": "analysis.ipynb", "new_source": "x"}),
        ]
        for tool, arguments in cases:
            with self.subTest(tool=tool, arguments=arguments):
                self.assertIsNone(self.evaluate(tool, **arguments))

    def test_reason_names_file_and_kind(self):
        _, reason = self.evaluate("Read", file_path="infra/terraform.tfstate")
        self.assertIn("infra/terraform.tfstate", reason)
        self.assertIn("Terraform state", reason)


class HookProcessTest(unittest.TestCase):
    def test_deny_output(self):
        out, elapsed = run_hook("protect_secret_files.py", event("Read", file_path=".env"))
        self.assertEqual(decision_of(out), "deny")
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertLess(elapsed, 1.0)

    def test_allowed_prints_nothing(self):
        out, _ = run_hook("protect_secret_files.py", event("Read", file_path="README.md"))
        self.assertEqual(out, {})

    def test_fails_closed(self):
        for payload in ("not json", "", json.dumps({"tool_name": "Read"})):
            with self.subTest(payload=payload):
                out, _ = run_hook("protect_secret_files.py", payload)
                self.assertEqual(decision_of(out), "ask")


if __name__ == "__main__":
    unittest.main()
