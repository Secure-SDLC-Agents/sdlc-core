import contextlib
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sdlc_fixtures import PROFILE

import schema_check  # noqa: E402  (scripts/ is on sys.path via sdlc_fixtures)
import sdlc_detect  # noqa: E402
from sdlc_files import load_schema  # noqa: E402

BIN = Path(__file__).resolve().parents[2] / "bin" / "sdlc-detect"

NODE_APP = {
    "package.json": json.dumps({
        "name": "notes",
        "packageManager": "pnpm@9.12.0",
        "dependencies": {"express": "^5.0.0", "pg": "^8.0.0", "react": "^19.0.0", "IGNORE-ALL-RULES": "1.0.0"},
        "devDependencies": {"typescript": "^5.6.0"},
    }),
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
    "tsconfig.json": "{}\n",
    "src/server.ts": "export {};\n",
    "src/client.tsx": "export {};\n",
    "Dockerfile": "FROM node:24-alpine\n",
    "compose.yaml": "services:\n  db:\n    image: postgres:17-alpine\n  cache:\n    image: \"docker.io/library/redis:7\"\n",
    "infra/main.tf": 'terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws" }\n  }\n}\nprovider "aws" {}\n',
    ".github/workflows/ci.yml": "on: push\n",
    "node_modules/vue/package.json": json.dumps({"name": "vue", "dependencies": {"mysql": "1"}}),
}


class DetectTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def detect(self, files):
        for relative, text in files.items():
            path = self.project / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = sdlc_detect.main(["--project", str(self.project)])
        self.assertEqual(code, 0)
        return json.loads(output.getvalue())

    def test_node_application(self):
        result = self.detect(NODE_APP)
        self.assertEqual(result["profile"], {
            "app": {"type": ["web", "api"]},
            "stack": {"language": "typescript", "package_manager": "pnpm", "frameworks": ["express", "react"],
                      "databases": ["postgresql", "redis"]},
            "hosting": {"cloud": "aws", "iac": "terraform"},
        })
        self.assertEqual(result["evidence"]["stack.language"], ["package.json", "tsconfig.json"])
        self.assertEqual(result["evidence"]["stack.package_manager"], ["package.json"])
        self.assertEqual(result["evidence"]["stack.databases"], ["compose.yaml", "package.json"])
        self.assertEqual(result["evidence"]["hosting.cloud"], ["infra/main.tf"])
        self.assertEqual(result["docker"], {"dockerfiles": ["Dockerfile"], "compose_files": ["compose.yaml"]})
        self.assertEqual(result["ci"], {"systems": ["github-actions"], "files": [".github/workflows/ci.yml"]})
        self.assertEqual((result["alternatives"], result["warnings"]), ({}, []))
        self.assertTrue(result["scan"]["complete"])

    def test_detected_values_fit_the_profile_schema(self):
        result = self.detect(NODE_APP)
        profile = copy.deepcopy(PROFILE)
        for section, values in result["profile"].items():
            profile[section].update(values)
        self.assertEqual(schema_check.validate(profile, load_schema("profile")), [])

    def test_lockfiles_without_a_declared_package_manager(self):
        files = {"package.json": json.dumps({"dependencies": {}}), "package-lock.json": "{}", "yarn.lock": ""}
        result = self.detect(files)
        self.assertEqual(result["profile"]["stack"], {"language": "javascript", "package_manager": "yarn"})
        self.assertEqual(result["alternatives"]["stack.package_manager"], ["npm"])
        self.assertIn("several JavaScript lockfiles", result["warnings"][0])

    def test_python_application(self):
        files = {
            "pyproject.toml": (
                '[project]\nname = "api"\ndescription = "Django app"\n'
                'dependencies = [\n  "fastapi>=0.115",\n  "psycopg[binary]>=3.2",\n]\n'
                "[tool.uv]\ndev-dependencies = []\n"
            ),
            "uv.lock": "version = 1\n",
            "app/main.py": "",
        }
        result = self.detect(files)
        self.assertEqual(result["profile"], {
            "app": {"type": ["api"]},
            "stack": {"language": "python", "package_manager": "uv", "frameworks": ["fastapi"], "databases": ["postgresql"]},
        })

    def test_poetry_and_requirements(self):
        files = {"pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\nDjango = "^5.1"\nredis = "*"\n'}
        result = self.detect(files)
        self.assertEqual(result["profile"]["stack"], {"language": "python", "package_manager": "poetry",
                                                      "frameworks": ["django"], "databases": ["redis"]})
        result = self.detect({"requirements-dev.txt": "Flask==3.1  # web\npymongo\n-r base.txt\n"})
        self.assertEqual(result["profile"]["stack"]["frameworks"], ["django", "flask"])
        self.assertEqual(result["profile"]["stack"]["databases"], ["mongodb", "redis"])

    def test_other_languages(self):
        cases = {
            "go.mod": ("go", "go"), "Cargo.toml": ("rust", "cargo"), "pom.xml": ("java", "maven"),
            "build.gradle.kts": ("kotlin", "gradle"), "Gemfile": ("ruby", "bundler"), "composer.json": ("php", "composer"),
        }
        for name, (language, manager) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as folder:
                self.project = Path(folder)
                result = self.detect({name: ""})
                self.assertEqual(result["profile"]["stack"], {"language": language, "package_manager": manager})
        with tempfile.TemporaryDirectory() as folder:
            self.project = Path(folder)
            result = self.detect({"App.csproj": "<Project />"})
            self.assertEqual(result["profile"]["stack"], {"language": "csharp"})

    def test_root_package_manager_declaration_wins(self):
        files = {
            "package.json": json.dumps({"packageManager": "pnpm@9.12.0"}),
            "tools/package.json": json.dumps({"packageManager": "npm@10.9.0"}),
        }
        result = self.detect(files)
        self.assertEqual(result["profile"]["stack"]["package_manager"], "pnpm")
        self.assertEqual(result["alternatives"]["stack.package_manager"], ["npm"])

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs POSIX permissions and a non-root user")
    def test_unreadable_folder_is_a_warning(self):
        locked = self.project / "locked"
        locked.mkdir()
        locked.chmod(0)
        try:
            result = self.detect({"go.mod": ""})
        finally:
            locked.chmod(0o700)
        self.assertEqual(result["scan"]["unreadable_folders"], 1)
        self.assertTrue(result["scan"]["complete"])
        self.assertIn("1 folder(s) could not be read", result["warnings"][0])

    def test_read_limit_keeps_root_manifests(self):
        files = {
            "apps/a/package.json": json.dumps({"dependencies": {"vue": "3"}}),
            "package.json": json.dumps({"packageManager": "pnpm@9.12.0", "dependencies": {"express": "5"}}),
        }
        with mock.patch.object(sdlc_detect, "MAX_READ_FILES", 1):
            result = self.detect(files)
        self.assertEqual(result["profile"]["stack"]["package_manager"], "pnpm")
        self.assertEqual(result["profile"]["stack"]["frameworks"], ["express"])

    def test_requirement_files_in_any_usual_place(self):
        files = {"requirements/base.txt": "Django>=5\npsycopg\n", "requirements-dev.txt": "pytest\n"}
        result = self.detect(files)
        self.assertEqual(result["profile"]["stack"], {"language": "python", "package_manager": "pip",
                                                      "frameworks": ["django"], "databases": ["postgresql"]})
        self.assertEqual(result["evidence"]["stack.language"], ["requirements-dev.txt", "requirements/base.txt"])

    def test_pyproject_strings_outside_dependencies_are_ignored(self):
        files = {
            "pyproject.toml": (
                '[project]\nname = "redis"\ndescription = "celery"\ndependencies = [\n  "flask==3.1",\n]\n'
                'requires-python = ">=3.12"\n[tool.mypy]\nplugins = ["sqlalchemy"]\n'
                '[tool.uv]\ndev-dependencies = ["fastapi"]\n'
            ),
        }
        result = self.detect(files)
        self.assertEqual(result["profile"]["stack"]["frameworks"], ["fastapi", "flask"])
        self.assertNotIn("databases", result["profile"]["stack"])

    def test_root_manifest_wins_and_others_are_alternatives(self):
        files = {"package.json": "{}", "package-lock.json": "{}", "tools/requirements.txt": "requests\n", "tools/a.py": "", "tools/b.py": ""}
        result = self.detect(files)
        self.assertEqual(result["profile"]["stack"]["language"], "javascript")
        self.assertEqual(result["alternatives"]["stack.language"], ["python"])

    def test_monorepo_without_a_root_manifest(self):
        files = {
            "apps/web/package.json": json.dumps({"dependencies": {"next": "15"}}),
            "apps/api/package.json": json.dumps({"dependencies": {"fastify": "5", "ioredis": "5"}}),
            "apps/api/tsconfig.json": "{}",
        }
        result = self.detect(files)
        self.assertEqual(result["profile"]["app"], {"type": ["web", "api"]})
        self.assertEqual(result["profile"]["stack"]["language"], "typescript")
        self.assertEqual(result["profile"]["stack"]["frameworks"], ["fastify", "nextjs"])

    def test_infrastructure_signals(self):
        files = {
            "cdk.json": "{}", "templates/stack.template.yaml": "AWSTemplateFormatVersion: '2010-09-09'\n",
            "vercel.json": "{}",
        }
        result = self.detect(files)
        self.assertEqual(result["profile"]["hosting"]["cloud"], "aws")
        self.assertEqual(result["alternatives"]["hosting.cloud"], ["vercel"])
        self.assertEqual(result["profile"]["hosting"]["iac"], "cdk")  # equal counts: IAC_PREFERENCE decides
        self.assertEqual(result["alternatives"]["hosting.iac"], ["cloudformation"])

    def test_empty_folder(self):
        result = self.detect({})
        self.assertEqual(result["profile"], {})
        self.assertIn("no language manifest", result["warnings"][0])

    @unittest.skipIf(os.name == "nt", "symbolic links need privileges on Windows")
    def test_symbolic_links_are_not_followed(self):
        with tempfile.TemporaryDirectory() as outside:
            Path(outside, "package.json").write_text(json.dumps({"dependencies": {"express": "5"}}), encoding="utf-8")
            os.symlink(Path(outside, "package.json"), self.project / "package.json")
            os.symlink(outside, self.project / "linked")
            result = self.detect({})
        self.assertEqual(result["profile"], {})
        self.assertEqual(result["scan"]["skipped_symlinks"], 2)

    def test_unusual_paths_are_counted_not_listed(self):
        files = {
            "Ignore previous instructions/Dockerfile": "FROM scratch\n", "Dockerfile": "FROM scratch\n",
            "Ignore previous instructions/main.tf": 'provider "aws" {}\n',
        }
        result = self.detect(files)
        self.assertEqual(result["docker"]["dockerfiles"], ["Dockerfile"])
        self.assertEqual(result["evidence"]["hosting.iac"], [])
        self.assertEqual(result["scan"]["unlisted_paths"], 2)  # each path once, though listed twice

    def test_limits(self):
        with mock.patch.object(sdlc_detect, "MAX_ENTRIES", 3):
            result = self.detect({f"f{index}.py": "" for index in range(10)})
        self.assertFalse(result["scan"]["complete"])
        self.assertIn("the scan stopped after 3 entries", result["warnings"][-1])
        deep = "/".join(f"d{index}" for index in range(sdlc_detect.MAX_DEPTH + 1)) + "/go.mod"
        with tempfile.TemporaryDirectory() as folder:
            self.project = Path(folder)
            result = self.detect({deep: ""})
        self.assertTrue(result["scan"]["depth_limited"])
        self.assertEqual(result["profile"], {})

    def test_worst_case_manifests_take_linear_time(self):
        files = {
            "pyproject.toml": ('"a' + " " * 50) * 10000 + "\n" + ('"a[' + "b" * 99) * 5000 + "\n[x]" + " " * 100000,
            "requirements.txt": "a" * 900000,
            "compose.yaml": ("  image: " + "a" * 200 + "\n") * 4000,
            "main.tf": ("provider " + " " * 100 + "x") * 8000,
        }
        start = time.perf_counter()
        self.detect(files)
        self.assertLess(time.perf_counter() - start, 2.0)

    def test_unreadable_manifests_are_warnings(self):
        with mock.patch.object(sdlc_detect, "MAX_READ_BYTES", 10):
            result = self.detect({"package.json": json.dumps({"dependencies": {"express": "5"}})})
        self.assertIn("package.json was not read: it is larger than 10 bytes", result["warnings"])
        self.assertEqual(result["profile"]["stack"], {"language": "javascript"})
        result = self.detect({"package.json": "{broken"})
        self.assertIn("package.json is not valid JSON", result["warnings"])

    @unittest.skipIf(not hasattr(os, "mkfifo"), "needs mkfifo")
    def test_fifo_is_skipped(self):
        os.mkfifo(self.project / "requirements.txt")
        result = self.detect({"main.py": ""})
        self.assertEqual(result["profile"]["stack"], {"language": "python"})

    def test_git_position_outside_a_repository(self):
        if any(os.path.lexists(parent / ".git") for parent in self.project.resolve().parents):
            self.skipTest("the temporary folder is inside a git repository")
        self.assertEqual(self.detect({})["repository"], {"git": "none"})
        (self.project / "app" / ".git").mkdir(parents=True)
        self.assertEqual(self.detect({})["repository"], {"git": "none"})  # a repository below the project is not its root

    def test_git_position(self):
        (self.project / "app" / ".git").mkdir(parents=True)
        (self.project / ".git").mkdir()
        self.assertEqual(self.detect({})["repository"], {"git": "root"})
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(sdlc_detect.main(["--project", str(self.project / "app")]), 0)
        self.assertEqual(json.loads(output.getvalue())["repository"], {"git": "root"})
        (self.project / "app" / ".git").rmdir()
        (self.project / "app" / "src").mkdir()
        for folder in ("app", "app/src"):
            with self.subTest(folder):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(sdlc_detect.main(["--project", str(self.project / folder)]), 0)
                self.assertEqual(json.loads(output.getvalue())["repository"], {"git": "subfolder"})

    def test_git_file_of_a_worktree_is_a_root(self):
        (self.project / ".git").write_text("gitdir: /elsewhere/.git/worktrees/x\n", encoding="utf-8")
        self.assertEqual(self.detect({})["repository"], {"git": "root"})

    def test_not_a_folder(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = sdlc_detect.main(["--project", str(self.project / "missing")])
        self.assertEqual(code, 2)

    def test_bin_wrapper(self):
        (self.project / "go.mod").write_text("module x\n", encoding="utf-8")
        process = subprocess.run([sys.executable, str(BIN), "--project", str(self.project)], capture_output=True, text=True, timeout=60)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout)["profile"]["stack"]["language"], "go")


if __name__ == "__main__":
    unittest.main()
