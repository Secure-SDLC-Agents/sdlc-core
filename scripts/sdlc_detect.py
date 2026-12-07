"""sdlc-detect: detect an application's stack, so /sdlc:init can propose a profile.

Usage: sdlc-detect [--project DIR]

Looks at marker files in the project (default: the current folder) and proposes these profile
fields: stack.language, stack.package_manager, stack.frameworks, stack.databases, hosting.cloud,
hosting.iac and app.type. It also lists the Dockerfiles, compose files and CI systems it found.
- Every proposed value is one the profile schema accepts, and `evidence` names the files behind it.
- When signals disagree (two languages, two lockfiles, two clouds), the value is the most likely
  one, `alternatives` lists the others and /sdlc:init asks the owner.
- A field without a clear signal is left out; /sdlc:init asks for it.
- Frameworks and databases come from dependency manifests (package.json, requirements*.txt,
  pyproject.toml) and compose images. Only names on the fixed lists below are reported.

The project may be untrusted, so the scan:
- never follows a symbolic link and never runs a program from the project;
- skips dependency, build and cache folders;
- stops after MAX_ENTRIES entries, and does not enter folders deeper than MAX_DEPTH levels;
- reads at most MAX_READ_BYTES of a file, and at most MAX_READ_FILES files of each kind.
Paths are reported only when they consist of ordinary characters, and names come from fixed
lists, never from file content, so a crafted repository cannot put text into the agent's context.

It also says where the project sits in git, so /sdlc:init can check that it runs from a repository
root without running git (`repository.git`): `root` when the project has its own `.git` (a folder,
or the file of a worktree or submodule), `subfolder` when only a parent folder has one, and `none`
otherwise. Only existence is checked; no parent path is reported.

Prints one JSON report. Exit codes: 0 done, 2 usage error or the project is not a folder.
Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, deque
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sdlc_files import FileProblem, read_text, safe_path_text

MAX_ENTRIES = 20_000
MAX_DEPTH = 8
MAX_READ_BYTES = 1_000_000
MAX_READ_FILES = 50
MAX_LISTED_PATHS = 50
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", ".venv", "venv", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "out", "target", "coverage",
    ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".parcel-cache", ".gradle", ".terraform",
    ".terragrunt-cache", ".serverless", ".aws-sam", "cdk.out", ".yarn", ".pnpm-store", ".idea", ".vscode",
}

# Profile enum values, in the order of profile.schema.json.
APP_TYPES = ("web", "api", "worker", "cli", "mobile", "static", "library")
DATABASES = ("postgresql", "mysql", "mariadb", "sqlite", "mongodb", "redis", "dynamodb", "elasticsearch", "other")

# Manifest file name -> language. Order breaks ties. Requirement files (is_requirements_file) also
# count as Python manifests and point to pip.
LANGUAGE_MANIFESTS = (
    ("package.json", "javascript"),
    ("pyproject.toml", "python"), ("setup.py", "python"), ("setup.cfg", "python"),
    ("Pipfile", "python"),
    ("go.mod", "go"),
    ("pom.xml", "java"), ("build.gradle", "java"), ("build.gradle.kts", "kotlin"),
    ("Cargo.toml", "rust"),
    ("composer.json", "php"),
    ("Gemfile", "ruby"),
    ("pubspec.yaml", "dart"),
)
SOURCE_EXTENSIONS = {
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".py": "python", ".go": "go", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".cs": "csharp",
    ".rs": "rust", ".php": "php", ".rb": "ruby", ".dart": "dart",
}
# Lockfile or manifest -> (language, package manager), strongest signal first.
PACKAGE_MANAGER_FILES = (
    ("pnpm-lock.yaml", "javascript", "pnpm"), ("yarn.lock", "javascript", "yarn"), ("bun.lock", "javascript", "bun"),
    ("bun.lockb", "javascript", "bun"), ("package-lock.json", "javascript", "npm"), ("npm-shrinkwrap.json", "javascript", "npm"),
    ("uv.lock", "python", "uv"), ("poetry.lock", "python", "poetry"), ("setup.py", "python", "pip"),
    ("go.mod", "go", "go"),
    ("pom.xml", "java", "maven"), ("build.gradle", "java", "gradle"), ("build.gradle.kts", "kotlin", "gradle"),
    ("Cargo.toml", "rust", "cargo"),
    ("composer.json", "php", "composer"),
    ("Gemfile", "ruby", "bundler"),
)
JS_PACKAGE_MANAGERS = ("npm", "pnpm", "yarn", "bun")

NPM_FRAMEWORKS = {
    "express": "express", "fastify": "fastify", "@nestjs/core": "nestjs", "koa": "koa", "hono": "hono",
    "next": "nextjs", "nuxt": "nuxt", "react": "react", "vue": "vue", "@angular/core": "angular",
    "svelte": "svelte", "@sveltejs/kit": "sveltekit", "@remix-run/node": "remix", "@remix-run/react": "remix",
    "astro": "astro", "react-native": "react-native", "expo": "expo", "electron": "electron",
    "prisma": "prisma", "@prisma/client": "prisma", "drizzle-orm": "drizzle", "typeorm": "typeorm",
    "sequelize": "sequelize", "mongoose": "mongoose", "bullmq": "bullmq",
}
NPM_DATABASES = {
    "pg": "postgresql", "postgres": "postgresql", "pg-promise": "postgresql", "@neondatabase/serverless": "postgresql",
    "mysql": "mysql", "mysql2": "mysql", "mariadb": "mariadb", "sqlite3": "sqlite", "better-sqlite3": "sqlite",
    "mongodb": "mongodb", "mongoose": "mongodb", "redis": "redis", "ioredis": "redis",
    "@aws-sdk/client-dynamodb": "dynamodb", "@aws-sdk/lib-dynamodb": "dynamodb", "@elastic/elasticsearch": "elasticsearch",
}
PYTHON_FRAMEWORKS = {
    "django": "django", "flask": "flask", "fastapi": "fastapi", "starlette": "starlette", "celery": "celery",
    "sqlalchemy": "sqlalchemy",
}
PYTHON_DATABASES = {
    "psycopg": "postgresql", "psycopg2": "postgresql", "psycopg2-binary": "postgresql", "asyncpg": "postgresql",
    "pymysql": "mysql", "mysqlclient": "mysql", "mysql-connector-python": "mysql", "pymongo": "mongodb",
    "motor": "mongodb", "redis": "redis", "elasticsearch": "elasticsearch",
}
IMAGE_DATABASES = {
    "postgres": "postgresql", "postgresql": "postgresql", "postgis": "postgresql", "mysql": "mysql",
    "mariadb": "mariadb", "mongo": "mongodb", "mongodb": "mongodb", "redis": "redis",
    "dynamodb-local": "dynamodb", "elasticsearch": "elasticsearch",
}
# Framework -> app type. Frameworks not listed (ORMs, queues) say nothing about the type.
FRAMEWORK_APP_TYPES = {
    "express": "api", "fastify": "api", "nestjs": "api", "koa": "api", "hono": "api", "fastapi": "api",
    "nextjs": "web", "nuxt": "web", "react": "web", "vue": "web", "angular": "web", "svelte": "web",
    "sveltekit": "web", "remix": "web", "astro": "web", "django": "web", "flask": "web",
    "react-native": "mobile", "expo": "mobile", "bullmq": "worker", "celery": "worker",
}
TERRAFORM_CLOUDS = {"aws": "aws", "google": "gcp", "azurerm": "azure"}
TERRAFORM_PROVIDER_RE = re.compile(r'provider[ \t]+"(aws|google|azurerm)"|source[ \t]*=[ \t]*"hashicorp/(aws|google|azurerm)"')
COMPOSE_IMAGE_RE = re.compile(r"^[ \t]*image:[ \t]*[\"']?([A-Za-z0-9][A-Za-z0-9._/:@-]{0,200})", re.M)
REQUIREMENT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}")
# PEP 621 dependency strings such as "fastapi>=0.110" or "psycopg[binary]"; the name must be followed
# by a version operator, an extra, a marker or the closing quote, so "Django app" does not match.
PYPROJECT_DEPENDENCY_RE = re.compile(r"[\"']([A-Za-z0-9][A-Za-z0-9._-]{0,100})[ \t]*(?:\[[^\]\"'\n]{0,100}\][ \t]*)?(?=[<>=!~;@\"'])")
TOML_SECTION_RE = re.compile(r"^[ \t]*\[\[?([^\]\n]{1,200})\]\]?[ \t]*(?:#.*)?$")
# A key, bare or quoted, followed by "=" but not "==", so a dependency string such as
# "fastapi==0.115" inside an array is not read as a key.
TOML_KEY_RE = re.compile(r"""^[ \t]*(?:([A-Za-z0-9_.-]{1,100})|"([^"\n]{1,100})"|'([^'\n]{1,100})')[ \t]*=(?!=)""")
REQUIREMENTS_NAME_RE = re.compile(r"requirements[A-Za-z0-9._-]{0,50}\.txt")
IAC_PREFERENCE = ("terraform", "opentofu", "cdk", "pulumi", "cloudformation")  # breaks ties between equal counts
CLOUDFORMATION_RE = re.compile(r"AWSTemplateFormatVersion|AWS::Serverless-")
CI_FILES = {
    ".gitlab-ci.yml": "gitlab-ci", "Jenkinsfile": "jenkins", ".circleci/config.yml": "circleci",
    "azure-pipelines.yml": "azure-pipelines", "bitbucket-pipelines.yml": "bitbucket-pipelines",
}


def _normalise_python(name: str) -> str:
    return re.sub(r"[._]+", "-", name.lower())


def is_requirements_file(path: str) -> bool:
    """requirements.txt, requirements-dev.txt and the like, or any .txt file in a requirements/ folder."""
    parts = PurePosixPath(path).parts
    if REQUIREMENTS_NAME_RE.fullmatch(parts[-1]):
        return True
    return len(parts) > 1 and parts[-2] == "requirements" and parts[-1].endswith(".txt")


def _shallow_first(paths: Iterable[str]) -> List[str]:
    """Root files first, then deeper ones: a limit on how many files are read keeps the root."""
    return sorted(paths, key=lambda path: (path.count("/"), path))


def _toml_key(line: str) -> Optional[str]:
    match = TOML_KEY_RE.match(line)
    return next((group for group in match.groups() if group), None) if match else None


def _dependency_context(section: str, key: Optional[str]) -> bool:
    """True where pyproject.toml declares dependencies (PEP 621, PEP 735, Poetry, PDM and others)."""
    if section in ("project.optional-dependencies", "dependency-groups") or section.endswith("dependencies"):
        return True
    return key is not None and (key == "dependencies" or key.endswith("-dependencies"))


class Scan:
    """Regular files under the project, found without following links and within the limits."""

    def __init__(self, project: Path) -> None:
        self.files: List[str] = []
        self.entries = 0
        self.skipped_links = 0
        self.complete = True
        self.depth_limited = False
        self.unreadable_folders = 0
        queue = deque([("", 0)])
        while queue:
            relative, depth = queue.popleft()
            try:
                with os.scandir(project / relative if relative else project) as iterator:
                    for entry in iterator:
                        self.entries += 1
                        if self.entries > MAX_ENTRIES:
                            self.complete = False
                            self._index()
                            return
                        path = f"{relative}/{entry.name}" if relative else entry.name
                        if entry.is_symlink():
                            self.skipped_links += 1
                        elif entry.is_dir(follow_symlinks=False):
                            if entry.name in SKIP_DIRS:
                                continue
                            if depth + 1 > MAX_DEPTH:
                                self.depth_limited = True
                                continue
                            queue.append((path, depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            self.files.append(path)
            except OSError:
                self.unreadable_folders += 1
        self._index()

    def _index(self) -> None:
        self.files.sort()
        self.paths = set(self.files)
        self.by_name: Dict[str, List[str]] = {}
        for path in self.files:
            self.by_name.setdefault(PurePosixPath(path).name, []).append(path)

    def named(self, *names: str) -> List[str]:
        """Files with one of these names, root first."""
        return _shallow_first(path for name in names for path in self.by_name.get(name, []))

    def requirement_files(self) -> List[str]:
        return _shallow_first(path for path in self.files if is_requirements_file(path))


def git_position(project: Path) -> str:
    """`root`, `subfolder` or `none`: where the project sits in a git repository (existence checks only)."""
    if os.path.lexists(project / ".git"):
        return "root"
    if any(os.path.lexists(parent / ".git") for parent in project.resolve().parents):
        return "subfolder"
    return "none"


class Detection:
    def __init__(self, project: Path) -> None:
        self.project = project
        self.scan = Scan(project)
        self.evidence: Dict[str, List[str]] = {}
        self.alternatives: Dict[str, List[str]] = {}
        self.warnings: List[str] = []
        self.unlisted: Set[str] = set()
        self.frameworks: Dict[str, Set[str]] = {}  # name -> files
        self.databases: Dict[str, Set[str]] = {}
        self.package_bins: List[str] = []
        self.package_managers_declared: Dict[str, Set[str]] = {}
        self.typescript_files: Set[str] = set()

    # -- helpers --------------------------------------------------------------------------

    def listed(self, paths: Iterable[str]) -> List[str]:
        """Paths safe to report; the others are only counted."""
        result = []
        for path in paths:
            if safe_path_text(path):
                result.append(path)
            else:
                self.unlisted.add(path)
        return result[:MAX_LISTED_PATHS]

    def read(self, relative: str) -> Optional[str]:
        try:
            return read_text(self.project / relative, MAX_READ_BYTES)
        except FileProblem as problem:
            name = relative if safe_path_text(relative) else "a file"
            self.warnings.append(f"{name} was not read: it {problem}")
            return None

    def _add(self, table: Dict[str, Set[str]], name: str, path: str) -> None:
        table.setdefault(name, set()).add(path)

    # -- manifests ------------------------------------------------------------------------

    def read_package_json(self) -> None:
        for path in self.scan.named("package.json")[:MAX_READ_FILES]:
            text = self.read(path)
            if text is None:
                continue
            try:
                data = json.loads(text)
            except (ValueError, RecursionError):
                self.warnings.append(f"{path if safe_path_text(path) else 'a package.json'} is not valid JSON")
                continue
            if not isinstance(data, dict):
                continue
            names: Set[str] = set()
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                if isinstance(data.get(key), dict):
                    names.update(name for name in data[key] if isinstance(name, str))
            for name in names:
                if name in NPM_FRAMEWORKS:
                    self._add(self.frameworks, NPM_FRAMEWORKS[name], path)
                if name in NPM_DATABASES:
                    self._add(self.databases, NPM_DATABASES[name], path)
            if "typescript" in names:
                self.typescript_files.add(path)
            if data.get("bin"):
                self.package_bins.append(path)
            declared = data.get("packageManager")
            if isinstance(declared, str):
                manager = declared.split("@", 1)[0]
                if manager in JS_PACKAGE_MANAGERS:
                    self.package_managers_declared.setdefault(manager, set()).add(path)

    def read_python_manifests(self) -> None:
        for path in self.scan.requirement_files()[:MAX_READ_FILES]:
            text = self.read(path)
            for line in (text or "").splitlines():
                match = REQUIREMENT_NAME_RE.match(line.strip())
                if match:
                    self._python_dependency(match.group(0), path)
        for path in self.scan.named("pyproject.toml")[:MAX_READ_FILES]:
            text = self.read(path)
            if text is None:
                continue
            section, key = "", None
            for line in text.splitlines():
                header = TOML_SECTION_RE.match(line)
                if header:
                    section, key = header.group(1).strip(), None
                    continue
                key = _toml_key(line) or key  # an array continues under the key that opened it
                if not _dependency_context(section, key):
                    continue
                for match in PYPROJECT_DEPENDENCY_RE.finditer(line):
                    self._python_dependency(match.group(1), path)
                if section.startswith("tool.poetry") and _toml_key(line):  # Poetry: name = "^1.0"
                    self._python_dependency(_toml_key(line), path)

    def _python_dependency(self, name: str, path: str) -> None:
        name = _normalise_python(name)
        if name in PYTHON_FRAMEWORKS:
            self._add(self.frameworks, PYTHON_FRAMEWORKS[name], path)
        if name in PYTHON_DATABASES:
            self._add(self.databases, PYTHON_DATABASES[name], path)

    # -- results --------------------------------------------------------------------------

    def language(self) -> Optional[str]:
        manifests: Dict[str, List[str]] = {}
        for name, language in LANGUAGE_MANIFESTS:
            for path in self.scan.named(name):
                manifests.setdefault(language, []).append(path)
        requirements = self.scan.requirement_files()
        if requirements:
            manifests.setdefault("python", []).extend(requirements)
        csharp = [path for path in self.scan.files if path.endswith((".csproj", ".sln"))]
        if csharp:
            manifests["csharp"] = csharp
        typescript = self.scan.named("tsconfig.json") + sorted(self.typescript_files)
        if "javascript" in manifests and typescript:
            manifests["typescript"] = manifests.pop("javascript") + typescript
        sources = Counter(SOURCE_EXTENSIONS[PurePosixPath(path).suffix] for path in self.scan.files if PurePosixPath(path).suffix in SOURCE_EXTENSIONS)
        if "typescript" in manifests:
            sources["typescript"] += sources.pop("javascript", 0)
        if not manifests:
            if not sources:
                self.warnings.append("no language manifest or source file found; /sdlc:init asks for the language")
                return None
            language = sources.most_common(1)[0][0]
            self.evidence["stack.language"] = [f"{sources[language]} source file(s)"]
            return language
        order = [language for _, language in LANGUAGE_MANIFESTS] + ["csharp", "typescript"]

        def rank(language: str) -> Tuple[int, int, int]:
            at_root = any("/" not in path for path in manifests[language])
            return (-int(at_root), -sources.get(language, 0), order.index(language))

        ranked = sorted(manifests, key=rank)
        if ranked[0] == "java" and sources.get("kotlin", 0) > sources.get("java", 0):
            manifests["kotlin"] = manifests.pop("java") + manifests.get("kotlin", [])
            ranked = sorted(manifests, key=rank)
        self.evidence["stack.language"] = self.listed(sorted(set(manifests[ranked[0]])))
        if len(ranked) > 1:
            self.alternatives["stack.language"] = ranked[1:]
        return ranked[0]

    def package_manager(self, language: Optional[str]) -> Optional[str]:
        family = "javascript" if language == "typescript" else language
        if family == "javascript" and self.package_managers_declared:
            # The root package.json speaks for the repository; nested ones only for their folder.
            declared = sorted(
                self.package_managers_declared,
                key=lambda manager: (not any("/" not in path for path in self.package_managers_declared[manager]), manager),
            )
            self.evidence["stack.package_manager"] = self.listed(sorted(self.package_managers_declared[declared[0]]))
            if len(declared) > 1:
                self.alternatives["stack.package_manager"] = declared[1:]
            return declared[0]
        related = {"java": {"java", "kotlin"}, "kotlin": {"java", "kotlin"}}.get(family or "", {family})
        found: List[Tuple[str, List[str]]] = []
        for name, file_language, manager in PACKAGE_MANAGER_FILES:
            paths = self.scan.named(name) if file_language in related else []
            if paths and manager not in [item[0] for item in found]:
                found.append((manager, paths))
        requirements = self.scan.requirement_files()
        if family == "python" and requirements and "pip" not in [item[0] for item in found]:
            found.append(("pip", requirements))
        pyprojects = self.scan.named("pyproject.toml")
        if family == "python" and not found and pyprojects:
            text = self.read(pyprojects[0]) or ""
            manager = "poetry" if "[tool.poetry" in text else "uv" if "[tool.uv" in text else "pip"
            found.append((manager, pyprojects[:1]))
        if not found:
            return None
        root_first = sorted(found, key=lambda item: not any("/" not in path for path in item[1]))
        manager, paths = root_first[0]
        self.evidence["stack.package_manager"] = self.listed(paths)
        if len(root_first) > 1:
            self.alternatives["stack.package_manager"] = [item[0] for item in root_first[1:]]
            if family == "javascript":
                self.warnings.append("several JavaScript lockfiles; keep one so installs are reproducible")
        return manager

    def compose_and_docker(self) -> Tuple[List[str], List[str]]:
        dockerfiles, compose = [], []
        for path in self.scan.files:
            name = PurePosixPath(path).name
            if name in ("Dockerfile", "Containerfile") or name.startswith("Dockerfile.") or name.endswith(".dockerfile"):
                dockerfiles.append(path)
            elif re.fullmatch(r"(docker-)?compose(\.[A-Za-z0-9_-]{1,50})*\.ya?ml", name):
                compose.append(path)
        for path in compose[:MAX_READ_FILES]:
            for image in COMPOSE_IMAGE_RE.findall(self.read(path) or ""):
                base = re.split(r"[:@]", image.rsplit("/", 1)[-1], maxsplit=1)[0].lower()
                if base in IMAGE_DATABASES:
                    self._add(self.databases, IMAGE_DATABASES[base], path)
        return self.listed(dockerfiles), self.listed(compose)

    def infrastructure(self) -> Tuple[Optional[str], Optional[str]]:
        """Return (iac, cloud)."""
        iac: Dict[str, List[str]] = {}
        clouds: Dict[str, Set[str]] = {}
        terraform = _shallow_first(path for path in self.scan.files if path.endswith(".tf"))
        tofu = _shallow_first(path for path in self.scan.files if path.endswith(".tofu"))
        if tofu:
            iac["opentofu"] = tofu
        if terraform:
            iac["terraform"] = terraform
        for path in (tofu + terraform)[:MAX_READ_FILES]:
            for match in TERRAFORM_PROVIDER_RE.finditer(self.read(path) or ""):
                clouds.setdefault(TERRAFORM_CLOUDS[match.group(1) or match.group(2)], set()).add(path)
        for name, tool, cloud in (("cdk.json", "cdk", "aws"), ("Pulumi.yaml", "pulumi", None), ("Pulumi.yml", "pulumi", None)):
            paths = self.scan.named(name)
            if paths:
                iac.setdefault(tool, []).extend(paths)
                if cloud:
                    clouds.setdefault(cloud, set()).update(paths)
        templates = [
            path for path in self.scan.files
            if path.count("/") <= 2 and re.search(r"\.(ya?ml|json)$", path)
            and ("template" in PurePosixPath(path).name.lower() or "cloudformation" in path.lower())
        ]
        for path in templates[:MAX_READ_FILES]:
            if CLOUDFORMATION_RE.search((self.read(path) or "")[:65536]):
                iac.setdefault("cloudformation", []).append(path)
                clouds.setdefault("aws", set()).add(path)
        for name, cloud in (("vercel.json", "vercel"), ("wrangler.toml", "cloudflare"), ("wrangler.json", "cloudflare"), ("wrangler.jsonc", "cloudflare")):
            paths = self.scan.named(name)
            if paths:
                clouds.setdefault(cloud, set()).update(paths)
        chosen_iac = None
        if iac:
            ranked = sorted(iac, key=lambda tool: (-len(iac[tool]), IAC_PREFERENCE.index(tool)))
            chosen_iac = ranked[0]
            self.evidence["hosting.iac"] = self.listed(iac[chosen_iac])
            if len(ranked) > 1:
                self.alternatives["hosting.iac"] = ranked[1:]
        chosen_cloud = None
        if clouds:
            ranked = sorted(clouds, key=lambda cloud: (-len(clouds[cloud]), cloud))
            chosen_cloud = ranked[0]
            self.evidence["hosting.cloud"] = self.listed(sorted(clouds[chosen_cloud]))
            if len(ranked) > 1:
                self.alternatives["hosting.cloud"] = ranked[1:]
        return chosen_iac, chosen_cloud

    def ci(self) -> Dict[str, Any]:
        systems: Dict[str, List[str]] = {}
        workflows = [
            path for path in self.scan.files
            if path.startswith(".github/workflows/") and path.count("/") == 2 and path.endswith((".yml", ".yaml"))
        ]
        if workflows:
            systems["github-actions"] = workflows
        for path, system in CI_FILES.items():
            if path in self.scan.paths:
                systems.setdefault(system, []).append(path)
        return {"systems": sorted(systems), "files": self.listed(path for system in sorted(systems) for path in systems[system])}

    def run(self) -> Dict[str, Any]:
        self.read_package_json()
        self.read_python_manifests()
        dockerfiles, compose = self.compose_and_docker()
        language = self.language()
        manager = self.package_manager(language)
        iac, cloud = self.infrastructure()

        stack: Dict[str, Any] = {}
        if language:
            stack["language"] = language
        if manager:
            stack["package_manager"] = manager
        if self.frameworks:
            stack["frameworks"] = sorted(self.frameworks)
            self.evidence["stack.frameworks"] = self.listed(sorted({path for paths in self.frameworks.values() for path in paths}))
        if self.databases:
            stack["databases"] = [name for name in DATABASES if name in self.databases]
            self.evidence["stack.databases"] = self.listed(sorted({path for paths in self.databases.values() for path in paths}))
        hosting: Dict[str, Any] = {}
        if cloud:
            hosting["cloud"] = cloud
        if iac:
            hosting["iac"] = iac
        types = {FRAMEWORK_APP_TYPES[name] for name in self.frameworks if name in FRAMEWORK_APP_TYPES}
        if self.package_bins:
            types.add("cli")
        profile: Dict[str, Any] = {}
        if types:
            profile["app"] = {"type": [name for name in APP_TYPES if name in types]}
            self.evidence["app.type"] = ["frameworks " + ", ".join(sorted(self.frameworks))] if self.frameworks else []
            if self.package_bins:
                self.evidence["app.type"] += self.listed(self.package_bins)
        if stack:
            profile["stack"] = stack
        if hosting:
            profile["hosting"] = hosting
        if not self.scan.complete:
            self.warnings.append(f"the scan stopped after {MAX_ENTRIES} entries; results may be incomplete")
        if self.scan.unreadable_folders:
            self.warnings.append(f"{self.scan.unreadable_folders} folder(s) could not be read; results may be incomplete")
        return {
            "repository": {"git": git_position(self.project)},
            "profile": profile,
            "evidence": self.evidence,
            "alternatives": self.alternatives,
            "docker": {"dockerfiles": dockerfiles, "compose_files": compose},
            "ci": self.ci(),
            "scan": {
                "entries": min(self.scan.entries, MAX_ENTRIES),
                "files": len(self.scan.files),
                "complete": self.scan.complete,
                "depth_limited": self.scan.depth_limited,
                "skipped_symlinks": self.scan.skipped_links,
                "unreadable_folders": self.scan.unreadable_folders,
                "unlisted_paths": len(self.unlisted),
            },
            "warnings": self.warnings,
        }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="sdlc-detect", description="Detect an application's stack for /sdlc:init.")
    parser.add_argument("--project", type=Path, default=Path("."), help="application repository (default: current folder)")
    args = parser.parse_args(argv)
    project = args.project
    result: Dict[str, Any] = {"tool": "sdlc-detect", "project": str(project.resolve())}
    if project.is_symlink() or not project.is_dir():
        result["message"] = "the project must be a folder (not a symbolic link)"
        print(json.dumps(result, indent=2))
        return 2
    result.update(Detection(project).run())
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
