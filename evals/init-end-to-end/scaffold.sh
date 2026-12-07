#!/usr/bin/env bash
# Init end to end: an unlinked TypeScript repository with no .sdlc files, settings or SECURITY.md.
# Runs with the workspace as the current folder (claude plugin eval --scaffold).
set -euo pipefail
git init -q -b main
mkdir -p src infra

cat > package.json <<'JSON'
{
  "name": "notes-app",
  "private": true,
  "type": "module",
  "packageManager": "pnpm@10.12.1",
  "scripts": {
    "build": "tsc",
    "test": "node --test"
  },
  "dependencies": {
    "express": "^5.1.0",
    "pg": "^8.16.0"
  },
  "devDependencies": {
    "typescript": "^5.9.0"
  }
}
JSON

cat > tsconfig.json <<'JSON'
{
  "compilerOptions": {"target": "es2022", "module": "nodenext", "strict": true, "outDir": "dist"},
  "include": ["src"]
}
JSON

cat > src/index.ts <<'TS'
import express from "express";

const app = express();
app.get("/health", (_req, res) => res.json({ ok: true }));
app.listen(3000);
TS

cat > Dockerfile <<'DOCKER'
FROM node:24-alpine
WORKDIR /app
COPY . .
RUN corepack enable && pnpm install --frozen-lockfile && pnpm build
CMD ["node", "dist/index.js"]
DOCKER

cat > docker-compose.yml <<'YAML'
services:
  api:
    build: .
    ports: ["3000:3000"]
YAML

cat > infra/main.tf <<'TF'
terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}
TF

printf 'node_modules/\ndist/\n' > .gitignore
printf '# notes-app\n\nPersonal notes with sharing.\n' > README.md
