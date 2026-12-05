# Profile fields and interview questions

Every field of `sdlc-profile/v1`. Required fields are marked. Ask the questions in the owner's explanation language; write the values in English as listed.

| Field | Values | Source | Question for the owner |
|---|---|---|---|
| `app.name` (required) | lowercase, digits, `-`; max 63 | repository name | "Short name for this app? I suggest `<repo-name>`." |
| `app.description` | up to 300 characters | owner | "One sentence: what does the app do?" |
| `app.type` (required) | `web`, `api`, `worker`, `cli`, `mobile`, `static`, `library` (one or more) | `sdlc-detect` | "I found `<types>`. Anything to add or remove?" |
| `repository.visibility` (required) | `private`, `internal`, `public` | `gh repo view` or owner | "Is the repository public, private or internal?" |
| `repository.default_branch` | branch name (default `main`) | `gh repo view` or `git symbolic-ref refs/remotes/origin/HEAD` | only when it is not `main` |
| `stack.language` (required) | `typescript`, `javascript`, `python`, `go`, `java`, `kotlin`, `csharp`, `rust`, `php`, `ruby`, `dart`, `other` | `sdlc-detect` | only when detection found none or several |
| `stack.frameworks` | lowercase names such as `express`, `react`, `fastapi` | `sdlc-detect` | "Any framework I missed?" |
| `stack.databases` | `postgresql`, `mysql`, `mariadb`, `sqlite`, `mongodb`, `redis`, `dynamodb`, `elasticsearch`, `other` | `sdlc-detect` | "Which databases does it use?" |
| `stack.package_manager` | `npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, `poetry`, `go`, `maven`, `gradle`, `cargo`, `composer`, `bundler`, `other` | `sdlc-detect` | only when unclear |
| `hosting.cloud` (required) | `aws`, `gcp`, `azure`, `vercel`, `cloudflare`, `on-prem`, `none`, `other` | `sdlc-detect` (IaC files) or owner | "Where will it run?" |
| `hosting.runtime` (required) | `ec2-docker-compose`, `ecs-fargate`, `lambda`, `app-runner`, `eks`, `kubernetes`, `static`, `vm`, `paas`, `none`, `other` | owner | "On what: Docker Compose on EC2, ECS Fargate, Lambda, Kubernetes …?" |
| `hosting.iac` | `terraform`, `opentofu`, `cdk`, `cloudformation`, `pulumi`, `none` | `sdlc-detect` | only when none was found |
| `hosting.environments` (required) | lowercase names, for example `staging`, `production` | owner | "Which environments: staging and production?" |
| `exposure` (required) | `internal`, `internet` | owner | "Can anyone on the internet reach it, or only an internal network or VPN?" |
| `data.classification` (required) | `public`, `internal`, `confidential`, `restricted` | owner | "How sensitive is the data, from public to restricted (leak would cause serious harm)?" |
| `data.pii` (required) | `true`, `false` | owner | "Does it store personal data: names, emails, phone numbers, addresses?" |
| `data.payments` (required) | `true`, `false` | owner | "Does it handle card or payment data itself (not only a hosted checkout link)?" |
| `data.health` (required) | `true`, `false` | owner | "Does it store health or medical data?" |
| `ai.uses_llm` (required) | `true`, `false` | owner (`sdlc-detect` may hint through SDK dependencies) | "Does the app call an LLM?" |
| `ai.provider` | for example `bedrock`, `anthropic`, `openai`, `self-hosted` | owner | required when `uses_llm` is true |
| `ai.agentic_actions` | `true`, `false` | owner | required when `uses_llm` is true: "Can the model call tools that change data or systems?" |
| `ai.rag` | `true`, `false` | owner | "Does it retrieve documents into prompts (RAG)?" |
| `ai.trains_models` | `true`, `false` | owner | "Does it train or fine-tune models?" |
| `compliance` | `gdpr`, `soc2`, `iso27001`, `iso42001`, `pci-dss`, `hipaa`, `eu-ai-act` | owner | "Any compliance requirement: GDPR, SOC 2, PCI DSS …? None is fine." |
| `assurance_level` (required) | `baseline`, `standard`, `high` | proposed by the rules in `SKILL.md`, decided by the owner | "I suggest `<level>` because `<reason>`. Agree?" |
| `communication.artifacts_language` | language code, default `en` | owner | "Language for committed documents?" |
| `communication.explain_language` | for example `en`, `roman-urdu` | owner | "Language for explanations to you?" |

## Golden-path example

A TypeScript API with a React front end, PostgreSQL, Docker Compose on EC2 and Terraform. Internet-exposed, stores user emails:

```yaml
schema: sdlc-profile/v1
app:
  name: notes-app
  description: Personal notes with sharing
  type: [web, api]
repository:
  visibility: private
  default_branch: main
stack:
  language: typescript
  frameworks: [express, react]
  databases: [postgresql]
  package_manager: pnpm
hosting:
  cloud: aws
  runtime: ec2-docker-compose
  iac: terraform
  environments: [staging, production]
exposure: internet
data:
  classification: confidential
  pii: true
  payments: false
  health: false
ai:
  uses_llm: false
assurance_level: standard
communication:
  artifacts_language: en
  explain_language: en
```

`standard`, because the app is internet-exposed and stores personal data.
