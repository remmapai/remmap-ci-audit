---
name: remmap-ci-audit
description: Audit GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, and Bitbucket Pipelines workflows offline for supply-chain, injection, privilege-escalation, and secret-leak risks.
---

# remmap-ci-audit

Zero-dependency Python 3.10+ offline security auditor for GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, and Bitbucket Pipelines workflows.

## When to use

- Reviewing or modifying `.github/workflows/*.yml`, `.gitlab-ci.yml`, `.circleci/config.yml`, `azure-pipelines.yml`, or `bitbucket-pipelines.yml`.
- Gating CI/CD configuration changes in pull requests with `--changed-since`, `--fix`, SARIF 2.1.0 `fixes`, and baselines.
- Auditing workflow YAML directly inside an AI agent via the offline stdio MCP server (`remmap-ci-audit --mcp`).

## Commands

```bash
remmap-ci-audit audit . --fail-on warning
remmap-ci-audit audit . --changed-since origin/main --fail-on error
remmap-ci-audit audit .github/workflows --fix
remmap-ci-audit audit .github/workflows --format sarif --output ci-audit.sarif
remmap-ci-audit list-rules
remmap-ci-audit --mcp
```

## Inline suppression

Add `# remmap-ci-audit: ignore CI001` on the finding line or immediately above it.
