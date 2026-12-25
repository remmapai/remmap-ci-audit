---
name: remmap-ci-audit
description: Audit GitHub Actions, GitLab CI, and CircleCI workflows offline for supply-chain, injection, privilege-escalation, and secret-leak risks.
---

# remmap-ci-audit

Zero-dependency Python 3.9+ offline security auditor for GitHub Actions, GitLab CI, and CircleCI workflows.

## When to use

- Reviewing or modifying `.github/workflows/*.yml`, `.gitlab-ci.yml`, or `.circleci/config.yml`.
- Gating CI/CD configuration changes in pull requests with SARIF 2.1.0 and baselines.
- Auditing workflow YAML directly inside an AI agent via the offline stdio MCP server (`remmap-ci-audit --mcp`).

## Commands

```bash
remmap-ci-audit audit . --fail-on warning
remmap-ci-audit audit .github/workflows --format sarif --output ci-audit.sarif
remmap-ci-audit list-rules
remmap-ci-audit --mcp
```

## Inline suppression

Add `# remmap-ci-audit: ignore CI001` on the finding line or immediately above it.
