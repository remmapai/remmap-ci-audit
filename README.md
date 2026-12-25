# remmap-ci-audit

Zero-dependency offline security auditor for **GitHub Actions**, **GitLab CI**, and **CircleCI** workflows.

- **Pure Python 3.9+ stdlib** (zero runtime dependencies, 100% offline)
- **24 high-signal security rules (`CI001`–`CI024`)** covering unpinned actions/orbs/images, script injection, `pull_request_target` pwn requests, `GITHUB_TOKEN` least privilege, self-hosted runner exposure, secret leaks, `curl | sh`, cache/artifact poisoning, privileged DinD, `allow_failure` bypasses, and disabled TLS verification
- **Inline suppressions** (`# remmap-ci-audit: ignore CI001`) and **baseline files** (`--write-baseline` / `--baseline`)
- **Multiple output formats:** human text, JSON, Markdown, and **SARIF 2.1.0** for GitHub Code Scanning
- **Composite GitHub Action** (`action.yml`) and **offline read-only stdio MCP server** (`remmap-ci-audit --mcp` / `remmap-ci-audit-mcp`)

## Quick start

```bash
# Install from PyPI
pip install remmap-ci-audit

# Audit a repository or workflow directory
remmap-ci-audit audit .github/workflows --fail-on warning

# Generate SARIF 2.1.0 report
remmap-ci-audit audit . --format sarif --output ci-audit.sarif

# Create and apply a baseline
remmap-ci-audit audit . --write-baseline ci-baseline.json --fail-on none
remmap-ci-audit audit . --baseline ci-baseline.json --fail-on error

# List all 24 rules
remmap-ci-audit list-rules

# Run offline stdio MCP server
remmap-ci-audit --mcp
```

## GitHub Action usage

```yaml
- uses: remmapai/remmap-ci-audit@v0.1.0
  with:
    path: .github/workflows
    fail-on: error
    sarif-file: ci-audit.sarif
```

## License

MIT — see [LICENSE](LICENSE). Built by [RemMap](https://remmap.com/tools).


## AWS Security Hub (ASFF)

Emit AWS Security Finding Format (`ASFF 2018-10-08`) JSON directly at $0 and import findings into AWS Security Hub:

```bash
remmap-ci-audit audit .github/workflows --format asff --aws-account-id 123456789012 --aws-region us-east-1 --output ci-findings.asff.json
aws securityhub batch-import-findings --findings file://<(jq '.Findings' ci-findings.asff.json)
```
