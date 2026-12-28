> **Consolidated into flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.10.0+`).**
>
> All rules and capabilities from `remmap-ci-audit` (CI001-CI036, 36 rules) now live in the unified modular flagship CLI (`pip install remmap` / `uvx remmap`) under `remmap ci <path>` (module: `infra`).
> This standalone repository is archived for historical reference. Please open issues and pull requests in [`remmapai/remmap`](https://github.com/remmapai/remmap).

---

# remmap-ci-audit

Zero-dependency offline security auditor for **GitHub Actions**, **GitLab CI**, **CircleCI**, **Azure Pipelines**, and **Bitbucket Pipelines** workflows.

- **Pure Python 3.10+ stdlib** (zero runtime dependencies, 100% offline)
- **Stdlib YAML 1.2 AST parser** supporting block & flow mappings/sequences, quoted/unquoted scalars, literal (`|`) and folded (`>`) multi-line strings, anchors (`&name`), aliases (`*name`), and merge keys (`<<: *name`) with exact source line numbers on every node
- **Local reusable workflow & composite action resolution** (`uses: ./.github/workflows/*.yml` and `uses: ./.github/actions/*`) with cycle protection and inherited trigger/permission/input context
- **`${{ }}` expression taint tracking** into `run:` scripts, `actions/github-script`, `GITHUB_ENV`/`GITHUB_PATH`, and intermediate `env:` variables (recognizing safe double-quoted `"$VAR"` vs unsafe direct interpolation, `${{ env.VAR }}`, unquoted `$VAR`, and `eval`/`sh -c`)
- **36 high-signal security rules (`CI001`–`CI036`)** across GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, and Bitbucket Pipelines
- **PR diff mode & deterministic auto-fixes:** `--changed-since <git-ref>`, `--fix` (unified diff), `--fix-apply`, and **SARIF 2.1.0 `fixes`** (`artifactChanges`)
- **Inline suppressions** (`# remmap-ci-audit: ignore CI001`) and **baseline files** (`--write-baseline` / `--baseline`)
- **Multiple output formats:** human text, JSON, Markdown, **SARIF 2.1.0** for GitHub Code Scanning, and **AWS Security Hub (ASFF)**
- **Composite GitHub Action** (`action.yml`) and **offline read-only stdio MCP server** (`remmap-ci-audit --mcp` / `remmap-ci-audit-mcp`)

## Quick start

```bash
# PyPI
pip install remmap-ci-audit

# Homebrew (macOS / Linux)
brew install remmapai/tap/remmap-ci-audit

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-ci-audit

# Audit a repository or workflow directory
remmap-ci-audit audit .github/workflows --fail-on warning

# PR diff mode: audit only workflow files changed since origin/main
remmap-ci-audit audit . --changed-since origin/main --fail-on error

# Preview deterministic fixes as a unified diff (or apply with --fix-apply)
remmap-ci-audit audit .github/workflows --fix
remmap-ci-audit audit .github/workflows --fix-apply

# Generate SARIF 2.1.0 report (includes SARIF fixes/artifactChanges)
remmap-ci-audit audit . --format sarif --output ci-audit.sarif

# Create and apply a baseline
remmap-ci-audit audit . --write-baseline ci-baseline.json --fail-on none
remmap-ci-audit audit . --baseline ci-baseline.json --fail-on error

# List all 36 rules
remmap-ci-audit list-rules

# Run offline stdio MCP server
remmap-ci-audit --mcp
```

## Supported platforms

| Platform | Auto-detected files | Rule pack |
|---|---|---|
| GitHub Actions | `.github/workflows/*.yml`, `*.yaml` (+ local reusable workflows & composite actions) | `CI001`–`CI015`, `CI024`–`CI026` |
| GitLab CI | `.gitlab-ci.yml`, `*.gitlab-ci.yml` | `CI008`–`CI009`, `CI012`, `CI015`–`CI020`, `CI024` |
| CircleCI | `.circleci/config.yml` | `CI008`–`CI009`, `CI012`, `CI015`, `CI021`–`CI024` |
| Azure Pipelines | `azure-pipelines.yml`, `*.azure-pipelines.yml`, `.azure-pipelines/*.yml` | `CI008`–`CI009`, `CI012`, `CI015`, `CI024`, `CI027`–`CI031` |
| Bitbucket Pipelines | `bitbucket-pipelines.yml`, `*.bitbucket-pipelines.yml` | `CI008`–`CI009`, `CI012`, `CI015`, `CI024`, `CI032`–`CI036` |

## GitHub Action usage

```yaml
name: CI security audit

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - uses: remmapai/remmap-ci-audit@v0.3.0
        with:
          path: .github/workflows
          fail-on: error
          sarif-file: ci-audit.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ci-audit.sarif
```

## AWS Security Hub (ASFF)

Emit AWS Security Finding Format (`ASFF 2018-10-08`) JSON directly and import findings into AWS Security Hub:

```bash
remmap-ci-audit audit .github/workflows --format asff --aws-account-id 123456789012 --aws-region us-east-1 --output ci-findings.asff.json
aws securityhub batch-import-findings --findings file://<(jq '.Findings' ci-findings.asff.json)
```

## License

MIT — see [LICENSE](LICENSE). Built by [RemMap](https://remmap.com/tools).

- Maintainer: RemMap (`contact@remmap.com`)
- Tools: https://remmap.com/tools
