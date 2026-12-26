"""Rule definitions and finding model for remmap-ci-audit."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = {"error": 3, "warning": 2, "info": 1}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    platform: str
    category: str
    cwe: str
    description: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    platform: str
    file: str
    line: int
    message: str
    evidence: str = ""
    remediation: str = ""
    cwe: str = ""
    fix: Optional[Any] = None

    def fingerprint(self) -> str:
        norm_ev = " ".join(self.evidence.split())[:120]
        return f"{self.rule_id}|{self.file}|{norm_ev}"

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "platform": self.platform,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "fingerprint": self.fingerprint(),
        }
        if self.fix is not None:
            d["fix"] = {"description": self.fix.description}
        return d


RULES_LIST: List[Rule] = [
    Rule(
        id="CI001",
        title="Unpinned GitHub Action reference",
        severity="warning",
        platform="github",
        category="supply-chain",
        cwe="CWE-829",
        description="A GitHub Action uses a mutable branch or tag (e.g. @v4 or @main) instead of a full 40-character commit SHA.",
        remediation="Pin third-party actions to an immutable 40-character commit SHA with an optional version comment, e.g. uses: actions/checkout@<40-char-sha> # v4.",
    ),
    Rule(
        id="CI002",
        title="Script injection via untrusted GitHub event context",
        severity="error",
        platform="github",
        category="injection",
        cwe="CWE-78",
        description="Untrusted github.event.* or github.head_ref expression is interpolated directly inside a shell run: script.",
        remediation="Pass untrusted expressions via a step env: variable and reference the quoted environment variable in the shell script.",
    ),
    Rule(
        id="CI003",
        title="pull_request_target checks out untrusted PR head",
        severity="error",
        platform="github",
        category="privilege-escalation",
        cwe="CWE-829",
        description="Workflow triggered by pull_request_target checks out the untrusted pull request head ref/SHA, enabling code execution with write permissions and secrets.",
        remediation="Avoid checking out PR head code in pull_request_target workflows, or split untrusted build steps into a read-only pull_request workflow.",
    ),
    Rule(
        id="CI004",
        title="Overly broad GITHUB_TOKEN permissions (write-all)",
        severity="error",
        platform="github",
        category="least-privilege",
        cwe="CWE-250",
        description="Workflow or job sets permissions: write-all, granting the GITHUB_TOKEN write access to every repository scope.",
        remediation="Replace write-all with explicit minimal scopes (e.g. top-level permissions: contents: read) and grant write scopes only on the specific job that needs them.",
    ),
    Rule(
        id="CI005",
        title="Missing top-level permissions block in GitHub Actions workflow",
        severity="warning",
        platform="github",
        category="least-privilege",
        cwe="CWE-276",
        description="Workflow does not declare a top-level permissions: block, inheriting repository default GITHUB_TOKEN permissions which may be read-write.",
        remediation="Add a restrictive top-level permissions block (such as permissions: contents: read or permissions: {}) at the workflow root.",
    ),
    Rule(
        id="CI006",
        title="Excessive write permissions on untrusted trigger or broad job",
        severity="warning",
        platform="github",
        category="least-privilege",
        cwe="CWE-250",
        description="Workflow grants sensitive write scopes (contents, packages, actions, deployments, id-token, security-events) on an untrusted PR/comment trigger or grants 3+ write scopes together.",
        remediation="Restrict write permissions to isolated jobs on protected branches and avoid granting write scopes on untrusted triggers.",
    ),
    Rule(
        id="CI007",
        title="Self-hosted runner exposed to untrusted pull requests",
        severity="error",
        platform="github",
        category="runner-isolation",
        cwe="CWE-269",
        description="A job targeting self-hosted runners is reachable from pull_request, pull_request_target, issue_comment, or fork events, risking persistent runner compromise.",
        remediation="Use GitHub-hosted ephemeral runners for untrusted pull requests, or restrict self-hosted runners to protected branches and maintainer-approved workflows.",
    ),
    Rule(
        id="CI008",
        title="Secret potentially printed or leaked to CI logs",
        severity="error",
        platform="all",
        category="secrets",
        cwe="CWE-532",
        description="A CI command echoes secrets, dumps environment variables, enables shell xtrace (set -x) near secrets, or embeds secrets in a URL query string.",
        remediation="Never print secrets or run env/printenv/set -x in steps with secret environment variables; pass credentials via Authorization headers or stdin.",
    ),
    Rule(
        id="CI009",
        title="Unverified remote script piped to shell",
        severity="error",
        platform="all",
        category="supply-chain",
        cwe="CWE-829",
        description="CI command downloads a remote script with curl/wget and pipes it directly into a shell or interpreter without integrity verification.",
        remediation="Download the script to a file, verify its SHA-256 checksum or GPG signature against a pinned value, and then execute it.",
    ),
    Rule(
        id="CI010",
        title="Unsafe workflow_run artifact download",
        severity="warning",
        platform="github",
        category="artifact-poisoning",
        cwe="CWE-829",
        description="A privileged workflow_run workflow downloads artifacts from an untrusted workflow and runs shell commands in the same job, risking artifact poisoning.",
        remediation="Treat downloaded workflow_run artifacts as untrusted data: extract into an isolated directory, validate contents strictly, and never execute scripts from them.",
    ),
    Rule(
        id="CI011",
        title="Cache usage on privileged untrusted trigger",
        severity="warning",
        platform="github",
        category="cache-poisoning",
        cwe="CWE-345",
        description="Workflow uses actions/cache on pull_request_target or workflow_run, which can allow untrusted branches to poison caches consumed by privileged builds.",
        remediation="Disable caching on pull_request_target/workflow_run jobs or isolate cache keys strictly by trusted commit SHA.",
    ),
    Rule(
        id="CI012",
        title="Hardcoded secret or private key in workflow file",
        severity="error",
        platform="all",
        category="secrets",
        cwe="CWE-798",
        description="Workflow file contains a hardcoded token, API key, AWS access key, or PEM private key literal.",
        remediation="Remove the hardcoded credential, rotate it immediately, and reference it through the CI platform's encrypted secret store.",
    ),
    Rule(
        id="CI013",
        title="Untrusted input written to GITHUB_ENV or GITHUB_PATH",
        severity="error",
        platform="github",
        category="injection",
        cwe="CWE-426",
        description="Untrusted GitHub event data is written directly to GITHUB_ENV or GITHUB_PATH, allowing environment or binary hijacking in subsequent steps.",
        remediation="Validate and sanitize inputs against a strict allowlist before writing to GITHUB_ENV or GITHUB_PATH, and never write raw PR/issue fields.",
    ),
    Rule(
        id="CI014",
        title="actions/checkout without persist-credentials: false on privileged workflow",
        severity="info",
        platform="github",
        category="least-privilege",
        cwe="CWE-522",
        description="actions/checkout persists the GITHUB_TOKEN in .git/config by default in a workflow that has write permissions or untrusted triggers.",
        remediation="Set with: persist-credentials: false on actions/checkout unless a subsequent step explicitly needs git push credentials.",
    ),
    Rule(
        id="CI015",
        title="Unpinned container or Docker image tag",
        severity="warning",
        platform="all",
        category="supply-chain",
        cwe="CWE-829",
        description="Container, service, or docker:// action references :latest or omits a version tag/digest, allowing silent upstream image mutation.",
        remediation="Pin container images to an explicit version tag and preferably an immutable @sha256:... digest.",
    ),
    Rule(
        id="CI016",
        title="Privileged Docker-in-Docker or insecure DinD TLS configuration",
        severity="error",
        platform="gitlab",
        category="container-security",
        cwe="CWE-250",
        description="GitLab CI job uses docker:dind, --privileged, or disables DinD TLS with DOCKER_TLS_CERTDIR: '', exposing the build environment to container escape.",
        remediation="Use rootless builders (Kaniko, Buildah, or rootless BuildKit) instead of privileged docker:dind, and never disable DOCKER_TLS_CERTDIR.",
    ),
    Rule(
        id="CI017",
        title="Security or compliance job configured with allow_failure: true",
        severity="warning",
        platform="gitlab",
        category="policy-bypass",
        cwe="CWE-693",
        description="A security, audit, scan, or compliance job in GitLab CI has allow_failure: true, permitting pipelines to pass despite security failures.",
        remediation="Set allow_failure: false (or remove it) on mandatory security and compliance jobs so findings block merges.",
    ),
    Rule(
        id="CI018",
        title="Sensitive GitLab CI variable exposed or hardcoded",
        severity="error",
        platform="gitlab",
        category="secrets",
        cwe="CWE-532",
        description="GitLab CI echoes protected job tokens ($CI_JOB_TOKEN, $CI_REGISTRY_PASSWORD) or defines a hardcoded secret literal in variables:.",
        remediation="Store sensitive values as Masked and Protected CI/CD Variables in GitLab project settings and never echo them in scripts.",
    ),
    Rule(
        id="CI019",
        title="Unpinned remote or mutable-branch include in GitLab CI",
        severity="warning",
        platform="gitlab",
        category="supply-chain",
        cwe="CWE-829",
        description="GitLab CI include: references an HTTP remote URL or a mutable branch ref (main/master/HEAD) instead of a pinned commit SHA or immutable tag.",
        remediation="Pin remote and cross-project GitLab CI includes to a full commit SHA or immutable release tag over HTTPS.",
    ),
    Rule(
        id="CI020",
        title="Unprotected deploy/release job or overly broad artifact exposure in GitLab CI",
        severity="warning",
        platform="gitlab",
        category="least-privilege",
        cwe="CWE-284",
        description="A deploy/release/publish job lacks rules:/only: branch restrictions, or an artifacts: block exports overly broad paths (., *, .env).",
        remediation="Restrict deploy/release jobs to protected branches or tags via rules:, and limit artifacts:paths to explicit build outputs.",
    ),
    Rule(
        id="CI021",
        title="Unpinned CircleCI orb version",
        severity="warning",
        platform="circleci",
        category="supply-chain",
        cwe="CWE-829",
        description="CircleCI orb uses @volatile, @dev:*, or a major-only tag (e.g. @2) instead of a pinned semantic version (major.minor.patch).",
        remediation="Pin every CircleCI orb to an exact major.minor.patch version, e.g. circleci/node@5.2.0.",
    ),
    Rule(
        id="CI022",
        title="Unrestricted CircleCI context attached to workflow job",
        severity="warning",
        platform="circleci",
        category="least-privilege",
        cwe="CWE-284",
        description="CircleCI workflow job attaches a shared secret context without a branch/tag filter, allowing any branch to access organization secrets.",
        remediation="Add filters: branches: only: main (or protected release tags) whenever attaching a secret context to a CircleCI job.",
    ),
    Rule(
        id="CI023",
        title="CircleCI untrusted variable shell injection or unscoped SSH key",
        severity="error",
        platform="circleci",
        category="injection",
        cwe="CWE-78",
        description="CircleCI command passes untrusted variables (CIRCLE_PR_USERNAME, CIRCLE_BRANCH, CIRCLE_TAG) into eval/sh -c or calls add_ssh_keys without fingerprints.",
        remediation="Quote variables safely without eval/sh -c and scope add_ssh_keys to explicit key fingerprints.",
    ),
    Rule(
        id="CI024",
        title="TLS certificate verification disabled in CI command",
        severity="warning",
        platform="all",
        category="transport-security",
        cwe="CWE-295",
        description="CI command disables TLS verification (curl -k/--insecure, wget --no-check-certificate, NODE_TLS_REJECT_UNAUTHORIZED=0, GIT_SSL_NO_VERIFY=true, or strict-ssl false).",
        remediation="Keep TLS certificate verification enabled and configure a trusted CA bundle if communicating with internal PKI.",
    ),
    Rule(
        id="CI025",
        title="Bulk GitHub secrets dump (toJSON(secrets)) or ARTEX task-output exfiltration path",
        severity="error",
        platform="github",
        category="secrets",
        cwe="CWE-200",
        description="GitHub Actions workflow serializes all repository/organization secrets via toJSON(secrets) or writes output into /app/data/tasks/ paths associated with ARTEX Agentic Offensive Framework supply-chain attacks.",
        remediation="Never serialize the entire secrets context with toJSON(secrets); pass only individual required secrets via step env: variables and remove any /app/data/tasks/ exfiltration paths.",
    ),
    Rule(
        id="CI026",
        title="Suspicious disposable self-hosted GitHub Actions runner label (grw<digits>)",
        severity="error",
        platform="github",
        category="supply-chain",
        cwe="CWE-829",
        description="Workflow job targets a self-hosted runner matching the disposable grw<digits> label pattern observed in ARTEX Agentic Offensive Framework supply-chain intrusions.",
        remediation="Use GitHub-hosted runners (e.g. ubuntu-latest) or explicitly vetted, organization-managed self-hosted runner groups.",
    ),
    Rule(
        id="CI027",
        title="Unpinned Azure Pipelines template repository or task reference",
        severity="warning",
        platform="azure",
        category="supply-chain",
        cwe="CWE-829",
        description="Azure Pipelines references an external template repository on a mutable branch (e.g. refs/heads/main) or an unpinned task version (@0/@latest).",
        remediation="Pin external Azure Pipelines template repositories to an immutable 40-character commit SHA or version tag and pin tasks to explicit major versions.",
    ),
    Rule(
        id="CI028",
        title="Azure Pipelines secret leakage or untrusted logging command",
        severity="error",
        platform="azure",
        category="secrets",
        cwe="CWE-532",
        description="Azure Pipelines script prints a secret macro variable (e.g. $(API_TOKEN), $(PASSWORD)) or injects untrusted input into ##vso[task.setvariable] / ##vso[task.prependpath] logging commands.",
        remediation="Never echo secret variables in scripts, mark secrets with issecret=true, and avoid interpolating untrusted branch/PR metadata into ##vso logging commands.",
    ),
    Rule(
        id="CI029",
        title="Overly broad Azure Pipelines System.AccessToken or persisted checkout credentials",
        severity="warning",
        platform="azure",
        category="least-privilege",
        cwe="CWE-250",
        description="Azure Pipelines sets persistCredentials: true on checkout or exposes $(System.AccessToken) broadly to scripts.",
        remediation="Set persistCredentials: false on checkout steps and scope $(System.AccessToken) only to trusted, minimal steps on protected branches.",
    ),
    Rule(
        id="CI030",
        title="Azure Pipelines untrusted PR trigger or fork secret/injection exposure",
        severity="error",
        platform="azure",
        category="injection",
        cwe="CWE-78",
        description="Azure Pipelines enables fork secret access (makeSecretsAvailableToBuildsOfForks: true) or interpolates untrusted PR/branch variables (e.g. $(Build.SourceBranchName), $(System.PullRequest.SourceBranch)) directly into shell/PowerShell scripts.",
        remediation="Keep makeSecretsAvailableToBuildsOfForks disabled and pass PR/branch metadata through step env: variables with proper quoting instead of direct macro expansion.",
    ),
    Rule(
        id="CI031",
        title="Privileged Docker or container execution in Azure Pipelines",
        severity="error",
        platform="azure",
        category="container-security",
        cwe="CWE-250",
        description="Azure Pipelines runs a container or Docker command with --privileged or mounts the host Docker socket (/var/run/docker.sock).",
        remediation="Remove --privileged and host docker.sock mounts; use rootless container builds (e.g. Kaniko or Buildah) in isolated build agents.",
    ),
    Rule(
        id="CI032",
        title="Unpinned Bitbucket Pipe version",
        severity="warning",
        platform="bitbucket",
        category="supply-chain",
        cwe="CWE-829",
        description="Bitbucket Pipelines references a pipe without an exact major.minor.patch version (e.g. :latest, :main, or major-only tag).",
        remediation="Pin every Bitbucket pipe to an immutable major.minor.patch release, e.g. atlassian/aws-s3-deploy:1.5.0.",
    ),
    Rule(
        id="CI033",
        title="Bitbucket Pipelines secret variable potentially leaked to logs",
        severity="error",
        platform="bitbucket",
        category="secrets",
        cwe="CWE-532",
        description="Bitbucket Pipelines script prints a sensitive environment variable (e.g. $BITBUCKET_STEP_OIDC_TOKEN, $AWS_SECRET_ACCESS_KEY, $API_TOKEN) to build logs.",
        remediation="Remove commands that echo or dump sensitive variables and use Bitbucket secured repository/deployment variables.",
    ),
    Rule(
        id="CI034",
        title="Overly broad Bitbucket Pipelines OIDC token or sensitive artifact exposure",
        severity="warning",
        platform="bitbucket",
        category="least-privilege",
        cwe="CWE-250",
        description="Bitbucket Pipelines enables oidc: true without scoping to a deployment environment, or publishes sensitive files (.env, *.pem, *.key, id_rsa) in artifacts.",
        remediation="Scope oidc: true steps to explicit deployment environments on protected branches and exclude secret/key files from artifacts.",
    ),
    Rule(
        id="CI035",
        title="Bitbucket Pipelines untrusted pull-request trigger or script injection",
        severity="error",
        platform="bitbucket",
        category="injection",
        cwe="CWE-78",
        description="Bitbucket pull-requests pipeline runs a production deployment/OIDC step or passes untrusted $BITBUCKET_BRANCH / $BITBUCKET_PR_ID variables into eval or subshell (-c).",
        remediation="Restrict deployment and OIDC steps to protected branch pipelines and never pass branch/PR variables into eval or sh -c.",
    ),
    Rule(
        id="CI036",
        title="Privileged Docker or root container execution in Bitbucket Pipelines",
        severity="error",
        platform="bitbucket",
        category="container-security",
        cwe="CWE-250",
        description="Bitbucket Pipelines executes docker run --privileged, mounts /var/run/docker.sock, or configures image run-as-user: 0.",
        remediation="Avoid --privileged, docker.sock mounts, and root run-as-user: 0; run build containers as a non-root UID.",
    ),
]

RULES: Dict[str, Rule] = {r.id: r for r in RULES_LIST}


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line, f.rule_id),
    )
