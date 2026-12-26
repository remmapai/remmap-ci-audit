"""Azure Pipelines and Bitbucket Pipelines AST-based security auditors."""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from .rules import Finding
from .yaml_parser import MappingNode, ScalarNode, SequenceNode, YamlNode

AddFindingFn = Callable[[str, str, int, str, str], None]

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
MUTABLE_REFS = {"main", "master", "develop", "dev", "head", "latest", "default"}

AZURE_SECRET_PRINT_RE = re.compile(
    r"\b(?:echo|printf|write-host|write-output|printenv|cat)\b[^\n]*\$\([A-Za-z0-9_.-]*(?:secret|token|password|passwd|apikey|api_key|private|key|credential)[A-Za-z0-9_.-]*\)",
    re.I,
)
AZURE_VSO_CMD_RE = re.compile(r"##vso\[(?:task\.setvariable|task\.prependpath)[^\]]*\]", re.I)
AZURE_UNTRUSTED_MACRO_RE = re.compile(
    r"\$\((?:Build\.SourceBranchName|Build\.SourceBranch|Build\.SourceVersionMessage|System\.PullRequest\.(?:SourceBranch|SourceRepositoryURI|PullRequestNumber|TargetBranch))\)",
    re.I,
)
AZURE_SYSTEM_TOKEN_RE = re.compile(r"\$\(System\.AccessToken\)", re.I)
DOCKER_PRIV_RE = re.compile(r"(?:--privileged\b|/var/run/docker\.sock)", re.I)

BITBUCKET_SECRET_PRINT_RE = re.compile(
    r"\b(?:echo|printf|printenv)\b[^\n]*\$\{?(?:BITBUCKET_STEP_OIDC_TOKEN|BITBUCKET_SSH_KEY_FILE|AWS_SECRET_ACCESS_KEY|NPM_TOKEN|DOCKER_PASSWORD|[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\}?",
    re.I,
)
BITBUCKET_UNSAFE_EVAL_RE = re.compile(
    r"\b(?:eval|(?:ba|da|z|k)?sh\s+-[a-z]*c)\b[^\n]*\$\{?(?:BITBUCKET_BRANCH|BITBUCKET_TAG|BITBUCKET_PR_ID|BITBUCKET_PR_DESTINATION_BRANCH|BITBUCKET_COMMIT)\}?",
    re.I,
)
SENSITIVE_ARTIFACT_RE = re.compile(r"(?:^|/|\\)(?:\.env(?:\.[^/\\]+)?|id_rsa|.*\.(?:pem|key|p12|pfx|jks))$|^\.$", re.I)
PIPE_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _collect_azure_steps(node: YamlNode, out: List[MappingNode]) -> None:
    """Recursively collect all step MappingNodes across stages -> jobs -> steps."""
    if isinstance(node, MappingNode):
        steps_node = node.get("steps")
        if isinstance(steps_node, SequenceNode):
            for item in steps_node.items:
                if isinstance(item, MappingNode):
                    out.append(item)
        for key in ("stages", "jobs", "strategy", "runOnce", "rolling", "canary", "deploy", "preDeploy", "routeTraffic", "postRouteTraffic"):
            child = node.get(key)
            if child is not None:
                _collect_azure_steps(child, out)
    elif isinstance(node, SequenceNode):
        for item in node.items:
            _collect_azure_steps(item, out)


def _collect_azure_templates(node: YamlNode, out: List[ScalarNode]) -> None:
    if isinstance(node, MappingNode):
        tpl = node.get("template")
        if isinstance(tpl, ScalarNode) and tpl.as_str():
            out.append(tpl)
        for _, v in node.pairs:
            _collect_azure_templates(v, out)
    elif isinstance(node, SequenceNode):
        for item in node.items:
            _collect_azure_templates(item, out)


def audit_azure(
    root: YamlNode,
    lines: Sequence[str],
    add: AddFindingFn,
    check_common: Callable[[List[Tuple[int, str]]], None],
    is_unpinned_image: Callable[[str], bool],
) -> None:
    cmd_blocks: List[Tuple[int, str]] = []
    steps: List[MappingNode] = []
    _collect_azure_steps(root, steps)

    if isinstance(root, MappingNode):
        # Check resources (repositories & containers)
        resources = root.get("resources")
        if isinstance(resources, MappingNode):
            repos = resources.get("repositories")
            if isinstance(repos, SequenceNode):
                for r in repos.items:
                    if not isinstance(r, MappingNode):
                        continue
                    ref_node = r.get("ref")
                    repo_node = r.get("repository")
                    repo_name = repo_node.as_str() if isinstance(repo_node, ScalarNode) else "external"
                    if isinstance(ref_node, ScalarNode):
                        ref_val = ref_node.as_str().strip()
                        low = ref_val.lower()
                        if (
                            low.startswith("refs/heads/")
                            or low in MUTABLE_REFS
                            or (not SHA40_RE.match(ref_val) and not low.startswith("refs/tags/"))
                        ):
                            add(
                                "CI027",
                                "azure",
                                ref_node.line,
                                f"Azure Pipelines repository resource '{repo_name}' uses mutable ref '{ref_val}' instead of a commit SHA or tag.",
                                f"ref: {ref_val}",
                            )
                    elif isinstance(repo_node, ScalarNode):
                        add(
                            "CI027",
                            "azure",
                            repo_node.line,
                            f"Azure Pipelines repository resource '{repo_name}' omits a pinned ref (commit SHA or tag).",
                            f"repository: {repo_name}",
                        )

            containers = resources.get("containers")
            if isinstance(containers, SequenceNode):
                for c in containers.items:
                    if not isinstance(c, MappingNode):
                        continue
                    img = c.get("image")
                    if isinstance(img, ScalarNode) and is_unpinned_image(img.as_str()):
                        add(
                            "CI015",
                            "azure",
                            img.line,
                            f"Azure Pipelines container image '{img.as_str()}' uses :latest or omits a pinned version tag/digest.",
                            f"image: {img.as_str()}",
                        )
                    opts = c.get("options")
                    if isinstance(opts, ScalarNode) and DOCKER_PRIV_RE.search(opts.as_str()):
                        add(
                            "CI031",
                            "azure",
                            opts.line,
                            "Azure Pipelines container resource runs with --privileged or mounts /var/run/docker.sock.",
                            f"options: {opts.as_str()}",
                        )

        # Check top-level container
        top_c = root.get("container")
        if isinstance(top_c, ScalarNode) and is_unpinned_image(top_c.as_str()):
            add(
                "CI015",
                "azure",
                top_c.line,
                f"Azure Pipelines container image '{top_c.as_str()}' uses :latest or omits a pinned version tag/digest.",
                f"container: {top_c.as_str()}",
            )
        elif isinstance(top_c, MappingNode):
            img = top_c.get("image")
            if isinstance(img, ScalarNode) and is_unpinned_image(img.as_str()):
                add(
                    "CI015",
                    "azure",
                    img.line,
                    f"Azure Pipelines container image '{img.as_str()}' uses :latest or omits a pinned version tag/digest.",
                    f"image: {img.as_str()}",
                )
            opts = top_c.get("options")
            if isinstance(opts, ScalarNode) and DOCKER_PRIV_RE.search(opts.as_str()):
                add(
                    "CI031",
                    "azure",
                    opts.line,
                    "Azure Pipelines container runs with --privileged or mounts /var/run/docker.sock.",
                    f"options: {opts.as_str()}",
                )

        # Check PR fork secret exposure
        pr_node = root.get("pr")
        if isinstance(pr_node, MappingNode):
            fork_sec = pr_node.get("makeSecretsAvailableToBuildsOfForks")
            if isinstance(fork_sec, ScalarNode) and fork_sec.as_bool() is True:
                add(
                    "CI030",
                    "azure",
                    fork_sec.line,
                    "Azure Pipelines exposes secrets to untrusted fork pull request builds (makeSecretsAvailableToBuildsOfForks: true).",
                    "makeSecretsAvailableToBuildsOfForks: true",
                )

    # Check all template: references for unpinned external @ref
    templates: List[ScalarNode] = []
    _collect_azure_templates(root, templates)
    for tpl in templates:
        tval = tpl.as_str().strip()
        if "@" in tval:
            _, ref_alias = tval.rsplit("@", 1)
            if ref_alias.lower() in MUTABLE_REFS:
                add(
                    "CI027",
                    "azure",
                    tpl.line,
                    f"Azure Pipelines template '{tval}' references mutable branch/tag '@{ref_alias}'.",
                    f"template: {tval}",
                )

    # Inspect every step
    for step in steps:
        # task: Name@version
        task_node = step.get("task")
        if isinstance(task_node, ScalarNode):
            tval = task_node.as_str().strip()
            if "@" in tval:
                _, ver = tval.rsplit("@", 1)
                if ver.lower() in ("0", "latest", "main", "master") or not ver:
                    add(
                        "CI027",
                        "azure",
                        task_node.line,
                        f"Azure Pipelines task '{tval}' uses unpinned or preview version '@{ver}'.",
                        f"task: {tval}",
                    )
            elif tval:
                add(
                    "CI027",
                    "azure",
                    task_node.line,
                    f"Azure Pipelines task '{tval}' omits an explicit version pin.",
                    f"task: {tval}",
                )

        # checkout: persistCredentials: true
        if step.contains("checkout"):
            pc = step.get("persistCredentials")
            if isinstance(pc, ScalarNode) and pc.as_bool() is True:
                add(
                    "CI029",
                    "azure",
                    pc.line,
                    "Azure Pipelines checkout sets persistCredentials: true, leaving OAuth credentials in git config for all subsequent steps.",
                    "persistCredentials: true",
                )

        # Step env: checking System.AccessToken exposure
        env_node = step.get("env")
        if isinstance(env_node, MappingNode):
            for k_node, v_node in env_node.pairs:
                if isinstance(v_node, ScalarNode) and AZURE_SYSTEM_TOKEN_RE.search(v_node.as_str()):
                    add(
                        "CI029",
                        "azure",
                        v_node.line,
                        f"Azure Pipelines exposes $(System.AccessToken) via step env variable '{k_node.as_str()}'.",
                        f"{k_node.as_str()}: {v_node.as_str()}",
                    )

        # Script steps: script, bash, pwsh, powershell
        for skey in ("script", "bash", "pwsh", "powershell"):
            snode = step.get(skey)
            if isinstance(snode, ScalarNode):
                for ln_no, ln_text in snode.iter_lines():
                    cmd_blocks.append((ln_no, ln_text))
                    stripped = ln_text.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    if AZURE_SECRET_PRINT_RE.search(stripped):
                        add(
                            "CI028",
                            "azure",
                            ln_no,
                            "Azure Pipelines script prints a potentially sensitive macro variable to build logs.",
                            stripped,
                        )
                    if AZURE_VSO_CMD_RE.search(stripped) and AZURE_UNTRUSTED_MACRO_RE.search(stripped):
                        add(
                            "CI028",
                            "azure",
                            ln_no,
                            "Untrusted Azure Pipelines branch/PR macro interpolated into ##vso logging command.",
                            stripped,
                        )
                    if AZURE_UNTRUSTED_MACRO_RE.search(stripped):
                        add(
                            "CI030",
                            "azure",
                            ln_no,
                            "Untrusted Azure Pipelines PR/branch macro interpolated directly into script; bind via step env: instead.",
                            stripped,
                        )
                    if AZURE_SYSTEM_TOKEN_RE.search(stripped):
                        add(
                            "CI029",
                            "azure",
                            ln_no,
                            "Azure Pipelines script directly interpolates $(System.AccessToken).",
                            stripped,
                        )
                    if DOCKER_PRIV_RE.search(stripped):
                        add(
                            "CI031",
                            "azure",
                            ln_no,
                            "Azure Pipelines script executes Docker with --privileged or mounts /var/run/docker.sock.",
                            stripped,
                        )

    check_common(cmd_blocks)


def _check_bitbucket_image(
    img_node: YamlNode,
    add: AddFindingFn,
    is_unpinned_image: Callable[[str], bool],
) -> None:
    if isinstance(img_node, ScalarNode):
        val = img_node.as_str().strip()
        if val and is_unpinned_image(val):
            add(
                "CI015",
                "bitbucket",
                img_node.line,
                f"Bitbucket Pipelines Docker image '{val}' uses :latest or omits a pinned version tag/digest.",
                f"image: {val}",
            )
    elif isinstance(img_node, MappingNode):
        name_node = img_node.get("name")
        if isinstance(name_node, ScalarNode) and is_unpinned_image(name_node.as_str().strip()):
            add(
                "CI015",
                "bitbucket",
                name_node.line,
                f"Bitbucket Pipelines Docker image '{name_node.as_str().strip()}' uses :latest or omits a pinned version tag/digest.",
                f"name: {name_node.as_str().strip()}",
            )
        run_as = img_node.get("run-as-user")
        if isinstance(run_as, ScalarNode) and str(run_as.value).strip() == "0":
            add(
                "CI036",
                "bitbucket",
                run_as.line,
                "Bitbucket Pipelines container explicitly configured with run-as-user: 0 (root).",
                "run-as-user: 0",
            )


def _walk_bitbucket_pipeline_items(
    node: YamlNode,
    in_pr: bool,
    out: List[Tuple[MappingNode, bool]],
) -> None:
    if isinstance(node, SequenceNode):
        for item in node.items:
            if isinstance(item, MappingNode):
                step_node = item.get("step")
                if isinstance(step_node, MappingNode):
                    out.append((step_node, in_pr))
                par_node = item.get("parallel")
                if par_node is not None:
                    _walk_bitbucket_pipeline_items(par_node, in_pr, out)
                stage_node = item.get("stage")
                if isinstance(stage_node, MappingNode):
                    steps_child = stage_node.get("steps")
                    if steps_child is not None:
                        _walk_bitbucket_pipeline_items(steps_child, in_pr, out)
    elif isinstance(node, MappingNode):
        steps_child = node.get("steps")
        if steps_child is not None:
            _walk_bitbucket_pipeline_items(steps_child, in_pr, out)


def audit_bitbucket(
    root: YamlNode,
    lines: Sequence[str],
    add: AddFindingFn,
    check_common: Callable[[List[Tuple[int, str]]], None],
    is_unpinned_image: Callable[[str], bool],
) -> None:
    cmd_blocks: List[Tuple[int, str]] = []
    steps_with_ctx: List[Tuple[MappingNode, bool]] = []

    if isinstance(root, MappingNode):
        top_img = root.get("image")
        if top_img is not None:
            _check_bitbucket_image(top_img, add, is_unpinned_image)

        pipelines = root.get("pipelines")
        if isinstance(pipelines, MappingNode):
            for sec_key_node, sec_val in pipelines.pairs:
                sec_name = sec_key_node.as_str()
                is_pr = sec_name == "pull-requests"
                if isinstance(sec_val, SequenceNode):
                    _walk_bitbucket_pipeline_items(sec_val, is_pr, steps_with_ctx)
                elif isinstance(sec_val, MappingNode):
                    for _, pattern_val in sec_val.pairs:
                        _walk_bitbucket_pipeline_items(pattern_val, is_pr, steps_with_ctx)

    for step, in_pr in steps_with_ctx:
        img = step.get("image")
        if img is not None:
            _check_bitbucket_image(img, add, is_unpinned_image)

        oidc = step.get("oidc")
        deploy = step.get("deployment")
        has_oidc = isinstance(oidc, ScalarNode) and oidc.as_bool() is True
        has_deploy = isinstance(deploy, ScalarNode) and bool(deploy.as_str().strip())

        if has_oidc and not has_deploy:
            add(
                "CI034",
                "bitbucket",
                oidc.line,
                "Bitbucket Pipelines step enables oidc: true without scoping to a deployment environment.",
                "oidc: true",
            )

        if in_pr and (has_deploy or has_oidc):
            target_line = deploy.line if isinstance(deploy, ScalarNode) else (oidc.line if isinstance(oidc, ScalarNode) else step.line)
            add(
                "CI035",
                "bitbucket",
                target_line,
                "Bitbucket pull-requests pipeline runs a privileged deployment or OIDC step on untrusted PR code.",
                "pull-requests step with deployment/oidc",
            )

        artifacts = step.get("artifacts")
        art_paths: List[ScalarNode] = []
        if isinstance(artifacts, SequenceNode):
            art_paths = [x for x in artifacts.items if isinstance(x, ScalarNode)]
        elif isinstance(artifacts, MappingNode):
            pnode = artifacts.get("paths")
            if isinstance(pnode, SequenceNode):
                art_paths = [x for x in pnode.items if isinstance(x, ScalarNode)]
        for ap in art_paths:
            val = ap.as_str().strip()
            if SENSITIVE_ARTIFACT_RE.search(val):
                add(
                    "CI034",
                    "bitbucket",
                    ap.line,
                    f"Bitbucket Pipelines artifact path '{val}' may expose sensitive credentials or keys.",
                    f"- {val}",
                )

        for skey in ("script", "after-script"):
            snode = step.get(skey)
            if not isinstance(snode, SequenceNode):
                continue
            for item in snode.items:
                if isinstance(item, MappingNode):
                    pipe_node = item.get("pipe")
                    if isinstance(pipe_node, ScalarNode):
                        pval = pipe_node.as_str().strip()
                        if ":" in pval:
                            _, pver = pval.rsplit(":", 1)
                            if not PIPE_SEMVER_RE.match(pver):
                                add(
                                    "CI032",
                                    "bitbucket",
                                    pipe_node.line,
                                    f"Bitbucket pipe '{pval}' is not pinned to an exact major.minor.patch version.",
                                    f"pipe: {pval}",
                                )
                        elif pval:
                            add(
                                "CI032",
                                "bitbucket",
                                pipe_node.line,
                                f"Bitbucket pipe '{pval}' omits a pinned version tag.",
                                f"pipe: {pval}",
                            )
                elif isinstance(item, ScalarNode):
                    for ln_no, ln_text in item.iter_lines():
                        cmd_blocks.append((ln_no, ln_text))
                        stripped = ln_text.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        if BITBUCKET_SECRET_PRINT_RE.search(stripped):
                            add(
                                "CI033",
                                "bitbucket",
                                ln_no,
                                "Bitbucket Pipelines script prints a potentially sensitive environment variable to build logs.",
                                stripped,
                            )
                        if BITBUCKET_UNSAFE_EVAL_RE.search(stripped):
                            add(
                                "CI035",
                                "bitbucket",
                                ln_no,
                                "Untrusted Bitbucket variable passed to eval or subshell (-c).",
                                stripped,
                            )
                        if DOCKER_PRIV_RE.search(stripped):
                            add(
                                "CI036",
                                "bitbucket",
                                ln_no,
                                "Bitbucket Pipelines script runs Docker with --privileged or mounts /var/run/docker.sock.",
                                stripped,
                            )

    check_common(cmd_blocks)
