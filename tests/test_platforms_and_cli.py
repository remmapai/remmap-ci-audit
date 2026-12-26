"""Tests for Azure Pipelines, Bitbucket Pipelines, --fix/--fix-apply, SARIF fixes, and --changed-since."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_ci_audit.cli import main
from remmap_ci_audit.engine import audit_content, audit_paths, detect_platform
from remmap_ci_audit.fixer import generate_unified_diff
from remmap_ci_audit.mcp_server import handle_message
from remmap_ci_audit.report import format_sarif

SHA40 = "b4ffde65f46336ab88eb53be808477a3936bae11"


def ids(content: str, filename: str, platform: str = "auto") -> set:
    _, fnds = audit_content(content, file_path=filename, platform=platform)
    return {f.rule_id for f in fnds}


class TestAzurePipelinesRules(unittest.TestCase):
    def test_azure_detection_filename_and_content(self) -> None:
        self.assertEqual(detect_platform("azure-pipelines.yml", "steps:\n  - bash: echo hi\n"), "azure")
        self.assertEqual(detect_platform("ci.azure-pipelines.yml", "trigger: main\n"), "azure")
        self.assertEqual(detect_platform("pipe.yml", "trigger: main\npool:\n  vmImage: ubuntu-latest\nsteps:\n  - bash: echo hi\n"), "azure")

    def test_ci027_mutable_repo_ref(self) -> None:
        vuln = "resources:\n  repositories:\n    - repository: t\n      ref: refs/heads/main\nsteps:\n  - bash: echo ok\n"
        safe = f"resources:\n  repositories:\n    - repository: t\n      ref: {SHA40}\nsteps:\n  - bash: echo ok\n"
        self.assertIn("CI027", ids(vuln, "azure-pipelines.yml"))
        self.assertNotIn("CI027", ids(safe, "azure-pipelines.yml"))

    def test_ci027_missing_repo_ref_and_tag_safe(self) -> None:
        vuln = "resources:\n  repositories:\n    - repository: t\n      name: org/repo\nsteps:\n  - bash: echo ok\n"
        safe = "resources:\n  repositories:\n    - repository: t\n      ref: refs/tags/v2.0.0\nsteps:\n  - bash: echo ok\n"
        self.assertIn("CI027", ids(vuln, "azure-pipelines.yml"))
        self.assertNotIn("CI027", ids(safe, "azure-pipelines.yml"))

    def test_ci027_unpinned_task_and_template(self) -> None:
        vuln_task = "steps:\n  - task: UsePythonVersion@0\n"
        vuln_tpl = "steps:\n  - template: build.yml@main\n"
        safe = "steps:\n  - task: UsePythonVersion@1\n  - template: build.yml@templates\n"
        self.assertIn("CI027", ids(vuln_task, "azure-pipelines.yml"))
        self.assertIn("CI027", ids(vuln_tpl, "azure-pipelines.yml"))
        self.assertNotIn("CI027", ids(safe, "azure-pipelines.yml"))

    def test_ci028_secret_echo_and_vso_injection(self) -> None:
        vuln1 = "steps:\n  - bash: echo $(API_SECRET_KEY)\n"
        vuln2 = "steps:\n  - bash: echo \"##vso[task.setvariable variable=X]$(System.PullRequest.SourceBranch)\"\n"
        safe = "steps:\n  - bash: echo \"hello\"\n"
        self.assertIn("CI028", ids(vuln1, "azure-pipelines.yml"))
        self.assertIn("CI028", ids(vuln2, "azure-pipelines.yml"))
        self.assertNotIn("CI028", ids(safe, "azure-pipelines.yml"))

    def test_ci029_persist_credentials_and_system_access_token(self) -> None:
        vuln1 = "steps:\n  - checkout: self\n    persistCredentials: true\n"
        vuln2 = "steps:\n  - bash: curl -H \"Authorization: Bearer $(System.AccessToken)\" https://example.invalid\n"
        vuln3 = "steps:\n  - bash: echo hi\n    env:\n      TOK: $(System.AccessToken)\n"
        safe = "steps:\n  - checkout: self\n    persistCredentials: false\n"
        self.assertIn("CI029", ids(vuln1, "azure-pipelines.yml"))
        self.assertIn("CI029", ids(vuln2, "azure-pipelines.yml"))
        self.assertIn("CI029", ids(vuln3, "azure-pipelines.yml"))
        self.assertNotIn("CI029", ids(safe, "azure-pipelines.yml"))

    def test_ci030_fork_secrets_and_macro_injection(self) -> None:
        vuln1 = "pr:\n  makeSecretsAvailableToBuildsOfForks: true\nsteps:\n  - bash: echo ok\n"
        vuln2 = "steps:\n  - pwsh: Write-Host $(Build.SourceBranchName)\n"
        safe = "pr:\n  makeSecretsAvailableToBuildsOfForks: false\nsteps:\n  - bash: printf '%s\\n' \"$BR\"\n    env:\n      BR: $(Build.SourceBranchName)\n"
        self.assertIn("CI030", ids(vuln1, "azure-pipelines.yml"))
        self.assertIn("CI030", ids(vuln2, "azure-pipelines.yml"))
        self.assertNotIn("CI030", ids(safe, "azure-pipelines.yml"))

    def test_ci031_privileged_container_and_docker_sock(self) -> None:
        vuln1 = "container:\n  image: python:3.12-slim\n  options: --privileged\nsteps:\n  - bash: echo ok\n"
        vuln2 = "steps:\n  - bash: docker run -v /var/run/docker.sock:/var/run/docker.sock alpine:3.20 true\n"
        safe = "container:\n  image: python:3.12-slim\nsteps:\n  - bash: echo ok\n"
        self.assertIn("CI031", ids(vuln1, "azure-pipelines.yml"))
        self.assertIn("CI031", ids(vuln2, "azure-pipelines.yml"))
        self.assertNotIn("CI031", ids(safe, "azure-pipelines.yml"))

    def test_azure_examples_hardened_and_vulnerable(self) -> None:
        root = Path(__file__).resolve().parent.parent / "examples" / "azure"
        clean = audit_paths([str(root / "hardened.azure-pipelines.yml")])
        self.assertEqual(clean["findings"], [])
        vuln = audit_paths([str(root / "vulnerable.azure-pipelines.yml")])
        vids = {f.rule_id for f in vuln["findings"]}
        for expected in ("CI015", "CI027", "CI028", "CI029", "CI030", "CI031"):
            self.assertIn(expected, vids)


class TestBitbucketPipelinesRules(unittest.TestCase):
    def test_bitbucket_detection_filename_and_content(self) -> None:
        self.assertEqual(detect_platform("bitbucket-pipelines.yml", "pipelines:\n  default: []\n"), "bitbucket")
        self.assertEqual(detect_platform("custom.yml", "pipelines:\n  default:\n    - step:\n        script: [echo hi]\n"), "bitbucket")

    def test_ci032_unpinned_pipe(self) -> None:
        vuln1 = "pipelines:\n  default:\n    - step:\n        script:\n          - pipe: atlassian/aws-s3-deploy:latest\n"
        vuln2 = "pipelines:\n  default:\n    - step:\n        script:\n          - pipe: atlassian/aws-s3-deploy:1\n"
        safe = "pipelines:\n  default:\n    - step:\n        script:\n          - pipe: atlassian/aws-s3-deploy:1.5.0\n"
        self.assertIn("CI032", ids(vuln1, "bitbucket-pipelines.yml"))
        self.assertIn("CI032", ids(vuln2, "bitbucket-pipelines.yml"))
        self.assertNotIn("CI032", ids(safe, "bitbucket-pipelines.yml"))

    def test_ci033_secret_echo(self) -> None:
        vuln = "pipelines:\n  default:\n    - step:\n        script:\n          - echo $BITBUCKET_STEP_OIDC_TOKEN\n"
        safe = "pipelines:\n  default:\n    - step:\n        script:\n          - echo $BITBUCKET_BUILD_NUMBER\n"
        self.assertIn("CI033", ids(vuln, "bitbucket-pipelines.yml"))
        self.assertNotIn("CI033", ids(safe, "bitbucket-pipelines.yml"))

    def test_ci034_unscoped_oidc_and_sensitive_artifact(self) -> None:
        vuln1 = "pipelines:\n  default:\n    - step:\n        oidc: true\n        script:\n          - echo hi\n"
        vuln2 = "pipelines:\n  default:\n    - step:\n        script:\n          - echo hi\n        artifacts:\n          - .env\n"
        safe = "pipelines:\n  branches:\n    main:\n      - step:\n          deployment: prod\n          oidc: true\n          script:\n            - echo hi\n          artifacts:\n            - dist/**\n"
        self.assertIn("CI034", ids(vuln1, "bitbucket-pipelines.yml"))
        self.assertIn("CI034", ids(vuln2, "bitbucket-pipelines.yml"))
        self.assertNotIn("CI034", ids(safe, "bitbucket-pipelines.yml"))

    def test_ci035_pr_deployment_and_eval_injection(self) -> None:
        vuln1 = "pipelines:\n  pull-requests:\n    '**':\n      - step:\n          deployment: prod\n          script:\n            - echo deploy\n"
        vuln2 = "pipelines:\n  default:\n    - step:\n        script:\n          - eval \"echo $BITBUCKET_BRANCH\"\n"
        safe = "pipelines:\n  pull-requests:\n    '**':\n      - step:\n          script:\n            - printf '%s\\n' \"$BITBUCKET_BRANCH\"\n"
        self.assertIn("CI035", ids(vuln1, "bitbucket-pipelines.yml"))
        self.assertIn("CI035", ids(vuln2, "bitbucket-pipelines.yml"))
        self.assertNotIn("CI035", ids(safe, "bitbucket-pipelines.yml"))

    def test_ci036_privileged_docker_and_root_user(self) -> None:
        vuln1 = "image:\n  name: python:3.12-slim\n  run-as-user: 0\npipelines:\n  default: []\n"
        vuln2 = "pipelines:\n  default:\n    - step:\n        script:\n          - docker run --privileged alpine:3.20 true\n"
        safe = "image:\n  name: python:3.12-slim\n  run-as-user: 1000\npipelines:\n  default: []\n"
        self.assertIn("CI036", ids(vuln1, "bitbucket-pipelines.yml"))
        self.assertIn("CI036", ids(vuln2, "bitbucket-pipelines.yml"))
        self.assertNotIn("CI036", ids(safe, "bitbucket-pipelines.yml"))

    def test_bitbucket_examples_hardened_and_vulnerable(self) -> None:
        root = Path(__file__).resolve().parent.parent / "examples" / "bitbucket"
        clean = audit_paths([str(root / "hardened.bitbucket-pipelines.yml")])
        self.assertEqual(clean["findings"], [])
        vuln = audit_paths([str(root / "vulnerable.bitbucket-pipelines.yml")])
        vids = {f.rule_id for f in vuln["findings"]}
        for expected in ("CI015", "CI032", "CI033", "CI034", "CI035", "CI036"):
            self.assertIn(expected, vids)


    def test_azure_multistage_nested_steps(self) -> None:
        wf = (
            "stages:\n"
            "  - stage: Deploy\n"
            "    jobs:\n"
            "      - job: Run\n"
            "        steps:\n"
            "          - checkout: self\n"
            "            persistCredentials: true\n"
            "          - bash: echo $(SECRET_TOKEN)\n"
        )
        found = ids(wf, "azure-pipelines.yml")
        self.assertIn("CI029", found)
        self.assertIn("CI028", found)

    def test_bitbucket_parallel_and_stage_steps(self) -> None:
        wf = (
            "pipelines:\n"
            "  default:\n"
            "    - parallel:\n"
            "        - step:\n"
            "            script:\n"
            "              - pipe: atlassian/slack-notify:latest\n"
            "              - echo $API_TOKEN\n"
        )
        found = ids(wf, "bitbucket-pipelines.yml")
        self.assertIn("CI032", found)
        self.assertIn("CI033", found)


class TestFixesSarifAndChangedSince(unittest.TestCase):
    def test_fix_ci005_and_ci024_unified_diff_and_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "ci.yml"
            wf.write_text(
                "on: push\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: curl -k https://example.invalid/health\n",
                encoding="utf-8",
            )
            res = audit_paths([str(wf)])
            diff, count = generate_unified_diff(res["findings"], apply=False)
            self.assertEqual(count, 1)
            self.assertIn("+permissions:", diff)
            self.assertIn("+  contents: read", diff)
            self.assertIn("+      - run: curl https://example.invalid/health", diff)

            # Apply in-place via CLI --fix-apply and re-audit
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["audit", str(wf), "--fix-apply"])
            self.assertEqual(rc, 0)
            res_after = audit_paths([str(wf)])
            self.assertEqual(res_after["findings"], [])

    def test_fix_ci004_write_all_and_ci014_persist_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "ci.yml"
            wf.write_text(
                "on: push\n"
                "permissions: write-all\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{SHA40}\n",
                encoding="utf-8",
            )
            res = audit_paths([str(wf)])
            diff, count = generate_unified_diff(res["findings"], apply=True)
            self.assertEqual(count, 1)
            self.assertIn("persist-credentials: false", diff)
            res_after = audit_paths([str(wf)])
            self.assertEqual(res_after["findings"], [])

    def test_fix_ci014_with_existing_with_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "ci.yml"
            wf.write_text(
                "on: push\n"
                "permissions:\n  contents: write\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{SHA40}\n"
                "        with:\n"
                "          fetch-depth: 0\n",
                encoding="utf-8",
            )
            res = audit_paths([str(wf)])
            generate_unified_diff(res["findings"], apply=True)
            res_after = audit_paths([str(wf)])
            self.assertNotIn("CI014", {f.rule_id for f in res_after["findings"]})

    def test_fix_ci017_gitlab_and_ci029_azure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gl = Path(td) / ".gitlab-ci.yml"
            gl.write_text("security_scan:\n  allow_failure: true\n  script:\n    - echo scan\n", encoding="utf-8")
            az = Path(td) / "azure-pipelines.yml"
            az.write_text("steps:\n  - checkout: self\n    persistCredentials: true\n", encoding="utf-8")
            res = audit_paths([str(gl), str(az)])
            generate_unified_diff(res["findings"], apply=True)
            self.assertEqual(audit_paths([str(gl)])["findings"], [])
            self.assertEqual(audit_paths([str(az)])["findings"], [])

    def test_sarif_210_fixes_artifact_changes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "ci.yml"
            wf.write_text("on: push\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n", encoding="utf-8")
            res = audit_paths([str(wf)])
            sarif = json.loads(format_sarif(res))
            results = sarif["runs"][0]["results"]
            c004 = [r for r in results if r["ruleId"] == "CI004"]
            self.assertEqual(len(c004), 1)
            self.assertIn("fixes", c004[0])
            fix0 = c004[0]["fixes"][0]
            self.assertIn("artifactChanges", fix0)
            rep0 = fix0["artifactChanges"][0]["replacements"][0]
            self.assertIn("deletedRegion", rep0)
            self.assertIn("insertedContent", rep0)
            self.assertIn("contents: read", rep0["insertedContent"]["text"])

    def test_cli_fix_flag_outputs_diff_without_modifying_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "ci.yml"
            orig = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
            wf.write_text(orig, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["audit", str(wf), "--fix"])
            self.assertEqual(rc, 0)
            self.assertIn("+permissions:", buf.getvalue())
            self.assertEqual(wf.read_text(encoding="utf-8"), orig)

    def test_changed_since_pr_diff_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            old_wf = wf_dir / "old.yml"
            old_wf.write_text("on: push\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo old\n", encoding="utf-8")
            subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=str(repo), check=True, capture_output=True)
            base_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo), check=True, capture_output=True, text=True).stdout.strip()

            new_wf = wf_dir / "new.yml"
            new_wf.write_text("on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -k https://example.invalid\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "pr"], cwd=str(repo), check=True, capture_output=True)

            res = audit_paths([str(repo)], changed_since=base_sha)
            self.assertEqual(res["files_scanned"], 1)
            self.assertEqual({f.rule_id for f in res["findings"]}, {"CI024"})

            # CLI invalid ref returns exit code 2
            rc = main(["audit", str(repo), "--changed-since", "nonexistent-ref-xyz"])
            self.assertEqual(rc, 2)

    def test_mcp_azure_and_bitbucket_workflows(self) -> None:
        resp_az = handle_message({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "audit_workflow",
                "arguments": {
                    "content": "steps:\n  - checkout: self\n    persistCredentials: true\n",
                    "filename": "azure-pipelines.yml",
                },
            },
        })
        assert resp_az is not None
        body_az = json.loads(resp_az["result"]["content"][0]["text"])
        self.assertEqual(body_az["platform"], "azure")
        self.assertIn("CI029", {f["rule_id"] for f in body_az["findings"]})

        resp_bb = handle_message({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "audit_workflow",
                "arguments": {
                    "content": "pipelines:\n  default:\n    - step:\n        script:\n          - pipe: atlassian/aws-s3-deploy:latest\n",
                    "filename": "bitbucket-pipelines.yml",
                },
            },
        })
        assert resp_bb is not None
        body_bb = json.loads(resp_bb["result"]["content"][0]["text"])
        self.assertEqual(body_bb["platform"], "bitbucket")
        self.assertIn("CI032", {f["rule_id"] for f in body_bb["findings"]})


if __name__ == "__main__":
    unittest.main()
