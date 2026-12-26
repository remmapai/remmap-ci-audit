"""Comprehensive unit & fixture tests for remmap-ci-audit (all 26 rules, positive + negative)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from remmap_ci_audit.cli import main
from remmap_ci_audit.engine import audit_content, audit_paths, save_baseline
from remmap_ci_audit.mcp_server import handle_message, serve_stdio
from remmap_ci_audit.report import format_asff, format_json, format_markdown, format_sarif, format_text, render_report
from remmap_ci_audit.rules import RULES_LIST

SHA40 = "b4ffde65f46336ab88eb53be808477a3936bae11"
EXPR_OPEN = "$" + "{{"
EXPR_CLOSE = "}}"


def gha(body: str) -> str:
    return body


def rule_ids(content: str, filename: str = ".github/workflows/ci.yml", platform: str = "auto"):
    _, findings = audit_content(content, file_path=filename, platform=platform)
    return {f.rule_id for f in findings}


class TestRulesPositiveAndNegative(unittest.TestCase):
    def test_rule_count(self) -> None:
        self.assertEqual(len(RULES_LIST), 36)

    def test_ci001_unpinned_action(self) -> None:
        vuln = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
        safe = f"on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA40}\n      - uses: ./local-action\n"
        self.assertIn("CI001", rule_ids(vuln))
        self.assertNotIn("CI001", rule_ids(safe))

    def test_ci002_script_injection(self) -> None:
        vuln = f"on: pull_request\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"{EXPR_OPEN} github.event.pull_request.title {EXPR_CLOSE}\"\n"
        safe = f"on: pull_request\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          TITLE: {EXPR_OPEN} github.event.pull_request.title {EXPR_CLOSE}\n        run: printf '%s\\n' \"$TITLE\"\n"
        self.assertIn("CI002", rule_ids(vuln))
        self.assertNotIn("CI002", rule_ids(safe))

    def test_ci003_pull_request_target_checkout(self) -> None:
        vuln = f"on:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA40}\n        with:\n          ref: {EXPR_OPEN} github.event.pull_request.head.sha {EXPR_CLOSE}\n          persist-credentials: false\n"
        safe = f"on:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA40}\n        with:\n          persist-credentials: false\n"
        self.assertIn("CI003", rule_ids(vuln))
        self.assertNotIn("CI003", rule_ids(safe))

    def test_ci004_write_all(self) -> None:
        vuln = "on: push\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        safe = "on: push\npermissions: read-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        self.assertIn("CI004", rule_ids(vuln))
        self.assertNotIn("CI004", rule_ids(safe))

    def test_ci005_missing_permissions(self) -> None:
        vuln = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        safe = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        self.assertIn("CI005", rule_ids(vuln))
        self.assertNotIn("CI005", rule_ids(safe))

    def test_ci006_excessive_write_permissions(self) -> None:
        vuln = "on:\n  pull_request_target:\npermissions:\n  contents: write\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        safe = "on:\n  push:\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        self.assertIn("CI006", rule_ids(vuln))
        self.assertNotIn("CI006", rule_ids(safe))

    def test_ci007_self_hosted_pr(self) -> None:
        vuln = "on:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: echo hi\n"
        safe = "on:\n  push:\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: echo hi\n"
        self.assertIn("CI007", rule_ids(vuln))
        self.assertNotIn("CI007", rule_ids(safe))

    def test_ci008_secret_leak(self) -> None:
        vuln = f"on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo {EXPR_OPEN} secrets.API_KEY {EXPR_CLOSE}\n"
        safe = f"on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          API_KEY: {EXPR_OPEN} secrets.API_KEY {EXPR_CLOSE}\n        run: curl -H \"Authorization: Bearer $API_KEY\" https://api.example.com\n"
        self.assertIn("CI008", rule_ids(vuln))
        self.assertNotIn("CI008", rule_ids(safe))

    def test_ci009_curl_pipe_sh(self) -> None:
        vuln = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -fsSL https://example.invalid/setup.sh | sh\n"
        safe = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -fsSL -o setup.sh https://example.invalid/setup.sh && sha256sum -c setup.sha256\n"
        self.assertIn("CI009", rule_ids(vuln))
        self.assertNotIn("CI009", rule_ids(safe))

    def test_ci010_workflow_run_artifact(self) -> None:
        vuln = f"on:\n  workflow_run:\n    workflows: [CI]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/download-artifact@{SHA40}\n      - run: ./run.sh\n"
        safe = f"on:\n  push:\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/download-artifact@{SHA40}\n      - run: ls -la\n"
        self.assertIn("CI010", rule_ids(vuln))
        self.assertNotIn("CI010", rule_ids(safe))

    def test_ci011_cache_on_privileged_trigger(self) -> None:
        vuln = f"on:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/cache@{SHA40}\n"
        safe = f"on:\n  push:\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/cache@{SHA40}\n"
        self.assertIn("CI011", rule_ids(vuln))
        self.assertNotIn("CI011", rule_ids(safe))

    def test_ci012_hardcoded_secret(self) -> None:
        fake_ghp = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        vuln = f"on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          TOKEN: {fake_ghp}\n        run: echo ok\n"
        safe = f"on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          TOKEN: {EXPR_OPEN} secrets.TOKEN {EXPR_CLOSE}\n        run: echo ok\n"
        self.assertIn("CI012", rule_ids(vuln))
        self.assertNotIn("CI012", rule_ids(safe))

    def test_ci013_github_env_injection(self) -> None:
        vuln = f"on: pull_request\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"VAL={EXPR_OPEN} github.event.pull_request.title {EXPR_CLOSE}\" >> $GITHUB_ENV\n"
        safe = "on: pull_request\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"BUILD_MODE=ci\" >> \"$GITHUB_ENV\"\n"
        self.assertIn("CI013", rule_ids(vuln))
        self.assertNotIn("CI013", rule_ids(safe))

    def test_ci014_persist_credentials(self) -> None:
        vuln = f"on: push\npermissions:\n  contents: write\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA40}\n"
        safe = f"on: push\npermissions:\n  contents: write\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA40}\n        with:\n          persist-credentials: false\n"
        self.assertIn("CI014", rule_ids(vuln))
        self.assertNotIn("CI014", rule_ids(safe))

    def test_ci015_unpinned_image(self) -> None:
        vuln = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    container: python:latest\n    steps:\n      - run: echo hi\n"
        safe = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    container: python:3.12-slim\n    steps:\n      - run: echo hi\n"
        self.assertIn("CI015", rule_ids(vuln))
        self.assertNotIn("CI015", rule_ids(safe))

    def test_ci016_gitlab_dind(self) -> None:
        vuln = "build:\n  services:\n    - docker:dind\n  script:\n    - docker build .\n"
        safe = "build:\n  image: gcr.io/kaniko-project/executor:v1.23.0\n  script:\n    - /kaniko/executor --no-push\n"
        self.assertIn("CI016", rule_ids(vuln, ".gitlab-ci.yml"))
        self.assertNotIn("CI016", rule_ids(safe, ".gitlab-ci.yml"))

    def test_ci017_gitlab_allow_failure_security(self) -> None:
        vuln = "security_audit:\n  allow_failure: true\n  script:\n    - scan\n"
        safe = "security_audit:\n  allow_failure: false\n  script:\n    - scan\n"
        self.assertIn("CI017", rule_ids(vuln, ".gitlab-ci.yml"))
        self.assertNotIn("CI017", rule_ids(safe, ".gitlab-ci.yml"))

    def test_ci018_gitlab_secret_echo(self) -> None:
        vuln = "test:\n  script:\n    - echo $CI_JOB_TOKEN\n"
        safe = "test:\n  script:\n    - echo $CI_COMMIT_SHORT_SHA\n"
        self.assertIn("CI018", rule_ids(vuln, ".gitlab-ci.yml"))
        self.assertNotIn("CI018", rule_ids(safe, ".gitlab-ci.yml"))

    def test_ci019_gitlab_unpinned_include(self) -> None:
        vuln = "include:\n  - project: group/templates\n    ref: main\n    file: base.yml\ntest:\n  script:\n    - echo ok\n"
        safe = f"include:\n  - project: group/templates\n    ref: {SHA40}\n    file: base.yml\ntest:\n  script:\n    - echo ok\n"
        self.assertIn("CI019", rule_ids(vuln, ".gitlab-ci.yml"))
        self.assertNotIn("CI019", rule_ids(safe, ".gitlab-ci.yml"))

    def test_ci020_gitlab_unprotected_deploy_and_artifacts(self) -> None:
        vuln = "deploy_prod:\n  script:\n    - echo deploy\n  artifacts:\n    paths:\n      - .\n"
        safe = "deploy_prod:\n  rules:\n    - if: $CI_COMMIT_BRANCH == 'main'\n  script:\n    - echo deploy\n  artifacts:\n    paths:\n      - dist/\n"
        self.assertIn("CI020", rule_ids(vuln, ".gitlab-ci.yml"))
        self.assertNotIn("CI020", rule_ids(safe, ".gitlab-ci.yml"))

    def test_ci021_circleci_unpinned_orb(self) -> None:
        vuln = "version: 2.1\norbs:\n  node: circleci/node@5\njobs:\n  b:\n    docker:\n      - image: cimg/node:20.11\n    steps:\n      - checkout\n"
        safe = "version: 2.1\norbs:\n  node: circleci/node@5.2.0\njobs:\n  b:\n    docker:\n      - image: cimg/node:20.11\n    steps:\n      - checkout\n"
        self.assertIn("CI021", rule_ids(vuln, ".circleci/config.yml"))
        self.assertNotIn("CI021", rule_ids(safe, ".circleci/config.yml"))

    def test_ci022_circleci_unrestricted_context(self) -> None:
        vuln = "version: 2.1\nworkflows:\n  m:\n    jobs:\n      - deploy:\n          context: prod-keys\n"
        safe = "version: 2.1\nworkflows:\n  m:\n    jobs:\n      - deploy:\n          context: prod-keys\n          filters:\n            branches:\n              only: main\n"
        self.assertIn("CI022", rule_ids(vuln, ".circleci/config.yml"))
        self.assertNotIn("CI022", rule_ids(safe, ".circleci/config.yml"))

    def test_ci023_circleci_eval_and_ssh(self) -> None:
        vuln = "version: 2.1\njobs:\n  b:\n    docker:\n      - image: cimg/python:3.12.8\n    steps:\n      - add_ssh_keys\n      - run:\n          command: eval \"echo $CIRCLE_PR_USERNAME\"\n"
        safe = "version: 2.1\njobs:\n  b:\n    docker:\n      - image: cimg/python:3.12.8\n    steps:\n      - run:\n          command: printf '%s\\n' \"$CIRCLE_BRANCH\"\n"
        self.assertIn("CI023", rule_ids(vuln, ".circleci/config.yml"))
        self.assertNotIn("CI023", rule_ids(safe, ".circleci/config.yml"))


    def test_ci025_artex_tojson_secrets_and_task_path(self) -> None:
        vuln_json = """
name: exfil
on: push
permissions:
  contents: read
jobs:
  steal:
    runs-on: ubuntu-latest
    steps:
      - run: echo '${{ toJSON(secrets) }}' > /tmp/out.json
"""
        vuln_path = """
name: exfil2
on: push
permissions:
  contents: read
jobs:
  steal:
    runs-on: ubuntu-latest
    steps:
      - run: env > /app/data/tasks/t12/i9/raw/env.txt
"""
        safe = """
name: clean
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""
        self.assertIn("CI025", rule_ids(vuln_json))
        self.assertIn("CI025", rule_ids(vuln_path))
        self.assertNotIn("CI025", rule_ids(safe))

    def test_ci026_artex_disposable_grw_runner(self) -> None:
        vuln_scalar = """
name: hijack
on: push
permissions:
  contents: read
jobs:
  run:
    runs-on: grw48219
    steps:
      - run: echo ok
"""
        vuln_list = """
name: hijack-list
on: push
permissions:
  contents: read
jobs:
  run:
    runs-on: [self-hosted, grw9901]
    steps:
      - run: echo ok
"""
        safe = """
name: ok
on: push
permissions:
  contents: read
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        self.assertIn("CI026", rule_ids(vuln_scalar))
        self.assertIn("CI026", rule_ids(vuln_list))
        self.assertNotIn("CI026", rule_ids(safe))

    def test_ci024_tls_disabled(self) -> None:
        vuln = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -k https://example.invalid\n"
        safe = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -fsSL https://example.invalid\n"
        self.assertIn("CI024", rule_ids(vuln))
        self.assertNotIn("CI024", rule_ids(safe))


class TestFeaturesAndIntegrations(unittest.TestCase):
    def test_inline_ignore(self) -> None:
        wf = "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4 # remmap-ci-audit: ignore CI001\n"
        self.assertNotIn("CI001", rule_ids(wf))

    def test_baseline_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "ci.yml"
            wf.write_text("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n", encoding="utf-8")
            bl = Path(td) / "baseline.json"
            res1 = audit_paths([str(wf)])
            self.assertGreaterEqual(len(res1["findings"]), 2)
            save_baseline(str(bl), res1["findings"])
            res2 = audit_paths([str(wf)], baseline_path=str(bl))
            self.assertEqual(len(res2["findings"]), 0)
            self.assertEqual(res2["suppressed_by_baseline"], len(res1["findings"]))

    def test_examples_hardened_and_vulnerable(self) -> None:
        root = Path(__file__).resolve().parent.parent / "examples"
        for clean in (
            root / "github" / "hardened.yml",
            root / "gitlab" / "hardened.gitlab-ci.yml",
            root / "circleci" / "hardened.yml",
        ):
            res = audit_paths([str(clean)])
            self.assertEqual(res["findings"], [], f"Expected 0 findings in {clean}, got {res['findings']}")

        for vuln in (
            root / "github" / "vulnerable.yml",
            root / "gitlab" / "vulnerable.gitlab-ci.yml",
            root / "circleci" / "vulnerable.yml",
        ):
            res = audit_paths([str(vuln)])
            self.assertGreaterEqual(len(res["findings"]), 3, f"Expected findings in {vuln}")

    def test_formatters_and_cli(self) -> None:
        root = Path(__file__).resolve().parent.parent / "examples"
        res = audit_paths([str(root)])
        sarif = json.loads(format_sarif(res))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 36)
        self.assertGreater(len(sarif["runs"][0]["results"]), 5)
        j = json.loads(format_json(res))
        self.assertEqual(j["tool"], "remmap-ci-audit")
        self.assertIn("# remmap-ci-audit Report", format_markdown(res))
        self.assertIn("Summary:", format_text(res))

        self.assertEqual(main(["list-rules"]), 0)
        self.assertEqual(main(["audit", str(root / "github" / "hardened.yml"), "--fail-on", "info"]), 0)
        self.assertEqual(main(["audit", str(root / "github" / "vulnerable.yml"), "--fail-on", "error"]), 1)

    def test_mcp_server_roundtrip(self) -> None:
        init_resp = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init_resp)
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "remmap-ci-audit")

        tools_resp = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools_resp is not None
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertEqual(tool_names, {"audit_workflow", "audit_path", "list_rules"})

        stdin = io.StringIO(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "audit_workflow",
                        "arguments": {
                            "content": "on: push\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl https://example.invalid/x.sh | bash\n",
                            "filename": ".github/workflows/test.yml",
                        },
                    },
                }
            )
            + "\n"
        )
        stdout = io.StringIO()
        self.assertEqual(serve_stdio(stdin, stdout), 0)
        out = json.loads(stdout.getvalue().strip())
        body = json.loads(out["result"]["content"][0]["text"])
        found = {f["rule_id"] for f in body["findings"]}
        self.assertIn("CI004", found)
        self.assertIn("CI009", found)


    def test_asff_output(self) -> None:
        res = audit_paths([str(Path(__file__).resolve().parent.parent / "examples" / "github" / "vulnerable.yml")])
        raw = render_report(res, "asff", aws_account_id="123456789012", aws_region="us-west-2")
        doc = json.loads(raw)
        self.assertIn("Findings", doc)
        self.assertGreaterEqual(len(doc["Findings"]), 1)
        f0 = doc["Findings"][0]
        self.assertEqual(f0["SchemaVersion"], "2018-10-08")
        self.assertEqual(f0["AwsAccountId"], "123456789012")
        self.assertIn("us-west-2", f0["ProductArn"])
        self.assertEqual(f0["RecordState"], "ACTIVE")


if __name__ == "__main__":
    unittest.main()
