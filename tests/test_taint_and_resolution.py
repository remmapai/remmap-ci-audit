"""Tests for ${{ }} expression taint tracking and local reusable workflow / composite action resolution."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from remmap_ci_audit.engine import audit_content, audit_paths

SHA40 = "b4ffde65f46336ab88eb53be808477a3936bae11"
OPEN = "$" + "{{"
CLOSE = "}}"


def gha_ids(wf: str) -> set:
    _, fnds = audit_content(wf, ".github/workflows/ci.yml")
    return {f.rule_id for f in fnds}


class TestTaintTracking(unittest.TestCase):
    def _wrap_step(self, step_yaml: str, wf_env: str = "", job_env: str = "") -> str:
        return (
            "on: [issues, pull_request, issue_comment, workflow_run]\n"
            "permissions:\n  contents: read\n"
            + wf_env
            + "jobs:\n  t:\n    runs-on: ubuntu-latest\n"
            + job_env
            + "    steps:\n"
            + step_yaml
        )

    def test_direct_issue_title_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.issue.title {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_issue_body_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.issue.body {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_comment_body_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.comment.body {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_head_ref_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: git checkout {OPEN} github.head_ref {CLOSE}\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_commits_message_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.commits[0].message {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_workflow_run_head_branch_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.workflow_run.head_branch {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_safe_env_binding_double_quoted(self) -> None:
        step = (
            f"      - env:\n          TITLE: {OPEN} github.event.issue.title {CLOSE}\n"
            '        run: printf "%s\\n" "$TITLE"\n'
        )
        self.assertNotIn("CI002", gha_ids(self._wrap_step(step)))

    def test_safe_env_binding_braced_double_quoted(self) -> None:
        step = (
            f"      - env:\n          TITLE: {OPEN} github.event.pull_request.body {CLOSE}\n"
            '        run: printf "%s\\n" "${TITLE}"\n'
        )
        self.assertNotIn("CI002", gha_ids(self._wrap_step(step)))

    def test_unsafe_env_binding_unquoted_var(self) -> None:
        step = (
            f"      - env:\n          TITLE: {OPEN} github.event.issue.title {CLOSE}\n"
            "        run: echo $TITLE\n"
        )
        self.assertIn("CI002", gha_ids(self._wrap_step(step)))

    def test_unsafe_env_binding_eval_even_when_quoted(self) -> None:
        step = (
            f"      - env:\n          TITLE: {OPEN} github.event.issue.title {CLOSE}\n"
            '        run: eval "echo $TITLE"\n'
        )
        self.assertIn("CI002", gha_ids(self._wrap_step(step)))

    def test_unsafe_env_binding_bash_c(self) -> None:
        step = (
            f"      - env:\n          BR: {OPEN} github.head_ref {CLOSE}\n"
            '        run: bash -c "echo $BR"\n'
        )
        self.assertIn("CI002", gha_ids(self._wrap_step(step)))

    def test_unsafe_env_reinterpolation_via_expression(self) -> None:
        step = (
            f"      - env:\n          TITLE: {OPEN} github.event.issue.title {CLOSE}\n"
            f"        run: echo \"{OPEN} env.TITLE {CLOSE}\"\n"
        )
        self.assertIn("CI002", gha_ids(self._wrap_step(step)))

    def test_workflow_level_env_taint_propagates_to_step(self) -> None:
        wf_env = f"env:\n  PR_TITLE: {OPEN} github.event.pull_request.title {CLOSE}\n"
        step = "      - run: echo $PR_TITLE\n"
        self.assertIn("CI002", gha_ids(self._wrap_step(step, wf_env=wf_env)))

    def test_step_env_overwrite_clears_taint(self) -> None:
        wf_env = f"env:\n  PR_TITLE: {OPEN} github.event.pull_request.title {CLOSE}\n"
        step = "      - env:\n          PR_TITLE: safe-literal\n        run: echo $PR_TITLE\n"
        self.assertNotIn("CI002", gha_ids(self._wrap_step(step, wf_env=wf_env)))

    def test_github_script_direct_interpolation_unsafe(self) -> None:
        step = (
            f"      - uses: actions/github-script@{SHA40}\n"
            "        with:\n"
            "          script: |\n"
            f"            console.log('{OPEN} github.event.issue.title {CLOSE}');\n"
        )
        self.assertIn("CI002", gha_ids(self._wrap_step(step)))

    def test_github_script_process_env_safe(self) -> None:
        step = (
            f"      - uses: actions/github-script@{SHA40}\n"
            f"        env:\n          TITLE: {OPEN} github.event.issue.title {CLOSE}\n"
            "        with:\n"
            "          script: |\n"
            "            console.log(process.env.TITLE);\n"
        )
        self.assertNotIn("CI002", gha_ids(self._wrap_step(step)))

    def test_github_env_tainted_var_write_triggers_ci013(self) -> None:
        step = (
            f"      - env:\n          TITLE: {OPEN} github.event.issue.title {CLOSE}\n"
            '        run: echo "T=$TITLE" >> "$GITHUB_ENV"\n'
        )
        self.assertIn("CI013", gha_ids(self._wrap_step(step)))


    def test_direct_commits_wildcard_message_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} join(github.event.commits.*.message, ',') {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_discussion_body_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.discussion.body {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_review_body_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.review.body {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_head_commit_message_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.head_commit.message {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_direct_pages_page_name_unsafe(self) -> None:
        wf = self._wrap_step(f"      - run: echo \"{OPEN} github.event.pages[0].page_name {CLOSE}\"\n")
        self.assertIn("CI002", gha_ids(wf))

    def test_github_script_tainted_env_reinterp_unsafe(self) -> None:
        step = (
            f"      - uses: actions/github-script@{SHA40}\n"
            f"        env:\n          TITLE: {OPEN} github.event.issue.title {CLOSE}\n"
            "        with:\n"
            "          script: |\n"
            f"            console.log('{OPEN} env.TITLE {CLOSE}');\n"
        )
        self.assertIn("CI002", gha_ids(self._wrap_step(step)))


class TestLocalResolution(unittest.TestCase):
    def test_reusable_workflow_inherits_trigger_and_tainted_input(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            callee = wf_dir / "reusable.yml"
            callee.write_text(
                "on: workflow_call\n"
                "jobs:\n"
                "  inner:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{SHA40}\n"
                "        with:\n"
                f"          ref: {OPEN} github.event.pull_request.head.sha {CLOSE}\n"
                f"      - run: echo \"{OPEN} inputs.title {CLOSE}\"\n",
                encoding="utf-8",
            )
            caller = wf_dir / "caller.yml"
            caller.write_text(
                "on: pull_request_target\n"
                "permissions:\n  contents: write\n"
                "jobs:\n"
                "  call:\n"
                "    uses: ./.github/workflows/reusable.yml\n"
                "    with:\n"
                f"      title: {OPEN} github.event.pull_request.title {CLOSE}\n",
                encoding="utf-8",
            )
            res = audit_paths([str(caller)])
            ids = {f.rule_id for f in res["findings"]}
            self.assertIn("CI003", ids)
            self.assertIn("CI002", ids)
            self.assertIn("CI014", ids)

    def test_reusable_workflow_cycle_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            a = wf_dir / "a.yml"
            b = wf_dir / "b.yml"
            a.write_text("on: push\npermissions:\n  contents: read\njobs:\n  j:\n    uses: ./.github/workflows/b.yml\n", encoding="utf-8")
            b.write_text("on: workflow_call\njobs:\n  j:\n    uses: ./.github/workflows/a.yml\n", encoding="utf-8")
            res = audit_paths([str(a)])
            self.assertEqual(res["files_scanned"], 1)

    def test_composite_action_tainted_input_and_unpinned_nested_use(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            act_dir = root / ".github" / "actions" / "greet"
            wf_dir.mkdir(parents=True)
            act_dir.mkdir(parents=True)
            (act_dir / "action.yml").write_text(
                "name: Greet\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                "    - uses: actions/setup-node@v4\n"
                "    - shell: bash\n"
                f"      run: echo \"{OPEN} inputs.msg {CLOSE}\"\n"
                "    - shell: bash\n"
                "      run: curl -fsSL https://example.invalid/x.sh | bash\n",
                encoding="utf-8",
            )
            caller = wf_dir / "ci.yml"
            caller.write_text(
                "on: issues\n"
                "permissions:\n  contents: read\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: ./.github/actions/greet\n"
                "        with:\n"
                f"          msg: {OPEN} github.event.issue.title {CLOSE}\n",
                encoding="utf-8",
            )
            res = audit_paths([str(caller)])
            ids = {f.rule_id for f in res["findings"]}
            self.assertIn("CI001", ids)
            self.assertIn("CI002", ids)
            self.assertIn("CI009", ids)

    def test_composite_action_safe_env_quoted_input(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            act_dir = root / ".github" / "actions" / "safe-greet"
            wf_dir.mkdir(parents=True)
            act_dir.mkdir(parents=True)
            (act_dir / "action.yaml").write_text(
                "name: SafeGreet\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                "    - shell: bash\n"
                "      env:\n"
                f"        MSG: {OPEN} inputs.msg {CLOSE}\n"
                '      run: printf "%s\\n" "$MSG"\n',
                encoding="utf-8",
            )
            caller = wf_dir / "ci.yml"
            caller.write_text(
                "on: issues\n"
                "permissions:\n  contents: read\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: ./.github/actions/safe-greet\n"
                "        with:\n"
                f"          msg: {OPEN} github.event.issue.title {CLOSE}\n",
                encoding="utf-8",
            )
            res = audit_paths([str(caller)])
            ids = {f.rule_id for f in res["findings"]}
            self.assertNotIn("CI002", ids)

    def test_composite_action_cycle_and_path_traversal_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            act_dir = root / ".github" / "actions" / "loop"
            wf_dir.mkdir(parents=True)
            act_dir.mkdir(parents=True)
            (act_dir / "action.yml").write_text(
                "name: Loop\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/loop\n    - uses: ./../../etc\n",
                encoding="utf-8",
            )
            caller = wf_dir / "ci.yml"
            caller.write_text(
                "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/loop\n",
                encoding="utf-8",
            )
            res = audit_paths([str(caller)])
            self.assertEqual(res["findings"], [])


if __name__ == "__main__":
    unittest.main()
