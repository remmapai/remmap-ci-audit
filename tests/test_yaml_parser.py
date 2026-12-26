"""Tests for the stdlib YAML 1.2 AST parser and AST-driven rule evaluation."""

from __future__ import annotations

import unittest

from remmap_ci_audit.engine import audit_content
from remmap_ci_audit.yaml_parser import MappingNode, ScalarNode, SequenceNode, parse_yaml


class TestYamlParser(unittest.TestCase):
    def test_block_mapping_and_line_numbers(self) -> None:
        doc = "name: CI\non: push\npermissions:\n  contents: read\n"
        root = parse_yaml(doc)
        self.assertIsInstance(root, MappingNode)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.key_line("name"), 1)
        self.assertEqual(root.key_line("on"), 2)
        self.assertEqual(root.key_line("permissions"), 3)
        perms = root.get("permissions")
        self.assertIsInstance(perms, MappingNode)
        assert isinstance(perms, MappingNode)
        self.assertEqual(perms.key_line("contents"), 4)
        self.assertEqual(perms.to_python(), {"contents": "read"})

    def test_yaml12_on_key_stays_string(self) -> None:
        root = parse_yaml("on: push\nyes: true\nno: false\n")
        assert isinstance(root, MappingNode)
        self.assertTrue(root.contains("on"))
        self.assertEqual(root.to_python()["on"], "push")
        self.assertIs(root.to_python()["yes"], True)
        self.assertIs(root.to_python()["no"], False)

    def test_flow_sequence_and_mapping(self) -> None:
        doc = "on: [push, pull_request]\npermissions: {contents: read, issues: write}\n"
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.to_python()["on"], ["push", "pull_request"])
        self.assertEqual(root.to_python()["permissions"], {"contents": "read", "issues": "write"})

    def test_multiline_flow_collection(self) -> None:
        doc = "items: [\n  one,\n  {a: 1, b: [2, 3]}\n]\n"
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.to_python()["items"], ["one", {"a": 1, "b": [2, 3]}])

    def test_quoted_scalars_and_escapes(self) -> None:
        doc = 'a: "hello\\nworld\\t\\"ok\\""\nb: \'it\'\'s # not a comment\'\nc: plain # comment\n'
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.to_python()["a"], 'hello\nworld\t"ok"')
        self.assertEqual(root.to_python()["b"], "it's # not a comment")
        self.assertEqual(root.to_python()["c"], "plain")

    def test_literal_block_scalar_and_line_map(self) -> None:
        doc = "run: |\n  echo line1\n  echo line2\n  echo line3\n"
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        node = root.get("run")
        self.assertIsInstance(node, ScalarNode)
        assert isinstance(node, ScalarNode)
        self.assertEqual(node.iter_lines(), [(2, "echo line1"), (3, "echo line2"), (4, "echo line3")])

    def test_literal_strip_and_keep_chomping(self) -> None:
        root_strip = parse_yaml("a: |-\n  hi\n\n")
        root_keep = parse_yaml("a: |+\n  hi\n\n")
        assert isinstance(root_strip, MappingNode) and isinstance(root_keep, MappingNode)
        self.assertEqual(root_strip.to_python()["a"], "hi")
        self.assertEqual(root_keep.to_python()["a"], "hi\n\n")

    def test_folded_block_scalar(self) -> None:
        doc = "cmd: >-\n  echo\n  hello\n  world\n"
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.to_python()["cmd"], "echo hello world")

    def test_anchors_and_aliases_scalar_and_sequence(self) -> None:
        doc = "base_runner: &r self-hosted\nlabels: &lbl [self-hosted, linux]\nuse_r: *r\nuse_lbl: *lbl\n"
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        py = root.to_python()
        self.assertEqual(py["use_r"], "self-hosted")
        self.assertEqual(py["use_lbl"], ["self-hosted", "linux"])

    def test_merge_key_single_and_precedence(self) -> None:
        doc = (
            "defaults: &def\n"
            "  a: 1\n"
            "  b: 2\n"
            "job:\n"
            "  <<: *def\n"
            "  b: 99\n"
        )
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.to_python()["job"], {"a": 1, "b": 99})

    def test_merge_key_list_of_anchors(self) -> None:
        doc = (
            "a: &a\n  x: 1\n  y: 2\n"
            "b: &b\n  y: 20\n  z: 30\n"
            "c:\n  <<: [*a, *b]\n"
        )
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.to_python()["c"], {"x": 1, "y": 2, "z": 30})

    def test_compact_sequence_mapping_with_merge_key(self) -> None:
        doc = (
            "base: &b\n  uses: actions/checkout@v4\n"
            "steps:\n"
            "  - <<: *b\n"
            "    name: Checkout\n"
        )
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        steps = root.to_python()["steps"]
        self.assertEqual(steps[0]["uses"], "actions/checkout@v4")
        self.assertEqual(steps[0]["name"], "Checkout")

    def test_sequence_same_indent_as_mapping_key(self) -> None:
        doc = "stages:\n- build\n- test\n"
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.to_python()["stages"], ["build", "test"])

    def test_numeric_and_null_scalars(self) -> None:
        doc = "i: 42\nf: 3.14\nn1: null\nn2: ~\nempty:\n"
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        py = root.to_python()
        self.assertEqual(py["i"], 42)
        self.assertAlmostEqual(py["f"], 3.14)
        self.assertIsNone(py["n1"])
        self.assertIsNone(py["n2"])
        self.assertIsNone(py["empty"])

    def test_document_markers_and_comments(self) -> None:
        doc = "---\n# header\nkey: value\n...\n"
        root = parse_yaml(doc)
        assert isinstance(root, MappingNode)
        self.assertEqual(root.to_python(), {"key": "value"})

    def test_malformed_yaml_does_not_crash(self) -> None:
        root = parse_yaml(":::\n  [unclosed\n  {broken: ")
        self.assertIsNotNone(root)

    def test_ast_gha_flow_style_permissions_and_triggers(self) -> None:
        wf = (
            "on: [pull_request_target]\n"
            "permissions: { contents: write }\n"
            "jobs:\n"
            "  t:\n"
            "    runs-on: { labels: [self-hosted, linux] }\n"
            "    steps:\n"
            "      - { uses: actions/checkout@v4 }\n"
        )
        _, findings = audit_content(wf, ".github/workflows/flow.yml")
        ids = {f.rule_id for f in findings}
        self.assertIn("CI001", ids)
        self.assertIn("CI006", ids)
        self.assertIn("CI007", ids)
        self.assertIn("CI014", ids)

    def test_ast_gitlab_anchor_merge_triggers_rules(self) -> None:
        wf = (
            ".dind_base: &dind\n"
            "  services:\n"
            "    - docker:dind\n"
            "  allow_failure: true\n"
            "security_scan:\n"
            "  <<: *dind\n"
            "  script:\n"
            "    - echo scanning\n"
        )
        _, findings = audit_content(wf, ".gitlab-ci.yml")
        ids = {f.rule_id for f in findings}
        self.assertIn("CI016", ids)
        self.assertIn("CI017", ids)

    def test_ast_exact_line_number_in_multiline_run(self) -> None:
        wf = (
            "on: push\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  t:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: |\n"
            "          echo line9\n"
            "          curl -k https://example.invalid\n"
        )
        _, findings = audit_content(wf, ".github/workflows/lines.yml")
        c24 = [f for f in findings if f.rule_id == "CI024"]
        self.assertEqual(len(c24), 1)
        self.assertEqual(c24[0].line, 10)


if __name__ == "__main__":
    unittest.main()
