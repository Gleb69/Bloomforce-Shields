import tempfile
import unittest
from pathlib import Path

from bloomforce_mcp.repo_map import build_map, render_markdown


class RepositoryMapTests(unittest.TestCase):
    def test_builds_local_python_import_edges_without_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "src/pkg").mkdir(parents=True)
            (root / "src/pkg/__init__.py").write_text("", encoding="utf-8")
            (root / "src/pkg/core.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "src/pkg/agent.py").write_text(
                "from pkg.core import VALUE\nraise RuntimeError('must not execute')\n",
                encoding="utf-8",
            )
            result = build_map(root, [
                "src/pkg/__init__.py", "src/pkg/core.py", "src/pkg/agent.py",
                "../outside.py", ".venv/hidden.py",
            ])
            self.assertEqual(len(result["files"]), 3)
            self.assertEqual(
                result["python_import_edges"],
                [{"from": "pkg.agent", "to": "pkg.core"}],
            )

    def test_skips_syntax_errors_and_reports_limitations(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "src/pkg").mkdir(parents=True)
            (root / "src/pkg/broken.py").write_text("def broken(:\n", encoding="utf-8")
            result = build_map(root, ["src/pkg/broken.py"])
            self.assertEqual(result["python_import_edges"], [])
            self.assertTrue(result["limitations"])

    def test_markdown_contains_mermaid_graph(self):
        data = {
            "mode": "LOCAL_READ_ONLY_STATIC_ANALYSIS",
            "files": [{"path": "src/pkg/a.py", "suffix": ".py"}],
            "modules": [{"name": "pkg.a", "path": "src/pkg/a.py"}],
            "python_import_edges": [],
            "limitations": ["No execution."],
        }
        report = render_markdown(data)
        self.assertIn("```mermaid", report)
        self.assertIn("pkg.a", report)
        self.assertIn("No execution.", report)


if __name__ == "__main__":
    unittest.main()
