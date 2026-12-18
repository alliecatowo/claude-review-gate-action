"""Keep CI aligned with the Python minimum declared in pyproject.toml."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class PythonMinimumTests(unittest.TestCase):
    def test_ci_exercises_declared_minimum_python(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^requires-python\s*=\s*"([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(match)
        minimum = re.fullmatch(r">=\s*(\d+\.\d+)", match.group(1))
        self.assertIsNotNone(minimum, "requires-python must be a simple >=X.Y")
        workflow = (ROOT / ".github/workflows/policy-tests.yml").read_text(encoding="utf-8")
        self.assertRegex(workflow, r"(?m)^    name: policy-tests$")
        self.assertRegex(
            workflow,
            r"uses: actions/setup-python@[0-9a-f]{40}\b[^\n]*\n\s+with:\n\s+python-version: \"%s\""
            % re.escape(minimum.group(1)),
        )


if __name__ == "__main__":
    unittest.main()
