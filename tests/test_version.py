import re
import tomllib
from pathlib import Path

from gateway import __version__

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_matches_package_version():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__


def test_changelog_has_entry_for_version():
    changelog = (ROOT / "CHANGELOG.md").read_text()
    assert re.search(rf"^## {re.escape(__version__)} - \d{{4}}-\d{{2}}-\d{{2}}$", changelog, re.M)
