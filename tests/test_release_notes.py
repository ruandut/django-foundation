"""scripts/release_notes.py: each GitHub Release's notes come from the README, upgrade steps
first. Checked on every pull request, so a release can't be stopped by its notes."""

import importlib.util
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("release_notes", ROOT / "scripts/release_notes.py")
release_notes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release_notes)

README = (ROOT / "README.md").read_text()
SAMPLE = """# x

## Release notes

Intro.

### Unreleased

**Upgrade steps:** none.

### 1.1.0

**Upgrade steps**

- [ ] Do the thing in [spec 0001](specs/0001-x.md), see [docs](https://example.com) and
  [above](#installing).

### 1.0.0

Older, before upgrade steps.

## After
Not notes.
"""


def test_every_version_in_the_readme_has_upgrade_steps():
    found = release_notes.sections(README)
    assert found
    for version, body in found.items():
        assert release_notes.STEPS in body, version


def test_the_current_version_has_notes():
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert release_notes.notes(README, version, "owner/repo")


def test_a_versions_notes_stop_at_the_next_heading_with_links_made_absolute():
    notes = release_notes.notes(SAMPLE, "1.1.0", "owner/repo")
    assert notes.startswith("**Upgrade steps**")
    assert "1.0.0" not in notes and "Not notes" not in notes
    assert "(https://github.com/owner/repo/blob/v1.1.0/specs/0001-x.md)" in notes
    assert "(https://example.com)" in notes and "(#installing)" in notes


def test_wrapped_lines_are_joined_but_blocks_and_code_are_kept():
    # A release page breaks the line at every newline; the README wraps at 100 characters.
    wrapped = """Intro that
wraps.

**Upgrade steps**

- [ ] A step that
  wraps.
  - a nested item
    that wraps
- [ ] Next step.

```python
x = 1
y = 2
```
### Heading
| a |
| b |"""
    assert (
        release_notes.unwrap(wrapped)
        == """Intro that wraps.

**Upgrade steps**

- [ ] A step that wraps.
  - a nested item that wraps
- [ ] Next step.

```python
x = 1
y = 2
```
### Heading
| a |
| b |"""
    )


def test_a_version_without_notes_or_upgrade_steps_is_refused():
    with pytest.raises(LookupError, match='no "### 2.0.0"'):
        release_notes.notes(SAMPLE, "2.0.0", "owner/repo")
    with pytest.raises(LookupError, match="Upgrade steps"):
        release_notes.notes(SAMPLE, "1.0.0", "owner/repo")
