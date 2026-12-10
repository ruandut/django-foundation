"""Prints a version's release notes from the README, for its GitHub Release.

    python3 scripts/release_notes.py 0.4.0 owner/repo > notes.md

Relative links become links to the tagged files, since a release page has nothing to resolve
them against. Wrapped lines are joined back up: a release page breaks the line at every
newline, where the README doesn't. Fails when the README has no section for the version, or the
section has no **Upgrade steps**, so a release can't go out without saying what projects must do.
"""

import re
import sys
from pathlib import Path

README = Path(__file__).resolve().parent.parent / "README.md"
STEPS = "**Upgrade steps"
# A line starting with one of these begins a block (list item, heading, table, quote, fence)
# rather than carrying on the one above.
BLOCK = re.compile(r"(?:[-*+] |\d+\. |#|\||>|```)")


def sections(readme: str) -> dict[str, str]:
    """The README's release notes, by heading ("0.4.0", "Unreleased")."""
    notes = readme.split("\n## Release notes\n", 1)[1].split("\n## ", 1)[0]
    found = re.findall(r"^### (.+?)\n(.*?)(?=^### |\Z)", notes, re.S | re.M)
    return {heading.strip(): body.strip() for heading, body in found}


def absolute_links(text: str, repo: str, tag: str) -> str:
    return re.sub(
        r"\]\((?!https?://|#|mailto:)([^)\s]+)\)",
        lambda m: f"](https://github.com/{repo}/blob/{tag}/{m.group(1)})",
        text,
    )


def unwrap(text: str) -> str:
    """Joins each wrapped paragraph or list item onto one line. Code blocks stay as they are."""
    lines: list[str] = []
    fenced = False
    for line in text.split("\n"):
        stripped = line.strip()
        carries_on = (
            not fenced
            and stripped
            and not BLOCK.match(stripped)
            and lines
            and lines[-1].strip()
            and not re.match(r"(?:#|\||```)", lines[-1].strip())
        )
        if carries_on:
            lines[-1] = f"{lines[-1].rstrip()} {stripped}"
        else:
            lines.append(line)
        if stripped.startswith("```"):
            fenced = not fenced
    return "\n".join(lines)


def notes(readme: str, version: str, repo: str) -> str:
    body = sections(readme).get(version)
    if body is None:
        raise LookupError(f'README.md has no "### {version}" under "## Release notes".')
    if STEPS not in body:
        raise LookupError(f"README.md's notes for {version} have no {STEPS}** list.")
    return unwrap(absolute_links(body, repo, f"v{version}"))


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print(notes(README.read_text(), argv[1], argv[2]))
    except LookupError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
