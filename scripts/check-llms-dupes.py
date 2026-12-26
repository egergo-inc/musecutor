#!/usr/bin/env python3
"""Fail on exact duplicate lines within any .llms/*.md file.

`.llms/*.md` merges with the normal merge driver, never `merge=union`
(union silently duplicates and resurrects lines). Parallel branches
can still each add the same line and merge cleanly, so this check
fails on the result. Each .llms item states one fact, so an exact
duplicate line in one file is always a merge artifact, never content.
"""
import collections
import pathlib
import sys


def duplicates(text):
    counts = collections.Counter(
        line.strip() for line in text.splitlines() if line.strip()
    )
    return sorted(line for line, count in counts.items() if count > 1)


def main(argv):
    if "--self-test" in argv:
        assert duplicates("- a\n- b\n- a\n") == ["- a"]
        assert duplicates("- a\n  - a\n") == ["- a"]
        assert duplicates("- a\n- b\n\n") == []
        print("self-test ok")
        return 0
    root = pathlib.Path(argv[1]) if len(argv) > 1 else pathlib.Path(".llms")
    failed = False
    for path in sorted(root.glob("*.md")):
        for line in duplicates(path.read_text()):
            print(f"{path}: duplicate line: {line}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
