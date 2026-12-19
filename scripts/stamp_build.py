"""Stamp an exported source tree for the reproducible distribution build."""

import argparse
import re
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--distance", type=int, required=True)
    parser.add_argument("--release-tag")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", args.commit) or args.distance < 1:
        parser.error("Expected a complete Git commit and positive commit count")
    source = Path("moonmcp/_version.py")
    match = re.search(r'^__version__ = "(\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?)"$',
                      source.read_text(encoding="utf-8"), re.MULTILINE)
    if not match:
        parser.error("Invalid public version")
    base = match[1]
    if args.release_tag is None:
        version = f"{base}.dev{args.distance}+g{args.commit}"
        channel = "development"
    else:
        changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
        if args.release_tag != f"v{base}" or f"## [{base}]" not in changelog.splitlines():
            parser.error("Release tag, source version and changelog heading must agree")
        version = base
        channel = "release"
    source.write_text(f'__version__ = "{version}"\n', encoding="utf-8")
    identity = Path("moonmcp/build_identity.py")
    original = identity.read_text(encoding="utf-8")
    revision_line = "BUILD_COMMIT: str | None = None"
    channel_line = 'BUILD_CHANNEL = "source"'
    if revision_line not in original or channel_line not in original:
        parser.error("Expected an unstamped source tree")
    identity.write_text(original.replace(revision_line, f'BUILD_COMMIT: str | None = "{args.commit}"')
                        .replace(channel_line, f'BUILD_CHANNEL = "{channel}"'), encoding="utf-8")


if __name__ == "__main__":
    main()
