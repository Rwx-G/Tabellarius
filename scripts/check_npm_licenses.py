"""Checks the licenses of the packages of frontend/, for scripts/check.sh:

    python3 scripts/check_npm_licenses.py <all> <shipped>

Both files are what `pnpm licenses list --json` says: of every package, and of
those whose code is in the pages. A license is one that deny.toml allows for the
crates (NFR-31). A tool of TOOL_EXCEPTIONS may have another one, which no page has.
"""

import json
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent

# The license the owner accepted for a tool, by the start of the name of its
# packages: one package for each platform.
TOOL_EXCEPTIONS = {"lightningcss": "MPL-2.0"}


def allowed_licenses(deny):
    """The licenses that the text of deny.toml allows."""
    return set(tomllib.loads(deny)["licenses"]["allow"])


def is_allowed(expression, allowed):
    """Whether an SPDX expression has a choice whose licenses are all allowed."""
    choices = re.sub(r"[()]", " ", expression).split(" OR ")
    if "(" in expression and " AND " in expression and " OR " in expression:
        return False
    return all(choices) and any(
        all(part.strip() in allowed for part in choice.split(" AND "))
        for choice in choices
    )


def problems(everything, shipped, allowed):
    """What is wrong with the licenses, `everything` and `shipped` being maps of
    a license to its packages."""
    for name, listed in (("frontend/", everything), ("the pages", shipped)):
        if not any(listed.values()):
            yield f"no package of {name} is listed"
    in_pages = {package["name"] for of in shipped.values() for package in of}
    for expression, packages in everything.items():
        if is_allowed(expression, allowed):
            continue
        for name in sorted(package["name"] for package in packages):
            excepted = [
                license
                for start, license in TOOL_EXCEPTIONS.items()
                if name == start or name.startswith(f"{start}-")
            ]
            if name in in_pages or expression not in excepted:
                yield f"`{name}` is under {expression}, which deny.toml does not allow"


def main(everything, shipped):
    listed = [json.loads(pathlib.Path(path).read_text()) for path in (everything, shipped)]
    allowed = allowed_licenses((ROOT / "deny.toml").read_text(encoding="utf-8"))
    found = list(problems(*listed, allowed))
    for problem in found:
        print(f"FAIL: {problem}", file=sys.stderr)
    if not found:
        counts = [sum(map(len, of.values())) for of in listed]
        print(f"the licenses of {counts[0]} npm packages are allowed, {counts[1]} shipped")
    return 1 if found else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python3 scripts/check_npm_licenses.py <all> <shipped>")
    sys.exit(main(*sys.argv[1:]))
