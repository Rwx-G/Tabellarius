"""Tests of scripts/check_npm_licenses.py."""

import pathlib
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))

import check_npm_licenses as checked  # noqa: E402

ALLOWED = checked.allowed_licenses(
    (SCRIPTS.parent / "deny.toml").read_text(encoding="utf-8")
)
SHIPPED = {"MIT": [{"name": "svelte"}]}


def problems(license, name, shipped=SHIPPED):
    listed = {"MIT": [{"name": "svelte"}]}
    listed.setdefault(license, []).append({"name": name})
    return list(checked.problems(listed, shipped, ALLOWED))


class NpmLicenses(unittest.TestCase):
    def test_what_deny_toml_allows_passes(self):
        for license in ("MIT", "Apache-2.0", "(MIT OR GPL-3.0)", "MIT AND ISC"):
            self.assertEqual(problems(license, "tool"), [], license)

    def test_another_license_is_refused(self):
        refused = ("GPL-3.0", "MPL-2.0", "Unknown", "", "MIT AND GPL-3.0", "MIT*")
        for license in refused:
            (found,) = problems(license, "tool")
            self.assertIn("`tool`", found)

    def test_an_exception_is_for_the_tool_that_it_names(self):
        for tool, license in checked.TOOL_EXCEPTIONS.items():
            self.assertNotIn(license, ALLOWED)
            self.assertEqual(problems(license, tool), [])
            self.assertEqual(problems(license, f"{tool}-linux-x64-gnu"), [])
            self.assertEqual(len(problems(license, f"{tool}er")), 1)
            self.assertEqual(len(problems("GPL-3.0", tool)), 1)
            shipped = {"MIT": [{"name": "svelte"}], license: [{"name": tool}]}
            self.assertEqual(len(problems(license, tool, shipped)), 1)

    def test_a_list_without_a_package_is_refused(self):
        self.assertEqual(len(list(checked.problems({}, {}, ALLOWED))), 2)


if __name__ == "__main__":
    unittest.main()
