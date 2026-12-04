import subprocess
import sys
import unittest
from pathlib import Path


VALIDATOR = (Path(__file__).resolve().parents[1] / ".pi/skills/verify-omg/bin/validate-recipe.py")
ABSENT = "omg-verification-no-such-package-9f67a4"


class RecipeOutputTests(unittest.TestCase):
    def assert_proof(self, recipe, output, expected):
        result = subprocess.run([sys.executable, str(VALIDATOR), recipe], input=output.encode(),
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, expected, result.stderr.decode())

    def test_official_search_requires_relevant_official_rows_within_limit(self):
        header = "\n  | Search\n    zsh\n"
        row = "  zsh 5.9-8ubuntu3  Official\n"
        self.assert_proof("search-official", header + row + "  (+9 more packages...)\n", 0)
        for rows in (row * 4, row.replace("zsh", "bash"), row.replace("Official", "AUR"),
                     "  (+9 more packages...)\n", row + "  extra 1.0  AUR\n"):
            with self.subTest(rows=rows):
                self.assert_proof("search-official", header + rows, 1)

    def test_aur_search_requires_an_actual_matching_community_row(self):
        header = "  | Search\n    visual-studio-code\n"
        self.assert_proof("search-aur", header + "  visual-studio-code-bin 1.2-1  AUR ↑5 1.2\n", 0)
        for result in ("No results found for 'visual-studio-code'", header + "  visual-studio-code 1  Official\n",
                       header + "  visual-studio-code 1  Official\n  another 1  AUR\n"):
            with self.subTest(result=result):
                self.assert_proof("search-aur", result, 1)

    def test_empty_search_rejects_a_row_alongside_the_empty_state(self):
        message = f"  No results found for '{ABSENT}'\n"
        self.assert_proof("search-empty", message, 0)
        self.assert_proof("search-empty", message + "  zsh 5.9  Official\n", 1)
        self.assert_proof("search-empty", message.replace(ABSENT, "other-query"), 1)

    def test_fresh_history_requires_an_empty_json_array(self):
        self.assert_proof("inspect-history", "  []\n", 0)
        for value in ("{}", "[{}]", "[]\n[]", "not JSON"):
            with self.subTest(value=value):
                self.assert_proof("inspect-history", value, 1)

    def test_available_node_recipe_requires_remote_version_rows(self):
        title = "[OMG] node versions\n"
        remote = "→ Available remote versions:\n"
        row = "  • v24.0.1  (Krypton)\n"
        for header in (title, "\x1b[1m OMG \x1b[0m node versions\n"):
            self.assert_proof("runtime-list-available", header + remote + row + "  • v25.0.0\n", 0)
        for output in (title + remote, title + row, remote + row, title + remote + row * 21,
                       title + remote + row + "  • latest\n", title.replace("node", "rust") + remote + row):
            with self.subTest(output=output):
                self.assert_proof("runtime-list-available", output, 1)

    def test_installed_node_recipe_requires_only_empty_inventory(self):
        title = "[OMG] node versions\n"
        empty = "ℹ No installed versions. Run `omg list node --available` to see available versions."
        for header in (title, "\x1b[1m OMG \x1b[0m node versions\n"):
            self.assert_proof("runtime-list-installed", header + "\n  " + empty + "\n", 0)
        for value in (title, empty, title + empty + "\n  • v22.5.1 (active)",
                      title + empty.replace("node", "python"), title + "  • v22.5.1"):
            with self.subTest(value=value):
                self.assert_proof("runtime-list-installed", value, 1)

    def test_detailed_official_recipe_still_requires_matching_official_rows(self):
        result = "  | Search\n    zsh\n  zsh 5.9-1 Official\n"
        self.assert_proof("search-detailed", result, 0)
        for output in (result.replace("Official", "AUR"), result.replace("zsh 5", "fish 5")):
            self.assert_proof("search-detailed", output, 1)
