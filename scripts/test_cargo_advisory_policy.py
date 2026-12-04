from pathlib import Path
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]


class CargoAdvisoryPolicyTests(unittest.TestCase):
    def test_cargo_audit_mirrors_cargo_deny_ignores(self):
        with (ROOT / "deny.toml").open("rb") as stream:
            deny = tomllib.load(stream)
        with (ROOT / ".cargo/audit.toml").open("rb") as stream:
            audit = tomllib.load(stream)
        deny_ids = [entry if isinstance(entry, str) else entry["id"]
                    for entry in deny.get("advisories", {}).get("ignore", [])]
        self.assertCountEqual(deny_ids, audit.get("advisories", {}).get("ignore", []))


if __name__ == "__main__":
    unittest.main()
