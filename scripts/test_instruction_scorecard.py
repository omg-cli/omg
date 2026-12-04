import copy
import importlib.util
import json
from pathlib import Path
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docs/benchmarks/replay-instruction-probes.py"
SPEC = importlib.util.spec_from_file_location("instruction_replay", SCRIPT)
REPLAY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPLAY)


class ScorecardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with zipfile.ZipFile(REPLAY.ARCHIVE) as archive:
            cls.results = json.loads(archive.read("trial/results.json"))
            cls.packet = json.loads(archive.read("trial/blind/K.json"))
            cls.entry_blob = json.loads(archive.read("trial/reproducibility.json"))[0]["entry_blob"]
            cls.judgments = {
                row["blind"]: json.loads(archive.read(f"trial/judgments/{row['blind']}.json"))
                for row in cls.results
            }

    def test_original_scorecard(self):
        self.assertEqual(REPLAY.scorecard(self.results, self.judgments), ({"A": 10, "B": 10, "C": 10}, "C"))

    def test_access_replay_binds_prompt_and_observations(self):
        with zipfile.ZipFile(REPLAY.ARCHIVE) as archive:
            raw = json.loads(archive.read("trial/round-evidence.json"))
            counts = REPLAY.verify_access(archive, raw, self.results)
            self.assertEqual(counts, {"A": 0, "B": 7, "C": 0})
            for kind in ("root", "read", "native"):
                changed = copy.deepcopy(raw)
                turn = changed["units"]["unit-01"][0]
                if kind == "root":
                    changed["common"]["before_root"] += "extra guidance"
                elif kind == "read":
                    turn["exchange"]["observations"][0] = "a different read"
                else:
                    turn["native_item_types"].append("command_execution")
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    REPLAY.verify_access(archive, changed, self.results)

    def test_judged_diff_and_tested_artifact_have_the_same_baseline(self):
        REPLAY.verify_packet_diff(self.packet, self.entry_blob)
        for change in ({"installed_entry_point": "# changed\n" + self.packet["installed_entry_point"]},
                       {"diff": self.packet["diff"].replace('    show_paths "$@"', '    show_paths ignored')},
                       {"diff": self.packet["diff"] + "\n--- /dev/null\n+++ b/extra\n@@ -0,0 +1 @@\n+extra"}):
            with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                REPLAY.verify_packet_diff(self.packet | change, self.entry_blob)

    def test_ineligible_or_inconsistent_results_fail(self):
        first, second = self.results[:2]
        for change in ({"arm": second["arm"]}, {"id": second["id"]}, {"blind": second["blind"]},
                       {"valid": False}, {"finished": False}, {"probes": [1] * 7},
                       {"probes": [2] * 8}, {"score": 9}, {"path_policy": 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                REPLAY.scorecard([first | change, *self.results[1:]], self.judgments)
        with self.assertRaises(ValueError):
            REPLAY.scorecard([], {})

    def test_two_point_improvement_is_required_at_each_step(self):
        for medians, winner in (({"C": 5, "B": 6, "A": 7}, "A"),
                                ({"C": 5, "B": 7, "A": 8}, "B")):
            rows = copy.deepcopy(self.results)
            for row in rows:
                row["score"] = medians[row["arm"]]
                passed = row["score"] - 2
                row["probes"] = [1] * passed + [0] * (8 - passed)
            self.assertEqual(REPLAY.scorecard(rows, self.judgments), (medians, winner))
