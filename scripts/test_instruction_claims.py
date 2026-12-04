import hashlib
import importlib.util
from pathlib import Path
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "docs/benchmarks/verify-instruction-claims.py"
SPEC = importlib.util.spec_from_file_location("instruction_claims", SCRIPT)
CLAIMS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLAIMS)


class ClaimEvidenceTests(unittest.TestCase):
    def test_spans_match_original_bytes_lines_and_hashes(self):
        source = "α\r\nbeta\n".encode()
        claim = dict(byte_start="4", byte_end_exclusive="8", start_line="2", end_line="2",
                     source_clause="sha256:" + hashlib.sha256(b"beta").hexdigest())
        CLAIMS.verify_spans("guide.md", source, [claim])
        for change in ({"byte_start": "-1"}, {"byte_end_exclusive": "10"},
                       {"start_line": "1"}, {"end_line": "3"},
                       {"source_clause": "sha256:" + "0" * 64}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                CLAIMS.verify_spans("guide.md", source, [claim | change])
        with self.assertRaises(ValueError):
            CLAIMS.verify_spans("guide.md", source, [claim, claim])

    def test_baseline_normalizes_whitespace_and_supplement_preserves_it(self):
        source = b"  constraint  \r\n"
        row = dict(byte_start="0", byte_end_exclusive="14", start_line="1", end_line="1")
        normalized = hashlib.sha256(b"constraint").hexdigest()
        raw = hashlib.sha256(source[:14]).hexdigest()
        CLAIMS.verify_spans("guide.md", source, [row | {"clause_sha256": normalized}])
        CLAIMS.verify_spans("guide.md", source, [row | {"source_clause": "sha256:" + raw}])
        with self.assertRaises(ValueError):
            CLAIMS.verify_spans("guide.md", source, [row | {"source_clause": "sha256:" + normalized}])
