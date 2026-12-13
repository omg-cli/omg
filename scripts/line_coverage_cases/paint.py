"""Line coverage checks for paint."""

import copy
import gzip
import json
import re
import tempfile
from pathlib import Path

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def changed_profile_role_compare(self, after=None, mutate=None, head_source=None, duplicate_declaration=None, partial_base=False):
        old = b"fn checked() {\n  if isolated(old) {\n    return;\n  }\n  first(old);\n  probe();\n  finish();\n  second(old);\n  probe();\n  finish();\n}\nfn other() {\n  if unrelated() {\n    return;\n  }\n}\n"
        new = head_source or b"fn checked() {\n  if isolated(new) {\n    return;\n  }\n  with_env(|| {\n  first(new);\n  probe();\n  finish();\n  second(new);\n  probe();\n  finish();\n  });\n}\nfn other() {\n  if unrelated() {\n    return;\n  }\n}\n"
        if duplicate_declaration == "base":
            old += b"mod nested {\nfn checked() {\n}\n}\n"
        elif duplicate_declaration == "head":
            new += b"mod nested {\nfn checked() {\n}\n}\n"
        before = [(line, int(line != 3)) for line in range(1, 17)]
        after = after if after is not None else [(line, 1) for line in range(1, len(new.splitlines()) + 1)]

        def owners(base, head):
            def function(name, start, end, rows):
                counts = dict(rows)
                return {"name": name, "filenames": ["/src/example.rs"],
                        "regions": [[line, 1, line, 2, counts.get(line, 0), 0, 0, 0]
                                    for line in range(start, end + 1)]}
            base["data"][0]["functions"] = [
                function("closure_0", 1, 11, before), function("other", 12, 16, before)]
            if partial_base:
                base["data"][0]["functions"][0]["regions"].pop()
            head["data"][0]["functions"] = [
                function("plain_checked", 1, 13, after),
                function("closure_0", 5, 12, after), function("other", 14, 18, after)]
            if mutate:
                mutate(base, head)

        return self.compare(before=before, after=after, mutate=owners,
                            sources=({"example.rs": old}, {"example.rs": new}))

    def test_source_declaration_survives_a_profile_symbol_changing_role(self):
        self.assertEqual(self.changed_profile_role_compare(), {
            "deleted_summary_found": 0, "deleted_summary_hit": 0,
            "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_source_header_can_pair_a_profile_that_ends_inside_the_function(self):
        self.assertEqual(self.changed_profile_role_compare(partial_base=True), {
            "deleted_summary_found": 0, "deleted_summary_hit": 0,
            "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_source_header_pair_requires_every_candidate_counter(self):
        for lost in [3, 4, 7, 8, 10, 11]:
            for missing in [False, True]:
                with self.subTest(lost=lost, missing=missing), self.assertRaises(ValueError):
                    self.changed_profile_role_compare(partial_base=True,
                        after=[(line, int(line != lost)) for line in range(1, 19)
                               if not missing or line != lost])

    def test_partial_header_raw_owner_cannot_anchor_a_new_nested_zero(self):
        old = b"fn checked() {\n  if flag_old {\n    work();\n  }\n  before_old();\n}\nfn tail() {\n  keep();\n}\n"
        new = b"fn checked() {\n  if flag_new {\n    work();\n  }\n  if extra {\n    exercised();\n  }\n  before_new();\n}\nfn tail() {\n  keep();\n}\n"
        before = [(line, int(line != 4)) for line in range(1, 10)]
        after = [(line, int(line != 7)) for line in range(1, 13)]

        def owners(base, head):
            for value, source, rows, partial_end, tail in [
                    (base, old, before, 4, (7, 9)), (head, new, after, 7, (10, 12))]:
                lines = source.decode().splitlines()
                counts = dict(rows)
                value["data"][0]["functions"] = [
                    {"name": name, "filenames": ["/src/example.rs"],
                     "regions": [[line, 1, line, len(lines[line - 1].encode()) + 1,
                                  counts[line], 0, 0, 0]
                                 for line in range(start, end + 1)]}
                    for name, start, end in [("checked", 1, partial_end), ("tail", *tail)]]

        with self.assertRaisesRegex(ValueError, "New uncovered instrumented line: example.rs:7"):
            self.compare(before=before, after=after, mutate=owners,
                         sources=({"example.rs": old}, {"example.rs": new}))

    def test_source_declaration_pair_still_requires_covered_candidates(self):
        for lost in [3, 4, 7, 8, 10, 11]:
            with self.subTest(lost=lost), self.assertRaises(ValueError):
                self.changed_profile_role_compare(
                    after=[(line, int(line != lost)) for line in range(1, 19)])

    def test_source_declaration_pair_refuses_incomplete_owner_proof(self):
        mutations = {
            "missing": lambda base, head: head["data"][0]["functions"].pop(0),
            "duplicate": lambda base, head: head["data"][0]["functions"].append(
                copy.deepcopy(head["data"][0]["functions"][0])),
            "multifile": lambda base, head: head["data"][0]["functions"][0]["filenames"].append("/src/other.rs"),
            "malformed": lambda base, head: head["data"][0]["functions"][0]["regions"][0].__setitem__(4, -1),
            "before_candidate": lambda base, head: head["data"][0]["functions"][0].__setitem__(
                "regions", head["data"][0]["functions"][0]["regions"][:2]),
            "duplicate_base": lambda base, head: base["data"][0]["functions"].append(
                copy.deepcopy(base["data"][0]["functions"][0])),
            "malformed_base": lambda base, head: base["data"][0]["functions"][0]["regions"][0].__setitem__(4, -1),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.changed_profile_role_compare(mutate=mutate)

    def test_source_declaration_pair_refuses_repeated_declarations(self):
        for side in ["base", "head"]:
            with self.subTest(side=side), self.assertRaisesRegex(ValueError, "Ambiguous unchanged"):
                self.changed_profile_role_compare(duplicate_declaration=side)

    def test_source_declaration_pair_cannot_exempt_unrelated_new_zero(self):
        source = b"fn checked() {\n  if isolated(new) {\n    return;\n  }\n  with_env(|| {\n  first(new);\n  probe();\n  finish();\n  second(new);\n  probe();\n  finish();\n  });\n}\nfn other() {\n  if unrelated() {\n    return;\n  }\n}\nfn missed() {\n  pending();\n}\n"
        for partial in [False, True]:
            with self.subTest(partial=partial), self.assertRaisesRegex(ValueError, "New uncovered"):
                self.changed_profile_role_compare(
                    head_source=source, partial_base=partial,
                    after=[(line, int(line <= 18)) for line in range(1, 22)])

    def test_covered_file_suffix_survives_repeated_closing_braces(self):
        old = b"mod tests {\n    fn first() {\n        first();\n    }\n}\nmod last {\n    fn changed() {\n        old();\n    }\n}\n"
        new = old.replace(b"        old();", b"        new();\n        checked();")
        actual = self.compare(before=[(9, 1)], after=[(10, 1)],
                              sources=({"example.rs": old}, {"example.rs": new}))
        self.assertEqual(actual, {"deleted_summary_found": 0, "deleted_summary_hit": 0,
                                  "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def inserted_helper_compare(self, before=None, after=None, stable=False, mutate=None, marker=False):
        old = b"    fn checked() {\n        if skip() {\n            return;\n        }\n        work();\n    }\n"
        new = b"    fn checked() {\n        with_env(|| {\n            work();\n        });\n    }\n\n    fn inserted() {\n        for item in items {\n            consume(item);\n        }\n    }\n"
        if stable:
            old = old.replace(b"        work();", b"        stable();\n        work();")
            new = new.replace(b"        });", b"        });\n        stable();").replace(
                b"        }\n    }", b"        }\n        stable();\n    }")
        if marker:
            old = old.replace(b"        }\n", b"        // shared marker\n        }\n")
            new = new.replace(b"        }\n", b"        // shared marker\n        }\n")
        oldend, newend, helper = (7, 6, 8) if stable else (6, 5, 7)
        oldend += int(marker)
        before = before if before is not None else [(n, int(n != 3)) for n in range(1, oldend + 1)
                                                   if not marker or n != 4]
        after = after if after is not None else [(n, 1) for n in range(1, len(new.splitlines()) + 1)
                                                if n not in (newend + 1, helper + 3 + int(marker))
                                                and (not marker or n != helper + 3)]

        def owners(base, head):
            for value, source, rows, spans in [
                    (base, old, before, [("checked", 1, oldend)]),
                    (head, new, after, [("checked", 1, newend), ("inserted", helper, len(new.splitlines()))])]:
                lines, counts = source.decode().splitlines(), dict(rows)
                value["data"][0]["functions"] = [
                    {"name": name, "filenames": ["/src/example.rs"],
                     "regions": [[line, 1, line, len(lines[line - 1].encode()) + 1,
                                  counts[line], 0, 0, 0]
                                 for line in range(start, end + 1) if line in counts]}
                    for name, start, end in spans]
            if mutate:
                mutate(base, head)

        return self.compare(before=before, after=after, mutate=owners,
                            sources=({"example.rs": old}, {"example.rs": new}))

    def test_complete_function_replacement_cannot_retain_a_foreign_helper_brace(self):
        self.assertEqual(self.inserted_helper_compare(), {
            "deleted_summary_found": 0, "deleted_summary_hit": 0,
            "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_scoped_statement_loss_cannot_use_a_covered_foreign_copy(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line|Ambiguous unchanged source"):
            self.inserted_helper_compare(stable=True,
                after=[(n, int(n != 5)) for n in range(1, 14) if n not in (7, 11)])

    def test_scoped_gray_branch_cannot_retain_a_new_helper_zero(self):
        with self.assertRaisesRegex(ValueError, "New uncovered instrumented line: example.rs:10"):
            self.inserted_helper_compare(before=[(n, int(n in (1, 5, 6))) for n in range(1, 7)],
                after=[(n, int(n != 10)) for n in range(1, 12) if n != 6])

    def test_incomplete_function_evidence_cannot_authorize_local_correspondence(self):
        mutations = {
            "missing": lambda base, head: head["data"][0]["functions"].pop(0),
            "duplicate": lambda base, head: head["data"][0]["functions"].append(
                copy.deepcopy(head["data"][0]["functions"][0])),
            "multifile": lambda base, head: head["data"][0]["functions"][0]["filenames"].append("/src/other.rs"),
            "malformed": lambda base, head: head["data"][0]["functions"][0]["regions"][0].__setitem__(4, -1),
            "partial": lambda base, head: head["data"][0]["functions"][0]["regions"].pop(),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inserted_helper_compare(mutate=mutate)
            with self.subTest(name=name, gray=True), self.assertRaises(ValueError):
                self.inserted_helper_compare(mutate=mutate,
                    before=[(n, int(n in (1, 5, 6))) for n in range(1, 7)],
                    after=[(n, int(n != 10)) for n in range(1, 12) if n != 6])
            with self.subTest(name=name, gray=True, marker=True), self.assertRaises(ValueError):
                self.inserted_helper_compare(mutate=mutate, marker=True,
                    before=[(n, int(n in (1, 6, 7))) for n in range(1, 8) if n != 4],
                    after=[(n, int(n != 11)) for n in range(1, 13) if n not in (6, 10)])

    def test_unique_extracted_body_preserves_its_uncovered_error_oracle(self):
        old = b"fn checked() {\n  work();\n  if failed() {\n    report_error();\n  }\n}\n"
        new = b"fn checked() {\n  helper();\n}\nfn helper() {\n  work();\n  if failed() {\n    report_error();\n  }\n}\n"
        before = [(line, int(line not in (4, 5))) for line in range(1, 7)]
        after = [(line, int(line not in (7, 8))) for line in range(1, 10)]

        def owners(base, head):
            for value, source, rows, spans in [
                    (base, old, before, [("checked", 1, 6)]),
                    (head, new, after, [("checked", 1, 3), ("helper", 4, 9)])]:
                lines, counts = source.decode().splitlines(), dict(rows)
                value["data"][0]["functions"] = [
                    {"name": name, "filenames": ["/src/example.rs"],
                     "regions": [[line, 1, line, len(lines[line - 1].encode()) + 1,
                                  counts[line], 0, 0, 0] for line in range(start, end + 1)]}
                    for name, start, end in spans]

        self.assertEqual(self.compare(before=before, after=after, mutate=owners,
            sources=({"example.rs": old}, {"example.rs": new})), {
                "deleted_summary_found": 0, "deleted_summary_hit": 0,
                "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_non_eof_extraction_preserves_mapped_word_text_with_rust_prefixes(self):
        for statement in [b"  *state = value;", b"  /* reason */ report_error();"]:
            old = b"fn checked() {\n" + statement + b"\n}\n"
            new = b"fn checked() {\n  helper();\n}\nfn helper() {\n" + statement + b"\n}\nfn fresh() {\n  exercised();\n}\n"
            before = [(line, int(line != 2)) for line in range(1, 4)]
            after = [(line, int(line != 5)) for line in range(1, 10)]

            def owners(base, head):
                for value, source, rows, spans in [
                        (base, old, before, [("checked", 1, 3)]),
                        (head, new, after, [("checked", 1, 3), ("helper", 4, 6), ("fresh", 7, 9)])]:
                    lines, counts = source.decode().splitlines(), dict(rows)
                    value["data"][0]["functions"] = [
                        {"name": name, "filenames": ["/src/example.rs"],
                         "regions": [[line, 1, line, len(lines[line - 1].encode()) + 1,
                                      counts[line], 0, 0, 0] for line in range(start, end + 1)]}
                        for name, start, end in spans]

            with self.subTest(statement=statement):
                self.assertEqual(self.compare(before=before, after=after, mutate=owners,
                    sources=({"example.rs": old}, {"example.rs": new})), {
                        "deleted_summary_found": 0, "deleted_summary_hit": 0,
                        "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def endpoint_paint_fixture(self):
        old = ["fn example(items: Items) -> Old {", "    for item in items {",
               "        value.push(item);", "    }", "}"]
        new = ["fn example(items: Items) -> New {", "    for item in items {",
               "        values", "            .push((item, value));", "    }", "}"]
        def owner(name, regions):
            return {"name": name, "filenames": ["/src/example.rs"], "regions": regions}
        base, head = [], []
        for i, count in enumerate((0, 5)):
            base.append(owner(f"base{i}", [[1, 1, 1, len(old[0]) + 1, 1, 0, 0, 0],
                [2, 23, 4, 6, count, 0, 0, 0], [5, 1, 5, 2, 1, 0, 0, 0]]))
            head.append(owner(f"head{i}", [[1, 1, 1, len(new[0]) + 1, 1, 0, 0, 0],
                [4, 14, 4, 18, count, 0, 0, 0], [4, 19, 4, 32, count, 0, 0, 0],
                [6, 1, 6, 2, 1, 0, 0, 0]]))
        return dict(name="example.rs", old=old, new=new, before={4: 5}, after={},
                    base=base, head=head, base_files={"/src/example.rs": "example.rs"},
                    head_files={"/src/example.rs": "example.rs"}, retained={4: 5})

    def test_endpoint_paint_integration_accepts_for_brace(self):
        value = self.endpoint_paint_fixture()
        def owners(base, head):
            base["data"][0]["functions"] = value["base"]
            head["data"][0]["functions"] = value["head"]
        sources = tuple({"example.rs": ("\n".join(value[side]) + "\n").encode()}
                        for side in ("old", "new"))
        result = self.compare(before=[(1, 1), (2, 1), (3, 5), (4, 5), (5, 1)],
                              after=[(1, 1), (2, 1), (3, 5), (4, 5), (6, 1)],
                              mutate=owners, sources=sources)
        self.assertEqual(result["retained_block_endpoint_paint"][0]["pairs"], [[4, 5]])

    def test_endpoint_paint_accepts_unmapped_retained_for_brace(self):
        witnesses = coverage.retained_block_endpoint_paint(**self.endpoint_paint_fixture())
        self.assertEqual([pair for witness in witnesses for pair in witness["pairs"]], [[4, 5]])

    def test_endpoint_paint_refuses_incomplete_or_conflicting_evidence(self):
        def foreign(value, side, region):
            value[side].append({"name": "foreign", "filenames": ["/src/example.rs"], "regions": [region]})
        cases = {
            "explicit_zero": lambda v: v["after"].update({5: 0}),
            "missing_copy": lambda v: v["head"].pop(),
            "duplicate_name": lambda v: v["head"][1].__setitem__("name", "head0"),
            "brace_touch": lambda v: v["head"][0]["regions"].append([5, 5, 5, 6, 1, 0, 0, 0]),
            "foreign_brace": lambda v: foreign(v, "base", [4, 5, 4, 6, 1, 0, 0, 0]),
            "foreign_witness": lambda v: foreign(v, "head", [4, 14, 4, 18, 1, 0, 0, 0]),
            "zero_terminal": lambda v: v["head"][1]["regions"][1].__setitem__(4, 0),
            "zero_argument": lambda v: v["head"][1]["regions"][2].__setitem__(4, 0),
            "state_change": lambda v: [r.__setitem__(4, 0) for r in v["head"][1]["regions"][1:3]],
            "changed_header": lambda v: v["new"].__setitem__(1, "    for item in other {"),
            "endpoint_start": lambda v: [o["regions"][1].__setitem__(1, 22) for o in v["base"]],
            "endpoint_end": lambda v: [o["regions"][1].__setitem__(3, 5) for o in v["base"]],
            "tail_return": lambda v: v["new"].__setitem__(2, "        return values"),
            "tail_macro": lambda v: v["new"].__setitem__(2, "        values!"),
            "tail_closure": lambda v: v["new"].__setitem__(2, "        |x| values"),
            "nested_call": lambda v: v["new"].__setitem__(3, "            .push(foo(item));"),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                value = self.endpoint_paint_fixture()
                mutate(value)
                self.assertEqual(coverage.retained_block_endpoint_paint(**value), [])

    def test_endpoint_paint_rejects_repeated_matching_loop_header(self):
        value = self.endpoint_paint_fixture()
        value["new"][5:5] = [value["new"][1], "    }"]
        for owner in value["head"]:
            owner["regions"][-1][0] = owner["regions"][-1][2] = 8
        self.assertEqual(coverage.retained_block_endpoint_paint(**value), [])

    def test_endpoint_paint_refuses_iterator_expression_block(self):
        value = self.endpoint_paint_fixture()
        for side, owners in (("old", "base"), ("new", "head")):
            value[side][1] = "    for item in {"
            value[side][-1:-1] = ["    {", "        break;", "    }"]
            for owner in value[owners]:
                owner["regions"][-1][0] = owner["regions"][-1][2] = len(value[side])
        for owner in value["base"]:
            owner["regions"][1][1] = len(value["old"][1])
        self.assertEqual(coverage.retained_block_endpoint_paint(**value), [])

    def test_endpoint_paint_refuses_argument_calls_with_exact_geometry(self):
        for argument in ("foo(item)", "(foo)(item)", "(foo.0)(item)",
                         "((foo))(item)", "foo.0(item)"):
            with self.subTest(argument=argument):
                value = self.endpoint_paint_fixture()
                row = value["new"][3] = f"            .push({argument});"
                match = re.fullmatch(r"\s*\.push\((.+)\);", row)
                for owner in value["head"]:
                    owner["regions"][2][1] = match.start(1) + 1
                    owner["regions"][2][3] = match.end(1) + 1
                self.assertEqual(coverage.retained_block_endpoint_paint(**value), [])

    def test_endpoint_argument_shape_accepts_only_data_expressions(self):
        for expression in ("item", "item.field", "&item", "&&item", "(item, &value.field)",
                           "(item, (first, second))", "first, second", " (item, &value.field) "):
            with self.subTest(expression=expression):
                self.assertTrue(coverage._data_argument_shape(expression))
        for expression in ("foo(item)", "(foo)(item)", "foo.0(item)", "(foo.0)(item)",
                           "((foo))(item)", "first & second", "value as Kind", "0", "[item]",
                           "item + other", "" , "&" * 4097 + "item"):
            with self.subTest(expression=expression):
                self.assertFalse(coverage._data_argument_shape(expression))

    def test_endpoint_paint_does_not_hide_other_coverage_losses(self):
        value = self.endpoint_paint_fixture()
        def owners(base, head):
            base["data"][0]["functions"] = value["base"]
            head["data"][0]["functions"] = value["head"]
        sources = tuple({"example.rs": ("\n".join(value[side]) + "\n").encode()}
                        for side in ("old", "new"))
        before = [(1, 1), (2, 1), (3, 5), (4, 5), (5, 1)]
        for after in ([(1, 1), (2, 1), (3, 5), (4, 5), (5, 0), (6, 1)],
                      [(1, 1), (2, 1), (3, 0), (4, 5), (6, 1)],
                      [(1, 1), (2, 0), (3, 5), (4, 5), (6, 1)]):
            with self.subTest(after=after), self.assertRaises(ValueError):
                self.compare(before=before, after=after, mutate=owners, sources=sources)

    def test_endpoint_paint_does_not_mistake_comment_semicolon_for_statement_end(self):
        value = self.endpoint_paint_fixture()
        value["new"].insert(2, "        return //;")
        for owner in value["head"]:
            for region in owner["regions"][1:]:
                region[0] += 1
                region[2] += 1
        value["retained"] = {4: 6}
        self.assertEqual(coverage.retained_block_endpoint_paint(**value), [])

    def test_endpoint_paint_requires_valid_full_function_syntax(self):
        value = self.endpoint_paint_fixture()
        value["new"].insert(5, "    let = ;")
        for owner in value["head"]:
            owner["regions"][-1][0] = owner["regions"][-1][2] = 7
        with self.assertRaisesRegex(ValueError, "rustfmt.*did not validate"):
            coverage.retained_block_endpoint_paint(**value)

    def wrapper_paint_compare(self, mutate=None, addition=False):
        body = ["    work();", "    check()?;", "    (", "        value", "    )", "}"]
        untouched = ["fn unrelated() {", "    unavailable();", "}"]
        old = ["#[tokio::test]", "#[serial_test::serial]", "async fn checked() {", "    old_setup();", *body, *untouched]
        new = ["#[test]", "fn checked() {", "  helper();", "}", "async fn helper() {", *body, *untouched,
               "fn added() {", "    one();", "    two();", "    three();", "    four();", "}"]

        def row(source, line, count, column=1):
            return [line, column, line, len(source[line - 1].encode()) + 1, count, 0, 0, 0]

        def header(source, line):
            column = len(source[line - 1].encode())
            return [line, column, line, column + 1, 1, 0, 0, 0]

        def owner(name, regions):
            return dict(name=name, filenames=["/src/example.rs"], regions=regions)

        before = {3: 1, 4: 1, 5: 5, 6: 1, 7: 1, 8: 1, 9: 1, 11: 0, 12: 0, 13: 0}
        after = {2: 1, 3: 1, 4: 1, 5: 1, 6: 5, 7: 0, 8: 1, 10: 1,
                 **{n: 0 for n in range(12, 15)}, **{n: 1 for n in range(15, 21)}}
        value = dict(old=old, new=new, before=before, after=after, base=[
            owner("coarse", [header(old, 3), [5, 5, 9, 6, 1, 0, 0, 0]]),
            owner("precise", [header(old, 3), *[row(old, n, count, 5)
                for n, count in [(4, 1), (5, 5), (6, 0), (7, 1), (9, 1)]]]),
            owner("unrelated", [row(old, n, 0) for n in range(11, 14)])], head=[
            owner("coarse", [[2, 1, 4, 2, 1, 0, 0, 0]]),
            owner("renamed_precise", [header(new, 5), *[row(new, n + 1, count, 5)
                for n, count in [(5, 5), (6, 0), (7, 1), (9, 1)]]]),
            owner("unrelated", [row(new, n, 0) for n in range(12, 15)]),
            owner("added", [row(new, n, 1) for n in range(15, 21)])])
        if mutate:
            mutate(value)

        def owners(base, head):
            base["data"][0]["functions"], head["data"][0]["functions"] = value["base"], value["head"]

        sources = ({"example.rs": ("\n".join(old) + "\n").encode()},
                   {"example.rs": ("\n".join(new) + "\n").encode()})
        if addition:
            def with_addition(br, hr, old_sources, new_sources, lcov):
                extra = hr["data"][0]["functions"][-1]
                owners(br, hr)
                hr["data"][0]["functions"].append(extra)
                return br, hr, old_sources, new_sources, lcov
            return self.compare_additions(before=sorted(before.items()), after=sorted(after.items()),
                                          old=sources[0], new=sources[1], mutate=with_addition)
        return self.compare(before=sorted(before.items()), after=sorted(after.items()), mutate=owners, sources=sources)

    def test_identical_precise_regions_resolve_only_retained_async_wrapper_paint(self):
        self.assertEqual(self.wrapper_paint_compare(), {
            "deleted_summary_found": 0, "deleted_summary_hit": 0,
            "deleted_mapped": 0, "deleted_mapped_hit": 0,
            "retained_wrapper_paint": [{"file": "example.rs", "base_range": [5, 9], "head_range": [6, 10],
                                        "precise_counter_equivalence": "covered/uncovered",
                                        "precise_group_sizes": [4], "pairs": [[6, 7], [8, 9]]}]})

    def test_wrapper_proof_and_failure_with_added_file(self):
        expected = self.wrapper_paint_compare()
        expected["added_files"] = [{"file": "new.rs", "summary_found": 1, "summary_hit": 1,
                                    "mapped": 1, "mapped_hit": 1}]
        self.assertEqual(self.wrapper_paint_compare(addition=True), expected)
        def lose_precise(value):
            value["head"][1]["regions"][1][4] = 0
        with self.assertRaises(ValueError):
            self.wrapper_paint_compare(mutate=lose_precise, addition=True)

    def serial_wrapper_compare(self, mutate=None):
        old = ['#[tokio::test]', 'async fn checked() {', '    let callback = || {',
               '        7', '    };', '    assert_eq!(callback(), 7);', '}', '',
               'fn untouched() { unseen(); }']
        new = [old[0], '#[serial_test::serial]', *old[1:]]
        def row(line, start=1, end=None):
            return [line, start, line, end or len(old[line - 1]) + 1, 1, 0, 0, 0]
        brace = old[1].index('{') + 1
        body = [row(2, brace), row(3, 5), row(6, 5)]
        closure = [row(3, old[2].index('{') + 1), row(4, 9), row(5, 5)]
        coarse = [row(2, old[1].index('fn ') + 1, len(old[1][:-1].rstrip()) + 1), row(6, 5), row(7)]
        def shifted(regions):
            return [[r[0] + 1, r[1], r[2] + 1, *r[3:]] for r in regions]
        def owner(name, regions):
            return dict(name=name, filenames=['/src/example.rs'], count=1, regions=regions)
        value = dict(old=old, new=new, before={**{n: 1 for n in range(2, 8)}, 9: 0},
            after={**{n: 1 for n in range(3, 8)}, 10: 0}, base=[owner('outer', coarse),
                owner('body', body), owner('closure', closure)], head=[
                owner('renamed_outer', shifted([row(2, brace), row(6, 5)])),
                owner('renamed_body', shifted(body)), owner('renamed_closure', shifted(closure))],
            base_summary=[10, 9], head_summary=[7, 6])
        if mutate:
            mutate(value)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); reports = []; regions = []
            for side, counts in [('base', 'before'), ('head', 'after')]:
                found, hit = value[side + '_summary']
                path = root / (side + '.info')
                path.write_text('SF:/src/example.rs\n' + ''.join(
                    f'DA:{line},{count}\n' for line, count in sorted(value[counts].items())) +
                    f'LF:{found}\nLH:{hit}\nend_of_record\n')
                document = dict(type='llvm.coverage.json.export', version='3.1.0', data=[dict(
                    files=[dict(filename='/src/example.rs', summary=dict(lines=dict(count=found, covered=hit)))],
                    functions=value[side])])
                region_path = root / (side + '.json.gz')
                region_path.write_bytes(gzip.compress(json.dumps(document).encode()))
                reports.append(coverage.read_coverage(path)); regions.append(region_path)
            return coverage.require_source_no_regression(*reports, *regions,
                {'example.rs': ('\n'.join(value['old']) + '\n').encode()},
                {'example.rs': ('\n'.join(value['new']) + '\n').encode()})

    def test_serial_attribute_accounts_only_the_elided_wrapper_group_and_brace(self):
        result = self.serial_wrapper_compare()
        self.assertEqual([result[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                         'deleted_mapped', 'deleted_mapped_hit')], [3, 3, 1, 1])
        witness = result['serial_wrapper_elision'][0]
        self.assertEqual(witness['mapped_pairs'], [[7, 8]])
        self.assertEqual(witness['summary_credit'], [3, 3])

    def test_serial_wrapper_witness_refuses_unexplained_evidence(self):
        def duplicate(value):
            extra = copy.deepcopy(value['head'][2]); extra['name'] = 'duplicate'
            value['head'].append(extra)
        cases = {
            'body_hit_lost': lambda v: v['head'][1]['regions'][-1].__setitem__(4, 0),
            'statement_mapping_lost': lambda v: v['head'][1]['regions'].pop(),
            'new_zero': lambda v: v['after'].__setitem__(2, 0),
            'missing_owner': lambda v: v['head'].pop(),
            'duplicate_owner': duplicate,
            'different_attribute': lambda v: v['new'].__setitem__(1, '#[serial_test::serial(other)]'),
            'summary_drift': lambda v: v['head_summary'].__setitem__(0, 8),
            'head_brace_explicit_zero': lambda v: v['after'].__setitem__(8, 0),
            'zero_new_wrapper': lambda v: v['head'][0]['regions'][0].__setitem__(4, 0),
        }
        for name, mutate in cases.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.serial_wrapper_compare(mutate)

    def test_async_wrapper_paint_accepts_positive_counter_frequency_changes(self):
        expected = self.wrapper_paint_compare()

        def old_positive_count_control(value):
            value["head"][1]["regions"][1][4] = value["after"][6] = 4

        def three_async_poll_counters(value):
            for base_index, head_index, oldline, newline in [(2, 1, 5, 6), (4, 3, 7, 8), (5, 4, 9, 10)]:
                value["base"][1]["regions"][base_index][4] = value["before"][oldline] = 3
                value["head"][1]["regions"][head_index][4] = value["after"][newline] = 2

        for mutate in [old_positive_count_control, three_async_poll_counters]:
            with self.subTest(mutation=mutate.__name__):
                self.assertEqual(self.wrapper_paint_compare(mutate=mutate), expected)

    def test_async_wrapper_paint_cannot_hide_precise_evidence_drift(self):
        def fingerprint_collision(value):
            for key, first, lines in [("base", 2, (5, 7, 9)), ("head", 1, (6, 8, 10))]:
                extra = copy.deepcopy(value[key][1]); extra["name"] = "distinct_" + key
                extra["regions"] = extra["regions"][first:]
                for region in extra["regions"]:
                    if region[4] > 0:
                        region[4] = 17
                value[key].append(extra)
                for line in lines:
                    value["before" if key == "base" else "after"][line] = 17

        def zero_to_positive(value):
            value["head"][1]["regions"][2][4] = value["after"][7] = 1

        mutations = {
            "genuine_hit_loss": lambda v: v["base"][1]["regions"][3].__setitem__(4, 1),
            "zero_to_positive": zero_to_positive,
            "fingerprint_collision": fingerprint_collision,
            "column_drift": lambda v: v["head"][1]["regions"][1].__setitem__(1, 6),
            "source_drift": lambda v: v["new"].__setitem__(8, "        changed_value"),
            "duplicate_precise": lambda v: v["head"].append({**copy.deepcopy(v["head"][1]), "name": "extra_precise"}),
            "duplicate_coarse": lambda v: v["base"].append({**copy.deepcopy(v["base"][0]), "name": "extra_coarse"}),
            "duplicate_detailed": lambda v: v["base"].append({**copy.deepcopy(v["base"][1]), "name": "extra_detailed"}),
            "duplicate_base_name": lambda v: v["base"][0].__setitem__("name", v["base"][1]["name"]),
            "duplicate_head_name": lambda v: v["head"][0].__setitem__("name", v["head"][1]["name"]),
            "multifile": lambda v: v["head"][1]["filenames"].append("/src/other.rs"),
            "malformed": lambda v: v["head"][1]["regions"][1].__setitem__(4, True),
            "negative": lambda v: v["head"][1]["regions"][1].__setitem__(4, -1),
            "bad_column": lambda v: v["head"][1]["regions"][1].__setitem__(3, 999),
            "nonsimple": lambda v: v["head"][1]["regions"][1].__setitem__(7, 1),
            "crossing": lambda v: v["head"][1]["regions"].append([5, 1, 6, 6, 1, 0, 0, 0]),
            "entry_mismatch": lambda v: v["base"][0]["regions"][0].__setitem__(4, 2),
            "unexplained_base_da": lambda v: v["before"].__setitem__(6, 2),
            "unexplained_head_da": lambda v: v["after"].__setitem__(9, 0),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.wrapper_paint_compare(mutate=mutate)

    def test_async_wrapper_paint_requires_the_original_source_test_role(self):
        for declaration in ["fn checked() {", "async fn checked<T>() {", "async fn checked(value: u8) {"]:
            def change_header(value):
                value["old"][2] = declaration
                column = len(declaration.encode())
                for owner in value["base"][:2]:
                    owner["regions"][0][1:4] = [column, 3, column + 1]
            with self.subTest(declaration=declaration), self.assertRaises(ValueError):
                self.wrapper_paint_compare(mutate=change_header)
        for attribute in ["#[test]", "#[other::test]", "// attributes are not contiguous"]:
            with self.subTest(attribute=attribute), self.assertRaises(ValueError):
                self.wrapper_paint_compare(mutate=lambda v: v["old"].__setitem__(0, attribute))

    def test_async_wrapper_paint_cannot_hide_boundary_line_precise_losses(self):
        for column in [1, 2, 5]:
            def lose_endpoint(value):
                value["base"][0]["regions"][1][3] = column
                value["head"][1]["regions"].pop(); del value["after"][10]
            with self.subTest(column=column), self.assertRaises(ValueError):
                self.wrapper_paint_compare(mutate=lose_endpoint)

        def suffix_loss(value):
            value["old"][8] = value["new"][9] = "    output();"
            value["base"][0]["regions"][1][3] = 6
            value["base"][1]["regions"][-1] = [9, 5, 9, 6, 0, 0, 0, 0]
            value["base"][1]["regions"].append([9, 7, 9, 14, 1, 0, 0, 0])
            value["head"][1]["regions"][-1] = [10, 5, 10, 6, 0, 0, 0, 0]
            value["after"][10] = 0

        def prefix_loss(value):
            value["old"][4] = value["new"][5] = "a(); work();"
            value["base"][1]["regions"][2][4] = value["head"][1]["regions"][1][4] = 0
            value["base"][1]["regions"].append([5, 1, 5, 5, 1, 0, 0, 0])
            value["before"][5] = 1; value["after"][6] = 0

        for mutate in [suffix_loss, prefix_loss]:
            with self.subTest(mutation=mutate.__name__), self.assertRaises(ValueError):
                self.wrapper_paint_compare(mutate=mutate)

    def test_async_wrapper_paint_cannot_authorize_new_or_unretained_zero_mappings(self):
        for copied_text in [False, True]:
            def new_zero(value):
                value["after"][16] = value["head"][3]["regions"][1][4] = 0
                if copied_text:
                    value["new"][15] = "    check()?;"
            with self.subTest(copied_text=copied_text), self.assertRaisesRegex(ValueError, "New uncovered"):
                self.wrapper_paint_compare(mutate=new_zero)

    def test_covered_file_suffix_loss_is_refused_despite_repeated_closing_braces(self):
        old = b"mod tests {\n    fn first() {\n        first();\n    }\n}\nmod last {\n    fn changed() {\n        old();\n    }\n}\n"
        new = old.replace(b"        old();", b"        new();\n        checked();")
        with self.assertRaisesRegex(ValueError, "Retained covered line lost coverage"):
            self.compare(before=[(9, 1)], after=[(10, 0)],
                         sources=({"example.rs": old}, {"example.rs": new}))

    def changed_owner_brace_compare(self, owned_count=1, inserted_count=0, mutate=None):
        old = b"fn retained() {\n  keep();\n}\nfn tail() {\n  tail();\n}\n"
        new = b"fn retained() {\n  checked();\n  keep();\n}\nfn inserted() {\n  pending();\n}\nfn tail() {\n  tail();\n}\n"

        def owners(base, head):
            def owner(name, start, end, count):
                return {"name": name, "filenames": ["/src/example.rs"],
                        "regions": [[start, 1, end, 2, count, 0, 0, 0]]}
            base["data"][0]["functions"] = [owner("retained", 1, 3, 1), owner("tail", 4, 6, 1)]
            head["data"][0]["functions"] = [
                owner("retained", 1, 4, owned_count),
                owner("inserted", 5, 7, inserted_count), owner("tail", 8, 10, 1)]
            if mutate:
                mutate(base, head)

        return self.compare(before=[(3, 1), (6, 1)],
                            after=[(4, owned_count), (7, inserted_count), (10, 1)],
                            mutate=owners, sources=({"example.rs": old}, {"example.rs": new}))

    def test_changed_owner_brace_is_not_an_inserted_function_brace(self):
        with self.assertRaisesRegex(ValueError, "New uncovered instrumented line: example.rs:7"):
            self.changed_owner_brace_compare()

    def test_changed_owner_brace_still_requires_coverage(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.changed_owner_brace_compare(owned_count=0, inserted_count=1)

    def test_changed_owner_brace_duplicate_owner_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.changed_owner_brace_compare(mutate=lambda base, head:
                head["data"][0]["functions"].append(copy.deepcopy(head["data"][0]["functions"][0])))

    def test_changed_owner_brace_duplicate_base_owner_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.changed_owner_brace_compare(mutate=lambda base, head:
                base["data"][0]["functions"].append(copy.deepcopy(base["data"][0]["functions"][0])))

    def test_changed_owner_brace_missing_owner_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.changed_owner_brace_compare(mutate=lambda base, head:
                head["data"][0]["functions"].pop(0))

    def test_changed_owner_brace_multifile_owner_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.changed_owner_brace_compare(mutate=lambda base, head:
                head["data"][0]["functions"][0]["filenames"].append("/src/other.rs"))

    def test_changed_owner_brace_end_column_one_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.changed_owner_brace_compare(mutate=lambda base, head:
                head["data"][0]["functions"][0]["regions"][0].__setitem__(3, 1))

    def test_covered_retained_function_edit_needs_no_deletion_credit(self):
        old = b"fn retained() {\n  obsolete_step();\n  keep();\n}\n"
        new = b"fn retained() {\n  keep();\n}\n"
        def retained_owner(base, head):
            for value, end in [(base, 4), (head, 3)]:
                value["data"][0]["functions"] = [{
                    "name": "retained", "filenames": ["/src/example.rs"],
                    "regions": [[1, 1, end, 2, 1, 0, 0, 0]]}]
        try:
            actual = self.compare(before=[(1, 1), (2, 1), (3, 1), (4, 1)],
                                  after=[(1, 1), (2, 1), (3, 1)],
                                  mutate=retained_owner,
                                  sources=({"example.rs": old}, {"example.rs": new}))
        except ValueError as error:
            self.fail(f"fully covered retained-function edit was refused: {error}")
        self.assertEqual(actual, {"deleted_summary_found": 0, "deleted_summary_hit": 0,
                                  "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_reused_owner_symbol_needs_no_credit_when_raw_coverage_improves(self):
        def reused_owner(base, head):
            head["data"][0]["functions"].append(
                copy.deepcopy(base["data"][0]["functions"][-1]))
        try:
            actual = self.compare(after=[(1, 1), (2, 1), (3, 1), (4, 1)], mutate=reused_owner)
        except ValueError as error:
            self.fail(f"unadjusted coverage gain was refused: {error}")
        self.assertEqual(actual, {"deleted_summary_found": 0, "deleted_summary_hit": 0,
                                  "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_retained_hit_loss_is_fatal_even_with_raw_ratio_gain(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.compare(after=[(1, 0), (2, 1), (3, 1), (4, 1)])

    def test_new_zero_is_fatal_even_with_raw_ratio_gain(self):
        with self.assertRaisesRegex(ValueError, "New uncovered"):
            self.compare(after=[(1, 1), (2, 1), (3, 1), (4, 1), (5, 0)],
                         sources=({"example.rs": self.old_source},
                                  {"example.rs": self.new_source + b"untested_new();\n"}))

    def raw_ratio_retained_owner_compare(self, head_summary, head_counts):
        old = b"fn retained() {\n  obsolete_step();\n  keep();\n  untested();\n}\n"
        new = b"fn retained() {\n  keep();\n  untested();\n}\n"
        before = [(1, 1), (2, 1), (3, 1), (4, 0), (5, 0)]
        after = list(enumerate(head_counts, 1))
        def lcov(rows, summary):
            found, hit = summary
            return "SF:/src/example.rs\n" + "".join(
                f"DA:{line},{count}\n" for line, count in rows
            ) + f"LF:{found}\nLH:{hit}\nend_of_record\n"
        def regions(rows, summary):
            found, hit = summary
            return {"type": "llvm.coverage.json.export", "version": "3.1.0", "data": [{
                "files": [{"filename": "/src/example.rs", "summary": {
                    "lines": {"count": found, "covered": hit}}}],
                "functions": [{"name": "retained", "filenames": ["/src/example.rs"],
                               "regions": [[line, 1, line, 2, count, 0, 0, 0]
                                           for line, count in rows]}]}]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bp, hp, bg, hg = (root / name for name in ("b.info", "h.info", "b.gz", "h.gz"))
            bp.write_text(lcov(before, (6, 4)), encoding="utf-8")
            hp.write_text(lcov(after, head_summary), encoding="utf-8")
            bg.write_bytes(gzip.compress(json.dumps(regions(before, (6, 4))).encode("utf-8")))
            hg.write_bytes(gzip.compress(json.dumps(regions(after, head_summary)).encode("utf-8")))
            return coverage.require_source_no_regression(
                coverage.read_coverage(bp), coverage.read_coverage(hp), bg, hg,
                {"example.rs": old}, {"example.rs": new})

    def test_source_aware_summary_regression_refused_when_mapping_improves(self):
        with self.assertRaisesRegex(ValueError, "Line coverage decreased|retained or ambiguous"):
            self.raw_ratio_retained_owner_compare((6, 3), (1, 1, 1, 0))

    def test_source_aware_mapping_regression_refused_when_summary_holds(self):
        with self.assertRaisesRegex(ValueError, "Mapped line coverage decreased|retained or ambiguous"):
            self.raw_ratio_retained_owner_compare((6, 4), (1, 1, 0, 0))
