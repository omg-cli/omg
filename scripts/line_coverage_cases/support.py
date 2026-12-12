"""Shared gate loader and source comparison fixtures for coverage tests."""

import copy
import gzip
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "check-line-coverage.py"
SPEC = importlib.util.spec_from_file_location("line_coverage", SCRIPT)
coverage = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = coverage
SPEC.loader.exec_module(coverage)


def report(hit=1, found=2, counts=(1, 0)):
    return "SF:/src/a.rs\n" + "".join(
        f"DA:{i},{count}\n" for i, count in enumerate(counts, 1)
    ) + f"LF:{found}\nLH:{hit}\nend_of_record\n"


class SourceComparison(unittest.TestCase):
    old_source = b"fn obsolete() {\n}\nfn retained() {\n  exercised();\n  untested();\n}\n"

    new_source = b"fn retained() {\n  exercised();\n  untested();\n}\n"

    def closed_record_field_forest_compare(self, kind='free', mutation=None):
        if kind == 'free':
            old = ['fn security_inventory() -> Vec<Row> {', '    with_handle(|handle| {',
                   '        handle.map(|package| {', '            let name = package.name;',
                   '            Row {', '                name,',
                   '                version: package.version,', '            }',
                   '        }).collect()', '    })', '}']
        else:
            old = ['pub trait PackageManager {',
                   '    fn security_inventory(&self) -> Pin<Box<dyn Future<Output = Vec<Row>>>> {',
                   '        Box::pin(async move {', '            source().map(|package| Row {',
                   '                name: package.name,', '                version: package.version,',
                   '            }).collect()', '        })', '    }', '}']
        record = next(i for i, text in enumerate(old) if 'Row {' in text)
        new = old[:record+1] + ['                origin: SecurityOrigin::Unknown,'] + old[record+1:]
        sources = [old, new]; documents = []
        for source in sources:
            first = 1 if kind == 'free' else 2; last = len(source) if kind == 'free' else len(source)-1
            outer = first+1; map_line = outer+1
            record_line = next(i for i, text in enumerate(source, 1) if 'Row {' in text)
            record_end = next(i for i in range(record_line+1, len(source)+1) if source[i-1].lstrip().startswith('}'))
            map_end = record_end+1 if kind == 'free' else record_end
            outer_end = last-1
            members = []
            for copy_number, state in enumerate((1, 0), 1):
                if kind == 'free':
                    parent = f'_RNvCs{copy_number}_7example18security_inventory'
                    children = ['_RNC' + parent[2:] + '0B3_', '_RNCNC' + parent[2:] + '00B5_']
                else:
                    suffix = '14PackageManager18security_inventory'
                    parent = f'_RNvYNtCs{copy_number}_7example4MockNtB4_' + suffix + 'B4_'
                    children = [f'_RNCNvYNtCs{copy_number}_7example4MockNtB6_' + suffix + '0B6_',
                                f'_RNCNCNvYNtCs{copy_number}_7example4MockNtB8_' + suffix + '00B8_']
                    self.assertIsNotNone(coverage.nominal_method_path(children[1]))
                def row(line, start, end, count=state):
                    return [line, start, line, end, count, 0, 0, 0]
                def owner(name, count, rows):
                    return dict(name=name, count=count, filenames=['/src/example.rs'],
                                regions=rows, branches=[], mcdc_records=[])
                outer_open = source[outer-1].index('{')+1
                map_open = source[map_line-1].index('{')+1
                members.append(owner(parent, state, [
                    row(first, len(source[first-1])-len(source[first-1].lstrip())+1,
                        source[first-1].index('{')+1),
                    row(outer, len(source[outer-1])-len(source[outer-1].lstrip())+1,
                        source[outer-1].index('(')+1),
                    row(last, source[last-1].index('}')+1, source[last-1].index('}')+2)]))
                members.append(owner(children[0], state, [row(outer, outer_open, outer_open+1),
                    row(map_line, len(source[map_line-1])-len(source[map_line-1].lstrip())+1,
                        source[map_line-1].index('.map')+5),
                    row(outer_end, source[outer_end-1].index('}')+1, source[outer_end-1].index('}')+2)]))
                count = 3*state; mapped = []
                if kind == 'free':
                    mapped.extend([row(map_line, map_open, map_open+1, count),
                        row(map_line+1, 13, len(source[map_line])+1, count),
                        [record_line, 13, record_end, source[record_end-1].index('}')+2, count, 0, 0, 0]])
                for line in range(record_line+1, record_end):
                    text = source[line-1]
                    start = (text.index(':')+2 if ':' in text else len(text)-len(text.lstrip()))+1
                    mapped.append(row(line, start, text.index(',')+1, count))
                mapped.append(row(map_end, source[map_end-1].index('}')+1,
                                  source[map_end-1].index('}')+2, count))
                members.append(owner(children[1], count, mapped))
            documents.append(members)
        counts = []
        for members in documents:
            work = coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [row for owner in members for row in owner['regions']], work), work)))
        if mutation:
            mutation(sources, documents, counts)
        def owners(base, head):
            for document, members in zip((base, head), documents):
                document['data'][0]['functions'] = members
                document['data'][0]['files'][0].update(expansions=[],branches=[],mcdc_records=[])
        return self.compare(before=counts[0], after=counts[1], mutate=owners,
            sources=({'example.rs': ('\n'.join(sources[0])+'\n').encode()},
                     {'example.rs': ('\n'.join(sources[1])+'\n').encode()}))

    def synchronous_tail_record_compare(self, direct_first=False, fault=None, shorthand=False, impl_scope=''):
        old = ['impl Widget {', '    pub fn create() -> Self {', '        Self {',
               '            directory: super::DATA_DIR.join("widget"),',
               '            client: download_client(),', '        }', '    }', '}',
               'use support::{Auxiliary};']
        if shorthand:
            old[1:4] = ['    #[cfg(test)]',
                        '    fn create(directory: PathBuf, keyring: PathBuf) -> Self {',
                        '        Self {', '            directory,', '            keyring,']
            if fault == 'wrong-shorthand':
                old[4] = '            elsewhere,'
            elif fault == 'reordered-shorthand':
                old[4:6] = list(reversed(old[4:6]))
            elif fault == 'wrong-guard':
                old[1] = '    #[cfg(unix)]'
            elif fault == 'pattern-parameter':
                old[2] = old[2].replace('directory:', 'mut directory:')
        entry = 3 if shorthand else 2
        first = entry+2
        close = len(old)-2
        new = old[:first-1] + ['            security: super::audit::Witness::default(),'] + old[first-1:]
        new[-1] = 'use support::{Auxiliary, Monument};'
        if fault == 'changed-parameter':
            new[entry-1] = new[entry-1].replace('directory: PathBuf', 'directory: PathBox')
        documents = []
        for side, source in enumerate((old, new)):
            members = []
            for copy_number, hits in enumerate((3+side, int(not direct_first)), 1):
                rows = []
                def raw(first, column, last, endpoint):
                    return [first, column, last, endpoint, hits, 0, 0, 0]
                def value(line):
                    text = source[line-1]
                    start = text.index(': ')+3 if ': ' in text else len(text)-len(text.lstrip())+1
                    return raw(line, start, line, text.rfind(',')+1-2*text.endswith('(),'))
                rows.extend([raw(entry, 5, entry, source[entry-1].index('{')+1),
                             raw(entry+1, 9, close-1+side, 10),
                             raw(close+side, 5, close+side, 6)])
                if direct_first:
                    rows.append(value(first+side))
                if side:
                    rows.append(value(first))
                scope = 's1_' if side and fault == 'foreign-impl' else impl_scope
                self_type = 'B5_' if scope else 'B2_'
                owner = f'_RNvM{scope}NtCs{copy_number}_7example7exampleNt{self_type}6Widget6create'
                self.assertIsNotNone(coverage.nominal_method_path(owner))
                members.append(dict(name=owner, count=hits, filenames=['/src/example.rs'],
                                    regions=rows, branches=[], mcdc_records=[]))
            documents.append(members)

        head = documents[1]
        addition = head[0]['regions'][-1]
        if fault == 'missing-added':
            head[0]['regions'].pop()
        elif fault == 'zero-added':
            addition[4] = 0
        elif fault == 'misplaced-added':
            addition[1] += 1
        elif fault == 'mismapped-retained':
            head[0]['regions'][-2][1] += 1
        elif fault == 'changed-retained':
            new[4] = new[4].replace('"widget"', '"gadget"')
        elif fault == 'changed-tail':
            new[7] = '    };'
        elif fault == 'new-argument':
            new[3] = new[3].replace('default()', 'default(1)')
            for owner in head:
                owner['regions'][-1][3] += 1
        elif fault == 'foreign-owner':
            head.append(dict(name='foreign', count=1, filenames=['/src/example.rs'],
                             regions=[copy.deepcopy(addition)]))
        elif fault == 'missing-cold-copy':
            head.pop()
        elif fault == 'lost-copy-hit':
            self.assertFalse(direct_first)
            head[1]['count'] = 0
            for row in head[1]['regions']:
                row[4] = 0
        elif fault == 'lost-retained-hit':
            head[0]['regions'][-2][4] = 0
        elif fault == 'foreign-type':
            head[0]['name'] = head[0]['name'].replace('6Widget', '6Gadget')
        elif fault == 'wrong-new-field-count':
            addition[4] += 1
        elif fault == 'missing-direct-slot':
            for side in documents:
                for owner in side:
                    owner['regions'].pop(3)
        elif fault == 'changed-binding':
            new[-1] = 'use support::{Auxiliary, download_client};'
        elif fault == 'new-glob':
            new[-1] = 'use support::*;'
        elif fault == 'new-alias':
            new[-1] = 'use support::Another as download_client;'
        counts = []
        for members in documents:
            work = coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [row for owner in members for row in owner['regions']], work), work)))

        def owners(base, head):
            for document, members in zip((base, head), documents):
                document['data'][0]['functions'] = members
                document['data'][0]['files'][0].update(expansions=[], branches=[], mcdc_records=[])
        return self.compare(before=counts[0], after=counts[1], mutate=owners,
            sources=({'example.rs': ('\n'.join(old)+'\n').encode()},
                     {'example.rs': ('\n'.join(new)+'\n').encode()}))

    def renamed_capsule_compare(self, copy_states=None, mutate=None, new_source=None, async_base=False):
        old = b'#[test]\nfn obsolete() -> Result<()> {\n    assert_eq!(old(), false);\n    assert_eq!(\n        restored(),\n        expected()?\n    );\n    Ok(())\n}\n'
        if async_base:
            old = old.replace(b'#[test]\nfn', b'#[tokio::test]\nasync fn')
        new = new_source or b'#[test]\nfn replacement() -> Result<()> {\n    assert_eq!(\n        restored(),\n        expected()?\n    );\n    Ok(())\n}\n'
        copy_states = copy_states or (((1, 1),), ((1, 1),))
        def owners(base, head):
            for side, (document, source, name, zero) in enumerate(((base, old, 'obsolete', 6),
                                                                  (head, new, 'replacement', 5))):
                lines = source.decode().splitlines()
                end = next(line for line, text in enumerate(lines, 1) if text == '}')
                document['data'][0]['functions'] = []
                for instance, states in enumerate(copy_states[side]):
                    symbol = f'_RNvNtCs{instance + 1}_7example5testss_' + str(len(name)) + name
                    rows = [[line, 1, line, len(lines[line - 1]) + 1, 1, 0, 0, 0]
                            for line in range(3, end + 1)]
                    for number, state in zip((5 - side, 6 - side), states):
                        rows[number - 3][4] = state
                    tail = [] if async_base else [
                        [zero, len(lines[zero - 1]), zero, len(lines[zero - 1]) + 1, 0, 0, 0, 0]]
                    owner = dict(name=symbol, filenames=['/src/example.rs'], regions=[
                        [2, lines[1].index('{') + 1, end, 2, 1, 0, 0, 0], *rows, *tail])
                    if async_base:
                        owner['count'] = 1
                    document['data'][0]['functions'].append(owner)
                    if async_base and side == 0:
                        document['data'][0]['functions'].append(dict(name='_RNC' + symbol[2:] + '0B5_',
                            count=1, filenames=['/src/example.rs'], regions=[
                                [2, lines[1].index('{') + 1, 2, lines[1].index('{') + 2, 1, 0, 0, 0],
                                *copy.deepcopy(rows[:-1])]))
            if mutate:
                mutate(base, head)
        return self.compare(before=[(line, len(copy_states[0])) for line in range(2, 10)],
            after=[(line, len(copy_states[1])) for line in range(2, len(new.decode().splitlines()) + 1)],
            mutate=owners, sources=({'example.rs': old}, {'example.rs': new}))

    def fixture(self):
        before = [(1, 3), (2, 3), (3, 1), (4, 1), (5, 0), (6, 0)]
        after = [(1, 1), (2, 1), (3, 0), (4, 0)]
        return before, after

    def regions(self, rows, deleted):
        functions = [{"name": "retained", "filenames": ["/src/example.rs"],
                      "regions": [[line, 1, line, 2, count, 0, 0, 0]
                                  for line, count in rows if not deleted or line > 2]}]
        if deleted:
            functions.append({"name": "obsolete", "filenames": ["/src/example.rs"],
                              "regions": [[1, 1, 1, 2, 3, 0, 0, 0], [2, 1, 2, 2, 3, 0, 0, 0]]})
        return {"type": "llvm.coverage.json.export", "version": "3.1.0", "data": [{
            "files": [{"filename": "/src/example.rs", "summary": {"lines": {
                "count": len(rows), "covered": sum(count > 0 for _, count in rows)}}}],
            "functions": functions}]}

    def compare(self, before=None, after=None, mutate=None, sources=None, filename="example.rs"):
        default_before, default_after = self.fixture()
        before = default_before if before is None else before
        after = default_after if after is None else after
        def lcov(rows):
            return f"SF:/src/{filename}\n" + "".join(f"DA:{line},{count}\n" for line, count in rows) + f"LF:{len(rows)}\nLH:{sum(count > 0 for _, count in rows)}\nend_of_record\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); bp, hp = root / "b.info", root / "h.info"
            bp.write_text(lcov(before)); hp.write_text(lcov(after))
            br, hr = self.regions(before, True), self.regions(after, False)
            if filename != "example.rs":
                for document in (br, hr):
                    document['data'][0]['files'][0]['filename'] = f'/src/{filename}'
                    for owner in document['data'][0]['functions']:
                        owner['filenames'] = [f'/src/{filename}' if name == '/src/example.rs' else name
                                              for name in owner['filenames']]
            if mutate:
                mutate(br, hr)
            bg, hg = root / "b.json.gz", root / "h.json.gz"
            bg.write_bytes(gzip.compress(json.dumps(br).encode()))
            hg.write_bytes(gzip.compress(json.dumps(hr).encode()))
            old, new = sources or ({"example.rs": self.old_source}, {"example.rs": self.new_source})
            return coverage.require_source_no_regression(coverage.read_coverage(bp), coverage.read_coverage(hp), bg, hg, old, new)

    def compare_additions(self, before=None, after=None, summaries=None, additions=None,
                          old=None, new=None, mutate=None):
        before = self.fixture()[0] if before is None else before
        after = self.fixture()[1] if after is None else after
        summaries = summaries or ((len(before), sum(c > 0 for _, c in before)),
                                  (len(after), sum(c > 0 for _, c in after)))
        additions = additions if additions is not None else {"new.rs": ([(1, 1)], (1, 1), b"new();\n")}
        old = {"example.rs": self.old_source} if old is None else old.copy()
        new = {"example.rs": self.new_source} if new is None else new.copy()
        def section(name, rows, summary):
            found, hit = summary
            return (f"SF:/src/{name}\n" + "".join(f"DA:{line},{count}\n" for line, count in rows)
                    + f"LF:{found}\nLH:{hit}\nend_of_record\n")
        br, hr = self.regions(before, True), self.regions(after, False)
        for doc, summary in ((br, summaries[0]), (hr, summaries[1])):
            doc["data"][0]["files"][0]["summary"]["lines"] = dict(zip(("count", "covered"), summary))
        head_lcov = section("example.rs", after, summaries[1])
        for name, (rows, summary, source) in additions.items():
            head_lcov += section(name, rows, summary)
            new[name] = source
            hr["data"][0]["files"].append({"filename": f"/src/{name}", "summary": {
                "lines": dict(zip(("count", "covered"), summary))}})
            hr["data"][0]["functions"].append({"name": f"owner_{name}", "filenames": [f"/src/{name}"],
                "regions": [[line, 1, line, 2, count, 0, 0, 0] for line, count in rows]})
        if mutate:
            br, hr, old, new, head_lcov = mutate(br, hr, old, new, head_lcov)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bp, hp, bg, hg = (root / name for name in ("b.info", "h.info", "b.gz", "h.gz"))
            bp.write_text(section("example.rs", before, summaries[0]))
            hp.write_text(head_lcov)
            bg.write_bytes(gzip.compress(json.dumps(br).encode()))
            hg.write_bytes(gzip.compress(json.dumps(hr).encode()))
            return coverage.require_source_no_regression(coverage.read_coverage(bp), coverage.read_coverage(hp),
                                                         bg, hg, old, new)

    def multiline_copies_compare(self, mutate=None, fragments=False, copies=2):
        old = ["fn retained(", "    value: Input,", ") -> Value {",
               "    if old_first {", "        old_one();", "    }", "    old_middle();",
               "    if old_second {", "        old_two();", "    }", "    old_end();", "}"]
        new = ["fn retained(", "    value: Input,", ") -> Result<Value> {",
               "    if new_first {", "        new_one();", "        checked();", "    }",
               "    new_middle();", "    if new_second {", "        new_two();", "    }",
               "    new_end();", "}"]
        if fragments:
            for source, version in ((old, "old"), (new, "new")):
                source[3:-1] = [line for n, token in enumerate(("a", "b", "a", "b"))
                               for line in (f"    {version}_{n}();", f"    shared_{token}();")]
        value = {}
        for side, source in (("base", old), ("head", new)):
            end = len(source)
            source += ["fn tail() {", "    keep();", "}"]
            value[side] = {"source": source, "counts": {n: 1 for n in range(1, len(source) + 1)},
                          "owners": [{"name": f"{side}_crate_{instance}", "filenames": ["/src/example.rs"],
                                      "regions": [[n, 1, n, len(source[n - 1].encode()) + 1,
                                                   int(instance == copies - 1), 0, 0, 0]
                                                  for n in range(1, end + 1)]}
                                     for instance in range(copies)]}
            value[side]["owners"].append({"name": "tail", "filenames": ["/src/example.rs"],
                "regions": [[n, 1, n, len(source[n - 1].encode()) + 1, 1, 0, 0, 0]
                            for n in range(end + 1, len(source) + 1)]})
        if mutate:
            mutate(value)
        def owners(base, head):
            for document, side in ((base, "base"), (head, "head")):
                document["data"][0]["functions"] = value[side]["owners"]
        return self.compare(before=sorted(value["base"]["counts"].items()),
                            after=sorted(value["head"]["counts"].items()), mutate=owners,
                            sources=tuple({"example.rs": ("\n".join(value[side]["source"]) + "\n").encode()}
                                          for side in ("base", "head")))
