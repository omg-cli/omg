"""Match compiled specializations and repeated runtime selection and reader bodies."""

import hashlib
import re
from collections import Counter

from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge, _llvm22_rows, _llvm22_segments,
)
from omg_coverage_identity import (
    compiled_hit_state_matching, demangle_rust_symbols, nominal_method_path,
    plain_rust_function_symbol,
)
from omg_coverage_owners import (
    _owner_line_counts, compiled_owners_in_range, fragment_region_states, source_owner_span,
)
from omg_coverage_rust import _boolean_attributes


def replaced_cold_arch_snapshot_reader(name, declaration, sides, indexes, work):
    """Prove that a replaced feed reader contributes no previously covered execution."""
    if (name != 'src/core/security/vulnerability.rs'
            or declaration.strip() != 'pub async fn fetch_alsa_issues(&self) -> Result<Vec<AlsaIssue>, VulnerabilityError> {'):
        return None
    namespace = ('crate','omg_lib')
    for component in ('core','security','vulnerability'):
        namespace = ('type',namespace,(component,''))
    self_type = ('type',namespace,('VulnerabilityScanner',''))
    evidence = []
    for side, ((source, spans, counts, futures), index) in enumerate(zip(sides, indexes, strict=True)):
        boundaries = {spans.get(id(owner)) for owner in futures}
        if len(boundaries) != 1 or None in boundaries:
            return None
        (first,last,header,_), = boundaries
        if header != declaration or not 1 <= last-first <= 128:
            return None
        if side and source[first:last] != [
                '        let snapshot = self.arch_snapshot(AssessmentUse::Admission).await?;',
                '        Ok(snapshot.issues.clone())',
                '    }']:
            return None
        members = []
        regions = []
        depths = Counter()
        seen_futures = set()
        for owner in index.inventories.get(name, ()):
            raw = owner['regions']
            _construct_charge(work, len(raw)+1)
            if not any(row[0]<=last and first<=row[2] for row in raw):
                continue
            symbol = owner['name']
            _construct_charge(work, len(symbol)+len(raw))
            shape = nominal_method_path(symbol,inventory=True)
            if (shape is None or shape.kind!='M' or shape.namespace!=namespace or shape.self_type!=self_type
                    or shape.method!=('fetch_alsa_issues','') or index.name_counts[symbol]!=1
                    or len(owner['filenames'])!=1 or index.files.get(owner['filenames'][0])!=name
                    or owner.get('branches') or owner.get('mcdc_records')
                    or not 0<=owner['count']<COUNTER_LIMIT or not side and owner['count']!=0
                    or any(not first<=row[0]<=row[2]<=last or row[5:]!=[0,0,0]
                           or not 0<=row[4]<COUNTER_LIMIT or not side and row[4]!=0 for row in raw)):
                return None
            depth = len(shape.callbacks)
            depths[depth] += 1
            if depth==1:
                seen_futures.add(id(owner))
            members.append(dict(name=symbol,count=owner['count'],regions_sha256=hashlib.sha256(repr(raw).encode()).hexdigest()))
            regions.extend(raw)
        expected = {0:2,1:3} if side else {0:2,1:2,2:8}
        if depths!=expected or seen_futures!={id(owner) for owner in futures}:
            return None
        observer = _ObserverWork(work)
        observed = dict(_llvm22_rows(_llvm22_segments(regions,observer),observer))
        _construct_charge(work,last-first+1)
        if (not observed or observed!={line:counts[line] for line in range(first,last+1) if line in counts}
                or any(bool(hits)!=bool(side) for hits in observed.values())):
            return None
        evidence.append(([first,last],members,list(observed)))
    return dict(kind='replaced-cold-arch-snapshot-reader',file=name,
        base_range=evidence[0][0],head_range=evidence[1][0],compiled_owners=[side[1] for side in evidence],
        preserved_base_mapped=evidence[0][2],pairs=[],summary_credit=[0,0],mapped_credit=[0,0],
        claim='The complete baseline reader was cold and the replacement reader executes on every mapped line')


def retained_specialization_additions(name, sides, indexes, inventory_for_side, work, *, path_reference=False):
    """Match every original specialization and observe additional consumers in full."""
    layouts = []; roles = []; spans = []; containers = []; summaries = []; source_bytes = []; compiled_methods = set()
    source_tokens = []
    for side, ((source, counts, candidates), index) in enumerate(zip(sides, indexes, strict=True)):
        _construct_charge(work, sum(3*len(owner['regions'])+1 for owner in candidates))
        bounds = {source_owner_span(owner, name, index.files, source) for owner in candidates}
        if len(bounds) != 1 or None in bounds:
            return None
        (first, last, declaration, _), = bounds
        if declaration is None:
            return None
        spans.append((first, last)); source_bytes.append(source[first-1:last])
        inventory = inventory_for_side(side)
        if inventory is None:
            return None
        code, rows = inventory[:2]
        _construct_charge(work, 2*len(rows))
        methods = [row for row in rows if row['kind'] == 'fn' and row['supported']
                   and code.position(code.starts[row['first']])[0] == first
                   and code.position(code.ends[row['end']])[0] == last]
        if len(methods) != 1:
            return None
        method = methods[0]; holding = code.parents[method['opening']]
        if holding is None or code.parents[holding] is not None:
            return None
        enclosing = [row for row in rows if row['opening'] == holding]
        if len(enclosing) != 1:
            return None
        container = enclosing[0]['header']; header = method['header']
        if path_reference:
            if (enclosing[0]['kind'] != 'impl' or len(container) != 2 or container[0] != 'impl'
                    or header[:2] != ('pub', 'fn') or len(header) != 19
                    or header[3:6] != ('(', header[4], ':')
                    or header[6:10] != ('&', 'str', ',', header[9])
                    or header[10:] != (':', 'impl', 'AsRef', '<', 'Path', '>', ')', '->', 'Self')
                    or _boolean_attributes(code, enclosing[0]['first']) != []
                    or _boolean_attributes(code, method['first']) != []):
                return None
            method_name = header[2]
            source_tokens.append(code.words)
            _construct_charge(work, len(code.words))
        else:
            if (enclosing[0]['kind'] != 'trait' or len(container) < 3 or container[:2] != ('pub', 'trait')
                    or header[:1] != ('fn',) or header[2:6] != ('(', '&', 'self', ')')):
                return None
            method_name = header[1]
        owner_roles = {}; projections = Counter(); geometries = set()
        containers.append(container)
        entire_file = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['regions'])+1 for owner in entire_file))
        touching = {id(owner) for owner in entire_file if any(
            region[0] <= last and region[2] >= first for region in owner['regions'])}
        if touching != {id(owner) for owner in candidates}:
            return None
        observer = _ObserverWork(work)
        for owner in candidates:
            symbol = owner['name']; regions = owner['regions']; count = owner.get('count')
            _construct_charge(work, len(symbol)+3*len(regions)+1)
            shape = nominal_method_path(symbol, path_reference=path_reference)
            if (shape is None or shape.callbacks or shape.method[0] != method_name
                    or index.name_counts[symbol] != 1 or type(count) is not int or not 0 <= count < COUNTER_LIMIT
                    or owner.get('branches') or owner.get('mcdc_records')):
                return None
            geometry, states = fragment_region_states(owner, first, last, source, work)
            if path_reference:
                namespace = shape.namespace
                for part in reversed(name.removeprefix('src/').removesuffix('.rs').split('/')):
                    if namespace[0] != 'type' or namespace[-1] != (part, ''):
                        return None
                    namespace = namespace[1]
                if (namespace[0] != 'crate'
                        or shape.self_type != ('type', shape.namespace, (container[1], ''))
                        or shape.type_argument == ('placeholder',) and (count or any(states))):
                    return None
                compiled_methods.add((shape.parent_scope, shape.method))
            else:
                if shape.kind != 'Y' or shape.trait[0] != 'type' or shape.trait[-1][0] != container[2]:
                    return None
                compiled_methods.add((shape.trait, shape.method))
            geometries.add(geometry)
            signature = (shape.parent_scope, shape.method, shape.instantiating_crate[0], shape.type_argument)
            owner_roles.setdefault(signature, []).append((shape.copy_identity, (int(count > 0), *states)))
            projections.update(_owner_line_counts(owner, observer))
        summary = {line: counts[line] for line in range(first,last+1) if line in counts}
        if len(geometries) != 1 or not summary or projections != summary:
            return None
        if any(len({identity for identity, _ in entries}) != len(entries) for entries in owner_roles.values()):
            return None
        summaries.append(summary); layouts.append(next(iter(geometries))); roles.append(owner_roles)
    if (source_bytes[0] != source_bytes[1] or containers[0] != containers[1]
            or layouts[0] != layouts[1] or len(compiled_methods) != 1
            or path_reference and source_tokens[0] != source_tokens[1]):
        return None
    base, head = roles
    added = head.keys() - base.keys()
    if not added or base.keys() - head.keys() or any(not all(states) for role in added for _, states in head[role]):
        return None
    if path_reference and {role[-1] for role in added} - {role[-1] for role in base}:
        return None
    for role, previous in base.items():
        current = head[role]
        before_ids, before_states = zip(*previous, strict=True)
        after_ids, after_states = zip(*current, strict=True)
        _construct_charge(work, len(before_states)*len(after_states)*len(before_states[0]))
        if compiled_hit_state_matching(before_states, after_states, (before_ids, after_ids)) is None:
            return None
    offset = spans[1][0] - spans[0][0]
    if summaries[1].keys() != {line+offset for line in summaries[0]}:
        return None
    return dict(file=name, base_range=spans[0], head_range=spans[1],
                pairs=[[line,line+offset] for line in summaries[0]],
                base_types=len(base), head_types=len(head), added_types=sorted(map(repr, added)))


def pi_runtime_selection_slots(source, modern, work):
    """Locate validation, lease acquisition and the guarded Pi activation call."""
    header = '    pub fn use_version(&self, version: &str) -> Result<()> {'
    validate = '        crate::core::security::validate_runtime_version(version)?;'
    lock = '        let lease = common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;'
    select = '        self.select_owned(version, &lease)'
    activate = '        set_current_version(&self.versions_dir, version)?;'
    announce = '        print_using("Pi", version, &self.versions_dir.join("current/bin"));'
    legacy = ['        let version_dir = self.versions_dir.join(version);',
              '        validate_pi_install(&version_dir, version)?;', activate, announce, '        Ok(())']
    expected = [header, validate, *([lock, select] if modern else legacy), '    }']
    _construct_charge(work, len(source))
    if source.count(header) != 1:
        return None
    start = source.index(header)
    if source[start:start + len(expected)] != expected:
        return None

    def slot(line, token):
        position = source[line - 1].index(token) + 1
        return line, (line, position, line, position + len(token))

    if not modern:
        return {'use_version': [slot(start + 5, 'set_current_version')]}
    owned = '    fn select_owned(&self, version: &str, lease: &common::RuntimeLease) -> Result<()> {'
    cached = ['        let prefix = self.versions_dir.join(version);',
              '        let entrypoint = validate_pi_install(&prefix, version)?;',
              '        if let Ok((admission, reviewed)) = (|| {']
    guarded = ['        })() {', '            reviewed.verify(&prefix)?;',
               '            admission.verify(&prefix)?;',
               '            common::set_current_version_with_lease(&self.versions_dir, version, lease)?;',
               '    ' + announce, '            return Ok(());', '        }']
    if source.count(owned) != 1:
        return None
    begin = source.index(owned)
    if source[begin + 1:begin + 4] != cached:
        return None
    ends = [at for at, line in enumerate(source) if at > begin + 3 and line == guarded[0]]
    for end in ends:
        if '    }' in source[begin + 4:end]:
            return None
        if source[end:end + len(guarded)] == guarded:
            break
    else:
        return None
    if not any(line.strip().endswith('.installed("pi", &prefix, ReviewMode::CachedOnly)?;')
               for line in source[begin + 4:end]):
        return None
    return {'use_version': [slot(start + 2, 'crate::core::security::validate_runtime_version'),
                            slot(start + 3, 'common::try_lock_runtime_file'),
                            slot(start + 4, 'select_owned')],
            'select_owned': [slot(end + 2, 'verify'), slot(end + 3, 'verify'),
                             slot(end + 4, 'common::set_current_version_with_lease')]}


def retained_runtime_selection_copies(name, sides, indexes, pi_sources, work):
    """Track the migrated production copy and the preserved test-only copy independently."""
    source_pi = 'src/runtimes/pi.rs'
    common_scope = ('omg_lib', 'runtimes', 'common')
    pi_scope = ('type', ('type', ('crate', 'omg_lib'), ('runtimes', '')), ('pi', ''))
    wrapper = ['pub(crate) fn set_current_version(versions_dir: &Path, version: &str) -> Result<()> {',
               '    crate::core::security::validate_runtime_version(version)?;',
               '    let mutation_lease = try_lock_runtime_file(versions_dir, ".mutation.lock")?;',
               '    set_current_version_with_lease(versions_dir, version, &mutation_lease)', '}']
    observations = []
    for modern, ((source, counts, owners), index, pi) in enumerate(zip(sides, indexes, pi_sources, strict=True)):
        _construct_charge(work, len(source))
        if source.count(wrapper[0]) != 1 or len(owners) != (1 if modern else 2):
            return None
        start = source.index(wrapper[0]) + 1
        end = start + len(wrapper) - 1
        if source[start - 1:end] != wrapper or (source[start - 2] == '#[cfg(test)]') != bool(modern):
            return None
        test_name = 'set_current_version_rejects_missing_versions'
        test_shapes = [owner for owner in index.inventories.get(name, ()) if test_name in owner['name']
                       and (path := plain_rust_function_symbol(owner['name'])) is not None
                       and path.identifiers == (*common_scope, 'tests', test_name)
                       and index.name_counts[owner['name']] == 1 and owner['count'] > 0]
        if len(test_shapes) != 1:
            return None

        def crate(owner):
            code = re.match(r'_RNv(?:Nt){2,3}C(s[0-9A-Za-z]{0,32}_)7omg_lib', owner['name'])
            return code[1] if code else None

        fixture_crate = crate(test_shapes[0])
        if fixture_crate is None:
            return None
        common_copies = {}
        for owner in owners:
            path = plain_rust_function_symbol(owner['name'])
            copy = crate(owner)
            raw = owner['regions']
            if (path is None or path.identifiers != (*common_scope, 'set_current_version') or not copy
                    or copy in common_copies or index.name_counts[owner['name']] != 1 or owner.get('branches')
                    or owner.get('mcdc_records') or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name or not 0 < owner['count'] < COUNTER_LIMIT
                    or any(not start <= r[0] == r[2] <= end or r[5:] != [0, 0, 0]
                           or not 0 <= r[4] <= owner['count'] for r in raw)):
                return None
            common_copies[copy] = owner
        if fixture_crate not in common_copies:
            return None
        projection = _owner_line_counts({'regions': [r for owner in owners for r in owner['regions']]},
                                        _ObserverWork(work))
        if projection != {n: counts[n] for n in range(start, end + 1) if n in counts}:
            return None
        slots = pi_runtime_selection_slots(pi, modern, work)
        if slots is None:
            return None
        phases = {}
        first = min(line for values in slots.values() for line, _ in values)
        last = max(line for values in slots.values() for line, _ in values)
        for owner in compiled_owners_in_range(index, source_pi, first, last, work, '9PiManager'):
            key = owner['name']
            shape = nominal_method_path(key) if '9PiManager' in key else None
            if (shape is None or shape.kind != 'M' or shape.namespace != pi_scope
                    or shape.self_type != ('type', pi_scope, ('PiManager', '')) or shape.callbacks):
                continue
            role = shape.method[0]
            if role not in slots or shape.method[1]:
                continue
            copy = shape.instantiating_crate[1]
            entries = phases.setdefault(copy, {})
            if (role in entries or index.name_counts[key] != 1 or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != source_pi or owner.get('branches')
                    or owner.get('mcdc_records') or not 0 < owner['count'] < COUNTER_LIMIT
                    or any(len([r for r in owner['regions'] if tuple(r[:4]) == position
                                and 0 < r[4] <= owner['count'] and r[5:] == [0, 0, 0]]) != 1
                           for _, position in slots[role])):
                return None
            entries[role] = owner
        if (len(phases) != 2 or fixture_crate not in phases
                or any(entries.keys() != slots.keys() for entries in phases.values())):
            return None
        native_crate, = phases.keys() - {fixture_crate}
        if not modern:
            if common_copies.keys() != phases.keys():
                return None
            native = common_copies[native_crate]
            if (native['count'] != phases[native_crate]['use_version']['count']
                    or any(r[4] != (0 if source[r[0] - 1][r[1] - 1:r[3] - 1] == '?' else native['count'])
                           for r in native['regions'])):
                return None
        else:
            native_phases = phases[native_crate]
            if native_phases['select_owned']['count'] != native_phases['use_version']['count']:
                return None
        unit = common_copies[fixture_crate]
        geometry = tuple((r[0] - start, r[1], r[3]) for r in unit['regions'])
        states = tuple(r[4] > 0 for r in unit['regions'])
        observations.append((sorted(projection), geometry, states, unit['name'],
                             [entry['name'] for entry in phases[native_crate].values()]))
    before, after = observations
    if before[1] != after[1] or any(a > b for a, b in zip(before[2], after[2], strict=True)):
        return None
    return dict(file=name, kind='retained-runtime-selection-copies',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                test_owners=[before[3], after[3]], production_callers=[before[4], after[4]],
                summary_credit=[0, 0], mapped_credit=[0, 0])


def retained_budgeted_reader_copies(name, sides, indexes, inventory_for_side, work):
    """Verify unchanged Read coverage across the additional archive decoders."""
    container = tuple('impl < R : Read > Read for BudgetedReader < R >'.split())
    signature = tuple('fn read ( & mut self , buf : & mut [ u8 ] ) -> std :: io :: Result < usize >'.split())
    observations = []
    for side, ((source, counts, owners), index) in enumerate(zip(sides, indexes, strict=True)):
        inventory = inventory_for_side(side)
        if inventory is None or not 1 <= len(owners) <= 256:
            return None
        code, rows = inventory[:2]
        _construct_charge(work, len(rows) + sum(len(owner['regions']) + len(owner['name']) for owner in owners))
        definitions = [row for row in rows if row['kind'] == 'fn' and row['header'] == signature]
        scopes = [row for row in rows if row['kind'] == 'impl' and row['header'] == container
                  and code.parents[row['opening']] is None]
        if len(definitions) != 1 or len(scopes) != 1:
            return None
        method, = definitions
        if code.parents[method['opening']] != scopes[0]['opening']:
            return None
        first, begin, last, end = code.region(method['first'], method['end'])
        inventory_owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['regions']) + 1 for owner in inventory_owners))
        touching = [owner for owner in inventory_owners if any(r[0] <= last and first <= r[2] for r in owner['regions'])]
        roots = [owner for owner in touching if owner['name'].startswith('_RNvX')]
        if {id(owner) for owner in roots} != {id(owner) for owner in owners}:
            return None
        symbols = tuple(owner['name'] for owner in touching)
        _construct_charge(work, sum(len(symbol) + 1 for symbol in symbols))
        if any(not symbol.startswith(('_RNvX', '_RNCNvX')) for symbol in symbols):
            return None
        try:
            labels, decoder = demangle_rust_symbols(symbols)
        except ValueError:
            return None
        groups = {}; layouts = set(); projection = Counter()
        copies = {}
        observer = _ObserverWork(work)
        for owner in touching:
            symbol = owner['name']; hits = owner['count']; regions = owner['regions']
            if (index.name_counts[symbol] != 1 or not 0 <= hits < COUNTER_LIMIT
                    or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                    or owner.get('branches') or owner.get('mcdc_records')
                    or any(r[5:] != [0, 0, 0] or not (first, begin) <= tuple(r[:2]) < tuple(r[2:4]) <= (last, end)
                           or not 0 <= r[4] < COUNTER_LIMIT for r in regions)):
                return None
            label = labels[symbol]
            parent, marker, ordinal = label.partition('::{closure#')
            if (bool(marker) != symbol.startswith('_RNCNvX')
                    or marker and re.fullmatch(r'[0-9]{1,3}\}', ordinal) is None):
                return None
            members = copies.setdefault(parent, {})
            role = int(ordinal[:-1]) if marker else -1
            if role in members:
                return None
            members[role] = owner
        _construct_charge(work, method['end'] - method['opening'] + 1)
        closures = sum(code.words[token - 3:token + 1] == ['|', '_', '|', '{']
                       for token in range(method['opening'] + 1, method['end']))
        for parent, members in copies.items():
            label = re.sub(r'\[[0-9a-f]+\]', '', parent)
            if (not label.startswith('<omg_lib::runtimes::common::BudgetedReader<')
                    or not label.endswith('> as std::io::Read>::read')
                    or set(members) != set(range(-1, closures))):
                return None
            if any(owner['count'] > members[-1]['count'] for owner in members.values()):
                return None
            layout = []; states = []; regions = []
            for _, owner in sorted(members.items()):
                slots, hits = fragment_region_states(owner, first, last, source, work)
                layout.append(slots)
                states.extend((int(owner['count'] > 0), *hits))
                regions.extend(owner['regions'])
            groups.setdefault(label, []).append(tuple(states))
            layouts.add(tuple(layout))
            projection.update(_owner_line_counts({'regions': regions}, observer))
        _construct_charge(work, last - first + 1)
        expected = {line: counts[line] for line in range(first, last + 1) if line in counts}
        if len(layouts) != 1 or not expected or projection != expected:
            return None
        observations.append((source[first - 1:last], next(iter(layouts)), groups, sorted(expected), decoder))
    before, after = observations
    if before[:2] != after[:2] or before[4] != after[4] or len(before[3]) != len(after[3]):
        return None
    original, current = before[2], after[2]
    added = current.keys() - original.keys()
    if not added or original.keys() - current.keys():
        return None
    # Each new decoder must actually exercise one of the already observed read
    # paths. I/O failure at the decoder and impossible usize conversion remain
    # observable separately, even when the Read implementation is unchanged.
    known_states = {state for values in original.values() for state in values if state[0]}
    if any(state not in known_states for role in added for state in current[role]):
        return None
    matching = {}
    for role, states in original.items():
        _construct_charge(work, len(states) * len(current[role]) * len(states[0]))
        match = compiled_hit_state_matching(states, current[role])
        if match is None:
            return None
        matching[role] = match
    return dict(file=name, kind='retained-budgeted-reader-copies',
                pairs=[list(pair) for pair in zip(before[3], after[3], strict=True)],
                base_states=original, head_states=current, instance_matching=matching,
                added_consumers=sorted(added), decoder=before[4])
