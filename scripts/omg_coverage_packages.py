"""Compare coverage of Arch package operations, OSV requests and SBOM records."""

import bisect

from omg_coverage_evidence import COUNTER_LIMIT, _ObserverWork, _construct_charge
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, nominal_method_path,
    plain_rust_function_symbol, rust_same_crate_backref,
)
from omg_coverage_owners import _owner_line_counts
from omg_coverage_rust import _construct_ancestors


def arch_package_manager_symbol(symbol, method):
    crate = ('crate', 'omg_lib')
    managers = ('type', crate, ('package_managers', ''))
    namespace = ('type', managers, ('arch', ''))
    parent = ('type', namespace, ('ArchPackageManager', ''))
    trait = ('type', ('type', managers, ('traits', '')), ('PackageManager', ''))
    shape = nominal_method_path(symbol)
    if (shape is not None and shape.kind=='X' and shape.namespace==namespace and shape.self_type==parent
            and shape.trait==trait and shape.method==(method,'') and shape.callbacks in ((), ('',), ('',''))):
        return shape
    return None


def retained_arch_audit_entry(sides, work):
    """Observe the Arch audit wrapper and its two future entries in every copy."""
    evidence = []
    for source, counts, group, owners, names, inventory, line in sides:
        code, rows = inventory[:2]
        start = bisect.bisect_left(code.starts,code.offsets[line-1])
        opening = code.parents[start]
        _construct_charge(work,len(rows)*2+len(code.starts).bit_length())
        functions = [row for row in rows if row['kind']=='fn' and row['opening']==opening and
                     row['header'][:2]==('fn','security_audit')]
        if (len(functions)!=1 or start!=opening+1 or code.words[start:start+16] !=
                ['Some','(','Box','::','pin','(','async','move','{','use','anyhow','::','Context',';','async','{']):
            return None
        if not any(row['kind']=='impl' and row['opening']==code.parents[opening] and
                row['header']==('impl','PackageManager','for','ArchPackageManager') for row in rows):
            return None
        slots = (code.region(start+2,start+4),code.region(start+8,start+8),code.region(start+15,start+15))
        selected_lines = (line,slots[-1][0])
        roots = {id(owner) for owner in group[2]}
        seen_roots = set(); copies = {}; raw = []
        if not 1<=len(roots)<=16:
            return None
        for owner in owners:
            symbol = owner['name']
            _construct_charge(work,2*len(owner['regions'])+1)
            touching = [r for r in owner['regions'] if any(r[0]<=number<=r[2] for number in selected_lines)]
            if not touching:
                continue
            _construct_charge(work,len(symbol)+len(touching)+1)
            shape = arch_package_manager_symbol(symbol,'security_audit')
            if shape is None or names[symbol]!=1 or owner.get('branches') or owner.get('mcdc_records'):
                return None
            depth = len(shape.callbacks)
            count = owner['count']
            if (not 0<=count<COUNTER_LIMIT or touching != [[*slots[depth],count,0,0,0]]
                    or (depth==0) != (id(owner) in roots)):
                return None
            roles = copies.setdefault(shape.copy_identity,{})
            if depth in roles:
                return None
            roles[depth] = (symbol,count,owner['filenames'])
            if depth==0:
                seen_roots.add(id(owner))
            raw.extend(touching)
        if seen_roots!=roots or len(copies)!=len(roots) or any(
                roles.keys()!={0,1,2} or roles[0][1:]!=roles[1][1:]
                or roles[1][1]<roles[2][1] or roles[1][2]!=roles[2][2] for roles in copies.values()):
            return None
        if _owner_line_counts({'regions':raw},_ObserverWork(work))!={number:counts.get(number) for number in selected_lines}:
            return None
        evidence.append((functions[0]['header'],selected_lines,
                         [tuple(roles[depth][:2] for depth in (0,1,2)) for roles in copies.values()]))
    base, head = evidence
    if (base[0]!=head[0] or len(base[2])!=len(head[2]) or any(hits<=0 for copy in head[2] for _,hits in copy)):
        return None
    return dict(kind='retained-arch-audit-entry',pairs=[list(pair) for pair in zip(base[1],head[1],strict=True)],
                compiled_entries=[base[2],head[2]],summary_credit=[0,0],mapped_credit=[0,0])


def retained_arch_advisory_await(sides, work, *, finish=False):
    """Observe the audit's advisory wait after its migration to prepared admission."""
    scanner = 'crate::core::security::vulnerability::VulnerabilityScanner::new()'
    evidence = []
    for modern,(source,counts,group,owners,names,line) in enumerate(sides):
        operation = ['                let operation = '+scanner, '                    .assess_arch_operation(',
                     '                        &before,',
                     '                        crate::core::security::vulnerability::AssessmentUse::Admission,',
                     '                    )'] if modern else [
                         '                let advisories = '+scanner, '                    .fetch_alsa_issues()']
        if finish:
            tail = ['                Ok(result)','            }','            .await',
                    '            .context("Failed to query native security advisories")']
            if modern:
                tail.insert(0,'                operation.validate_now()?;')
            if line+1>group[1] or source[line+1-len(tail):line+1]!=tail:
                return None
            selected = (line,line+1)
            roles = ('',)
            slots = [(line,14,line,19),(line+1,14,line+1,21)]
        else:
            first = line-len(operation)
            if first<group[0] or source[first-1:line]!=[*operation,'                    .await?;']:
                return None
            _construct_charge(work,sum(len(text)+1 for text in operation))
            selected = (line,)
            roles = ('','')
            slots = [(first,operation[0].index(scanner)+1,line,27),(line,27,line,28)]
        roots = {}
        for owner in group[2]:
            shape = arch_package_manager_symbol(owner['name'],'security_audit')
            if shape is None or shape.callbacks or shape.copy_identity in roots:
                return None
            roots[shape.copy_identity] = owner
        observed = {}; raw = []
        for owner in owners:
            _construct_charge(work,len(owner['regions'])+1)
            touching = [r for r in owner['regions'] if any(r[0]<=number<=r[2] for number in selected)]
            if not touching:
                continue
            symbol = owner['name']
            shape = arch_package_manager_symbol(symbol,'security_audit')
            if (shape is None or shape.callbacks!=roles or shape.copy_identity not in roots
                    or shape.copy_identity in observed or names[symbol]!=1
                    or owner['filenames']!=roots[shape.copy_identity]['filenames']
                    or owner.get('branches') or owner.get('mcdc_records') or len(touching)!=2):
                return None
            counts_at_slots = [row[4] for row in touching]
            entered, completed = counts_at_slots
            # An entered await can suspend without reaching the following context call.
            if (any(tuple(row[:4])!=slot or row[5:]!=[0,0,0] for row,slot in zip(touching,slots,strict=True))
                    or not 0<=completed<=entered<=owner['count']<COUNTER_LIMIT
                    or finish and (entered!=owner['count'] or entered>0 and completed==0)
                    or not modern and any(counts_at_slots)):
                return None
            observed[shape.copy_identity] = (symbol,counts_at_slots)
            raw.extend(touching)
        projection = _owner_line_counts({'regions':raw},_ObserverWork(work))
        if (not roots or observed.keys()!=roots.keys() or
                any(number not in projection or projection[number]!=counts.get(number) for number in selected)):
            return None
        evidence.append((selected,list(observed.values())))
    base,head = evidence
    if len(base[1])!=len(head[1]) or not any(counts[0]>0 for _,counts in head[1]):
        return None
    return dict(kind='retained-arch-advisory-finish' if finish else 'retained-arch-advisory-await',
                pairs=[list(pair) for pair in zip(base[0],head[0],strict=True)],
                compiled_waits=[base[1],head[1]],summary_credit=[0,0],mapped_credit=[0,0])


def retained_arch_install_prelude(sides, work):
    """Close the raw copy inventory for preparation, empty input and validation."""
    prelude = ['        let packages = packages.to_vec();','        Box::pin(async move {',
               '            if packages.is_empty() {','                return Ok(());','            }',
               '            crate::core::security::validate_package_names_or_files(&packages)?;']
    evidence = []
    for source,counts,group,owners,names,line in sides:
        first,last = line-1,line+4
        if not group[0]<=first<=last<=group[1] or source[first-1:last]!=prelude:
            return None
        slots = [[(0,13,21),(0,24,32),(0,33,39),(1,9,17)],
                 [(1,29,30),(2,16,24),(2,25,33),(3,24,30),(4,13,14),(5,13,67),(5,68,77),(5,78,79)]]
        copies = {}; raw = []
        roots = {id(owner) for owner in group[2]}
        seen_roots = set()
        _construct_charge(work,sum(len(text)+1 for text in prelude))
        for owner in owners:
            _construct_charge(work,len(owner['regions'])+1)
            touching = [r for r in owner['regions'] if r[0]<=last and r[2]>=first]
            if not touching:
                continue
            name = owner['name']
            shape = arch_package_manager_symbol(name,'install')
            if shape is None or len(shape.callbacks)>1 or names[name]!=1 or owner.get('branches') or owner.get('mcdc_records'):
                return None
            depth = len(shape.callbacks)
            call_count = owner['count']
            measured = [r[4] for r in touching]
            if (len(measured)!=len(slots[depth]) or (id(owner) in roots)!=(depth==0)
                    or any(not 0<=hit<=call_count<COUNTER_LIMIT for hit in measured)
                    or touching!=[[first+i,a,first+i,b,hit,0,0,0] for (i,a,b),hit in zip(slots[depth],measured,strict=True)]):
                return None
            if depth==1:
                if (measured[:3]!=[call_count]*3 or measured[3]+measured[4]!=call_count
                        or measured[4:7]!=[measured[4]]*3 or measured[7]>measured[4]):
                    return None
            else:
                if measured!=[call_count]*4:
                    return None
                seen_roots.add(id(owner))
            roles = copies.setdefault(shape.copy_identity,{})
            if depth in roles:
                return None
            roles[depth] = (call_count,owner['filenames'],measured)
            raw.extend(touching)
        if (not roots or roots!=seen_roots or len(copies)!=len(roots)
                or any(roles.keys()!={0,1} or roles[0][:2]!=roles[1][:2] for roles in copies.values())):
            return None
        if _owner_line_counts({'regions':raw},_ObserverWork(work))!={i:counts.get(i) for i in range(first,last+1)}:
            return None
        evidence.append((first,list(copies),[tuple(hit>0 for depth in (0,1) for hit in roles[depth][2])
                                           for roles in copies.values()]))
    base,head = evidence
    matching = compiled_hit_state_matching(base[2],head[2],[base[1],head[1]])
    if matching is None:
        return None
    return dict(kind='retained-arch-install-prelude',pairs=[[base[0]+i,head[0]+i] for i in range(len(prelude))],
                role_matching=matching,compiled_states=[base[2],head[2]],summary_credit=[0,0],mapped_credit=[0,0])


def retained_osv_request(sides, work):
    """Observe the same request fields before and after extracting the OSV scan."""
    observations = []
    for modern, (source, counts, inventory, owners, copies, first) in enumerate(sides):
        code = inventory[0]
        _construct_charge(work, len(code.starts).bit_length() + 45)
        start = bisect.bisect_left(code.starts, code.offsets[first-1])
        ecosystem = 'ecosystem : ecosystem . to_owned ( )' if modern else 'ecosystem'
        version = 'version . to_owned ( )' if modern else 'version_str'
        request = (f'let mut request = OsvRequest {{ package : OsvPackage {{ '
                   f'name : name . to_string ( ) , {ecosystem} , }} , '
                   f'version : {version} , page_token : None , }} ;').split()
        if code.words[start:start+len(request)] != request:
            return None
        last = code.position(code.ends[start+len(request)-1])[0]
        if last != first+7 or not copies:
            return None
        slots = [(1,2),(4,len(request)-2),(8,code.pairs[start+9]-start),(12,12)]
        if modern:
            offset = request.index('version') + 2
            slots.append((offset,offset))
        expected = {code.region(start+a,start+b) for a,b in slots}
        name_call = code.region(start+14,start+14)
        bodies = {id(copy.body): copy for copy in copies}
        if len(bodies) != len(copies):
            return None
        observed = {}; raw = []
        for owner in owners:
            _construct_charge(work, len(owner['regions']))
            selected = [r for r in owner['regions'] if r[0] <= last and first <= r[2]]
            if not selected:
                continue
            key = id(owner)
            if key not in bodies or key in observed or owner.get('branches') or owner.get('mcdc_records'):
                return None
            hits = selected[0][4]
            spans = {tuple(row[:4]) for row in selected}
            if (len(selected) != len(spans) or spans - {name_call} != expected
                    or not 0 <= hits <= owner['count'] < COUNTER_LIMIT
                    or any(row[4:] != [hits,0,0,0] for row in selected)):
                return None
            observed[key] = (int(hits > 0), int(name_call in spans))
            raw.extend(selected)
        if observed.keys() != bodies.keys() or not all(active for active, _ in observed.values()):
            return None
        projection = _owner_line_counts({'regions': raw}, _ObserverWork(work))
        if projection != {i:counts[i] for i in range(first,last+1) if i in counts}:
            return None
        observed_lines = {offset:source[first+offset-1] for offset in (0,1,2,4,6,7)
                          if projection.get(first+offset,0)>0}
        observations.append((first, observed_lines, [
            dict(constructor=copy.constructor['name'], body=copy.body['name'],
                 state=[int(copy.constructor['count']>0), int(copy.body['count']>0), *observed[id(copy.body)]])
            for copy in copies]))
    (first, old, left), (start, new, right) = observations
    matching = compiled_hit_state_matching([x['state'] for x in left], [x['state'] for x in right])
    if old != new or not old or matching is None:
        return None
    return dict(kind='retained-osv-request', pairs=[[first+i,start+i] for i in sorted(old)],
                async_copies=dict(base=left,head=right), instance_matching=matching,
                summary_credit=[0,0], mapped_credit=[0,0])


def retained_sbom_metadata(sides, work):
    """Observe the same record fields around the changed advisory properties."""
    evidence = []
    for source, counts, group, owners, names, inventory, line in sides:
        code = inventory[0]
        _construct_charge(work, len(code.starts).bit_length() * 2)
        start = bisect.bisect_left(code.starts, code.offsets[line-1])
        outer = code.parents[start]
        if (outer is None or code.words[outer-2:outer+2] != ['(', 'Sbom', '{', 'bom_format']
                or code.words[outer-3] != 'Ok'):
            return None
        close = code.pairs[outer]
        _construct_charge(work, close - start + 1)
        component = [i+4 for i in range(start,close) if code.words[i:i+5] ==
                     ['component', ':', 'Some', '(', 'SbomComponent']]
        if len(component) != 1:
            return None
        record = component[0] + 1
        if code.words[record] != '{':
            return None
        component_end = code.pairs[record]
        properties = [i for i in range(record+1,component_end) if code.parents[i]==record
                      and code.words[i:i+2]==['properties',':']]
        if len(properties) != 1 or code.words[component_end:component_end+5] != ['}',')',',','manufacture',':']:
            return None
        last = code.position(code.starts[properties[0]])[0] - 1
        suffix = code.position(code.starts[component_end+3])[0]
        if not line < last < suffix < group[1]:
            return None
        ranges = ((line,last), (suffix,group[1]))
        assigned = {}; raw = []
        roots = {id(root) for root in group[2]}
        for owner in owners:
            _construct_charge(work,2*len(owner['regions'])+1)
            regions = [r for r in owner['regions'] if any(r[0]<=end and start<=r[2] for start,end in ranges)]
            if not regions:
                continue
            symbol = owner['name']; shape = plain_rust_function_symbol(symbol)
            _construct_charge(work,len(symbol)+len(regions)*(len(regions).bit_length()+1))
            if (id(owner) not in roots or symbol in assigned or names[symbol]!=1
                    or shape is None or shape.identifiers!=('omg_lib','core','security','sbom_shared','compose')
                    or owner.get('branches') or owner.get('mcdc_records')
                    or any(not any(start<=r[0]<=r[2]<=end for start,end in ranges)
                           or r[5:]!=[0,0,0] or not 0<=r[4]<COUNTER_LIMIT
                           or r[4] and not owner['count'] for r in regions)):
                return None
            slots=sorted(((segment,a-start,b,c-start,d), int(hits>0))
                         for segment,(start,end) in enumerate(ranges) for a,b,c,d,hits,*_ in regions if start<=a<=end)
            geometry, states = zip(*slots,strict=True)
            if len(set(geometry)) != len(geometry):
                return None
            assigned[symbol] = (geometry,states)
            raw.extend(regions)
        if not roots or len(assigned) != len(roots):
            return None
        projection = _owner_line_counts({'regions':raw},_ObserverWork(work))
        _construct_charge(work,sum(end-start+1 for start,end in ranges))
        if projection != {i:counts[i] for start,end in ranges for i in range(start,end+1) if i in counts} or not counts.get(line,0):
            return None
        observed = [(segment,i-start) for segment,(start,end) in enumerate(ranges)
                    for i in range(start,end+1) if i in projection]
        evidence.append(([source[first-1:end] for first,end in ranges], observed, assigned, ranges))
    old,new = evidence
    if old[:2]!=new[:2]:
        return None
    geometries = {geometry for side in evidence for geometry,_ in side[2].values()}
    if len(geometries)!=1:
        return None
    matching = compiled_hit_state_matching(*[[states for _,states in side[2].values()] for side in evidence],
                                           [list(side[2]) for side in evidence])
    if matching is None:
        return None
    return dict(kind='retained-sbom-metadata', pairs=[[old[3][segment][0]+i,new[3][segment][0]+i]
                                                      for segment,i in old[1]],
                geometry=list(geometries)[0], owners=[list(side[2]) for side in evidence], role_matching=matching)


def retained_sbom_push(sides, work, vulnerability=False):
    """Match the retained record fields and their complete callback forest."""
    witnesses = []
    receiver, record_type, loop_variable, callback_field, depths = (
        ('vulnerabilities', 'SbomVulnerability', 'finding', 'advisories', (0,1,2)) if vulnerability else
        ('components', 'SbomComponent', 'package', 'licenses', (0,1)))
    iterable = 'findings' if vulnerability else 'installed'
    for modern, (source, counts, group, owners, names, inventory, line) in enumerate(sides):
        code = inventory[0]
        _construct_charge(work, len(code.starts).bit_length())
        start = bisect.bisect_left(code.starts, code.offsets[line - 1])
        if code.words[start:start+5] != [receiver, '.', 'push', '(', record_type]:
            return None
        scope = code.parents[start]
        record = start + 5
        closing = code.pairs.get(record)
        if (scope is None or code.words[scope-4:scope+1] != ['for', loop_variable, 'in', iterable, '{']
                or code.words[record] != '{' or closing is None or code.pairs[start+3] != closing+1
                or code.words[closing-1:closing+3] != [',','}',')',';']):
            return None
        _construct_charge(work, closing - start + 1)
        field = None
        if vulnerability:
            changed = max((i+1 for i in range(record+1,closing-1) if code.parents[i] == record
                           and code.words[i] == ','), default=record+1)
            if (modern and code.words[changed:closing] != ['properties',',']
                    or not modern and code.words[changed:changed+4] != ['properties',':','finding','.']):
                return None
            high = (code.position(code.starts[changed])[0],1)
            last = high[0]-1
        else:
            value = ['Some', '(', 'properties', ')'] if modern else ['None']
            changed = closing - len(value) - 3
            if code.words[changed:closing] != ['properties', ':', *value, ',']:
                return None
            field = code.region(changed+2, closing-2)
            high = code.region(start, closing+2)[2:]
            last = high[0]
        fields = [i for i in range(record+1, changed) if code.parents[i] == record
                  and code.words[i:i+2] == [callback_field, ':']]
        if len(fields) != 1:
            return None
        callback_start, = fields
        callback_end = next((i for i in range(callback_start+2, changed) if code.parents[i] == record
                             and code.words[i] == ','), None)
        if callback_end is None:
            return None
        callback_span = code.region(callback_start+2, callback_end-1)
        entry = {code.region(start, start), code.region(start+2, start+2)}
        low = code.region(start, closing+2)[:2]
        roots = group[2]
        normal = ('omg_lib', 'core', 'security', 'sbom_shared', 'compose')
        parts = {root['name']: plain_rust_function_symbol(root['name']) for root in roots}
        if (not 1 <= len(roots) <= 16 or len(parts) != len(roots)
                or any(shape is None or shape.identifiers != normal for shape in parts.values())):
            return None
        records = {}
        raw = []
        for owner in owners:
            _construct_charge(work, len(owner['regions']) + 1)
            touching = [r for r in owner['regions'] if tuple(r[:2]) < high and low < tuple(r[2:4])]
            if not touching:
                continue
            symbol = owner['name']
            parents = [(root, depth) for root in roots for depth in depths if
                       (root is owner if depth == 0 else direct_rust_callback_symbol(
                           symbol, root['name'], parts[root['name']].modules, depth))]
            _construct_charge(work, len(depths)*len(roots)*(len(symbol)+1) + 4*len(touching))
            if len(parents) != 1 or names[symbol] != 1 or owner.get('branches') or owner.get('mcdc_records'):
                return None
            (parent, depth), = parents
            geometry = {tuple(row[:4]): row[4] for row in touching}
            hits = touching[0][4]
            if (len(geometry) != len(touching) or owner['filenames'] != parent['filenames']
                    or not 0 <= hits < COUNTER_LIMIT or (hits and not parent['count'])
                    or any(row[4:] != [hits, 0, 0, 0] or not low <= tuple(row[:2]) < tuple(row[2:4]) <= high
                           for row in touching)):
                return None
            if (depth==0 and (not entry <= geometry.keys() or field is not None and field not in geometry)
                    or depth>0 and (touching != owner['regions'] or hits != owner['count']
                        or any(not callback_span[:2] <= span[:2] < span[2:] <= callback_span[2:]
                               for span in geometry))):
                return None
            key = parent['name'], depth
            if key in records:
                return None
            retained = sorted((a-line,b,c-line,d) for a,b,c,d in geometry.keys() - {field})
            records[key] = (tuple(retained), bool(hits), symbol)
            raw.extend(touching)
        if records.keys() != {(root['name'], depth) for root in roots for depth in depths}:
            return None
        projection = _owner_line_counts({'regions': raw}, _ObserverWork(work))
        _construct_charge(work, last - line + 1)
        if projection != {i: counts[i] for i in range(line, last+1) if i in counts} or not counts.get(line, 0):
            return None
        property_line = field[0] if field is not None else None
        retained_lines = {i-line for i in projection if i != property_line}
        source_lines = tuple(source[i-1] for i in range(line, last+1) if i != property_line)
        witnesses.append((tuple(code.words[start:changed]), source_lines, retained_lines, records, line))
    old, new = witnesses
    if old[:3] != new[:3]:
        return None
    instances = []
    identities = []
    geometries = []
    for _, _, _, records, _ in witnesses:
        parents = [name for name, depth in records if depth==0]
        geometries.extend(tuple(records[name, depth][0] for depth in depths) for name in parents)
        instances.append([tuple(records[name, depth][1] for depth in depths) for name in parents])
        identities.append(parents)
    if any(geometry != geometries[0] for geometry in geometries):
        return None
    matching = compiled_hit_state_matching(*instances, identities)
    if matching is None:
        return None
    return dict(kind='retained-sbom-record-push', record=record_type,
                pairs=[[old[4]+offset,new[4]+offset] for offset in sorted(old[2])],
                role_matching=matching, geometry=geometries[0], instances=instances,
                owners=[[entry[2] for entry in witness[3].values()] for witness in witnesses])


_ALPM_REPLACE_ANCHOR = ('alpm','::','Question','::','Replace','(','q',')','=>')
_ALPM_CALLBACK_CAPTURE = (
    ('Arc','::','clone','(','refusals',')',',','|','question',',','refusals','|'),
    ('(','Arc','::','clone','(','refusals',')',',','policy',')',',',
     '|','question',',','(','refusals',',','policy',')','|'),
)


def alpm_replacement_scope(source, inventory, groups, first, last, side, work):
    code,rows=inventory[:2]
    _construct_charge(work,len(rows)+len(code.starts).bit_length())
    start=bisect.bisect_left(code.starts,code.offsets[first-1])
    branch=('let','confirmed','=','if','auto_accept','{','true','}','else')
    if tuple(code.words[start:start+len(branch)])!=branch or code.position(code.starts[start+6])[0]!=last:
        return None
    arm,match,opening,arguments,function_open,*extra=_construct_ancestors(code,start,work)+[None]*5
    if None in (arm,match,opening,arguments,function_open) or any(item is not None for item in extra):
        return None
    candidates={row['opening']:row for row in rows if row['opening'] in (arm,match,function_open)}
    if len(candidates)!=3:
        return None
    function=candidates[function_open]
    if (candidates[arm]['header']!=_ALPM_REPLACE_ANCHOR
            or candidates[match]['header']!=('match','question','.','question','(',')')
            or function['kind']!='fn' or function['header'][0]!='fn'):
        return None
    call=arguments-3; close=code.pairs[opening]
    if (code.words[call:arguments+1]!=['alpm','.','set_question_cb','(']
            or tuple(code.words[arguments+1:opening])!=_ALPM_CALLBACK_CAPTURE[side]
            or code.pairs[arguments]!=close+1 or code.words[close+1:close+3]!=[')',';']):
        return None
    header=function['header']
    if header[2:9]!=('(','alpm',':','&','alpm','::','Alpm'):
        return None
    root_span=(code.position(code.starts[function['first']])[0],code.position(code.ends[function['end']])[0])
    _construct_charge(work,len(groups)+function['end']-function_open+1)
    roots=[group for group in groups.values() if group[:2]==root_span]
    if len(roots)!=1:
        return None
    scopes=[]; nest=('.','map','(','|','package','|','package','.','name','(',')','.','to_string','(',')',')')
    for token in range(opening+1,close):
        if code.words[token:token+3]==['.','map','('] and tuple(code.words[token:token+len(nest)])==nest:
            scopes.append([code.region(token+6,token+10),code.region(token+12,token+12)])
    if len(scopes)!=2:
        return None
    wrapper=None
    if side:
        _construct_charge(work,len(rows))
        witnesses=[row for row in rows if row['kind']=='fn' and row['header'][:8]==
                   ('#','[','cfg','(','test',')',']','fn') and code.parents[row['opening']] is None
                   and code.words[row['opening']+1:row['end']]==[
                       header[1],'(','alpm',',','refusals',',','TransactionPolicy','::','Standard',')']]
        if len(witnesses)!=1 or header[-7:]!=('policy',':','TransactionPolicy',',',')','->','ProgressTask'):
            return None
        wrapper=witnesses[0]['header'][7:]
        if (header[0],wrapper[1],*header[2:-7],*header[-3:])!=wrapper:
            return None
    return (header,wrapper,roots[0],code.region(call,close+2),code.region(opening,close),
            [code.region(call,call),code.region(call+2,call+2)],scopes,
            [code.region(token,token) for token in (start+1,start+4,start+6)])


def retained_alpm_replace_branch(sides, inventories, names, groups, work):
    source_claims=[]; copy_receipts=[]; copy_states=[]
    for side,(source,inventory,counts,first,last) in enumerate(sides):
        claim=alpm_replacement_scope(source,inventory,groups[side],first,last,side,work)
        if claim is None:
            return None
        header,wrapper,group,statement,closure,registrations,nesting,slots=claim
        low,high=statement[:2],statement[2:]
        source_claims.append((header,wrapper,group[:2]))
        owners=inventories[side]; _construct_charge(work,len(owners))
        touching={}
        for owner in owners:
            _construct_charge(work,len(owner['regions']))
            selected=[r for r in owner['regions'] if tuple(r[:2])<high and low<tuple(r[2:4])]
            if selected:
                _construct_charge(work,len(owner['name'])+len(selected))
                if (names[side][owner['name']]!=1 or owner.get('branches') or owner.get('mcdc_records')
                        or any(r[5:]!=[0,0,0] or not low<=tuple(r[:2])<tuple(r[2:4])<=high
                               or not 0<=r[4]<COUNTER_LIMIT for r in selected)):
                    return None
                touching[owner['name']]=owner,selected
        vectors=[]; raw=[]; copy_evidence=[]
        if not 1<=len(group[2])<=16:
            return None
        for root in group[2]:
            symbol=root['name']; shape=plain_rust_function_symbol(symbol)
            prefix='_RNC'+symbol[2:]
            _construct_charge(work,4*len(symbol)+1)
            if (shape is None or shape.identifiers!=('omg_lib','package_managers','alpm_ops',header[1])
                    or not 0<=root['count']<COUNTER_LIMIT):
                return None
            member=touching.pop(symbol,None)
            if member is None or member[0] is not root:
                return None
            root_slots=member[1]
            _construct_charge(work,3*len(root_slots))
            if (any([r[4] for r in root_slots if tuple(r[:4])==marker]!=[root['count']] for marker in registrations)
                    or any(r[0]<=last and (r[2]>first or r[2]==first and r[3]>1) for r in root_slots)):
                return None
            child_key=prefix+'0'+rust_same_crate_backref(shape.modules,1)
            member=touching.pop(child_key,None)
            if member is None or not direct_rust_callback_symbol(child_key,symbol,shape.modules):
                return None
            child,child_slots=member
            _construct_charge(work,3*len(child_slots))
            if (len(child_slots)!=len(child['regions']) or child['filenames']!=root['filenames']
                    or not 0<=child['count']<COUNTER_LIMIT
                    or (*min(tuple(r[:2]) for r in child_slots),*max(tuple(r[2:4]) for r in child_slots))!=closure):
                return None
            entry=(*closure[:2],closure[0],closure[1]+1)
            observed=[r for r in child_slots if r[0]<=last and (r[2]>first or r[2]==first and r[3]>1)]
            if ([r[4] for r in child_slots if tuple(r[:4])==entry]!=[child['count']]
                    or [tuple(r[:4]) for r in observed]!=slots):
                return None
            descendants=[]
            for ordinal,expected in zip(('00','0s_0'),nesting):
                key='_RNCNC'+symbol[2:]+ordinal+rust_same_crate_backref(shape.modules,2)
                member=touching.pop(key,None)
                if member is None or not direct_rust_callback_symbol(key,symbol,shape.modules,2):
                    return None
                nested,cells=member
                if (nested['filenames']!=root['filenames'] or len(cells)!=len(nested['regions'])
                        or [tuple(r[:4]) for r in cells]!=expected
                        or any(r[0]<=last and (r[2]>first or r[2]==first and r[3]>1) for r in cells)):
                    return None
                descendants.append(key)
            raw.extend(observed)
            vectors.append(tuple(bool(row[4]) for row in observed))
            copy_evidence.append(dict(root=symbol,child=child_key,descendants=descendants,regions=observed))
        if touching or _owner_line_counts({'regions':raw},_ObserverWork(work))!={
                line:counts[line] for line in range(first,last+1) if line in counts}:
            return None
        copy_receipts.append(copy_evidence); copy_states.append(sorted(vectors))
    if source_claims[0][0]!=source_claims[1][1] or copy_states[0]!=copy_states[1]:
        return None
    return source_claims,copy_receipts,copy_states
