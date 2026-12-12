"""Verify retained Rust record fields and their enclosing constructors."""

import bisect
from collections import Counter
import hashlib
import re

from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge, _llvm22_rows, _llvm22_segments,
)
from omg_coverage_fixtures import _RESULT_TEST_SIGNATURE, environment_result_callback
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, nominal_method_path,
    plain_rust_function_symbol,
)
from omg_coverage_owners import _owner_line_counts, compiled_owners_in_range, source_owner_span
from omg_coverage_rust import _boolean_arguments, _construct_ancestors


def tail_record_scope(code, rows, line, work, *, field_limit=8):
    token=bisect.bisect_left(code.starts,code.offsets[line-1])
    parents=_construct_ancestors(code,token,work)
    if len(parents)!=3:
        return None
    _construct_charge(work,len(rows)+len(code.starts).bit_length())
    shapes={row['opening']:row for row in rows if row['opening'] in parents}
    if len(shapes)!=3:
        return None
    record,function,implementation=(shapes[token] for token in parents)
    if (record['header']!=('Self',) or record['first']!=function['opening']+1
            or record['end']+1!=function['end']):
        return None
    arguments=_boolean_arguments(code,record['opening'])
    if not arguments or len(arguments) > field_limit:
        return None
    return record,function,implementation,arguments


def localdb_default_record_shape(code, rows, line, work):
    scope = tail_record_scope(code, rows, line, work, field_limit=12)
    if scope is None:
        return None
    record, function, implementation, arguments = scope
    if (function['header'] != ('fn', 'default', '(', ')', '->', 'Self')
            or implementation['header'] != ('impl', 'Default', 'for', 'LocalDbPackage')):
        return None
    fields = [
        'name : String :: new ( )', 'version : super :: super :: types :: zero_version ( )',
        'desc : String :: new ( )', 'install_date : String :: new ( )', 'licenses : Vec :: new ( )',
        'explicit : false', 'depends : Vec :: new ( )', 'optdepends : Vec :: new ( )', 'provides : Vec :: new ( )',
    ]
    if len(arguments) == 12:
        fields[4:4] = ['url : None', 'size : 0']
        fields.insert(7, 'groups : Vec :: new ( )')
    if len(arguments) != len(fields):
        return None
    selected = []
    _construct_charge(work, sum(end - start for start, end in arguments))
    for (start, end), declaration in zip(arguments, fields, strict=True):
        tokens = tuple(declaration.split())
        if tuple(code.words[start:end]) != tokens or code.words[end] != ',':
            return None
        number = code.position(code.starts[start])[0]
        callee_end = end - 3 if tokens[-2:] == ('(', ')') else end - 1
        mark = code.region(start + 2, callee_end)
        if mark[0] != number or mark[2] != number:
            return None
        selected.append((tokens, number, (mark,)))
    span = code.region(function['first'], function['end'])[0::2]
    if line != next(number for tokens, number, _ in selected if tokens[0] == 'licenses'):
        return None
    anchors = (code.region(function['first'], function['opening'] - 1),
               code.region(record['first'], record['end']), code.region(function['end'], function['end']))
    return span, selected, anchors, 'default'


def policy_default_record_shape(code, rows, line, work):
    scope = tail_record_scope(code, rows, line, work)
    if scope is None:
        return None
    record,function,implementation,arguments=scope
    if (function['header']!=('fn','default','(',')','->','Self')
            or implementation['header']!=('impl','Default','for','SecurityPolicy')):
        return None
    fields=[]
    for start,end in arguments:
        _construct_charge(work,end-start)
        words=tuple(code.words[start:end]); value=words[2:]
        if (len(words)<3 or words[1]!=':' or re.fullmatch(r'[A-Za-z_]\w*',words[0],re.ASCII) is None
                or code.words[end]!=','):
            return None
        if value not in (('true',),('false',)):
            path=value[:-2] if value[-3:]==('new','(',')') else value
            if (len(path)!=3 or path[1]!='::'
                    or any(re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None for word in path[::2])):
                return None
        marker=code.region(start+2,end-3 if value[-2:]==('(',')') else end-1)
        field_line=code.position(code.starts[start])[0]
        if marker[0]!=field_line or marker[2]!=field_line:
            return None
        fields.append((words,field_line,(marker,)))
    first=code.position(code.starts[function['first']])[0]
    last=code.position(code.ends[function['end']])[0]
    if (fields[0][1]!=line or len({item[0][0] for item in fields})!=len(fields)
            or [item[1] for item in fields]!=list(range(first+2,last-1))):
        return None
    anchors=(code.region(function['first'],function['opening']-1),
             code.region(record['first'],record['end']),code.region(function['end'],function['end']))
    return (first,last),fields,anchors,'default'


def scanner_record_shape(code, rows, line, work):
    scope = tail_record_scope(code, rows, line, work)
    if scope is None:
        return None
    record, function, implementation, arguments = scope
    if implementation['header'] != ('impl', 'VulnerabilityScanner'):
        return None
    header = function['header']
    if header == ('pub', 'fn', 'new', '(', ')', '->', 'Self'):
        retained = [
            (('osv_api_url', ':', '"https://api.osv.dev/v1/query"', '.', 'to_string', '(', ')'), ((2, 2), (4, 4))),
            (('osv_ecosystem_override', ':', 'None'), ((2, 2),)),
        ]
    elif header == ('pub', 'fn', 'with_osv_endpoint', '(', 'osv_api_url', ':', 'String',
                    ',', 'ecosystem', ':', 'String', ')', '->', 'Self'):
        retained = [
            (('osv_api_url',), ((0, 0),)),
            (('osv_ecosystem_override', ':', 'Some', '(', 'ecosystem', ')'), ((2, 5),)),
        ]
    else:
        return None
    fields = []
    expected = [
        (('client', ':', 'shared_client', '(', ')', '.', 'clone', '(', ')'), ((2, 4), (6, 6))),
        *retained,
    ]
    if len(arguments) == 4:
        expected.append((('arch_endpoint', ':', 'ARCH_ADVISORY_ENDPOINT', '.', 'to_owned', '(', ')'),
                         ((2, 2), (4, 4), (2, 6))))
    if len(arguments) != len(expected):
        return None
    for (start, end), (tokens, markings) in zip(arguments, expected, strict=True):
        _construct_charge(work, end - start + len(markings))
        if tuple(code.words[start:end]) != tokens or code.words[end] != ',':
            return None
        number = code.position(code.starts[start])[0]
        marks = tuple(code.region(start + lo, start + hi) for lo, hi in markings)
        if any(mark[0] != number or mark[2] != number for mark in marks):
            return None
        fields.append((tokens, number, marks))
    first = code.position(code.starts[function['first']])[0]
    last = code.position(code.ends[function['end']])[0]
    if line != fields[0][1] or [field[1] for field in fields] != list(range(first + 2, last - 1)):
        return None
    anchors = (code.region(function['first'], function['opening'] - 1),
               code.region(record['first'], record['end']), code.region(function['end'], function['end']))
    return (first, last), fields, anchors, header[2]


def retained_eager_tail_record(name, sides, indexes, work):
    records=[]; copies=[]; states=[]; refinements=[]
    scanner = name == 'src/core/security/vulnerability.rs'
    localdb = name == 'src/package_managers/pacman_db/db.rs'
    if not scanner and not localdb and name != 'src/core/security/policy.rs':
        return None
    leaf, record_type = ('vulnerability', 'VulnerabilityScanner') if scanner else ('policy', 'SecurityPolicy')
    namespace=('type',('type',('type',('crate','omg_lib'),('core','')),('security','')),(leaf,''))
    trait=None if scanner else ('type',('type',('crate','core'),('default','')),('Default',''))
    shape = scanner_record_shape if scanner else policy_default_record_shape
    if localdb:
        record_type = 'LocalDbPackage'
        namespace = ('type', ('type', ('type', ('crate', 'omg_lib'), ('package_managers', '')),
                              ('pacman_db', '')), ('db', ''))
        shape = localdb_default_record_shape
    for (_,inventory,spans,counts,line),index in zip(sides,indexes,strict=True):
        parsed=shape(*inventory[:2],line,work)
        if parsed is None:
            return None
        (first,last),fields,anchors,method=parsed
        allowed={mark:(n, i) for n,item in enumerate(fields) for i,mark in enumerate(item[2])}
        roots=[]
        owners = (compiled_owners_in_range(index, name, first, last, work, '14LocalDbPackage')
                  if localdb else index.inventories.get(name, ()))
        _construct_charge(work,len(owners))
        for owner in owners:
            span=spans.get(id(owner))
            if span is not None and (span[1]<first or span[0]>last):
                continue
            raw=owner['regions']
            _construct_charge(work,len(raw))
            if not any(r[0]<=last and (r[2]>first or r[2]==first and r[3]>1) for r in raw):
                continue
            symbol=owner['name']; _construct_charge(work,len(symbol)+len(raw)+1)
            decoded=nominal_method_path(symbol,core_default_impl=not scanner)
            hits=owner['count']
            if (span is None or span[:2]!=(first,last) or index.name_counts[symbol]!=1
                    or decoded is None or decoded.kind!=('M' if scanner else 'X') or decoded.namespace!=namespace
                    or decoded.self_type!=('type',namespace,(record_type,'')) or decoded.trait!=trait
                    or decoded.method!=(method,'') or decoded.callbacks
                    or owner.get('branches') or owner.get('mcdc_records') or not 0<=hits<COUNTER_LIMIT
                    or scanner and hits==0
                    or any(r[5:]!=[0,0,0] or r[4]!=hits for r in raw)):
                return None
            geometry={tuple(r[:4]) for r in raw}
            direct=geometry-set(anchors)
            if len(geometry)!=len(raw) or not set(anchors)<=geometry or not direct<=allowed.keys():
                return None
            roots.append((owner,decoded,tuple(sorted(allowed[mark] for mark in direct))))
        if (not 1<=len(roots)<=16 or len({item[1].copy_identity for item in roots})!=len(roots)
                or len({item[1].parent_scope for item in roots})!=1 or len({item[2] for item in roots})!=1):
            return None
        _construct_charge(work,last-first+1+sum(len(item[0]['regions']) for item in roots))
        raw=[region for owner,_,_ in roots for region in owner['regions']]
        if _owner_line_counts({'regions':raw},_ObserverWork(work))!={
                n:counts[n] for n in range(first,last+1) if n in counts}:
            return None
        scope=roots[0][1].parent_scope
        # Both scanner cohorts are wholly exercised and bound to the same
        # lexical constructor. Its impl ordinal can move between crate builds.
        records.append(((first,last),fields,(scope[0],scope[2:],method) if scanner or localdb else scope))
        copies.append([dict(name=owner['name'],count=owner['count'],regions=owner['regions']) for owner,_,_ in roots])
        states.append(sorted(item[0]['count']>0 for item in roots))
        refinements.append(roots[0][2] if scanner else tuple(n for n,_ in roots[0][2]))
    (old,left,old_scope),(new,right,new_scope)=records
    if localdb:
        old_fields = {tokens: (index, number) for index, (tokens, number, _) in enumerate(left)}
        new_fields = {tokens: (index, number) for index, (tokens, number, _) in enumerate(right)}
        if len(old_fields) != 9 or len(new_fields) != 12 or not old_fields.keys() <= new_fields.keys():
            return None
        added = [number for tokens, (_, number) in new_fields.items() if tokens not in old_fields]
        by_old_index = [new_fields[tokens][0] for tokens in old_fields]
        if (old_scope != new_scope or states[0] != states[1] or not any(states[0])
                or not {by_old_index[n] for n in refinements[0]} <= set(refinements[1])
                or any(sides[1][3].get(number, 0) <= 0 for number in added)):
            return None
        pairs = [[old[0], new[0]], [old[0] + 1, new[0] + 1],
                 *[[number, new_fields[tokens][1]] for tokens, (_, number) in old_fields.items()],
                 [old[1] - 1, new[1] - 1], [old[1], new[1]]]
        return dict(file=name, kind='retained-localdb-default-record', pairs=pairs, owners=copies,
                    instance_states=states, added_lines=added)
    additions=((('arch_endpoint', ':', 'ARCH_ADVISORY_ENDPOINT', '.', 'to_owned', '(', ')'),) if scanner else
               (('advisory_requirement',':','AdvisoryRequirement','::','Optional'),
                ('arch_advisory_repositories',':','BTreeSet','::','new','(',')')))
    field_count = 3 if scanner else 5
    if (len(left)!=field_count or len(right)!=field_count+len(additions)
            or [item[0] for item in left]!=[item[0] for item in right[:field_count]]
            or tuple(item[0] for item in right[field_count:])!=additions or old_scope!=new_scope
            or states[0]!=states[1] or not any(states[0]) or not set(refinements[0])<=set(refinements[1])
            or any(sides[1][3].get(item[1],0)<=0 for item in right[field_count:])):
        return None
    pairs=[[line,new[0]+line-old[0]] for line in range(old[0],old[1]-1)]
    pairs.extend([[old[1]-1,new[1]-1],[old[1],new[1]]])
    kind='retained-scanner-constructor-record' if scanner else 'retained-policy-default-record'
    return dict(file=name,kind=kind,pairs=pairs,owners=copies,
                instance_states=states,direct_field_indices=refinements,added_lines=[item[1] for item in right[field_count:]])


def retained_pacman_catalog_defaults(name, sides, indexes, work):
    observations = []
    for (source, inventory, counts), index in zip(sides, indexes, strict=True):
        _construct_charge(work, len(source))
        candidates = [(line, proof) for line, text in enumerate(source, 1)
                      if text == '            licenses: Vec::new(),'
                      and (proof := localdb_default_record_shape(*inventory[:2], line, work)) is not None]
        if len(candidates) != 1:
            return None
        (line, ((start, end), _, _, _)), = candidates
        owners = compiled_owners_in_range(index, name, start, end, work, '14LocalDbPackage')
        spans = {id(o): span for o in owners if (span := source_owner_span(o, name, index.files, source)) is not None}
        observations.append((source, inventory, spans, counts, line))
    return retained_eager_tail_record(name, observations, indexes, work)


_TEST_TAIL_RECORD_HEADER = ('#', '[', 'cfg', '(', 'test', ')', ']', 'fn')


def tail_record_parameters(signature, work):
    """Recognize nullary public or explicitly test-only typed constructors."""
    if signature == ('pub', 'fn', '<declaration>', '(', ')', '->', 'Self'):
        return ()
    if (signature[:8] != _TEST_TAIL_RECORD_HEADER or signature[9:10] != ('(',)
            or signature[-3:] != (')', '->', 'Self')):
        return None
    tokens = signature[10:-3]
    _construct_charge(work, sum(len(token)+1 for token in tokens)+1)
    if not tokens or len(tokens) % 4 != 3:
        return None
    parameters = []
    for offset in range(0, len(tokens), 4):
        name, colon, type_name = tokens[offset:offset+3]
        if (colon != ':' or tokens[offset+3:offset+4] not in ((), (',',))
                or any(re.fullmatch(r'[A-Za-z_]\w*', word, re.ASCII) is None for word in (name, type_name))):
            return None
        parameters.append((name,type_name))
    return tuple(parameters)


def tail_record_value_spans(code, function, record, source, parameters, work):
    """Bind a single tail record with one direct initializer per source line."""
    if (record['header'] != ('Self',)
            or record['first'] != function['opening'] + 1 or record['end'] + 1 != function['end']):
        return None
    first = code.position(code.starts[record['opening']])[0]
    last = code.position(code.starts[record['end']])[0]
    _construct_charge(work,len(source[first-1])+len(source[last-1])+2)
    if source[first-1].strip() != 'Self {' or source[last-1].strip() != '}':
        return None
    identifier = r'[A-Za-z_][A-Za-z0-9_]*'
    path = r'(?:'+identifier+r'::)*'+identifier
    pattern = re.compile(r'[ \t]*('+identifier+r'): (?P<value>'+path+r'\(\)|'
        +path+r'\.'+identifier+r'\("[A-Za-z0-9_./-]+"\)),[ \t]*', re.ASCII)
    shorthand = re.compile(r'[ \t]*('+identifier+r'),[ \t]*', re.ASCII)
    values = set(); fields = set(); roots = {type_name for _,type_name in parameters}
    bound = []; first_slot = None
    for number in range(first+1,last):
        line = source[number-1]; _construct_charge(work, len(line)+1)
        slot = shorthand.fullmatch(line) if parameters else None
        if slot is not None:
            field = slot[1]
            if field in fields:
                return None
            span = (number,slot.start(1)+1,number,slot.end(1)+1)
            if not bound:
                first_slot = span
            bound.append(field);fields.add(field)
            values.add(span)
            continue
        parsed = pattern.fullmatch(line)
        if parsed is None or parsed[1] in fields:
            return None
        fields.add(parsed[1])
        start = parsed.start('value')+1
        # LLVM paints the callee path for a direct nullary call.
        values.add((number,start,number,start+len(parsed['value'].removesuffix('()'))))
        roots.add(re.match(identifier,parsed['value'])[0])
    return (values,roots,first_slot) if values and bound == [name for name,_ in parameters] else None


def tail_record_import_context(before, after, referenced, work):
    """Ensure changed ordinary imports cannot replace a directly referenced binding."""
    if before == after:
        return True
    _construct_charge(work,2*sum(len(clause)+1 for clauses in (before,after) for clause in clauses))
    old, new = Counter(before), Counter(after)
    for clause in (old-new).keys() | (new-old).keys():
        if (clause[:1] != ('use',) or clause[-1:] != (';',)
                or any(word in ('as','self') or word in referenced or (
                    word not in ('::','{','}',',') and re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None)
                    for word in clause[1:-1])):
            return False
    return True


def retained_record_field_obligations(name, sources, counts, descriptors, inventories, grouped,
                                      replacements, work, indexes_factory, expansions):
    """Retain a closed forest across one observed record initializer change.

    The added initializer stays in the head ratios. This proves execution of retained source.
    """
    if indexes_factory is None or expansions != ([], []):
        return {}, [], set()
    pairs = {}; target_owners = {}; receipts = []; proved = set(); indexes = None
    identifier = r'[A-Za-z_][A-Za-z0-9_]*'
    addition_pattern = re.compile(r'[ \t]*(?P<field>'+identifier+r')[ \t]*:[ \t]*'
        r'(?P<value>(?:'+identifier+r'::)+'+identifier+r'(?P<call>\(\))?)[ \t]*,[ \t]*', re.ASCII)
    update_pattern = re.compile(r'[ \t]*\.\.(?P<type>[A-Z][A-Za-z_0-9]*)::default\(\)[ \t]*', re.ASCII)
    literal_field = re.compile(r'[ \t]*'+identifier+r': vec!\[(?P<value>"[A-Za-z_0-9.-]+")\.into\(\)\],[ \t]*', re.ASCII)
    unit_literal_field = re.compile(r'[ \t]*'+identifier+r': vec!\[(?P<value>"[A-Za-z_0-9.-]+")\.to_string\(\)\],[ \t]*', re.ASCII)
    module_path = name.removeprefix('src/').removesuffix('.rs').split('/')
    for prefix, left in descriptors[0].items():
        _construct_charge(work, 1)
        right = descriptors[1].get(prefix)
        if right is None or any(left[key] != right[key] for key in ('signature','attributes')):
            continue
        supported = all(row['row']['supported'] for row in (left,right))
        unit_update = left['signature'] == _RESULT_TEST_SIGNATURE[:8]
        update_test = unit_update or left['signature'] == _RESULT_TEST_SIGNATURE
        if not supported and not update_test and left['signature'][:8] != _TEST_TAIL_RECORD_HEADER:
            continue
        contexts_match = left['context'] == right['context']
        parameters = tail_record_parameters(left['signature'],work) if not contexts_match else None
        if not contexts_match and parameters is None and not update_test:
            continue
        groups = left['group'], right['group']; spans = [group[:2] for group in groups]
        if spans[1][1]-spans[1][0] != spans[0][1]-spans[0][0]+1:
            continue
        bodies = [source[first-1:last] for source,(first,last) in zip(sources,spans)]
        _construct_charge(work, 3*sum(len(line)+1 for body in bodies for line in body))
        if any(not line.isascii() for body in bodies for line in body):
            continue
        position = 0
        while position < len(bodies[0]) and bodies[0][position] == bodies[1][position]:
            position += 1
        if position >= len(bodies[1]) or bodies[0][position:] != bodies[1][position+1:]:
            continue
        if bodies[1][position] in bodies[0][max(0,position-1):position+1]:
            continue
        match = addition_pattern.fullmatch(bodies[1][position])
        update = update_pattern.fullmatch(bodies[1][position]) if match is None and update_test else None
        if update is None and (match is None or (unit_update and (not supported
                or (not contexts_match and parameters is None)))):
            continue
        added = spans[1][0]+position
        refinement = None
        if update:
            if any(descriptor['context'][0]!=(('#','[','cfg','(','test',')',']','mod','tests'),)
                   for descriptor in (left,right)):
                continue
            imports = [Counter(descriptor['context'][1]) for descriptor in (left,right)]
            changed = (imports[0]-imports[1]).keys() | (imports[1]-imports[0]).keys()
            if any(len(clause)<3 or re.fullmatch(r'use (?:'+identifier+r' :: )*'+identifier+r' ;',
                                               ' '.join(clause)) is None for clause in changed):
                continue
            referenced = {clause[-2] for clause in changed}
            if position == 0:
                continue
            last_value = (unit_literal_field if unit_update else literal_field).fullmatch(bodies[1][position-1])
            if last_value is None:
                continue
            refinement = (added-1,last_value.start('value')+1,added-1,last_value.end('value')+1)
        _construct_charge(work,len(replacements))
        related = [r for r in replacements.values() if r.get('retained_statements')
            and r['base_range'][0] <= spans[0][1] and spans[0][0] <= r['base_range'][1]]
        if (any(not (spans[0][0] <= r['base_range'][0] <= r['base_line'] <= r['base_range'][1] <= spans[0][1]
                and spans[1][0] <= r['head_range'][0] <= r['head_line'] <= r['head_range'][1] <= spans[1][1]) for r in related)):
            continue
        field = match['field'] if match else None
        records = []; phases = []; references = []; valid = True
        call = match is not None and match['call'] is not None
        if match:
            value_end = (match.start('call') if call else match.end('value'))+1
            addition = (added,match.start('value')+1,added,value_end)
        if not call and not update and (not supported or not contexts_match):
            continue
        tail_values = []; shorthand_entries = []; initializer_roots = set(); implementation = None
        if call:
            if contexts_match:
                parameters = tail_record_parameters(left['signature'],work)
            scopes = left['context'][0]
            _construct_charge(work,len(name)+len(scopes)+1)
            if (parameters is None or scopes!=right['context'][0] or len(scopes)!=1 or len(scopes[0])!=2
                    or scopes[0][0]!='impl' or any(re.fullmatch(identifier, part) is None for part in module_path)):
                continue
            implementation = scopes[0][1]
        for side,(inventory,descriptor) in enumerate(zip(inventories,(left,right))):
            code,rows = inventory[:2]; function = descriptor['row']
            _construct_charge(work, 3*len(rows)+len(code.words).bit_length()+1)
            offset_line = added if side else spans[0][0]+position
            token = bisect.bisect_left(code.starts,code.offsets[offset_line-1])
            if update:
                if token >= len(code.words) or not side and code.words[token]!='}':
                    valid=False;break
                holding = code.parents[token] if side else code.pairs.get(token)
                words = code.words[function['first']:function['end']+1]
                _construct_charge(work,len(words))
                if referenced.intersection(words):
                    valid=False;break
            elif side:
                if token >= len(code.words) or code.words[token] != field:
                    valid=False;break
                holding=code.parents[token]
            else:
                # The first old field is now the second new field, so its
                # enclosing record has exactly the same retained source bytes.
                holding=code.parents[token] if token < len(code.words) else None
            candidates=[row for row in rows if row['opening']==holding and row['supported']]
            if len(candidates)!=1 or holding is None or code.words[holding]!='{':
                valid=False;break
            record=candidates[0];header=tuple(record['header'])
            if update and len(header)==4 and header[0]=='let' and header[2]=='=':
                type_path=header[3:]
            elif len(header)>=3 and header[0]==header[2]=='|' and re.fullmatch(identifier,header[1]):
                type_path=header[3:]
            else:
                type_path=header
            if (not type_path or len(type_path)%2!=1 or re.fullmatch(r'[A-Z][A-Za-z0-9_]*',type_path[-1]) is None
                    or any(re.fullmatch(identifier,word) is None for word in type_path[::2])
                    or any(word!='::' for word in type_path[1::2])
                    or not function['opening'] < holding < record['end'] < function['end']):
                valid=False;break
            _construct_charge(work,record['end']-holding+1)
            if update:
                if type_path!=(update['type'],) or (side and (
                        code.position(code.starts[record['end']])[0]!=added+1
                        or code.words[token:record['end']]!=['.','.',update['type'],'::','default','(',')'])):
                    valid=False;break
                opening = code.parents[holding]
                if unit_update:
                    if opening!=function['opening'] or len(header)!=4 or header[0]!='let' or header[2]!='=':
                        valid=False;break
                    records.append(record);phases.append([]);continue
                callback = next((row for row in rows if row['opening']==opening),None)
                if opening is None or callback is None or not environment_result_callback(code,function,callback):
                    valid=False;break
                records.append(record);phases.append([(callback,'block')]);continue
            if side and (code.position(code.starts[holding])[0]!=added-1 or token!=holding+1):
                valid=False;break
            if side and not call:
                line_end=code.offsets[added] if added < len(code.offsets) else len(code.text)
                stop=bisect.bisect_left(code.starts,line_end)
                if any(code.parents[i]!=holding for i in range(token,stop)):
                    valid=False;break
            if not side and field in code.words[holding+1:record['end']]:
                valid=False;break
            if call:
                if parameters:
                    guard_line=code.position(code.starts[function['first']])[0]
                    guard_text=sources[side][guard_line-1]
                    _construct_charge(work,len(guard_text)+1)
                    if guard_line!=spans[side][0]-1 or guard_text.strip()!='#[cfg(test)]':
                        valid=False;break
                values=tail_record_value_spans(code,function,record,sources[side],parameters,work)
                if values is None:
                    valid=False;break
                geometry, roots, first_slot = values
                _construct_charge(work,len(roots))
                tail_values.append(geometry);initializer_roots.update(roots)
                shorthand_entries.append(first_slot)
                records.append(record);phases.append([])
                continue
            if not side:
                first=holding+1;end=first
                while end < record['end'] and code.words[end]!=',':
                    _construct_charge(work,1);end+=1
                words=code.words[first:end]
                if len(words)>=3 and words[1]==':':
                    value=words[2:];start=first+2
                else:
                    value=words;start=first
                if (not (len(value)==1 and re.fullmatch(identifier,value[0])
                         or len(value)==3 and value[1]=='.' and all(re.fullmatch(identifier,w) for w in value[::2]))
                        or any(code.parents[i]!=holding for i in range(first,end+1))):
                    valid=False;break
                references.append((*code.position(code.starts[start]),*code.position(code.ends[end-1])))
            selected=[]
            for row in rows:
                opening=row['opening'];head=tuple(row.get('header',()))
                if opening is None or not function['opening'] < opening < row['end'] < function['end']:
                    continue
                kind=None
                if head in (('async',),('async','move')):
                    kind='async'
                elif len(head)>=3 and head[0]==head[2]=='|' and re.fullmatch(identifier,head[1]):
                    kind='block' if len(head)==3 else 'record'
                if kind is not None:
                    selected.append((row,kind))
            _construct_charge(work,len(selected)*(len(selected).bit_length()+1))
            selected.sort(key=lambda item:item[0]['opening'])
            if (len(selected)!=2 or not selected[0][0]['opening'] < selected[1][0]['opening'] < selected[1][0]['end'] < selected[0][0]['end']
                    or (selected[1][1]=='record' and selected[1][0]['opening']!=holding)
                    or (selected[1][1]=='block' and not selected[1][0]['opening']<holding<record['end']<selected[1][0]['end'])):
                valid=False;break
            records.append(record);phases.append(selected)
        if not valid or tuple(records[0]['header'])!=tuple(records[1]['header']):
            continue
        if call and not tail_record_import_context(left['context'][1],right['context'][1],
                (initializer_roots-{'super','crate','self'})|{implementation},work):
            continue
        def forward(line):
            return line+spans[1][0]-spans[0][0]+int(line>=spans[0][0]+position)
        if not call and not update:
            reference=references[0]
            references.append((forward(reference[0]),reference[1],forward(reference[2]),reference[3]))
        if indexes is None:
            indexes=indexes_factory()
        roles=[];forest_receipts=[]
        for side,(inventory,descriptor,index) in enumerate(zip(inventories,(left,right),indexes)):
            code=inventory[0];function=descriptor['row'];first,last=spans[side]
            available=index.inventories.get(name,())
            _construct_charge(work,sum(len(o['regions'])+1 for o in available))
            forest=[o for o in available if any(tuple(r[:2])<(last+1,1) and tuple(r[2:4])>(first,1) for r in o['regions'])]
            roots=groups[side][2];owned=set();copies=[]
            nominal={}; shapes={}
            for owner in forest:
                symbol=owner['name'];_construct_charge(work,len(symbol)+len(owner['regions'])+1)
                if (index.name_counts[symbol]!=1 or len(owner['filenames'])!=1
                        or index.files.get(owner['filenames'][0])!=name
                        or owner.get('branches',[]) or owner.get('mcdc_records',[])
                        or type(owner.get('count')) is not int or not 0<=owner['count']<COUNTER_LIMIT
                        or any(len(r)!=8 or r[5:]!=[0,0,0] for r in owner['regions'])):
                    valid=False;break
                shape=nominal_method_path(symbol)
                if shape is not None:
                    shapes[id(owner)]=shape
                    nominal.setdefault(shape.copy_identity,{})
                    depth=len(shape.callbacks)
                    if depth in nominal[shape.copy_identity]:
                        valid=False;break
                    nominal[shape.copy_identity][depth]=owner
            if not valid:break
            if update and unit_update and len(roots)!=1:
                valid=False;break
            for root in roots:
                plain=plain_rust_function_symbol(root['name']);nom=shapes.get(id(root))
                if call and nom is not None:
                    namespace=('crate',nom.instantiating_crate[0])
                    for module in module_path:
                        namespace=('type',namespace,(module,''))
                    _construct_charge(work,len(module_path)+1)
                    if (nom.kind!='M' or nom.namespace!=namespace or nom.callbacks
                            or nom.method!=(descriptor['declaration'],'')
                            or nom.self_type!=('type',namespace,(implementation,''))):
                        valid=False;break
                    members=nominal[nom.copy_identity];role=nom.parent_scope,nom.method;identity=nom.copy_identity
                    if set(members)!={0}:
                        valid=False;break
                    ordinals=()
                elif update and plain is not None and plain.identifiers==(
                        'omg_lib',*module_path,'tests',descriptor['declaration']):
                    if unit_update:
                        members={0:root};role=('unit-test',plain.identity);identity=root['name'];ordinals=()
                    else:
                        if len(phases[side])!=1:
                            valid=False;break
                        candidates=[owner for owner in forest if direct_rust_callback_symbol(
                            owner['name'],root['name'],plain.modules)]
                        if len(candidates)!=1:
                            valid=False;break
                        members={0:root,1:candidates[0]};role=('result-test',plain.identity);identity=root['name']
                        ordinals=(members[1]['name'][len('_RNC'+root['name'][2:]):],)
                elif not call and plain is not None and plain.identifiers[-1]==descriptor['declaration']:
                    if tuple(kind for row,kind in phases[side])!=('block','block'):
                        valid=False;break
                    members={0:root};role=('free',plain.identity);identity=root['name']
                    for depth in (1,2):
                        _construct_charge(work,sum(len(o['name'])+1 for o in forest))
                        candidates=[o for o in forest if direct_rust_callback_symbol(o['name'],root['name'],plain.modules,depth)]
                        if len(candidates)!=1:
                            valid=False;break
                        members[depth]=candidates[0]
                    if not valid:break
                    ordinals=tuple(members[d]['name'][len('_R'+'NC'*d+root['name'][2:]):] for d in (1,2))
                elif not call and nom is not None and nom.kind=='Y' and not nom.callbacks and nom.method[0]==descriptor['declaration']:
                    trait_headers=[head for head in descriptor['context'][0] if 'trait' in head]
                    if (len(trait_headers)!=1 or nom.trait is None or nom.trait[-1][0]!=trait_headers[0][trait_headers[0].index('trait')+1]
                            or tuple(kind for row,kind in phases[side])!=('async','record')):
                        valid=False;break
                    members=nominal[nom.copy_identity];role=('Y',nom.parent_scope,nom.method,nom.instantiating_crate[0]);identity=nom.copy_identity
                    if set(members)!={0,1,2}:
                        valid=False;break
                    ordinals=tuple(shapes[id(members[d])].callbacks for d in (1,2))
                    if ordinals[1][:-1]!=ordinals[0]:
                        valid=False;break
                else:
                    valid=False;break
                if not valid:break
                geometry=[];states=[];extra=None
                for depth in range(len(members)):
                    owner=members[depth]
                    if id(owner) in owned:
                        valid=False;break
                    owned.add(id(owner));raw=owner['regions'];count=owner['count']
                    _construct_charge(work,10*len(raw)+(len(raw).bit_length()+1)*len(raw))
                    if depth==0:
                        declaration=function['first']
                        if update:
                            declaration+=_RESULT_TEST_SIGNATURE.index('fn')
                        elif call and parameters:
                            declaration+=len(_TEST_TAIL_RECORD_HEADER)-1
                        opening=code.position(code.starts[declaration]);closing=code.position(code.ends[function['end']])
                        ends=(code.position(code.ends[function['opening']-1]),code.position(code.starts[function['opening']]))
                        entries=[r for r in raw if tuple(r[:2])==opening and tuple(r[2:4]) in ends]
                    else:
                        phase,kind=phases[side][depth-1]
                        opening=code.position(code.starts[phase['opening']]);closing=code.position(code.ends[phase['end']])
                        if kind=='record':
                            opening=(added,match.start('value')+1) if side else tuple(references[0][:2])
                            entries=[r for r in raw if tuple(r[:2])==opening]
                        else:
                            entries=[r for r in raw if tuple(r[:4])==(*opening,opening[0],opening[1]+1)]
                    if (min(tuple(r[:2]) for r in raw)!=opening or max(tuple(r[2:4]) for r in raw)!=closing
                            or len(entries)!=1 or entries[0][4]!=count):
                        valid=False;break
                    if call:
                        record=records[side]
                        whole=(*code.position(code.starts[record['first']]),*code.position(code.ends[record['end']]))
                        ending=(*code.position(code.starts[function['end']]),*closing)
                        spans_seen={tuple(r[:4]) for r in raw}
                        required={tuple(entries[0][:4]),whole,ending}
                        if shorthand_entries[side] is not None:
                            required.add(shorthand_entries[side])
                        if (len(spans_seen)!=len(raw) or not required<=spans_seen
                                or spans_seen-required-tail_values[side] or any(r[4]!=count for r in raw)):
                            valid=False;break
                    projected=[]
                    for r in raw:
                        row=list(r)
                        if side:
                            if update and tuple(row[:4])==refinement:
                                if depth!=(0 if unit_update else 1) or extra is not None:
                                    valid=False;break
                                extra=row;continue
                            if not update and row[0]==row[2]==added:
                                if depth!=(0 if call else 2) or tuple(row[:4])!=addition or extra is not None:
                                    valid=False;break
                                extra=row;continue
                            if row[0]==added or row[2]==added:
                                valid=False;break
                            for at in (0,2):row[at]+=spans[0][0]-spans[1][0]-int(row[at]>added)
                        projected.append(row)
                    if not valid:break
                    projected.sort(key=lambda r:tuple(r[:4]+r[5:]))
                    geometry.append(tuple(tuple(r[:4]+r[5:]) for r in projected))
                    states.extend((int(count>0),*[int(r[4]>0) for r in projected]))
                if not valid:break
                if update:
                    record=records[side]
                    envelope=(*code.position(code.starts[record['first']+3]),*code.position(code.ends[record['end']]))
                    retained=[r for r in members[0 if unit_update else 1]['regions'] if tuple(r[:4])==envelope]
                    if len(retained)!=1 or retained[0][4]<=0:
                        valid=False;break
                    construction=retained[0][4]
                elif call:
                    construction=root['count']
                else:
                    reference_rows=[r for r in members[2]['regions'] if tuple(r[:4])==references[side]]
                    if len(reference_rows)!=1:
                        valid=False;break
                    construction=reference_rows[0][4]
                if not call and not update and phases[side][1][1]=='block':
                    record=records[side];start=code.position(code.starts[record['opening']]);end=code.position(code.ends[record['end']])
                    envelopes=[r for r in members[2]['regions'] if r[0]==start[0] and r[2]==end[0]
                               and tuple(r[:2])<=start and tuple(r[2:4])>=end]
                    if len(envelopes)!=1 or envelopes[0][4]!=construction:
                        valid=False;break
                elif not call and not update and construction!=members[2]['count']:
                    valid=False;break
                if side and (extra is None or extra[4]!=construction):
                    valid=False;break
                copies.append(dict(role=role,identity=identity,geometry=tuple(geometry),states=tuple(states),
                    ordinals=ordinals,names=[members[d]['name'] for d in range(len(members))],construction=construction,extra=extra))
            if not valid or owned!={id(o) for o in forest}:
                valid=False;break
            observer=_ObserverWork(work)
            observed=dict(_llvm22_rows(_llvm22_segments([r for o in forest for r in o['regions']],observer),observer))
            summary={line:counts[side][line] for line in range(first,last+1) if line in counts[side]}
            _construct_charge(work,last-first+1)
            if observed!=summary:
                valid=False;break
            roles.append(copies);forest_receipts.append([dict(names=r['names'],identity=repr(r['identity']),
                role=repr(r['role']),states=r['states'],construction=r['construction'],extra_field=r['extra']) for r in copies])
        if not valid or not counts[1].get(added,0):
            continue
        _construct_charge(work,sum(len(side) for side in roles))
        before_roles={r['role'] for r in roles[0]};after_roles={r['role'] for r in roles[1]}
        if before_roles!=after_roles:
            continue
        matches=[]
        for role in before_roles:
            _construct_charge(work,sum(len(side) for side in roles))
            previous=[r for r in roles[0] if r['role']==role];current=[r for r in roles[1] if r['role']==role]
            if (len(previous)!=len(current) or len({r['identity'] for r in previous})!=len(previous)
                    or len({r['identity'] for r in current})!=len(current)
                    or any(r['geometry']!=previous[0]['geometry'] or r['ordinals']!=previous[0]['ordinals'] for r in previous+current)):
                valid=False;break
            vectors=[tuple(r['states'] for r in rows) for rows in (previous,current)]
            identities=[tuple(r['identity'] for r in rows) for rows in (previous,current)]
            _construct_charge(work,(len(previous)*len(current)+1)*len(vectors[0][0]))
            matching=compiled_hit_state_matching(*vectors,identities)
            if matching is None:
                raise ValueError('Retained record field lost complete-copy coverage')
            matches.append(dict(role=repr(role),matching=matching))
        if not valid:continue
        mapped={line:forward(line) for line in range(spans[0][0],spans[0][1]+1) if line in counts[0]}
        _construct_charge(work,len(mapped))
        if any(target not in counts[1] for target in mapped.values()):continue
        if (len(set(mapped.values()))!=len(mapped)
                or any(line in pairs and pairs[line]!=target or target in target_owners and target_owners[target]!=line for line,target in mapped.items())):
            raise ValueError('Ambiguous retained record field correspondence')
        pairs.update(mapped);target_owners.update((target,line) for line,target in mapped.items());proved.add(spans[0])
        receipt = dict(kind='retained-record-update-forest' if update else 'retained-record-field-forest',
            file=name,base_range=list(spans[0]),head_range=list(spans[1]),
            pairs=[list(row) for row in sorted(mapped.items())],field=field,added_line=added,
            **({'record_type':update['type']} if update else {'initializer' if call else 'scalar_value':match['value']}),
            forests=forest_receipts,role_matching=matches,source_sha256=[hashlib.sha256(('\n'.join(body)+'\n').encode()).hexdigest() for body in bodies],
            claim='Complete retained-source forest only; added field counter kept separately; zero deletion credit')
        if call and parameters:
            receipt.update(typed_parameter_slots=parameters,first_shorthand_spans=shorthand_entries)
        receipts.append(receipt)
    return pairs,receipts,proved


def retained_daemon_audit_fixture_fields(name, sources, counts, descriptors, grouped, work, expansions):
    """Keep the oversized response fixture's coverage when its enum fields are initialized."""
    if name != 'src/daemon/server.rs' or expansions != ([], []):
        return None
    declaration = 'oversized_security_audit_is_not_reported_as_complete'
    entries = [[row for row in functions.values() if row['declaration'] == declaration]
               for functions in descriptors]
    _construct_charge(work, sum(map(len, descriptors)))
    if any(len(rows) != 1 for rows in entries):
        return None
    left, right = (rows[0] for rows in entries)
    if (left['signature'] != _RESULT_TEST_SIGNATURE[:8] or left['signature'] != right['signature']
            or left['context'] != right['context']
            or left['context'][0] != (('#','[','cfg','(','test',')',']','mod','tests'),)):
        return None
    groups = [entry['group'] for entry in (left, right)]
    (first, last), (start, end) = (group[:2] for group in groups)
    if not 1 <= last - first <= 128 or end - start != last - first + 2:
        return None
    expected = {
        'applicability: crate::core::security::scan::FindingApplicability::Possible,':
            'let vulnerability = super::super::protocol::Vulnerability {',
        'coverage: crate::core::security::scan::AuditCoverage::Unreported,':
            'result: ResponseResult::SecurityAudit(SecurityAuditResult {',
    }
    added = {}
    retained = {}
    previous = first
    for line in range(start, end + 1):
        text = sources[1][line - 1]
        _construct_charge(work, len(text) + 1)
        field = text.strip()
        if previous <= last and text == sources[0][previous - 1]:
            retained[line] = previous
            previous += 1
        elif (line > start and field in expected and sources[1][line - 2].strip() == expected[field]
                and field not in added and text.isascii()):
            column = text.index('crate::') + 1
            added[field] = (line, column, line, len(text.rstrip()))
        else:
            return None
    if previous != last + 1 or added.keys() != expected.keys():
        return None
    geometry = []
    forests = []
    for side, (group, compiled, mapped) in enumerate(zip(groups, grouped, counts, strict=True)):
        low, high, roots = group
        if len(roots) != 1:
            return None
        root, = roots
        shape = plain_rust_function_symbol(root['name'])
        if shape is None or shape.identifiers != ('omg_lib','daemon','server','tests',declaration):
            return None
        members = {}
        names = []
        raw = []
        new_fields = set(added.values()) if side else set()
        for owner in compiled[0]:
            regions = owner['regions']
            _construct_charge(work, len(regions) + 1)
            if not any(row[0] <= high and low <= row[2] for row in regions):
                continue
            symbol = owner['name']
            _construct_charge(work, 2 * len(symbol) + len(regions))
            is_root = owner is root
            if (not is_root and not direct_rust_callback_symbol(symbol, root['name'], shape.modules)
                    or compiled[2][symbol] != 1 or owner['filenames'] != root['filenames']
                    or owner.get('branches') or owner.get('mcdc_records')
                    or not 0 < owner['count'] < COUNTER_LIMIT):
                return None
            role = '' if is_root else symbol[len('_RNC'+root['name'][2:]):]
            if role in members:
                return None
            rows = []
            for row in regions:
                a, x, b, y, hits, *channel = row
                if not low <= a <= b <= high or channel != [0,0,0] or not 0 <= hits < COUNTER_LIMIT:
                    return None
                if side and (a not in retained or b not in retained):
                    field = (a,x,b,y)
                    if not is_root or field not in new_fields or hits != root['count']:
                        return None
                    new_fields.remove(field)
                    continue
                rows.append((retained[a] if side else a, x, retained[b] if side else b, y, hits > 0))
            _construct_charge(work, len(rows) * (len(rows).bit_length() + 1))
            members[role] = tuple(sorted(rows))
            names.append(symbol)
            raw.extend(regions)
        if new_fields or len(members) != 2 or '' not in members:
            return None
        observer = _ObserverWork(work)
        observed = dict(_llvm22_rows(_llvm22_segments(raw, observer), observer))
        _construct_charge(work, high - low + 1)
        if observed != {line: mapped[line] for line in range(low, high + 1) if line in mapped}:
            return None
        geometry.append(members)
        forests.append(sorted(names))
    if geometry[0] != geometry[1]:
        return None
    pairs = {old: new for new, old in retained.items() if old in counts[0]}
    if any(new not in counts[1] for new in pairs.values()) or any(counts[1].get(row[0],0) <= 0 for row in added.values()):
        return None
    return pairs, dict(kind='retained-daemon-audit-fixture-fields', file=name, base_range=[first,last],
        head_range=[start,end], pairs=[list(pair) for pair in sorted(pairs.items())],
        added_lines=sorted(row[0] for row in added.values()), forests=forests,
        claim='Complete existing fixture and mapper geometry, with new field counters kept separately')
