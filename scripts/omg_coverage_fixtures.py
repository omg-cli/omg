"""Verify retained test setup, environment callbacks and direct assertions."""

import bisect
from collections import Counter
import re

from omg_coverage_evidence import COUNTER_LIMIT, _ObserverWork, _construct_charge
from omg_coverage_identity import (
    direct_rust_callback_symbol, nominal_method_path, plain_rust_function_symbol,
    rust_same_crate_backref,
)
from omg_coverage_owners import (
    _owner_line_counts, compiled_owners_in_range, fragment_region_states, source_owner_span,
)
from omg_coverage_rust import _boolean_arguments, _boolean_attributes, _boolean_module


_RESULT_TEST_SIGNATURE = ('#','[','test',']','fn','<declaration>','(',')','->',
    'anyhow','::','Result','<','(',')','>')
_RESULT_CLOSURE = ('||','->','anyhow','::','Result','<','(',')','>')


def environment_result_callback(code, function, callback):
    opening = callback['opening']
    parent = code.parents[opening]
    return (parent is not None and code.words[parent]=='('
        and code.parents[parent]==function['opening']
        and code.words[parent-3:parent]==['temp_env','::','with_var']
        and tuple(code.words[opening-len(_RESULT_CLOSURE):opening])==_RESULT_CLOSURE
        and code.words[callback['end']+1:function['end']]==[',',')'])


_FIXTURE_WRITE_START = re.compile(r'[ \t]*fs::write\(',re.ASCII)


def fixture_write_loop(code,rows,function,statement,destination,owner,work):
    parent = code.parents[statement['first']]
    loops = [row for row in rows if row['kind']=='for' and row['supported'] and row['opening']==parent
             and code.parents[row['first']]==function['opening']]
    _construct_charge(work,len(rows)+len(owner['regions']))
    if len(loops)!=1:
        return None
    loop, = loops; header = loop['header']
    if len(header)<6 or header[0]!='for' or header[2:4]!=('in','[') or header[-1]!=']':
        return None
    binding = header[1]
    if re.fullmatch(r'[A-Za-z_]\w*',binding,re.ASCII) is None:
        return None
    array = loop['first']+3
    arguments = _boolean_arguments(code,array)
    if arguments is None or not 1<=len(arguments)<=8:
        return None
    keys = [code.words[first:last] for first,last in arguments]
    _construct_charge(work,len(header)+statement['first']-parent)
    setup = code.words[parent+1:statement['first']]
    if (any(len(key)!=1 or re.fullmatch(r'"[A-Za-z0-9_-]+"',key[0]) is None for key in keys)
            or len({key[0] for key in keys})!=len(keys)
            or len(setup)!=10 or setup[:3]!=['let',destination,'='] or setup[4:]!=['.','join','(',binding,')',';']
            or re.fullmatch(r'[A-Za-z_]\w*',setup[3],re.ASCII) is None):
        return None
    slots = (code.region(loop['first']+1,loop['first']+1),code.region(array,code.pairs[array]),
             code.region(parent,loop['end']))
    observations = [[r for r in owner['regions'] if tuple(r[:4])==slot] for slot in slots]
    if any(len(records)!=1 or records[0][5:]!=[0,0,0] for records in observations):
        return None
    binding_region,array_region,envelope = (records[0] for records in observations)
    hits = envelope[4]
    if not 0<array_region[4]<=owner['count'] or hits!=binding_region[4] or hits!=len(keys)*array_region[4]:
        return None
    return (header,tuple(setup)),envelope,hits


def retained_fixture_script_write(name,sides,indexes,work):
    """Bind the executed write and destination slots around one changed raw byte argument."""
    if name!='src/cli/tool.rs':
        return None
    observations = []
    for (source,inventory,group,counts,line), index in zip(sides,indexes,strict=True):
        if inventory is None or len(group[2])!=1 or counts.get(line,0)<=0:
            return None
        code, rows = inventory[:2]; root, = group[2]
        entry = root.get('count')
        if type(entry) is not int or not 0<entry<COUNTER_LIMIT:
            return None
        _construct_charge(work,2*len(rows)+len(root['name']))
        qualified = plain_rust_function_symbol(root['name'])
        if qualified is None or qualified.identifiers[:-1]!=('omg_lib','cli','tool','tests'):
            return None
        declaration = qualified.identifiers[-1]
        functions = [row for row in rows if row['kind']=='fn' and 'fn' in row['header']
                     and code.position(code.starts[row['first']+row['header'].index('fn')])[0]==group[0]
                     and code.position(code.ends[row['end']])[0]==group[1]]
        if len(functions)!=1:
            return None
        function, = functions
        fn = function['header'].index('fn'); fn_token = function['first']+fn
        context = _boolean_module(code,{'start':fn_token})
        if (function['header'][fn:]!=('fn',declaration,'(',')') or context is None or context[0]!=['tests']
                or _boolean_attributes(code,fn_token)!=[['test'],['cfg','(','unix',')']]):
            return None
        choices = [row for row in rows if row['kind']=='statement' and row['supported']
                   and function['opening']<row['first']<=row['end']<function['end']
                   and code.position(code.starts[row['first']])[0]==line]
        if len(choices)!=1:
            return None
        statement, = choices; start,end = statement['first'],statement['end']
        prefix = tuple(code.words[function['opening']+1:start]); words = code.words[start:end+1]
        _construct_charge(work,len(prefix)+sum(len(word)+1 for word in words))
        guard = ('if','crate','::','core','::','testing','::','run_isolated_test','(',
                 '"'+'::'.join(qualified.identifiers[1:])+'"',',',')','{','return',';','}')
        if (prefix[:len(guard)]!=guard or len(words)<16 or words[:5]!=['fs','::','write','(','&']
                or re.fullmatch(r'[A-Za-z_]\w*',words[5],re.ASCII) is None or words[6]!=','
                or words[-8:-3]!=[',',')','.','expect','('] or not words[-3].startswith('"')
                or words[-2:]!=[')',';'] or code.pairs.get(start+3)!=end-6
                or code.pairs.get(end-3)!=end-1):
            return None
        payload = words[7:-8]
        loop_context = None; extra = []; loop_hits = None
        if code.parents[start]==function['opening']:
            if len(payload)!=1 or re.match(r'br#+"',payload[0]) is None or '\n' not in payload[0]:
                return None
            setup = prefix
        else:
            loop = fixture_write_loop(code,rows,function,statement,words[5],root,work)
            if loop is None:
                return None
            loop_context,envelope,loop_hits = loop
            setup = guard
            extra.append(envelope)
            if payload[:3]==['format','!','('] and len(payload)==5 and payload[3].startswith('"') and payload[4]==')':
                extra.append([*code.region(start+7,start+8),loop_hits,0,0,0])
            elif len(payload)!=1 or not payload[0].startswith('b"'):
                return None
        slots = [code.region(a,b) for a,b in ((start,start+2),(start+4,start+5),(end-4,end-4),(end-2,end-2))]
        last = code.position(code.ends[end])[0]
        available = index.inventories.get(name,())
        _construct_charge(work,sum(len(owner['regions'])+1 for owner in available))
        touching = [(owner,raw) for owner in available
                    if (raw := [r for r in owner['regions'] if r[0]<=last and r[2]>=line])]
        if len(touching)!=1 or touching[0][0] is not root:
            return None
        raw = touching[0][1]; count = raw[0][4] if loop_hits is None else loop_hits
        if (index.name_counts[root['name']]!=1 or len(root['filenames'])!=1
                or index.files.get(root['filenames'][0])!=name or len(raw)!=len(extra)+len(slots)
                or not 0<count<COUNTER_LIMIT or loop_hits is None and count>entry
                or sorted(raw)!=sorted([*extra,*[[*slot,count,0,0,0] for slot in slots]])
                or root.get('mcdc_records') or any(r[0]<=last and r[2]>=line for r in root.get('branches',()))):
            return None
        measured = {n:counts[n] for n in range(line,last+1) if n in counts}
        _construct_charge(work,last-line+1+len(root.get('branches',())))
        projected = _owner_line_counts({'regions':raw},_ObserverWork(work))
        _construct_charge(work,len(projected))
        if {n:hits for n,hits in projected.items() if line<=n<=last}!=measured:
            return None
        payload_start = code.position(code.starts[start+7])[0]
        payload_end = code.position(code.ends[end-8])[0]
        mapped = [n for n in sorted(measured) if not payload_start<=n<=payload_end]
        signature = (qualified.identity,context[:2],setup,loop_context,words[:7]+words[-8:],
                     tuple((slot[1],slot[3]) for slot in slots),tuple(source[n-1] for n in mapped))
        observations.append((signature,mapped,payload,dict(symbol=root['name'],regions=raw,entry=entry)))
    old,new = observations
    if old[0]!=new[0] or old[2]==new[2]:
        return None
    return dict(kind='retained-fixture-script-write',file=name,pairs=[list(pair) for pair in zip(old[1],new[1],strict=True)],
                owners=[old[3],new[3]],claim='Write call, destination and result handling only')


def retained_test_queue_expectation(name, source, line, mapped, group, owners, names, files, inventory, work):
    """Bind a direct queue expectation using both the loop and its executed successor."""
    code, rows = inventory[:2]
    first, last, roots = group
    if len(roots) != 1 or mapped.get(line, 0) <= 0:
        return None
    root = roots[0]
    symbol = root['name']
    _construct_charge(work,len(symbol)+len(name)+1)
    shape = plain_rust_function_symbol(symbol)
    modules = tuple(name.removeprefix('src/').removesuffix('.rs').split('/'))
    if (shape is None or shape.identifiers[1:-1] != (*modules,'tests')
            or names[symbol] != 1 or root['count'] != 1 or root.get('branches') or root.get('mcdc_records')):
        return None
    _construct_charge(work,len(rows))
    def line_at(token):
        return code.position(code.starts[token])[0]
    enclosing = [row for row in rows if row['opening'] is not None
                 and line_at(row['first'])<=line<=line_at(row['end'])]
    loops = [row for row in enclosing if row['kind']=='for']
    functions = [row for row in enclosing if row['kind']=='fn']
    tests = [row for row in enclosing if row['kind']=='mod']
    if len(loops)!=1 or len(functions)!=1 or len(tests)!=1:
        return None
    loop, = loops
    function, = functions
    module, = tests
    if (module['header']!=('#','[','cfg','(','test',')',']','mod','tests')
            or function['header']!=('#','[','test',']','fn',shape.identifiers[-1],'(',')')
            or line_at(function['first']+4)!=first or line_at(function['end'])!=last
            or code.parents[function['opening']]!=module['opening']
            or code.parents[loop['opening']]!=function['opening']):
        return None
    header = loop['header']
    if len(header)!=4 or header[0]!='for' or header[2]!='in':
        return None
    literal = re.fullmatch(r'0\.\.([1-9][0-9]{0,17})', header[3], re.ASCII)
    if literal is None or re.fullmatch(r'[A-Za-z_]\w*',header[1],re.ASCII) is None:
        return None
    iterations = int(literal[1])
    start,stop = [bisect.bisect_left(code.starts,code.offsets[number-1]) for number in (line,line+1)]
    previous = bisect.bisect_left(code.starts,code.offsets[line-2])
    opening, closing = loop['opening'],loop['end']
    successor = closing+1
    following=['let','(','reply',',','_response',')','=','oneshot','::','channel','(',')',';']
    _construct_charge(work,closing-opening+len(following)+1)
    if (code.words[start:start+3]!=['.','expect','('] or stop-start!=6
            or not code.words[start+3].startswith('"') or code.words[start+4:stop]!=[')',';']
            or code.words[previous:previous+4]!=['tx','.','try_send','(']
            or code.pairs.get(previous+3)!=start-1
            or code.parents[previous]!=opening or code.parents[start]!=opening or stop!=closing
            or code.words[opening+1:previous]!=following
            or code.words[successor:successor+len(following)]!=following
            or code.parents[successor]!=function['opening']):
        return None
    payload=code.words[previous+4:start-1]
    if (payload!=['reply'] and (len(payload)!=12 or payload[1]!='::'
            or payload[3:]!=['(',header[1],'.','to_string','(',')',',','reply',')']
            or any(re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None for word in payload[::2][:2]))):
        return None
    preceding=[row for row in inventory[3].get(line_at(loop['first'])-1, ())
               if row['end']+1==loop['first'] and code.parents[row['first']]==function['opening']]
    _construct_charge(work,len(preceding)+len(root['regions'])*(last-first+2))
    if len(preceding)!=1:
        return None
    assignment=code.words[preceding[0]['first']:preceding[0]['end']+1]
    if (assignment[:4]!=['let','(','tx',','] or assignment[-6:]!=[')','=','request_channel','(',')',';']
            or len(assignment) not in (11,12) or len(assignment)==12 and assignment[4]!='mut'
            or re.fullmatch(r'[A-Za-z_]\w*',assignment[-7],re.ASCII) is None):
        return None
    _construct_charge(work,sum(len(owner['regions'])+1 for owner in owners))
    if (source_owner_span(root,name,files,source) is None
            or [id(owner) for owner in owners if any(r[0]<=last and r[2]>=first for r in owner['regions'])]!=[id(root)]):
        return None
    envelope=code.region(opening,closing)
    receiver=code.region(previous,previous)
    call=code.region(previous+2,previous+2)
    after_loop=code.region(successor+7,successor+11)
    geometry={tuple(r[:4]):r[4] for r in root['regions']}
    if (len(geometry)!=len(root['regions'])
            or [geometry.get(span) for span in (envelope,receiver,call,after_loop)]!=[iterations]*3+[1]
            or [r for r in root['regions'] if r[0]<=line<=r[2]]!=[[*envelope,iterations,0,0,0]]
            or _owner_line_counts(root,_ObserverWork(work))!={n:mapped[n] for n in range(first,last+1) if n in mapped}):
        return None
    return shape.identity, iterations, dict(owner=symbol,loop_region=envelope,
        sender_region=receiver,send_region=call,successor_region=after_loop,counts=[iterations]*3+[1])


def retained_pi_fixture_exit(sides, work):
    namespace = ('type',('type',('crate','omg_lib'),('runtimes','')),('pi',''))
    expected_type = ('type',namespace,('PiManager',''))
    lines = []; symbols = []
    for modern, (source, counts, group, owners, names, line) in enumerate(sides):
        first,last,roots = group
        parameter = '_unused_ambient_npm' if modern else 'npm'
        declaration = f'    fn with_paths(versions_dir: PathBuf, {parameter}: PathBuf) -> Self {{'
        body = ['        Self {', '            versions_dir,',
                '            advisories: Arc::new(TestAdvisories::default()),',
                '            security: RuntimeSecurity::fixture(),', '        }'] if modern else [
                    '        Self { versions_dir, npm }']
        expected_source = ['    #[cfg(test)]',declaration,*body,'    }']
        _construct_charge(work,sum(len(text)+1 for text in expected_source))
        if (line!=last or first<2 or len(roots)!=1 or source[first-2:last]!=expected_source):
            return None
        root, = roots
        symbol = root['name']
        shape = nominal_method_path(symbol)
        hits = root['count']
        if (shape is None or shape.kind!='M' or shape.namespace!=namespace or shape.self_type!=expected_type
                or shape.method!=('with_paths','') or shape.callbacks or names[symbol]!=1
                or not 0<hits<COUNTER_LIMIT or root.get('branches') or root.get('mcdc_records')):
            return None
        slots = [(first,5,first,len(declaration)-1),(first+1,9,last-1,len(body[-1])+1)]
        if modern:
            slots.append((first+2,13,first+2,25))
        slots.append((last,5,last,6))
        if root['regions']!=[[*slot,hits,0,0,0] for slot in slots]:
            return None
        _construct_charge(work,sum(len(owner['regions'])+1 for owner in owners))
        if any(owner is not root and any(r[0]<=last and r[2]>=first for r in owner['regions']) for owner in owners):
            return None
        observed = {i:counts[i] for i in range(first,last+1) if i in counts}
        if _owner_line_counts({'regions':root['regions']},_ObserverWork(work))!=observed:
            return None
        lines.append(last); symbols.append(symbol)
    return dict(kind='retained-pi-fixture-exit',pairs=[lines],owners=symbols)


def pi_serial_test_root(symbol, declaration):
    if not symbol.startswith('_RNCNv') or not symbol.endswith('0B9_'):
        return None
    root = '_R' + symbol[4:-4]
    shape = plain_rust_function_symbol(root)
    if (shape is not None and shape.identifiers == ('omg_lib', 'runtimes', 'pi', 'tests', declaration)
            and direct_rust_callback_symbol(symbol, root, shape.modules)):
        return root
    return None


def retained_pi_runtime_fixtures(name, sides, indexes, work):
    """Locate unchanged fixture steps under the old serial and current isolated Pi test bodies."""
    busy = 'busy_npm_remains_unpublished_and_can_be_retried_after_its_writer_closes'
    tests = ('install_publishes_exact_version_and_activates_it', busy,
             'hostile_version_is_rejected_before_npm_execution',
             'failed_install_does_not_publish_or_replace_active_version',
             'mismatched_registry_version_fails_closed')
    matched = []
    for declaration in tests:
        observations = []
        for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
            serial = not modern and declaration != busy
            guard = '# [ cfg ( target_os = "linux" ) ]' if declaration == busy else '# [ cfg ( unix ) ]'
            previous = '# [ serial_test :: serial ( pi_runtime ) ]' if serial else ''
            signature = tuple(f'{guard} # [ tokio :: test ] {previous} async fn {declaration} ( ) -> Result < ( ) >'.split())
            code, rows = inventory[:2]
            _construct_charge(work, len(rows))
            scopes = [row for row in rows if row['kind'] == 'fn' and row['header'] == signature]
            if len(scopes) != 1:
                break
            test, = scopes
            path = _boolean_module(code, {'start': test['first']})
            if path is None or path[:2] != (['tests'], ['tests']):
                break
            opening, closing = test['opening'], test['end']
            first, last = code.region(opening, closing)[0::2]
            owners = compiled_owners_in_range(index, name, first, last, work, declaration)
            _construct_charge(work, sum(len(o['regions']) + len(o['name']) for o in owners))
            scope = ('omg_lib', 'runtimes', 'pi', 'tests', declaration)
            if serial:
                roots = [(owner, symbol) for owner in owners
                         if (symbol := pi_serial_test_root(owner['name'], declaration)) is not None]
            else:
                roots = [(owner, owner['name']) for owner in owners if (shape := plain_rust_function_symbol(owner['name']))
                         is not None and shape.identifiers == scope]
            if len(roots) != 1:
                break
            ((root, symbol),) = roots
            module_depth = plain_rust_function_symbol(symbol).modules
            marker = code.region(opening, opening)
            bodies = [owner for owner in owners if direct_rust_callback_symbol(
                owner['name'], symbol, module_depth, depth=2 if serial else 1)
                and owner['regions'][0][:4] == list(marker)]
            if len(bodies) != 1:
                break
            body, = bodies
            if (serial and root['regions'][0][:4] != list(marker)
                    or not 0 < body['count'] <= root['count'] < COUNTER_LIMIT
                    or any(index.name_counts[o['name']] != 1 or o.get('branches') or o.get('mcdc_records')
                           or len(o['filenames']) != 1 or index.files.get(o['filenames'][0]) != name
                           for o in (root, body))):
                break
            inside = source[first:last - 1]
            occurrences = Counter(inside)
            _construct_charge(work, len(inside))
            lines = {text: line for line, text in enumerate(inside, first + 1)
                     if occurrences[text] == 1 and line in counts and text.strip()}
            observations.append((source, counts, lines, owners, root, body))
        if len(observations) != 2:
            continue
        before, after = observations
        pairs = []
        for text in before[2].keys() & after[2].keys():
            evidence = []
            for source, counts, lines, owners, root, body in observations:
                line = lines[text]
                touching = [(owner, raw) for owner in owners if (raw := [
                    r for r in owner['regions'] if r[0] <= line <= r[2]])]
                _construct_charge(work, sum(len(o['regions']) for o in owners))
                if (any(owner is not root and owner is not body for owner, _ in touching)
                        or not any(owner is body for owner, _ in touching)):
                    break
                raw = [r for _, regions in touching for r in regions]
                if _owner_line_counts({'regions': raw}, _ObserverWork(work)).get(line) != counts[line]:
                    break
                geometry, states = fragment_region_states(body, line, line, source, work)
                evidence.append((line, geometry, states))
            if (len(evidence) == 2 and evidence[0][1] == evidence[1][1]
                    and all(a <= b for a, b in zip(evidence[0][2], evidence[1][2], strict=True))):
                pairs.append([evidence[0][0], evidence[1][0]])
        if pairs:
            matched.append(dict(test=declaration, pairs=sorted(pairs),
                                owners=[[row[4]['name'], row[5]['name']] for row in observations]))
    if not matched:
        return None
    return dict(file=name, kind='retained-pi-runtime-fixtures',
                pairs=[pair for row in matched for pair in row['pairs']], fixtures=matched)


def advisory_count_assertion(code, args, work):
    (left, end), (right, last) = args
    call = 'vulnerability_count_from_scan'
    if code.words[left] != call:
        return None
    opening = left + 1
    if code.words[opening:opening+5] == ['::', '<', '(', ')', '>']:
        opening += 5
    if code.pairs.get(opening) != end - 1 or code.words[opening] != '(':
        return None
    operands = _boolean_arguments(code, opening)
    if operands is None or len(operands) != 2:
        return None
    parts = [tuple(code.words[first:stop]) for first, stop in (*operands, (right, last))]
    identity = []
    for words, constructors in zip(parts, (('& Ok', '& Err'), ('Some',), ('Some', 'None')), strict=True):
        _construct_charge(work, len(words))
        plain = ' '.join(words)
        value = re.fullmatch(r'(& Ok|Some) \( (?:(\d+) |\( (\d+) , 0 \) )\)', plain, re.ASCII)
        if value is not None and value[1] in constructors:
            identity.append((value[1], value[2] or value[3]))
        elif plain == '& Err ( "alsa unavailable" )' and '& Err' in constructors or (
                plain == 'None' and constructors != ('& Ok', '& Err')):
            identity.append(plain)
        else:
            return None
    entries = (code.region(left, opening - 1), *(code.region(a, b - 1) for a, b in operands))
    return ('assert_eq', call, *identity), (), entries


def direct_assertion_anchor(code, start, stop, work, advisory_count=False):
    """Identify one direct assertion by a stable condition role or expected value."""
    macro = code.words[start]
    if (macro not in ('assert', 'assert_eq') or code.words[start+1:start+3]!=['!','(']
            or code.pairs.get(start+2)!=stop-1 or code.words[stop]!=';'):
        return None
    _construct_charge(work,4*(stop-start+1))
    args = _boolean_arguments(code,start+2)
    if args is None or len(args)!=2:
        return None
    if advisory_count and macro == 'assert_eq':
        count = advisory_count_assertion(code, args, work)
        if count is not None:
            return count
    (left,end),(right,last) = args
    if last-right!=1 or not code.words[right].startswith('"'):
        return None
    if macro=='assert_eq':
        closing = code.pairs.get(left+1)
        if (not re.fullmatch(r'[A-Za-z_]\w*',code.words[left],re.ASCII)
                or code.words[left+1]!='(' or closing is None or closing+5!=end
                or code.words[closing+1:end]!=['.','unwrap','(',')']
                or any(word in ('!','?','{','[','return','break','continue','await','yield')
                       for word in code.words[left+2:closing])):
            return None
        return (macro,code.words[left],code.words[right]), (), (
            code.region(left,left),code.region(closing+2,closing+2))
    if (code.words[left:left+3]!=['matches','!','('] or code.pairs.get(left+2)!=end-1):
        return None
    nested = _boolean_arguments(code,left+2)
    if nested is None or len(nested)!=2:
        return None
    (value,value_end),(pattern,pattern_end) = nested
    if any(word in ('!','?','{','[','return','break','continue','await','yield')
           for word in code.words[value:value_end]):
        return None
    if (code.words[pattern:pattern+2]==['Err','('] and code.pairs.get(pattern+1)==pattern_end-1):
        pattern+=2; pattern_end-=1
    path = code.words[pattern:pattern_end-3]
    if (len(path)<3 or len(path)%2==0 or path[1::2]!=['::']*(len(path)//2)
            or code.words[pattern_end-3:pattern_end]!=['(','_',')']
            or any(re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None for word in path[::2])):
        return None
    return (macro,*path), (code.region(left,left+1),), ()


def retained_direct_unit_assertion(name, source, line, mapped, group, owners, names, files, inventory, work):
    """Prove the direct assertion entry and stable subentry in a single test root."""
    code,rows = inventory[:2]
    first,last,roots = group
    if len(roots)!=1 or not first<line<last:
        return None
    root, = roots
    symbol=root['name']
    _construct_charge(work,len(symbol)+len(name)+1)
    shape=plain_rust_function_symbol(symbol)
    modules=tuple(name.removeprefix('src/').removesuffix('.rs').split('/'))
    if (shape is None or shape.identifiers[:-1]!=('omg_lib',*modules,'tests')
            or names[symbol]!=1 or root['count']!=1 or root.get('branches') or root.get('mcdc_records')):
        return None
    line_start = bisect.bisect_left(code.starts,code.offsets[line-1])
    line_end = bisect.bisect_left(code.starts,code.offsets[line])
    if code.words[line_start:line_end] not in (['assert','!','('],['assert_eq','!','(']):
        return None
    function_open=code.parents[line_start]
    test_open=code.parents[function_open] if function_open is not None else None
    _construct_charge(work,2*len(rows))
    expected=[('fn',function_open,('#','[','test',']','fn',shape.identifiers[-1],'(',')')),
              ('mod',test_open,('#','[','cfg','(','test',')',']','mod','tests'))]
    if (any(opening is None for _,opening,_ in expected)
            or sum((row['kind'],row['opening'],row.get('header')) in expected for row in rows)!=2):
        return None
    statement = [(row,anchor) for row in rows
                 if row['kind']=='statement' and row['supported'] and code.parents[row['first']]==function_open
                 and code.words[row['first']]==code.words[line_start]
                 and (anchor:=direct_assertion_anchor(code,row['first'],row['end'],work,
                     advisory_count=name=='src/daemon/status_policy.rs')) is not None]
    current = [(row,anchor) for row,anchor in statement if row['first']==line_start]
    if len(current)!=1:
        return None
    (row,(anchor,markers,entries)), = current
    _construct_charge(work,len(statement))
    if sum(candidate[0]==anchor for _,candidate in statement)!=1:
        return None
    if anchor[0]=='assert' and len(anchor)==4:
        imports=[]
        _construct_charge(work,len(rows))
        for declaration in rows:
            start, end = declaration['first'], declaration['end']
            if (declaration['kind']!='statement' or not declaration['supported']
                    or code.parents[start]!=function_open or code.words[start]!='use'
                    or code.words[end-1:end+1]!=[anchor[1],';']):
                continue
            _construct_charge(work,end-start+1)
            path=code.words[start+1:end]
            if (len(path)<3 or len(path)%2==0 or path[1::2]!=['::']*(len(path)//2)
                    or any(re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None for word in path[::2])):
                return None
            imports.append(path)
        if len(imports)!=1:
            return None
        anchor=('assert',*imports[0],*anchor[2:])
    low,high = code.region(line_start,row['end'])[:2],code.region(line_start,row['end'])[2:]
    expected_entry = code.region(line_start,line_start+1)
    _construct_charge(work,sum(len(owner['regions'])+1 for owner in owners)+len(root['regions'])*(last-first+2))
    owner_span = source_owner_span(root,name,files,source)
    if owner_span is None or owner_span[:2]!=(first,last):
        return None
    scope=[]
    for owner in owners:
        touching=[region for region in owner['regions'] if tuple(region[:2])<high and low<tuple(region[2:4])]
        if not touching:
            continue
        if (owner is not root or any(not low<=tuple(region[:2])<tuple(region[2:4])<=high
                                     or not 0<=region[4]<COUNTER_LIMIT for region in touching)):
            return None
        scope.extend(touching)
    _construct_charge(work,3*len(scope)+high[0]-low[0]+1)
    observed={tuple(r[:4]):r[4] for r in scope}
    if (len(observed)!=len(scope) or observed.get(expected_entry)!=root['count']
            or [tuple(r[:4]) for r in scope if r[0]<=line<=r[2]]!=[expected_entry]
            or any(slot not in observed for slot in (*markers,*entries))
            or any(not count and region not in markers for region,count in observed.items())
            or _owner_line_counts({'regions':scope},_ObserverWork(work))!={
                n:mapped[n] for n in range(low[0],high[0]+1) if n in mapped}):
        return None
    return (shape.identity,anchor,tuple(bool(observed[slot]) for slot in (*markers,*entries)),
            dict(owner=symbol,span=[*low,*high],entry=list(expected_entry),regions=scope))


def policy_license_fixture_assertions(name, source, counts, group, owners, names, files, inventory, line, work):
    """Observe the three license tests across explicit distribution-origin admission."""
    code,rows=inventory[:2]
    first,last,roots=group
    if len(roots)!=1:
        return None
    root,=roots
    symbol=root['name']
    _construct_charge(work,len(symbol)+len(rows))
    shape=plain_rust_function_symbol(symbol)
    if (shape is None or shape.identifiers[:-1]!=('omg_lib','core','security','policy','tests')
            or names[symbol]!=1 or root['count']!=1 or root.get('branches') or root.get('mcdc_records')):
        return None
    header=('#','[','test',']','fn',shape.identifiers[-1],'(',')')
    functions=[row for row in rows if row['kind']=='fn' and row['header']==header
               and code.position(code.starts[row['first']+4])[0]==first
               and code.position(code.ends[row['end']])[0]==last]
    if len(functions)!=1:
        return None
    function,=functions
    context=_boolean_module(code,{'start':function['first']})
    if context is None or context[:2]!=(['tests'],['tests']):
        return None
    _construct_charge(work,len(rows)+function['end']-function['opening'])
    statements=sorted((row['first'],row['end']) for row in rows if row['kind']=='statement' and row['supported']
                      and code.parents[row['first']]==function['opening'])
    if len(statements)!=8:
        return None
    terminal,terminal_end=statements[-1]
    empty=('assert','!','(','combined_license_expression','(','std','::','iter','::','empty','(',')',')',
           '.','is_none','(',')',')',';')
    if tuple(code.words[terminal:terminal_end+1])!=empty or terminal_end+1!=function['end']:
        return None
    setup,end_setup=statements[0]
    expected_setup=('let','policy','=','SecurityPolicy','{','allowed_licenses',':','vec','!','[',
                    '"MIT"','.','into','(',')',']',',','.','.','SecurityPolicy','::','default','(',')','}',';')
    if tuple(code.words[setup:end_setup+1])!=expected_setup:
        return None
    _construct_charge(work,len(owners)+sum(len(owner['regions']) for owner in owners))
    if [id(owner) for owner in owners if any(r[0]<=last and (r[2]>first or r[2]==first and r[3]>1)
            for r in owner['regions'])]!=[id(root)]:
        return None
    span=source_owner_span(root,name,files,source)
    raw=root['regions']
    if (span is None or span[:2]!=(first,last) or any(r[4]!=1 for r in raw)
            or _owner_line_counts(root,_ObserverWork(work))!={n:counts[n] for n in range(first,last+1) if n in counts}):
        return None
    chosen=[]; modern=[]; proof=[]
    expected_cases=(('"multi"',('"MIT"',',','"GPL-3.0"'),'is_err'),
                    ('"multi"',('"MIT OR Apache-2.0"',',','"GPL-3.0"'),'is_err'),
                    ('"single"',('"MIT"',),'is_ok'))
    for index,(package,values,result) in enumerate(expected_cases):
        (binding,end_binding),(assertion,end_assertion)=statements[1+2*index:3+2*index]
        variable=code.words[binding+1]
        lexical=('let',variable,'=','combined_license_expression','(','[',*values,']',')',';')
        if (tuple(code.words[binding:end_binding+1])!=lexical or end_binding+1!=assertion
                or code.words[assertion:assertion+7]!=['assert','!','(','policy','.','check_source','(']):
            return None
        opening=assertion+6
        arguments=_boolean_arguments(code,opening)
        if arguments is None or len(arguments)!=3:
            return None
        destination,origin,input_=arguments
        origin_tokens=tuple(code.words[slice(*origin)])
        modern.append(origin_tokens==('&','SecurityOrigin','::','DistributionPackage'))
        if (not modern[-1] and origin_tokens!=('false',)
                or code.words[slice(*destination)]!=[package]
                or code.words[slice(*input_)]!=[variable,'.','as_deref','(',')']):
            return None
        close=code.pairs[opening]
        if code.words[close+1:end_assertion+1]!=['.',result,'(',')',')',';']:
            return None
        bindings=[code.region(binding+1,binding+1),code.region(binding+3,binding+3),
                  code.region(binding+5,end_binding-2)]
        slots=[code.region(assertion,assertion+1),code.region(assertion+3,assertion+3),
               code.region(assertion+3,close),code.region(assertion+5,assertion+5),
               code.region(destination[0],destination[1]-1)]
        if modern[-1]:
            slots.append(code.region(origin[0],origin[1]-1))
        slots.append(code.region(close+2,close+2))
        low,high=code.region(binding,end_assertion)[:2],code.region(binding,end_assertion)[2:]
        _construct_charge(work,len(raw))
        seen=[row for row in raw if tuple(row[:2])<high and low<tuple(row[2:4])]
        if seen!=[[*coordinates,1,0,0,0] for coordinates in (*bindings,*slots)]:
            return None
        chosen.extend([bindings[0][0],slots[0][0],slots[1][0],slots[-1][0]])
        proof.append(dict(input=variable,regions=seen))
    if len(set(modern))!=1 or chosen[1]!=line or len(set(chosen))!=len(chosen):
        return None
    return shape.identity,chosen,dict(owner=symbol,modern=modern[0],assertions=proof)


def prepared_policy_file_steps(code, rows, opening, closing, raw, hits, modern, work):
    path=('let','path','=','directory','.','path','(',')','.','join','(','"policy.toml"',')',';')
    write=('fs','::','write','(','&','path',',','&','bytes',')','?',';')
    readback=('assert_eq','!','(','fs','::','read_to_string','(','&','path',')','?',',','bytes',')',';')
    reason=('"osv unavailable"' if modern else
            '"OSV has no configured ecosystem for the running package backend"')
    verify=('assert','!','(','matches','!','(','error','.','downcast_ref','::','<','VulnerabilityError','>','(',')',',',
            'Some','(','VulnerabilityError','::','Unavailable','{','reason','}',')',
            'if','reason','=','=',reason,')',')',';')
    preceding=('let','error','=','runtime','.','block_on','(','service','.','update','(',')',')') if modern else (
        'let','error','=','check_prepared_packages','(','package','(',')',')')
    message=('"explicit policy requires available advisory evidence even when all legacy fields have their default values"'
             if modern else '"explicit policy requires available advisory evidence even when all fields have their default values"')
    error=(*preceding,'.','expect_err','(',message,')',';')
    content=('legacy',) if modern else ('SecurityPolicy','::','default','(',')')
    serialize=('let','bytes','=','toml','::','to_string','(','&',*content,')','?',';')
    shapes=(path,serialize,write,error,verify,readback)
    _construct_charge(work,len(rows))
    by_shape={}
    for row in rows:
        if row['kind']!='statement' or not row['supported'] or code.parents[row['first']]!=opening:
            continue
        start,end=row['first'],row['end']
        _construct_charge(work,len(shapes)+end-start+1)
        words=tuple(code.words[start:end+1])
        if words in shapes:
            if words in by_shape:
                return None
            by_shape[words]=(start,end)
    if by_shape.keys()!=set(shapes):
        return None
    matches=[by_shape[shape] for shape in shapes]
    (path_at,_),_,_,(_,error_end),(assert_at,assert_end),(read_at,read_end)=matches
    if (matches!=sorted(matches) or error_end+1!=assert_at or assert_end+1!=read_at
            or code.words[read_end+1:closing]!=['Ok','(','(',')',')']):
        return None
    exclusive=code.words[path_at:closing]
    _construct_charge(work,3*len(exclusive)+len(raw))
    if exclusive.count('path')!=4 or exclusive.count('bytes')!=3 or exclusive.count('error')!=2:
        return None
    bound_reason=verify.index('reason')
    observed_geometry={tuple(r[:4]):r[4] for r in raw}
    guard_reason=verify.index('reason',bound_reason+1)
    typed_slots=((3,4),(8,8),(bound_reason,bound_reason),(guard_reason,guard_reason))
    if any(observed_geometry.get(code.region(assert_at+a,assert_at+b))!=hits for a,b in typed_slots):
        return None
    _,_,(write_at,_),_,_,_=matches
    tail=read_end+1
    roles=(
        ('path',path_at,((1,1,hits),(3,7,hits),(9,9,hits))),
        ('write',write_at,((0,2,hits),(4,5,hits),(7,8,hits),(10,10,0))),
        ('typed-error',assert_at,((0,1,hits),)),
        ('readback',read_at,((0,1,hits),(3,5,hits),(7,8,hits),(10,10,0))),
        ('return',tail,((0,4,hits),)),
        ('close',closing,((0,0,hits),)),
    )
    results=[]
    _construct_charge(work,len(raw)*len(roles))
    for role,token,slots in roles:
        line=code.position(code.starts[token])[0]
        observed=[r for r in raw if r[0]<=line and (r[2]>line or r[2]==line and r[3]>1)]
        expected=[[*code.region(token+a,token+b),count,0,0,0] for a,b,count in slots]
        if observed!=expected:
            return None
        results.append(dict(role=role,line=line,regions=observed))
    return results


def prepared_policy_environment_entry(name, source, counts, group, owners, names, inventory, line, work):
    code,rows=inventory[:2]
    _construct_charge(work,len(rows)+len(code.starts).bit_length())
    start=bisect.bisect_left(code.starts,code.offsets[line-1])
    single=code.words[start:start+4]==['temp_env','::','with_var','(']
    if single:
        argument=start+3
        key=argument+1
        value=key+2
        start=value+9
        if code.words[key:start]!=['"OMG_CONFIG_DIR"',',','Some','(','directory','.','path','(',')',')',',']:
            return None
        argument_slot=code.region(value,start-2)
    opening=start+len(_RESULT_CLOSURE)
    if tuple(code.words[start:opening])!=_RESULT_CLOSURE or code.words[opening:opening+1]!=['{']:
        return None
    closing=code.pairs[opening];argument=code.parents[opening]
    if argument is None or code.words[argument-3:argument+1]!=[
            'temp_env','::','with_var' if single else 'with_vars','(']:
        return None
    body=code.parents[argument]
    functions=[row for row in rows if row['kind']=='fn' and row['opening']==body]
    if len(functions)!=1 or len(group[2])!=1:
        return None
    fn,=functions
    header=fn['header'];fn_at=header.index('fn')
    expected=_RESULT_TEST_SIGNATURE if single else ('#','[','cfg','(','debug_assertions',')',']')+_RESULT_TEST_SIGNATURE
    if ((*header[:fn_at+1],'<declaration>',*header[fn_at+2:])!=expected
            or code.words[closing+1:fn['end']]!=[',',')']
            or (context:=_boolean_module(code,{'start':fn['first']})) is None
            or context[:2]!=(['tests'],['tests'])):
        return None
    if single:
        if not environment_result_callback(code,fn,dict(opening=opening,end=closing)):
            return None
        modern=None
    else:
        array=argument+1
        if code.words[array:array+1]!=['['] or code.pairs[array]+2!=start:
            return None
        arguments=_boolean_arguments(code,array)
        if arguments is None or len(arguments)!=3:
            return None
        _construct_charge(work,start-body)
        positions={code.words[begin+1]:(begin,end) for begin,end in arguments
                   if code.words[begin]=='(' and code.pairs[begin]==end-1}
        if len(positions)!=3:
            return None
        values={key:tuple(code.words[begin:end]) for key,(begin,end) in positions.items()}
        config=('(','"OMG_CONFIG_DIR"',',','Some','(','directory','.','path','(',')','.','as_os_str','(',')',')',')')
        test_mode=('(','"OMG_TEST_MODE"',',','Some','(','std','::','ffi','::','OsStr','::','new','(','"1"',')',')',')')
        data=('(','"OMG_DATA_DIR"',',','Some','(','data_dir','.','as_os_str','(',')',')',')')
        distro=('(','"OMG_TEST_DISTRO"',',','Some','(','std','::','ffi','::','OsStr','::','new','(','"fedora"',')',')',')')
        if values.get('"OMG_CONFIG_DIR"')!=config or values.get('"OMG_TEST_MODE"')!=test_mode:
            return None
        modern=values.get('"OMG_DATA_DIR"')==data
        if not modern and values.get('"OMG_TEST_DISTRO"')!=distro:
            return None
        argument_slot=code.region(array,code.pairs[array])
    call=argument-3
    _construct_charge(work,call-body)
    prefix=code.words[body+1:call]
    added=['let','data_dir','=','directory','.','path','(',')','.','join','(','"data"',')',';']
    tempdir=['let','directory','=','tempfile','::','tempdir','(',')','?',';']
    if modern and prefix[-len(added):]!=added:
        return None
    if modern:
        prefix=prefix[:-len(added)]
    if prefix[-len(tempdir):]!=tempdir:
        return None
    last_setup=code.position(code.ends[body+len(prefix)])[0]
    tail=('assert_eq','!','(','fs','::','read_to_string','(','&','path',')','?',',','bytes',')',';',
          'Ok','(','(',')',')')
    tail=tail[-5:] if single else tail
    if tuple(code.words[closing-len(tail):closing])!=tail:
        return None
    tokens=code.words[opening+1:closing]
    _construct_charge(work,3*len(tokens))
    nested_pattern=['let','package','=','||','{']
    factories=[opening+1+i+4 for i in range(len(tokens)) if tokens[i:i+5]==nested_pattern]
    if len(factories)!=int(modern is False):
        return None
    if modern:
        for requirement in (['.','remove','(','"advisory_requirement"',')'],
                ['assert_eq','!','(','loaded','.','advisory_requirement',',','AdvisoryRequirement','::','Review',')']):
            if not any(tokens[i:i+len(requirement)]==requirement for i in range(len(tokens))):
                return None
    root,=group[2]; symbol=root['name']; shape=plain_rust_function_symbol(symbol)
    modules=('omg_lib',*name.removeprefix('src/').removesuffix('.rs').split('/'),'tests')
    if (shape is None or len(root['filenames'])!=1 or shape.identifiers!=(*modules,header[fn_at+1])
            or not 0<root['count']<COUNTER_LIMIT):
        return None
    child_key='_RNC'+symbol[2:]+'0'+rust_same_crate_backref(shape.modules,1)
    nested_key='_RNCNC'+symbol[2:]+'00'+rust_same_crate_backref(shape.modules,2)
    expected={symbol,child_key} | ({nested_key} if factories else set())
    low,high=code.region(call,closing+2)[:2],code.region(call,closing+2)[2:]
    observed={}
    _construct_charge(work,len(owners))
    for owner in owners:
        _construct_charge(work,len(owner['regions']))
        touching=[r for r in owner['regions'] if tuple(r[:2])<high and low<tuple(r[2:4])]
        if not touching:
            continue
        key=owner['name']
        _construct_charge(work,len(key)+len(touching))
        if (key not in expected or names[key]!=1 or owner['filenames']!=root['filenames']
                or owner.get('branches') or owner.get('mcdc_records')
                or any(r[5:]!=[0,0,0] or not 0<=r[4]<COUNTER_LIMIT
                       or not low<=tuple(r[:2])<tuple(r[2:4])<=high for r in touching)):
            return None
        observed[key]=owner,touching
    if observed.keys()!=expected or observed[symbol][0] is not root:
        return None
    child,raw=observed[child_key]; hits=child['count']
    opener=code.region(opening,opening); closer=code.region(closing,closing)
    opener_line=opener[0]
    if (not 0<hits<=root['count'] or len(raw)!=len(child['regions'])
            or not direct_rust_callback_symbol(child_key,symbol,shape.modules)
            or any(not opener[:2]<=tuple(r[:2])<tuple(r[2:4])<=closer[2:] for r in raw)
            or [r for r in raw if r[0]<=opener_line<=r[2]]!=[[*opener,hits,0,0,0]]
            or [r for r in raw if tuple(r[:4])==closer]!=[[*closer,hits,0,0,0]]):
        return None
    root_raw=observed[symbol][1]
    call_slot=code.region(call,call+2)
    if single and len(root_raw)!=2:
        return None
    for slot in (call_slot,argument_slot):
        if [r[4] for r in root_raw if tuple(r[:4])==slot]!=[hits]:
            return None
    if any(tuple(row[2:4])>opener[:2] for row in root_raw):
        return None
    if factories:
        nested,raw_nested=observed[nested_key]
        factory,=factories; bounds=code.region(factory,code.pairs[factory])
        if (not direct_rust_callback_symbol(nested_key,symbol,shape.modules,2)
                or len(raw_nested)!=len(nested['regions']) or not 0<nested['count']<COUNTER_LIMIT
                or (*min(tuple(r[:2]) for r in raw_nested),*max(tuple(r[2:4]) for r in raw_nested))!=bounds):
            return None
    whole=[row for _,rows in observed.values() for row in rows]
    if (_owner_line_counts({'regions':whole},_ObserverWork(work))!={
            n:counts[n] for n in range(low[0],high[0]+1) if n in counts} or counts.get(line)!=hits):
        return None
    setup=fragment_region_states(root,group[0],last_setup,source,work)
    identity=(shape.identity,header,tuple(prefix),setup,root['count'],hits,opener[1::2])
    if single:
        entry=[line,argument_slot[0],opener_line,closer[0]]
        return (*identity,call_slot[1::2],argument_slot[1::2]),dict(
            parent=symbol,child=child_key,span=[*low,*high],entry=list(opener),
            nested=[],modern=None,file_steps=None,observed_lines=entry)
    environment_entries={'call':call_slot}
    for key,role in (('"OMG_CONFIG_DIR"','config-directory'),('"OMG_TEST_MODE"','test-mode')):
        begin,end=positions[key]
        whole=code.region(begin,end-1)
        marker=whole if role=='config-directory' else code.region(begin+1,begin+1)
        if whole[0]!=whole[2]:
            continue
        regions=[r for r in root_raw if tuple(r[:2])<whole[2:] and whole[:2]<tuple(r[2:4])
                 and tuple(r[:4])!=argument_slot]
        _construct_charge(work,len(root_raw)+len(regions))
        geometries={tuple(r[:4]) for r in regions}
        if (marker in geometries and geometries<={marker,whole} and len(geometries)==len(regions)
                and all(r[4]==hits for r in regions)):
            environment_entries[role]=marker
    steps=prepared_policy_file_steps(code,rows,opening,closing,raw,hits,modern,work)
    return identity,dict(parent=symbol,child=child_key,span=[*low,*high],entry=list(opener),
                         nested=[nested_key] if factories else [],modern=modern,file_steps=steps,
                         environment_entries=environment_entries)
