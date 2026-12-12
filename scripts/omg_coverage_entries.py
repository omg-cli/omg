"""Match retained statement entries against the complete set of compiled copies."""

import bisect
import re

from omg_coverage_evidence import COUNTER_LIMIT, _ObserverWork, _construct_charge
from omg_coverage_identity import (
    compiled_hit_state_matching, nominal_method_path, plain_rust_function_symbol,
)
from omg_coverage_owners import (
    _owner_line_counts, compiled_owners_in_range, owner_covers_lines, source_owner_span,
)
from omg_coverage_rust import (
    _boolean_arguments, _boolean_attributes, _boolean_module, _construct_ancestors,
)


_MATCH_PARAMETER_BINDING = re.compile(r'[ \t]*let ([A-Za-z_]\w*) = match ([A-Za-z_]\w*) \{',re.ASCII)
_MATCH_DEFAULT_REFUSAL = re.compile(r'[ \t]*_ => false,',re.ASCII)


def ensure_entry_source(name, source, inventory, line, work):
    if source[line-1].strip()!='anyhow::ensure!(':
        return None
    code,rows = inventory[:2]
    _construct_charge(work,len(code.starts).bit_length()+len(rows))
    start=bisect.bisect_left(code.starts,code.offsets[line-1])
    if code.words[start:start+5]!=['anyhow','::','ensure','!','(']:
        return None
    opening=start+4; close=code.pairs[opening]
    if code.words[close+1:close+2]!=[';']:
        return None
    stop=close+1
    _construct_charge(work,stop-start+1)
    args=_boolean_arguments(code,opening)
    if args is None or len(args)<2 or args[1][1]-args[1][0]!=1:
        return None
    message=code.words[args[1][0]]
    if not message.startswith('"'):
        return None
    statements=inventory[3].get(line,())
    _construct_charge(work,len(statements))
    if sum(row['kind']=='statement' and row['supported'] and row['first']==start
           and row['end']==stop for row in statements)!=1:
        return None
    ancestry=_construct_ancestors(code,start,work)
    opening_set=set(ancestry)
    by_opening={row['opening']:row for row in rows if row['opening'] in opening_set}
    if by_opening.keys()!=opening_set:
        return None
    parents=[by_opening[at] for at in ancestry]
    function_at=next((i for i,row in enumerate(parents) if row['kind']=='fn'),None)
    if function_at is None or any(row['kind'] not in ('if','for','while','loop') or not row['supported']
                                  for row in parents[:function_at]):
        return None
    function=parents[function_at]
    scope=parents[function_at+1:]
    def fn_identity(row):
        header=row['header']
        if not row['supported'] or row['kind']!='fn' or header.count('fn')!=1:
            return None
        index=header.index('fn')
        if header[:index] not in ((), ('pub','(','crate',')'), ('pub','(','super',')')):
            return None
        first=code.position(code.starts[row['first']+index])[0]
        last=code.position(code.ends[row['end']])[0]
        return header[index+1],(first,last)
    binding=fn_identity(function)
    if binding is None:
        return None
    function_name,span=binding
    _construct_charge(work,function['end']-function['opening']+1)
    messages=[token for token in range(function['opening']+1,function['end']) if code.words[token]==message]
    if len(messages)>1:
        _construct_charge(work,len(rows)+len(messages))
        blocks={row['opening']:row for row in rows if row['opening'] is not None}
        expected=tuple(row['header'] for row in parents[:function_at])
        for token in messages:
            if token==args[1][0]:
                continue
            chain=_construct_ancestors(code,token,work)
            if function['opening'] not in chain:
                return None
            local=[blocks.get(at) for at in chain[:chain.index(function['opening'])] if code.words[at]=='{']
            if (any(row is None or row['kind'] not in ('if','for','while','loop') or not row['supported']
                    for row in local) or tuple(row['header'] for row in local)==expected):
                return None
    modules=('omg_lib',*name.removeprefix('src/').removesuffix('.rs').split('/'))
    nominal_path=('crate',modules[0])
    for segment in modules[1:]:
        nominal_path=('type',nominal_path,(segment,''))
    method=None
    if scope:
        if len(scope)!=2 or scope[1]['kind']!='impl' or len(scope[1]['header'])!=2:
            return None
        parent=fn_identity(scope[0])
        if parent is None or scope[1]['header'][0]!='impl' or not scope[1]['supported']:
            return None
        nominal_type=scope[1]['header'][1]
        if re.fullmatch(r'[A-Za-z_]\w*',nominal_type,re.ASCII) is None:
            return None
        method=(parent,nominal_path,('type',nominal_path,(nominal_type,'')))
    syntax=(tuple(row['header'] for row in parents),message)
    condition_start,condition_end=args[0]
    condition_span=code.region(condition_start,condition_end-1)
    first,last=condition_span[0],condition_span[2]
    condition=None
    _construct_charge(work,len(source[first-1])+len(source[last-1]))
    first_text,last_text=source[first-1].encode('utf-8'),source[last-1].encode('utf-8')
    if (line<first<=last<code.position(code.starts[args[1][0]])[0]
            and code.words[condition_end]==','
            and code.position(code.starts[condition_end])[0]==last
            and not first_text[:condition_span[1]-1].strip()
            and last_text[condition_span[3]-1:].strip()==b','):
        _construct_charge(work,sum(len(text)+1 for text in source[first-1:last]))
        condition=condition_span,tuple(source[first-1:last])
    leading=None
    conjunct=condition_start+5
    if (condition is not None and conjunct<condition_end
            and code.words[condition_start+1]=='.'
            and code.words[condition_start+3:conjunct]==['(',')']
            and code.pairs.get(condition_start+3)==condition_start+4
            and code.words[conjunct]=='&&' and code.parents[conjunct]==opening
            and all(re.fullmatch(r'[A-Za-z_]\w*',code.words[token],re.ASCII) is not None
                    for token in (condition_start,condition_start+2))):
        prefix=code.region(condition_start,conjunct-1)
        _construct_charge(work,condition_end-condition_start)
        if (prefix[0]==prefix[2]<code.position(code.starts[conjunct])[0]
                and not first_text[prefix[3]-1:].strip()
                and not any(code.words[token]=='||' and code.parents[token]==opening
                            for token in range(conjunct+1,condition_end))):
            leading=prefix,(source[first-1],)
    trailing=None
    tail=['files','.','len','(',')','<','10_000']
    tail_start=condition_end-len(tail)
    if (name=='src/package_managers/aur/client.rs' and leading is not None
            and tail_start>conjunct and code.words[tail_start-1:condition_end]==['&&',*tail]
            and code.parents[tail_start-1]==opening and last>first
            and source[last-1].strip()=='&& files.len() < 10_000,'):
        trailing=code.region(tail_start,condition_end-1),(source[last-1],)
    repeatable=any(row['kind'] in ('for','while','loop') for row in parents[:function_at])
    return (syntax,span,code.region(start,stop),(code.region(start,start+3),),
            modules,function_name,method,(condition,leading,trailing),repeatable)


def ensure_condition_observation(source_condition, roots, counts, work):
    if source_condition is None:
        return None
    span,text=source_condition
    low,high=span[:2],span[2:]
    first,last=low[0],high[0]
    _construct_charge(work,last-first+1+sum(len(member[3]) for member in roots))
    mapped={line-first:bool(counts[line]) for line in range(first,last+1) if line in counts}
    if not mapped:
        return None
    vectors=[]
    regions=[]
    for _,_,_,statement,_ in roots:
        raw=[row for row in statement if row[0]<=last and (row[2]>first or row[2]==first and row[3]>1)]
        if not raw or any(not low<=tuple(row[:2])<tuple(row[2:4])<=high for row in raw):
            return None
        _construct_charge(work,len(raw)*(len(raw).bit_length()+1))
        vector=tuple(sorted((row[0]-first,row[1],row[2]-first,row[3],bool(row[4])) for row in raw))
        if len({r[:4] for r in vector})!=len(vector):
            return None
        regions.extend(raw)
        vectors.append(vector)
    projected=_owner_line_counts({'regions':regions},_ObserverWork(work))
    if projected!={line:counts[line] for line in range(first,last+1) if line in counts}:
        return None
    _construct_charge(work,sum(len(row) for row in vectors)*(len(vectors).bit_length()+1))
    return first,text,tuple(mapped),tuple(sorted(vectors)),tuple(mapped.values())


_MAP_CAPACITY_LINE = 'ahash::AHashMap::with_capacity(local_pkg_count);'
_MAP_NEW_LINE = 'ahash::AHashMap::new();'
_ALPM_UPDATE_RECORD_LINE = 'updates.push(UpdateInfo {'
_ALPM_COLLECT_HEADER = ('pub', '(', 'crate', ')', 'fn', 'collect_updates', '(', 'alpm', ':', '&', 'alpm', '::', 'Alpm', ')', '->')


def map_initializer_entry_source(name, source, inventory, line, work):
    initializer = source[line - 1].strip()
    if name != 'src/package_managers/alpm_ops.rs' or initializer not in (_MAP_CAPACITY_LINE, _MAP_NEW_LINE):
        return None
    code,rows=inventory[:2]
    _construct_charge(work,len(rows)+len(code.starts).bit_length())
    start=bisect.bisect_left(code.starts,code.offsets[line-1])
    call = ('ahash', '::', 'AHashMap', '::', 'with_capacity', '(', 'local_pkg_count', ')', ';')
    if initializer == _MAP_NEW_LINE:
        call = ('ahash', '::', 'AHashMap', '::', 'new', '(', ')', ';')
    if tuple(code.words[start:start+len(call)])!=call:
        return None
    end=start+len(call)-1
    parent=code.parents[start]
    functions=[row for row in rows if row['kind']=='fn' and row['opening']==parent]
    statements=inventory[3].get(line,())
    _construct_charge(work,len(statements))
    bindings=[row for row in statements if row['kind']=='statement' and row['supported']
              and row['end']==end and code.parents[row['first']]==parent]
    if len(functions)!=1 or len(bindings)!=1:
        return None
    function,=functions; binding,=bindings
    _construct_charge(work,start-parent)
    before_binding = code.words[parent + 1:binding['first']]
    types = tuple(code.words[binding['first']:start])
    header = function['header']
    span = (code.position(code.starts[function['first'] + header.index('fn')])[0],
            code.position(code.ends[function['end']])[0])
    modules = ('omg_lib', 'package_managers', 'alpm_ops')
    call_slot = code.region(start, start + 4)
    if initializer == _MAP_NEW_LINE:
        if (header[:5] != ('fn', 'clean_cache_internal', '(', 'keep_versions', ':')
                or before_binding or types[:8] != ('let', 'mut', 'packages', ':', 'ahash', '::', 'AHashMap', '<')
                or types[8:9] not in (('String',), ('CacheArchiveGroup',))
                or types[9:] != (',', 'Vec', '<', '(', 'std', '::', 'path', '::', 'PathBuf',
                                 ',', 'String', ')', '>', '>', '=')):
            return None
        return (header, span, code.region(binding['first'], end), (call_slot,),
                modules, 'clean_cache_internal', None, (None, None), False)

    signature = _ALPM_COLLECT_HEADER
    if (header[:len(signature)]!=signature or header[len(signature):] not in
            (('Vec','<','UpdateInfo','>'),('Result','<','Vec','<','UpdateInfo','>','>'))):
        return None
    if before_binding != [
            'let','localdb','=','alpm','.','localdb','(',')',';',
            'let','syncdbs','=','alpm','.','syncdbs','(',')',';',
            'let','local_pkg_count','=','localdb','.','pkgs','(',')','.','len','(',')',';']:
        return None
    before=('let','mut','sync_map',':','ahash','::','AHashMap','<','&','str',',','(','&')
    after=(',','&','str',')','>','=')
    if types[:len(before)]!=before or types[-len(after):]!=after or types[len(before):-len(after)] not in (
            ('str',),('alpm','::','Package')):
        return None
    slots = (call_slot, code.region(start + 6, start + 6))
    return (signature,span,code.region(binding['first'],end),slots,
            modules,'collect_updates',None,(None,None),False)


def alpm_update_record_entry_source(name, source, inventory, line, work):
    if name != 'src/package_managers/alpm_ops.rs' or source[line - 1].strip() != _ALPM_UPDATE_RECORD_LINE:
        return None
    code, rows = inventory[:2]
    _construct_charge(work, len(rows) + len(code.starts).bit_length())
    start = bisect.bisect_left(code.starts, code.offsets[line - 1])
    ancestors = _construct_ancestors(code, start, work)
    if len(ancestors) != 3:
        return None
    controls = {row['opening']: row for row in rows if row['opening'] in ancestors}
    if set(controls) != set(ancestors):
        return None
    branch, loop, function = (controls[opening] for opening in ancestors)
    header = function['header']
    results = (('Vec', '<', 'UpdateInfo', '>'), ('Result', '<', 'Vec', '<', 'UpdateInfo', '>', '>'))
    if (function['kind'] != 'fn' or header[:len(_ALPM_COLLECT_HEADER)] != _ALPM_COLLECT_HEADER
            or header[len(_ALPM_COLLECT_HEADER):] not in results
            or loop['kind'] != 'for' or loop['header'] != ('for', 'pkg', 'in', 'localdb', '.', 'pkgs', '(', ')')
            or branch['kind'] != 'if' or branch['opening'] + 1 != start):
        return None
    modern = header[len(_ALPM_COLLECT_HEADER):] == results[1]
    binding = 'sync_pkg' if modern else 'sync_ver_str'
    ignore = '! sync_pkg . should_ignore ( ) && ' if modern else ''
    publisher_version = 'sync_pkg . version ( )' if modern else binding
    comparison = f'{publisher_version} . as_str ( )' if modern else binding
    guard = (f'if let Some ( & ( {binding} , repo ) ) = sync_map . get ( name ) && '
             f'{ignore}alpm :: vercmp ( {comparison} , local_ver_str ) = = std :: cmp :: Ordering :: Greater')
    prelude = ('let name = pkg . name ( ) ; '
               'let local_ver_str = pkg . version ( ) . as_str ( ) ;')
    if modern:
        prelude = 'if pkg . should_ignore ( ) { continue ; } ' + prelude
    record = ('updates . push ( UpdateInfo { name : name . to_string ( ) , '
              'old_version : local_ver_str . to_string ( ) , '
              f'new_version : {publisher_version} . to_string ( ) , repo : repo . to_string ( ) , }} ) ;').split()
    _construct_charge(work, branch['end'] - loop['opening'] + 1)
    if (branch['header'] != tuple(guard.split())
            or code.words[loop['opening'] + 1:branch['first']] != prelude.split()
            or code.words[start:branch['end']] != record):
        return None
    span = (code.position(code.starts[function['first'] + 4])[0],
            code.position(code.ends[function['end']])[0])
    bounds = code.region(branch['opening'], branch['end'])
    slots = (bounds, code.region(start, start), code.region(start + 2, start + 2))
    field_offsets = {field: record.index(field) for field in ('name', 'old_version', 'new_version', 'repo')}
    regions = list(slots)
    for field in ('name', 'old_version', 'new_version'):
        value = field_offsets[field] + 2
        method = record.index('to_string', value)
        regions.extend((code.region(start + value, start + method - 2),
                        code.region(start + method, start + method)))
    regions.append(code.region(branch['end'], branch['end']))
    retained = (line, *(code.position(code.starts[start + field_offsets[field]])[0]
                         for field in ('name', 'old_version', 'repo')),
                code.position(code.starts[branch['end'] - 3])[0], bounds[2])
    changed = code.position(code.starts[start + field_offsets['new_version']])[0]
    if len(set(retained)) != len(retained) or changed in retained:
        return None
    return (_ALPM_COLLECT_HEADER, span, bounds, slots, ('omg_lib', 'package_managers', 'alpm_ops'),
            'collect_updates', None, (regions, retained), True)


def alpm_cache_receiver_entry_source(name, source, inventory, line, work):
    """Locate the map receiver without equating the different entry keys."""
    if name != 'src/package_managers/alpm_ops.rs' or source[line - 1].strip() != 'packages':
        return None
    code, rows = inventory[:2]
    _construct_charge(work, len(rows) + len(code.starts).bit_length())
    start = bisect.bisect_left(code.starts, code.offsets[line - 1])
    ancestors = _construct_ancestors(code, start, work)
    if len(ancestors) < 2 or code.words[start:start + 4] != ['packages', '.', 'entry', '(']:
        return None
    scopes = {row['opening']: row for row in rows if row['opening'] in (ancestors[0], ancestors[-1])}
    branch, function = (scopes.get(opening) for opening in (ancestors[0], ancestors[-1]))
    if (branch is None or function is None or branch['kind'] != 'if' or function['kind'] != 'fn'
            or branch['opening'] + 1 != start):
        return None
    guard = branch['header']
    if (guard[:7] != ('if', 'let', 'Some', '(', '(', 'base', ',')
            or guard[7:-8] not in (('ver',), ('ver', ',', 'architecture'))
            or guard[-8:] != (')', ')', '=', 'package_cache_info', '(', '&', 'filename', ')')):
        return None
    entry_end = code.pairs[start + 3]
    _construct_charge(work, branch['end'] - entry_end)
    if code.words[entry_end + 1:branch['end']] != (
            '. or_default ( ) . push ( ( path , ver . to_string ( ) ) ) ;').split():
        return None
    first = code.region(function['first'], function['opening'])[0]
    _construct_charge(work, line - first + start - function['opening'])
    allocations = [number for number in range(first + 1, line) if source[number - 1].strip() == _MAP_NEW_LINE]
    if len(allocations) != 1 or code.words[function['opening'] + 1:start].count('packages') != 1:
        return None
    declaration = map_initializer_entry_source(name, source, inventory, allocations[0], work)
    if declaration is None:
        return None
    header, span, _, _, modules, owner, _, _, _ = declaration
    bounds = code.region(branch['opening'], branch['end'])
    chain = code.region(start, entry_end + 4)
    push = code.region(entry_end + 6, entry_end + 6)
    path = code.region(entry_end + 9, entry_end + 9)
    if not line < chain[2] < push[0] == path[0] < bounds[2]:
        return None
    slots = (bounds, code.region(start, start), chain)
    return header, span, bounds, slots, modules, owner, None, ((line, chain[2], push[0]), (push, path)), True


def alpm_refusal_diagnostic_entry_source(name, source, inventory, line, work):
    """Locate unchanged evaluation around the refusal message's edited format string."""
    if name != 'src/package_managers/alpm_ops.rs' or source[line - 1].strip() != 'Some(anyhow::anyhow!(':
        return None
    code, rows = inventory[:2]
    _construct_charge(work, len(rows) + len(code.starts).bit_length())
    start = bisect.bisect_left(code.starts, code.offsets[line - 1])
    block = code.parents[start]
    functions = [row for row in rows if row['kind'] == 'fn' and row['opening'] == block]
    if len(functions) != 1 or code.parents[block] is not None:
        return None
    function, = functions
    header = tuple('fn question_refusal_error ( refusals : & Mutex < AlpmQuestionRefusals > ) '
                   '-> Option < anyhow :: Error >'.split())
    if function['header'] != header:
        return None
    tail = code.words[start:function['end']]
    if (tail[:7] != 'Some ( anyhow :: anyhow ! ('.split()
            or tail[8:] != [',', 'details', '.', 'join', '(', '"; "', ')', ')', ')']):
        return None
    _construct_charge(work, len(tail[7]) + start - block)
    literal = re.sub(r'\\\n[ \t]*', '', tail[7])
    if re.fullmatch(r'"[^"{}\\]*\{\}[^"{}\\]*"', literal) is None:
        return None
    if {'anyhow', 'Some'}.intersection(code.words[block + 1:start]):
        return None
    bounds = code.region(start, function['end'] - 1)
    argument = code.region(start + 9, start + 9)
    if not line < argument[0] < bounds[2]:
        return None
    span = code.region(function['first'], function['end'])[0::2]
    slots = (bounds, code.region(start + 2, start + 5))
    return (header, span, bounds, slots, ('omg_lib', 'package_managers', 'alpm_ops'),
            'question_refusal_error', None, ((line, argument[0], bounds[2]), (argument,)), False)


_ALPM_OPTION_CONTEXTS = {
    '.context("Failed to configure pacman DownloadUser")?;': (
        'set_sandbox_user', 'pacman_config . download_user . as_deref ( )', 'download_user'),
    '.context("Failed to configure package architecture validation")?;': (
        'set_architectures', 'architectures', 'architectures . iter ( ) . map ( String :: as_str )'),
}


def alpm_option_context_source(name, source, inventory, line, work):
    """Locate the context call and error exit for a native ALPM setter."""
    if name != 'src/package_managers/alpm_ops.rs' or not 2 <= line < len(source):
        return None
    context = source[line - 1].strip()
    option = _ALPM_OPTION_CONTEXTS.get(context)
    if option is None:
        return None
    code, rows = inventory[:2]
    _construct_charge(work, len(rows) + 3 * len(code.starts).bit_length())
    receiver, start, end = (bisect.bisect_left(code.starts, code.offsets[n])
                            for n in (line - 2, line - 1, line))
    block = code.parents[start]
    functions = [row for row in rows if row['kind'] == 'fn' and row['opening'] == block]
    if len(functions) != 1 or code.parents[receiver] != block or code.parents[block] is not None:
        return None
    function, = functions
    parameters = tuple(('fn configure_transaction_options ( alpm : & mut alpm :: Alpm , '
                        'pacman_config : & crate :: core :: pacman_conf :: PacmanConfig').split())
    result = tuple(') -> Result < ( ) >'.split())
    header = (*parameters, *result)
    if function['header'] not in (header, (*parameters, ',', *result)):
        return None
    setter, inline, bound = option
    prefix = ['alpm', '.', setter, '(']
    call = code.words[receiver:start]
    if call not in ([*prefix, *inline.split(), ')'], [*prefix, *bound.split(), ')']):
        return None
    if setter == 'set_sandbox_user' and call == [*prefix, bound, ')']:
        _construct_charge(work, receiver - block)
        preceding = code.words[block + 1:receiver]
        declaration = ['let', bound, '=', *inline.split(), ';']
        bindings = [i for i, token in enumerate(preceding) if token == bound and i and preceding[i-1] in ('let', 'mut')]
        if len(bindings) != 1 or preceding[bindings[0] - 1:bindings[0] - 1 + len(declaration)] != declaration:
            return None
    bounds = code.region(start, end - 1)
    slots = (code.region(start + 1, start + 1), code.region(end - 2, end - 2))
    span = code.region(function['first'], function['end'])[0::2]
    return ((*header, context), span, bounds, slots, ('omg_lib', 'package_managers', 'alpm_ops'),
            'configure_transaction_options', None, None, False)


_HOLDPKG_EXPECTED_ERROR = '.expect_err("invalid HoldPkg patterns must not be ignored");'


def alpm_holdpkg_expected_error_source(name, source, inventory, line, work):
    if (name != 'src/package_managers/alpm_ops.rs' or not 2 <= line < len(source)
            or source[line - 1].strip() != _HOLDPKG_EXPECTED_ERROR):
        return None
    code, rows = inventory[:2]
    _construct_charge(work, len(rows) + len(code.starts).bit_length())
    start = bisect.bisect_left(code.starts, code.offsets[line - 1])
    block = code.parents[start]
    declaration = 'invalid_hold_pkg_patterns_fail_closed'
    header = ('#', '[', 'test', ']', 'fn', declaration, '(', ')')
    functions = [row for row in rows if row['kind'] == 'fn'
                 and row['opening'] == block and row['header'] == header]
    if len(functions) != 1:
        return None
    function, = functions
    module = _boolean_module(code, {'start': function['first']})
    if module is None or module[:2] != (['tests'], ['tests']):
        return None
    prefix = 'let error = ensure_removals_not_held ( [ "anything" ] , & ['.split()
    suffix = '. to_string ( ) ] )'.split()
    bodies = [[*prefix, pattern, *suffix] for pattern in ('"["', '"held\\0"')]
    assertion = [*'assert ! ( error . to_string ( ) . contains ('.split(),
                 '"Invalid HoldPkg pattern"', ')', ')', ';']
    if (code.words[block + 1:start] not in bodies
            or code.words[start + 6:function['end']] != assertion):
        return None
    bounds = code.region(start, start + 5)
    slots = (code.region(start + 1, start + 1), code.region(start + 3, start + 3))
    span = code.region(function['first'] + 4, function['end'])[0::2]
    return (header, span, bounds, slots, ('omg_lib', 'package_managers', 'alpm_ops', 'tests'),
            declaration, None, (None, None), False)


def retained_ensure_entry(name, sides, indexes, work):
    return retained_observed_entry(name,sides,indexes,work,ensure_entry_source)


_SBOM_DUPLICATE_IDENTITY = '"Duplicate installed SBOM identity"'
_AUR_DEPENDENCY_PLAN_HEADER = tuple(
    'fn dependency_plan ( srcinfo : & SourceInfoV1 , requested_outputs : & [ String ] , ) '
    '-> Result < ( Vec < String > , Vec < String > ) >'.split()
)


def aur_dependency_extension_entry_source(name, source, inventory, line, work):
    """Locate the unchanged collection prefix before either dependency filter."""
    if name != 'src/package_managers/aur_deps.rs' or source[line - 1].strip() != 'dependencies.extend(':
        return None
    code, rows = inventory[:2]
    _construct_charge(work, len(rows) + len(code.starts).bit_length())
    start = bisect.bisect_left(code.starts, code.offsets[line - 1])
    loop = code.parents[start]
    parent = code.parents[loop] if loop is not None else None
    iterations = [row for row in rows if row['kind'] == 'for' and row['opening'] == loop]
    functions = [row for row in rows if row['opening'] == parent and row['header'] == _AUR_DEPENDENCY_PLAN_HEADER]
    if len(iterations) != 1 or len(functions) != 1 or code.parents[parent] is not None:
        return None
    iteration, = iterations
    function, = functions
    initial = 'let mut dependencies = Vec :: new ( ) ;'.split()
    if (iteration['header'] != tuple('for output in & selected_outputs'.split())
            or code.words[iteration['first'] - len(initial):iteration['first']] != initial
            or code.words[loop + 1:start] != 'let package = & packages [ output ] ;'.split()):
        return None
    prefix = ('dependencies . extend ( package . dependencies . iter ( ) '
              '. map ( ToString :: to_string )').split()
    suffix = '. filter ( | dependency | !'.split()
    filters = ('all_outputs . contains ( dependency_name ( dependency ) )'.split(),
               'internal_dependencies . contains ( dependency )'.split())
    end = code.pairs.get(start + 3)
    if (end is None or code.words[start: start + len(prefix)] != prefix
            or code.words[start + len(prefix):end + 2] not in (
                [*suffix, *predicate, ')', ',', ')', ';'] for predicate in filters)):
        return None
    mapping = start + prefix.index('map')
    bounds = code.region(start, mapping)
    entries = (code.region(start, start), code.region(start + 2, start + 2))
    arguments = (code.region(start + 4, start + 10), code.region(mapping, mapping))
    span = code.region(function['first'], function['end'])[0::2]
    return (_AUR_DEPENDENCY_PLAN_HEADER, span, bounds, entries, ('omg_lib', 'package_managers', 'aur_deps'),
            'dependency_plan', None, (tuple(range(line, bounds[2] + 1)), arguments), True)


def sbom_identity_guard_entry_source(name, source, inventory, line, work):
    """Locate the retained check and every slot in its key insertion."""
    if name != 'src/core/security/sbom_shared.rs':
        return None
    observed = ensure_entry_source(name, source, inventory, line, work)
    if observed is None:
        return None
    syntax, _, _, _, _, function, method, conditions, _ = observed
    scopes, message = syntax
    if (function != 'compose' or method is not None or message != _SBOM_DUPLICATE_IDENTITY
            or len(scopes) != 2 or scopes[0] != ('for', 'package', 'in', 'installed')
            or conditions[0] is None):
        return None
    condition_span, condition_text = conditions[0]
    if len(condition_text) != 1 or condition_span[0] != line + 1:
        return None
    code, rows = inventory[:2]
    _construct_charge(work, len(rows) + 3 * len(code.starts).bit_length() + len(condition_text[0]))
    macro = bisect.bisect_left(code.starts, code.offsets[line - 1])
    loop = code.parents[macro]
    function_opening = code.parents[loop]
    loops = [row for row in rows if row['opening'] == loop and row['kind'] == 'for']
    if len(loops) != 1:
        return None
    loop_statement, = loops
    _construct_charge(work, macro - function_opening)
    setup = code.words[loop + 1:macro]
    expected_setup = ('let reference = purl ( package , distro ) ? ; '
                      'let key = ( package . name . clone ( ) , package . version . clone ( ) , '
                      'package . architecture . clone ( ) , ) ;').split()
    if setup != expected_setup:
        return None
    prefix_words = code.words[function_opening + 1:loop_statement['first']]
    if prefix_words.count('identities') != 1:
        return None
    binding = function_opening + 1 + prefix_words.index('identities') - 2
    allocation = 'let mut identities = std :: collections :: BTreeMap :: new ( ) ;'.split()
    if (code.parents[binding] != function_opening
            or code.words[binding:binding + len(allocation)] != allocation):
        return None
    start = bisect.bisect_left(code.starts, code.offsets[line])
    prefix = 'identities . insert ( key'.split()
    suffix = ', reference . clone ( ) ) . is_none ( ) ,'.split()
    plain = [*prefix, *suffix]
    copied = [*prefix, '.', 'clone', '(', ')', *suffix]
    words = code.words[start:bisect.bisect_left(code.starts, code.offsets[line + 1])]
    if words not in (plain, copied):
        return None
    insert_end = code.pairs[start + 3]
    markers = [code.region(start, start), code.region(start, insert_end),
               code.region(start + 2, start + 2), code.region(start + 4, start + 4)]
    if words == copied:
        markers.append(code.region(start + 6, start + 6))
    markers.append(code.region(insert_end + 2, insert_end + 2))
    return (*observed[:7], ((line, line + 1), tuple(markers)), observed[-1])


def retained_observed_entry(name, sides, indexes, work, source_observer):
    """Compare complete raw copy inventories for a source-owned entry."""
    map_initializer=source_observer is map_initializer_entry_source
    alpm_record = source_observer is alpm_update_record_entry_source
    cache_receiver = source_observer is alpm_cache_receiver_entry_source
    refusal_diagnostic = source_observer is alpm_refusal_diagnostic_entry_source
    sbom_identity_guard = source_observer is sbom_identity_guard_entry_source
    aur_extension = source_observer is aur_dependency_extension_entry_source
    fragment = cache_receiver or refusal_diagnostic or sbom_identity_guard or aur_extension
    option_context = source_observer is alpm_option_context_source
    holdpkg_expectation = source_observer is alpm_holdpkg_expected_error_source
    identities=[]; receipts=[]; states=[]; conditions=[]
    for (source,inventory,spans,counts,line),index in zip(sides,indexes):
        observed=source_observer(name,source,inventory,line,work)
        if observed is None:
            return None
        syntax,span,statement,entry,modules,function,method,condition,repeatable=observed
        low,high=statement[:2],statement[2:]
        owners=index.inventories.get(name,())
        _construct_charge(work,len(owners))
        roots=[]; compiled_parents=[]
        for owner in owners:
            raw_span=spans.get(id(owner))
            if raw_span is not None and (raw_span[1]<low[0] or raw_span[0]>high[0]):
                continue
            _construct_charge(work,len(owner['regions']))
            touching=[row for row in owner['regions'] if tuple(row[:2])<high and low<tuple(row[2:4])]
            if not touching and (raw_span is None or raw_span[:2]!=span):
                if method is not None and raw_span is not None and raw_span[:2]==method[0][1]:
                    _construct_charge(work,len(owner['name'])+1)
                    shape=nominal_method_path(owner['name'])
                    if shape is None:
                        return None
                    compiled_parents.append((owner,shape))
                continue
            symbol=owner['name']
            _construct_charge(work,len(symbol)+len(touching)+1)
            if (not touching or raw_span is None or raw_span[:2]!=span
                    or index.name_counts[symbol]!=1 or owner.get('branches') or owner.get('mcdc_records')
                    or not 0<=owner['count']<COUNTER_LIMIT
                    or any(not low<=tuple(r[:2])<tuple(r[2:4])<=high or r[5:]!=[0,0,0]
                           or not 0<=r[4]<COUNTER_LIMIT for r in touching)):
                return None
            if method is None:
                shape=plain_rust_function_symbol(symbol)
                if shape is None or shape.identifiers!=(*modules,function):
                    return None
                identity=shape.identity
                copy=symbol
            else:
                decoded=nominal_method_path(symbol,local_function=True)
                if decoded is None:
                    return None
                shape,local=decoded
                if (shape.namespace!=method[1] or shape.self_type!=method[2]
                        or shape.method!=(method[0][0],'') or local!=(function,'')):
                    return None
                identity=shape.kind,shape.namespace,shape.self_type,shape.method,local
                copy=shape.copy_identity
            marker=[r for r in touching if r[0]<=line<=r[2]]
            if tuple(tuple(r[:4]) for r in marker) != entry:
                return None
            hits=marker[0][4]
            if option_context:
                if marker[1][4] > hits or len(touching) != len(entry):
                    return None
            elif any(row[4] != hits for row in marker):
                return None
            if (hits and owner['count']==0 or not repeatable and hits>owner['count']
                    or map_initializer and hits!=owner['count']):
                return None
            if alpm_record and ([tuple(row[:4]) for row in touching] != condition[0]
                                or any(row[4] != hits for row in touching[:-1])
                                or bool(touching[-1][4]) != bool(hits)):
                return None
            if fragment:
                argument_lines = {slot[0] for slot in condition[1]}
                arguments = [r for r in touching if r[0] in argument_lines]
                if (tuple(tuple(r[:4]) for r in arguments) != condition[1]
                        or any(r[4] != hits for r in arguments)
                        or (refusal_diagnostic or sbom_identity_guard or aur_extension)
                           and len(touching) != len(entry) + len(arguments)):
                    return None
            roots.append((owner,identity,copy,touching,hits))
        _construct_charge(work,len(roots)+len(compiled_parents))
        if not 1<=len(roots)<=16 or len({r[1] for r in roots})!=1 or len({r[2] for r in roots})!=len(roots):
            return None
        if method is not None:
            if (len(compiled_parents)!=len(roots)
                    or {p.copy_identity for _,p in compiled_parents}!={r[2] for r in roots}
                    or any(index.name_counts[parent['name']]!=1 or parent.get('branches') or parent.get('mcdc_records')
                           for parent,_ in compiled_parents)):
                return None
        _construct_charge(work,high[0]-low[0]+1+sum(len(member[3]) for member in roots))
        projection=_owner_line_counts({'regions':[row for member in roots for row in member[3]]},
                                      _ObserverWork(work))
        observed_lines = range(low[0], high[0] + 1)
        if fragment:
            # Only the selected lines belong to the retained operation.
            observed_lines = condition[0]
            projection = {n: projection[n] for n in observed_lines if n in projection}
        if counts.get(line,0)<=0 or projection!={n:counts[n] for n in observed_lines if n in counts}:
            return None
        conditions.append((condition,roots,counts))
        identities.append((syntax,roots[0][1]))
        if option_context:
            states.append([tuple(row[4] > 0 for row in member[3]) for member in roots])
        else:
            states.append(sorted(r[4] > 0 for r in roots))
        receipts.append(dict(span=list(statement),
                             entry=list(entry) if map_initializer or alpm_record or fragment or option_context
                             or holdpkg_expectation else list(entry[0]),
                             owners=[dict(name=r[0]['name'], regions=r[3],entry_count=r[4]) for r in roots],
                             parents=[parent['name'] for parent,_ in compiled_parents]))
    if identities[0]!=identities[1] or len(states[0])!=len(states[1]):
        return None
    if option_context:
        _construct_charge(work, 2 * len(states[0]) * len(states[1]))
        matching = compiled_hit_state_matching(*states)
        if matching is None:
            return None
        return dict(file=name, kind='retained-alpm-option-context', pairs=[[sides[0][-1], sides[1][-1]]],
                    instance_states=states, instance_matching=matching, observations=receipts)
    if alpm_record:
        if not all(states[1]):
            return None
    elif (any(left>right for left,right in zip(*states)) if map_initializer or fragment else states[0]!=states[1]):
        return None
    pairs=[[sides[0][-1],sides[1][-1]]]
    if fragment:
        previous, current = (item[0][0] for item in conditions)
        if sbom_identity_guard:
            # The key expression changed. Credit the unchanged macro entry only.
            previous, current = previous[:1], current[:1]
        pairs = [list(pair) for pair in zip(previous, current, strict=True)]
        if any(sides[0][0][line - 1] != sides[1][0][target - 1]
               or sides[0][3].get(line, 0) <= 0 or sides[1][3].get(target, 0) <= 0
               for line, target in pairs):
            return None
        if sbom_identity_guard:
            kind = 'retained-sbom-identity-guard'
        elif aur_extension:
            kind = 'retained-aur-dependency-extension'
        else:
            kind = 'retained-alpm-cache-receiver' if cache_receiver else 'retained-alpm-refusal-diagnostic'
        return dict(file=name, kind=kind, pairs=pairs,
                    instance_states=states, observations=receipts)
    if alpm_record:
        old, new = (item[0][1] for item in conditions)
        pairs = [list(pair) for pair in zip(old, new, strict=True)]
        if any(sides[0][0][line - 1] != sides[1][0][target - 1]
               or sides[0][3].get(line, 0) <= 0 or sides[1][3].get(target, 0) <= 0
               for line, target in pairs):
            return None
        return dict(file=name, kind='retained-alpm-update-record-entry', pairs=pairs,
                    instance_states=states, observations=receipts)
    condition_pairs=[]
    for candidate in range(len(conditions[0][0])):
        old_source,new_source=(item[0][candidate] for item in conditions)
        if old_source is None or new_source is None or old_source[1]!=new_source[1]:
            continue
        projections=[ensure_condition_observation(item[0][candidate],item[1],item[2],work)
                     for item in conditions]
        if all(item is not None for item in projections) and projections[0][1:]==projections[1][1:]:
            old,new=[item[0] for item in projections]
            condition_pairs.extend([old+offset,new+offset] for offset in projections[0][2])
            if candidate==0:
                break
    pairs.extend(condition_pairs)
    kind = 'retained-ensure-entry'
    if map_initializer:
        kind = ('retained-map-allocation-entry' if sides[0][0][sides[0][-1] - 1].strip() == _MAP_NEW_LINE
                else 'retained-map-capacity-entry')
    elif holdpkg_expectation:
        kind = 'retained-alpm-holdpkg-expected-error'
    return dict(file=name,kind=kind,pairs=pairs,condition_pairs=condition_pairs,
                instance_states=states,observations=receipts)


def pacman_cache_guard_lines(source, first, last, *, modern):
    cap = 'MAX_DERIVED_CACHE_BYTES' if modern else 'MAX_PACKAGE_CACHE_BYTES'
    metadata = 'before' if modern else 'metadata'
    if source.count(f'const {cap}: u64 = 512 * 1024 * 1024;') != 1:
        return None
    lines = []
    for length in (f'{metadata}.len()', 'data.len() as u64'):
        block = ['    anyhow::ensure!(', f'        {length} <= {cap},',
                 '        "Package cache exceeds size limit"', '    );']
        matches = [line for line in range(first + 1, last - 2)
                   if source[line - 1:line + 3] == block]
        if len(matches) != 1:
            return None
        lines.extend(matches)
    return tuple(lines) if lines[0] < lines[1] else None


def retained_pacman_cache_bounds(name, sides, indexes, work):
    """Preserve both read bounds when the cache switches to descriptor-relative I/O."""
    header = tuple("fn load_cache_from_disk_in < T : for < 'de > Deserialize < 'de > > ("
                   " cache_dir : & Path , name : & str , ) -> Result < T >".split())
    symbol = re.compile(r'_RINvNtNtNtCs[0-9A-Za-z]{1,32}_7omg_lib16package_managers9pacman_db2db'
                        r'23load_cache_from_disk_inNtB2_(12LocalDbCache|7DbCache)EB8_')
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows) + len(source))
        readers = [row for row in rows if row['kind'] == 'fn' and row['header'] == header
                   and code.parents[row['opening']] is None]
        if len(readers) != 1:
            return None
        reader, = readers
        first, last = code.region(reader['first'], reader['end'])[0::2]
        guards = pacman_cache_guard_lines(source, first, last, modern=modern)
        if guards is None:
            return None
        owners = compiled_owners_in_range(index, name, first, last, work, '23load_cache_from_disk_in')
        roles = {}
        regions = []
        symbols = []
        for owner in owners:
            raw = owner['regions']
            _construct_charge(work, len(raw) * 2 + len(owner['name']))
            touched = [r for r in raw if any(r[0] <= line <= r[2] for line in guards)]
            if not touched:
                continue
            match = symbol.fullmatch(owner['name'])
            span = source_owner_span(owner, name, index.files, source)
            if (match is None or span is None or span[:2] != (first, last)
                    or index.name_counts[owner['name']] != 1 or owner.get('branches')
                    or owner.get('mcdc_records') or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name
                    or len(touched) != len(guards) or not 0 < owner['count'] < COUNTER_LIMIT
                    or any(r[:4] != [line, 5, line, 20] or r[5:] != [0, 0, 0]
                           or not 0 <= r[4] <= owner['count'] for line, r in zip(guards, touched))):
                return None
            roles.setdefault(match[1], []).append(tuple(int(r[4] > 0) for r in touched))
            symbols.append(owner['name'])
            regions.extend(touched)
        if (roles.keys() != {'12LocalDbCache', '7DbCache'}
                or _owner_line_counts({'regions': regions}, _ObserverWork(work))
                != {line: counts[line] for line in guards if line in counts}):
            return None
        observations.append((guards, roles, symbols))
    before, after = observations
    matching = {role: compiled_hit_state_matching(sorted(states), sorted(after[1][role]))
                for role, states in before[1].items()}
    if any(match is None for match in matching.values()):
        return None
    return dict(file=name, kind='retained-pacman-cache-bounds',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                owners=[before[2], after[2]], instance_matching=matching)


def retained_match_selector(name, sides, indexes, work):
    """Bind a parameter selector or exact default refusal across every compiled root."""
    observed = []
    for (source,inventory,group,counts,line), index in zip(sides,indexes,strict=True):
        if inventory is None or line not in counts:
            return None
        default = _MATCH_DEFAULT_REFUSAL.fullmatch(source[line-1]) is not None
        if not default and _MATCH_PARAMETER_BINDING.fullmatch(source[line-1]) is None:
            return None
        code, rows = inventory[:2]
        _construct_charge(work,2*len(rows)+len(source[line-1]))
        functions = [row for row in rows if row['kind']=='fn' and row['supported']
                     and code.parents[row['opening']] is None
                     and code.position(code.starts[row['first']])[0]==group[0]
                     and code.position(code.ends[row['end']])[0]==group[1]]
        if len(functions)!=1:
            return None
        function, = functions
        scopes = [row for row in rows if row['kind']=='match' and row['supported']
                  and code.parents[row['first']]==function['opening']
                  and code.position(code.starts[row['end']-4 if default else row['first']])[0]==line]
        if len(scopes)!=1:
            return None
        scope, = scopes
        start = scope['first']; declaration = function['first']
        header = function['header']; _construct_charge(work,len(header)+start-function['opening'])
        selector_line = code.position(code.starts[start])[0]
        match = _MATCH_PARAMETER_BINDING.fullmatch(source[selector_line-1])
        if match is None:
            return None
        result, selector = match.groups()
        if (header[:1]!=('fn',) or header[2:3]!=('(',) or _boolean_attributes(code,declaration)!=[]
                or scope['header']!=('let',result,'=','match',selector)
                or code.position(code.starts[scope['opening']])[0]!=selector_line
                or selector in code.words[function['opening']+1:start]):
            return None
        arguments = _boolean_arguments(code,declaration+2)
        if arguments is None or sum(code.words[first:last]==[selector,':','&','str'] for first,last in arguments)!=1:
            return None
        labels = []
        if default:
            opening, closing = scope['opening'], scope['end']
            if code.words[closing-4:closing]!=['_','=>','false',',']:
                return None
            _construct_charge(work,closing-opening)
            for at in range(opening+1,closing-3):
                if code.words[at]!='=>' or code.parents[at]!=opening:
                    continue
                pattern = at-1
                while True:
                    _construct_charge(work,1)
                    if re.fullmatch(r'"[A-Za-z][A-Za-z0-9_-]*"',code.words[pattern]) is None:
                        return None
                    labels.append(code.words[pattern])
                    if code.words[pattern-1]!='|':
                        break
                    pattern -= 2
                boundary = pattern-1
                if boundary!=opening and not (code.words[boundary]==',' and code.parents[boundary]==opening
                        or code.words[boundary]=='}' and code.parents[code.pairs[boundary]]==opening):
                    return None
            if not labels or len(labels)!=len(set(labels)):
                return None
            slots = [code.region(closing-2,closing-2)]
        else:
            slots = [code.region(start+offset,start+offset) for offset in (1,4)]
        qualified = (*name.removeprefix('src/').removesuffix('.rs').split('/'),header[1])
        available = index.inventories.get(name,())
        _construct_charge(work,sum(len(owner['regions'])+1 for owner in available))
        touching = {id(owner):[row for row in owner['regions'] if owner_covers_lines([row],line,line)]
                    for owner in available}
        touching = {owner:raw for owner,raw in touching.items() if raw}
        if set(touching)!={id(owner) for owner in group[2]}:
            return None
        total = 0; states = []; names = []; scopes = set(); evidence = []
        for owner in group[2]:
            symbol = owner['name']; count = owner.get('count'); raw = touching[id(owner)]
            _construct_charge(work,len(symbol)+len(raw)+len(owner.get('branches',())))
            path = plain_rust_function_symbol(symbol)
            if (path is None or path.identifiers[1:]!=qualified or index.name_counts[symbol]!=1
                    or len(owner['filenames'])!=1 or index.files.get(owner['filenames'][0])!=name
                    or type(count) is not int or not 0<=count<COUNTER_LIMIT or owner.get('mcdc_records')
                    or any(branch[0]<=line<=branch[2] for branch in owner.get('branches',()))):
                return None
            hits = raw[0][4] if default else count
            if not 0<=hits<=count or raw!=[[*slot,hits,0,0,0] for slot in slots]:
                return None
            total += hits; names.append(symbol); scopes.add(path.identity)
            states.append((int(count>0),int(hits>0))); evidence.append(dict(symbol=symbol,count=count,regions=raw))
        if total!=counts[line] or len(scopes)!=1:
            return None
        signature = (header,next(iter(scopes)),tuple((slot[1],slot[3]) for slot in slots),source[line-1],
                     source[selector_line-1],tuple(sorted(labels)))
        observed.append((signature,states,names,evidence,line))
    left,right = observed
    if left[0]!=right[0]:
        return None
    _construct_charge(work,len(left[1])*len(right[1]))
    matching = compiled_hit_state_matching(left[1],right[1],(left[2],right[2]))
    if matching is None:
        return None
    return dict(kind='direct-match-default' if default else 'direct-match-selector',file=name,
                pairs=[[left[4],right[4]]],owners=[left[3],right[3]],
                instance_matching=matching)
