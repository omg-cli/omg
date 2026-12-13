"""Bind runtime fixtures and assertions to their test and future owners."""

import bisect
from collections import Counter
import re

from omg_coverage_evidence import COUNTER_LIMIT, _ObserverWork, _construct_charge
from omg_coverage_fixtures import _RESULT_TEST_SIGNATURE
from omg_coverage_identity import direct_rust_callback_symbol, plain_rust_function_symbol
from omg_coverage_owners import _owner_line_counts
from omg_coverage_rust import _boolean_arguments, _boolean_attributes, _boolean_module


_INITIAL_TEST_RECORD = re.compile(r'[ \t]*let ([A-Za-z_]\w*) = ([A-Z]\w*) \{', re.ASCII)
_QUALIFIED_FIELD = re.compile(r'[ \t]*[A-Za-z_]\w*: (?:[A-Za-z_]\w*::)+[A-Za-z_]\w*,', re.ASCII)
_TEST_EXPECTED_ERROR = re.compile(r'[ \t]*\.expect_err\("[A-Za-z_0-9 -]{1,120}"\);', re.ASCII)


def async_test_fragment_owners(name, group, owners, names, inventory, first, last, work,
                               *, result_alias=False, runtime_helper=False):
    if inventory is None or len(group[2])!=1:
        return None
    code, rows = inventory[:2]
    _construct_charge(work,len(rows)+4)
    functions = [row for row in rows if row['kind']=='fn' and 'async' in row['header']
                 and code.position(code.starts[row['first']+row['header'].index('async')])[0]==group[0]
                 and code.position(code.ends[row['end']])[0]==group[1]]
    if len(functions)!=1:
        return None
    fn, = functions; words=fn['header']; scope=_boolean_module(code,{'start':fn['first']})
    if scope is None and result_alias and name=='src/runtimes/rust.rs':
        enclosing = code.ancestors(fn['first'])
        if len(enclosing)==1:
            module, = enclosing
            if (code.words[module-2:module]==['mod','tests']
                    and _boolean_attributes(code,module-2)==[
                        ['expect','(','clippy','::','unwrap_used',')'], ['cfg','(','test',')']]):
                scope = ['tests'],['tests'],[module]
    declaration = words.index('fn')
    tokio_test = ('#','[','tokio','::','test',']','async','fn')
    headers = (tokio_test, ('#','[','cfg','(','unix',')',']')+tokio_test) if result_alias else (tokio_test,)
    result = ('(',')','->','Result','<','(',')','>') if result_alias else _RESULT_TEST_SIGNATURE[6:]
    if name=='src/core/security/vulnerability.rs' and words[declaration+1]=='test_vulnerability_report_creation':
        result = ('(',')')
    runtime_header=(runtime_helper and result_alias and name=='src/runtimes/rust.rs'
                    and words[:declaration+1]==('async','fn'))
    helper = (runtime_header and words[declaration+2:]==('(','corrupt',':','bool',',','missing_launcher',':',
                  'Option','<','&','str','>',')','->','Result','<','(',')','>'))
    if runtime_header and words[declaration+1:]==('incremental_updates_fixture',*result):
        helper=True
    enum_binding=None
    if (runtime_header and scope is not None and words[declaration+2:]==(
            '(','incremental',':','bool',',','selection',':','SourceSelection',')','->','Result','<','(',')','>')):
        module=code.parents[fn['first']]
        header=('#','[','derive','(','Clone',',','Copy',',','Debug',')',']','enum','SourceSelection')
        variants=('Wildcard',',','HostPreferred',',','Unavailable',',','Missing',',')
        _construct_charge(work,len(rows)+len(code.words)+1)
        enums=[row for row in rows if row['kind']=='enum' and row.get('header')==header
               and code.parents[row['first']]==module]
        bindings=[i for i,word in enumerate(code.words) if i and word=='SourceSelection'
                  and code.parents[i]==module and code.words[i-1] in ('enum','struct','type','trait','union','mod','fn')]
        if (len(enums)==len(bindings)==1
                and tuple(code.words[enums[0]['opening']+1:enums[0]['end']])==variants):
            enum_binding=(tuple(scope[0]),header,variants)
            helper=True
    if ((not helper and (words[:declaration+1] not in headers or words[declaration+2:]!=result))
            or scope is None or scope[:2]!=(['tests'],['tests'])):
        return None
    root, = group[2]; shape=plain_rust_function_symbol(root['name']); expected_body=None
    path = ('omg_lib',*name.removeprefix('src/').removesuffix('.rs').split('/'),'tests',words[declaration+1])
    open_at = code.position(code.starts[fn['opening']]); close_at = code.position(code.ends[fn['end']])
    entry = (*code.position(code.starts[fn['first']+(0 if helper else declaration)]),*code.position(code.ends[fn['opening']-1]))
    if helper and shape is None:
        expected_body=root
        _construct_charge(work,len(owners)+1)
        constructors=[owner for owner in owners if len(owner['regions'])==1
                      and tuple(owner['regions'][0][:4])==entry]
        if len(constructors)!=1:
            return None
        root,=constructors;shape=plain_rust_function_symbol(root['name'])
        if (shape is None or len(root['filenames'])!=1 or root['filenames']!=expected_body['filenames']
                or not direct_rust_callback_symbol(expected_body['name'],root['name'],shape.modules)):
            return None
    if (shape is None or shape.identifiers!=path or names[root['name']]!=1
            or type(root.get('count')) is not int or not 0<root['count']<COUNTER_LIMIT
            or [r[4] for r in root['regions'] if tuple(r[:4])==entry and r[5:]==[0,0,0]]!=[root['count']]):
        return None
    _construct_charge(work,sum(4*len(owner['regions'])+len(owner['name'])+1 for owner in owners))
    touching = [(owner,[r for r in owner['regions'] if r[0]<=last and (r[2]>first or r[2]==first and r[3]>1)]) for owner in owners]
    affected = [(owner,raw) for owner,raw in touching if raw]
    if len(affected)!=1:
        return None
    child, raw = affected[0]
    if expected_body is not None and child is not expected_body:
        return None
    body_entry = (*open_at,open_at[0],open_at[1]+1)
    children = [owner for owner in owners if direct_rust_callback_symbol(owner['name'],root['name'],shape.modules)]
    if (len(children)!=1 or children[0] is not child
            or names[child['name']]!=1 or child['filenames']!=root['filenames']
            or any(owner.get('branches') or owner.get('mcdc_records') for owner in (root,child))
            or type(child.get('count')) is not int or not 0<child['count']<=root['count']
            or [r[4] for r in child['regions'] if tuple(r[:4])==body_entry and r[5:]==[0,0,0]]!=[child['count']]
            or any(not open_at<=tuple(r[:2])<tuple(r[2:4])<=close_at for r in child['regions'])):
        return None
    identity=(shape.identity,words)
    witness=dict(root=root['name'],body=child['name'],regions=raw,entry=body_entry)
    if enum_binding is not None:
        identity=(*identity,enum_binding)
        witness['enum_parameter_source']=enum_binding
    return fn, identity, witness, child['count']


def initial_async_test_record(name, source, counts, group, owners, names, inventory, first, last, work):
    """Bind an unchanged eager record to its independently observed async body entry."""
    if last-first!=3:
        return None
    header = _INITIAL_TEST_RECORD.fullmatch(source[first-1]); field = source[first]
    if (header is None or _QUALIFIED_FIELD.fullmatch(field) is None
            or source[first+1].strip()!=f'..{header[2]}::default()' or source[last-1].strip()!='};'):
        return None
    scope = async_test_fragment_owners(name,group,owners,names,inventory,first,last,work)
    if scope is None:
        return None
    fn, identity, witness, hits = scope
    code, rows = inventory[:2]
    _construct_charge(work,len(rows))
    records = [row for row in rows if row.get('header')==('let',header[1],'=',header[2])
               and code.parents[row['first']]==fn['opening']
               and code.position(code.starts[row['first']])[0]==first
               and code.position(code.ends[row['end']])[0]==last]
    if len(records)!=1:
        return None
    record, = records
    start = record['first']; end = record['end']
    prefix = code.words[fn['opening']+1:start]
    _construct_charge(work,len(prefix)+end-start+1)
    if prefix and (prefix[0]!='use' or prefix[-1]!=';' or len(prefix)%2!=1
            or any(re.fullmatch(r'[A-Za-z_]\w*',part,re.ASCII) is None for part in prefix[1:-1:2])
            or any(part!='::' for part in prefix[2:-1:2])
            or prefix[-2] in code.words[start:end+1]):
        return None
    slots = [code.region(start+1,start+1),code.region(start+3,end)]
    if (witness['regions']!=[[*slot,hits,0,0,0] for slot in slots]
            or any(counts.get(line)!=hits for line in range(first,last+1))):
        return None
    return identity,witness


def async_test_expected_error(name, source, counts, group, owners, names, inventory, first, last, work):
    if first!=last or _TEST_EXPECTED_ERROR.fullmatch(source[first-1]) is None:
        return None
    scope = async_test_fragment_owners(name,group,owners,names,inventory,first,last,work)
    if scope is None:
        return None
    fn, identity, witness, hits = scope
    code, rows = inventory[:2]
    _construct_charge(work,len(rows)+len(code.starts).bit_length()+1)
    start = bisect.bisect_left(code.starts,code.offsets[first-1])
    if (code.parents[start]!=fn['opening']
            or code.words[start:start+3]!=['.','expect_err','(']
            or code.words[start+4:start+6]!=[')',';']):
        return None
    statements = [row for row in rows if row['kind']=='statement' and row['end']==start+5
                  and code.parents[row['first']]==fn['opening']]
    if len(statements)!=1:
        return None
    beginning = statements[0]['first']
    binder = code.words[beginning:beginning+3]
    if (len(binder)!=3 or binder[0]!='let' or binder[2]!='='
            or re.fullmatch(r'[A-Za-z_]\w*',binder[1],re.ASCII) is None):
        return None
    slot = code.words[start+3]
    _construct_charge(work,fn['end']-fn['opening'])
    if code.words[fn['opening']+1:fn['end']].count(slot)!=1:
        return None
    spans = [code.region(start+1,start+1),code.region(start+3,start+3)]
    if counts.get(first)!=hits or witness['regions']!=[[*span,hits,0,0,0] for span in spans]:
        return None
    return (*identity,tuple(binder),slot),witness


def sync_runtime_fragment_owners(name, group, owners, names, inventory, first, last, work):
    """Observe one exact synchronous Result test owner without inventing a future."""
    if inventory is None or len(group[2])!=1 or name not in (
            'src/runtimes/java.rs','src/runtimes/rust.rs','src/core/security/sbom_shared.rs'):
        return None
    code,rows=inventory[:2]
    _construct_charge(work,len(rows)+1)
    functions=[row for row in rows if row['kind']=='fn' and 'fn' in row['header'] and 'async' not in row['header']
               and code.position(code.starts[row['first']+row['header'].index('fn')])[0]==group[0]
               and code.position(code.ends[row['end']])[0]==group[1]]
    if len(functions)!=1:
        return None
    fn,=functions;words=fn['header'];at=words.index('fn')
    test=('#','[','test',']');unix=('#','[','cfg','(','unix',')',']')
    if (words[:at] not in (test,test+unix,unix+test)
            or words[at+2:] not in (('(',')'),('(',')','->','Result','<','(',')','>'))):
        return None
    scope=_boolean_module(code,{'start':fn['first']})
    if scope is None and name=='src/runtimes/rust.rs':
        enclosing=code.ancestors(fn['first'])
        if len(enclosing)==1:
            module,=enclosing
            if (code.words[module-2:module]==['mod','tests'] and _boolean_attributes(code,module-2)==[
                    ['expect','(','clippy','::','unwrap_used',')'],['cfg','(','test',')']]):
                scope=['tests'],['tests'],[module]
    if scope is None or scope[:2]!=(['tests'],['tests']):
        return None
    root,=group[2];shape=plain_rust_function_symbol(root['name']);hits=root.get('count')
    path=('omg_lib',*name.removeprefix('src/').removesuffix('.rs').split('/'),'tests',words[at+1])
    entry=code.region(fn['first']+at,fn['opening']-1);terminal=code.region(fn['end'],fn['end'])
    if (shape is None or shape.identifiers!=path or names[root['name']]!=1
            or type(hits) is not int or not 0<hits<COUNTER_LIMIT or len(root['filenames'])!=1
            or not root['filenames'][0].endswith('/'+name) or root.get('branches') or root.get('mcdc_records')
            or [r[4] for r in root['regions'] if tuple(r[:4])==entry and r[5:]==[0,0,0]]!=[hits]
            or [r[4] for r in root['regions'] if tuple(r[:4])==terminal and r[5:]==[0,0,0]]!=[hits]):
        return None
    records=[row for row in rows if row['opening'] is not None
             and code.position(code.starts[row['first']])[0]==first
             and code.position(code.ends[row['end']])[0]==last]
    if len(records)!=1:
        return None
    lo,hi=code.region(records[0]['first'],records[0]['end'])[:2],code.region(records[0]['first'],records[0]['end'])[2:]
    _construct_charge(work,sum(len(owner['regions'])+1 for owner in owners))
    touching=[(owner,[r for r in owner['regions'] if tuple(r[:2])<hi and lo<tuple(r[2:4])]) for owner in owners]
    affected=[(owner,raw) for owner,raw in touching if raw]
    if (len(affected)!=1 or affected[0][0] is not root
            or any(r[5:]!=[0,0,0] or type(r[4]) is not int or not 0<=r[4]<=hits
                   or not lo<=tuple(r[:2])<tuple(r[2:4])<=hi for r in affected[0][1])):
        return None
    return fn,(shape.identity,words),dict(root=root['name'],regions=affected[0][1],entry=entry,synchronous=True),hits


def literal_fixture_loop(inventory, function, record, owners, witness, entries, work):
    """Bind record execution to a fixed table exercised by the async body."""
    code, rows=inventory[:2]
    function_header = function['header']
    declaration = function_header.index('fn')
    ecosystem_cache = function_header[declaration+1] == 'cache_key_includes_the_ecosystem'
    if function_header[:3] == ('async','fn','incremental_updates_fixture'):
        header = ('for','(','installed',',','candidate',',','compatible',')','in','[')
        setup = ['let','versions','=','TempDir','::','new','(',')','?',';']
        binding_offsets = (2,4,6)
    elif ecosystem_cache:
        header = ('for','(','expected_requests',',','ecosystem',')','in','[')
        setup = []
        binding_offsets = (2,4)
    else:
        return None
    opening=code.parents[record['first']]
    _construct_charge(work,len(rows))
    matches=[row for row in rows if row['kind']=='for' and row['opening']==opening]
    if len(matches)!=1:
        return None
    loop,=matches
    if (loop['header'][:len(header)]!=header or code.parents[loop['first']]!=function['opening']
            or code.words[opening+1:record['first']]!=setup):
        return None
    array=loop['first']+len(header)-1
    if code.pairs.get(array)!=opening-1 or opening-array>512:
        return None
    cases=_boolean_arguments(code,array)
    if cases is None or not 1<=len(cases)<=16:
        return None
    _construct_charge(work,opening-array)
    literals=re.compile(r'"[^"\\\r\n]{0,256}"',re.ASCII)
    for begin,end in cases:
        if code.words[begin]!='(' or code.pairs.get(begin)!=end-1:
            return None
        parts=_boolean_arguments(code,begin)
        if ecosystem_cache:
            if parts is None or len(parts)!=2:
                return None
            requests, ecosystem = (code.words[a:b] for a,b in parts)
            if (len(requests)!=1 or re.fullmatch(r'[1-9][0-9]?', requests[0]) is None
                    or len(ecosystem)!=1 or literals.fullmatch(ecosystem[0]) is None):
                return None
            continue
        if parts is None or len(parts)!=3:
            return None
        installed,candidate,compatible=(code.words[a:b] for a,b in parts)
        if ((installed!=['None'] and (len(installed)!=4 or installed[:2]!=['Some','(']
                or installed[3]!=')' or literals.fullmatch(installed[2]) is None))
                or len(candidate)!=1 or literals.fullmatch(candidate[0]) is None
                or compatible not in (['true'],['false'])):
            return None
    bindings=[code.region(loop['first']+offset,loop['first']+offset) for offset in binding_offsets]
    envelope=code.region(array,opening-1)
    # LLVM emits one array region for the inline OSV table.
    if ecosystem_cache and envelope[0] != envelope[2]:
        return None
    case_spans = [] if ecosystem_cache else [code.region(begin,end-1) for begin,end in cases[:-1]]
    expected={*bindings,envelope,*case_spans}
    low,high=code.region(loop['first'],opening-1)[:2],envelope[2:]
    rows_seen={}
    for owner in owners:
        _construct_charge(work,len(owner['regions']))
        for row in owner['regions']:
            if not (tuple(row[:2])<high and low<tuple(row[2:4])):
                continue
            span=tuple(row[:4])
            if (owner['name']!=witness['body'] or span not in expected or span in rows_seen
                    or row[5:]!=[0,0,0] or not 0<row[4]<COUNTER_LIMIT):
                return None
            rows_seen[span]=row[4]
    if rows_seen.keys()!=expected or rows_seen[envelope]>entries:
        return None
    iterations=rows_seen[envelope]*len(cases)
    if (any(rows_seen[span]!=iterations for span in bindings)
            or any(rows_seen[span]!=rows_seen[envelope] for span in case_spans)):
        return None
    return iterations,tuple(loop['header'])


def async_runtime_fixture_record(name, source, counts, group, owners, names, inventory, first, last, work):
    """Project a fixture record through separately observed eager security fields."""
    managers = {'src/runtimes/java.rs':'JavaManager', 'src/runtimes/rust.rs':'RustManager'}
    scanner = name == 'src/core/security/vulnerability.rs'
    if scanner:
        bindings, record_type, original_size = ('scanner',), 'VulnerabilityScanner', 7
        initializer = 'ARCH_ADVISORY_ENDPOINT.to_owned()'
        fields = [(7,f'arch_endpoint: {initializer},',initializer)]
    elif name=='src/core/security/sbom_shared.rs' and source[first-1].strip()=='let audit = SecurityAuditResult {':
        bindings, record_type, original_size = ('audit',), 'SecurityAuditResult', 14
        coverage = 'crate::core::security::scan::AuditCoverage::Unreported'
        applicability = 'crate::core::security::scan::FindingApplicability::Possible'
        fields = [(1,f'coverage: {coverage},',coverage), (7,f'applicability: {applicability},',applicability)]
    elif name == 'src/core/security/sbom_shared.rs':
        bindings, record_type, original_size = ('package','old'), 'SecurityPackage', 7
        initializer = 'crate::package_managers::types::SecurityOrigin::Unknown'
        fields = [(1,f'origin: {initializer},',initializer)]
    elif name in managers:
        bindings, record_type, original_size = ('manager',), managers[name], 3
        initializer = 'crate::runtimes::security::RuntimeSecurity::fixture'
        fields = [(1,f'security: {initializer}(),',initializer)]
    else:
        return None
    if (inventory is None or first!=last or source[first-1].strip() not in
            {f'let {binding} = {record_type} {{' for binding in bindings}):
        return None
    code, rows = inventory[:2]
    _construct_charge(work,len(rows))
    candidates = [row for row in rows if row.get('header') in {('let',binding,'=',record_type) for binding in bindings}
                  and code.position(code.starts[row['first']])[0]==first]
    if len(candidates)!=1:
        return None
    record, = candidates
    closing = code.position(code.ends[record['end']])[0]
    cache_record = scanner and closing-first in (4,5)
    if cache_record:
        original_size = 4
        fields = [(4,f'arch_endpoint: {initializer},',initializer)]
    if closing-first not in (original_size,original_size+len(fields)) or source[closing-1].strip()!='};':
        return None
    synchronous=source[group[0]-1].lstrip().startswith('fn ')
    if synchronous:
        bound=sync_runtime_fragment_owners(name,group,owners,names,inventory,first,closing,work)
    else:
        bound = async_test_fragment_owners(name,group,owners,names,inventory,first,closing,work,
                                           result_alias=not cache_record,runtime_helper=True)
    if bound is None:
        return None
    function, identity, witness, entry_hits = bound
    if cache_record and ('cache_key_includes_the_ecosystem' not in function['header']
                         or code.parents[record['first']]==function['opening']):
        return None
    if code.parents[record['first']]!=function['opening']:
        loop=literal_fixture_loop(inventory,function,record,owners,witness,entry_hits,work)
        if loop is None:
            return None
        entry_hits, header=loop
        binder=code.region(record['first']+1,record['first']+1)
        if [row[4] for row in witness['regions'] if tuple(row[:4])==binder]!=[entry_hits]:
            return None
        identity=(*identity,header)
        witness['loop_iterations']=entry_hits
    if (synchronous or identity[1][:2]==('async','fn')) and any(row[4]>entry_hits for row in witness['regions']):
        return None
    if counts.get(first,0)<=0:
        return None
    insertion = closing-first!=original_size
    inserted = {}
    if insertion:
        for offset, field, initializer in fields:
            added = first+offset
            text = source[added-1]
            if text.strip()!=field:
                return None
            start = text.index(initializer)+1
            inserted[added] = (added,start,added,start+len(initializer))
    if record_type=='SecurityAuditResult' and source[first+4+int(insertion)].strip()!='vec![Vulnerability {':
        return None
    source_rows = source[first-1:closing]
    _construct_charge(work,sum(len(text)+1 for text in source_rows)+len(witness['regions']))
    for added in reversed(inserted):
        source_rows.pop(added-first)
    def relative(line):
        return line-first-sum(number<line for number in inserted)
    region_states = []; additions = []
    for row in witness['regions']:
        if row[5:]!=[0,0,0]:
            return None
        if row[0] in inserted and tuple(row[:4])==inserted[row[0]]:
            additions.append(row)
            continue
        if row[0] in inserted or row[2] in inserted:
            return None
        region_states.append((relative(row[0]),row[1],relative(row[2]),row[3],row[4]>0))
    if insertion:
        if scanner and not additions:
            added, = inserted
            envelope = code.region(record['first']+3,record['end'])
            additions = [row for row in witness['regions'] if tuple(row[:4])==envelope and row[0]<added<row[2]]
            witness['initializer_uses_record_envelope'] = True
        if sorted(row[0] for row in additions)!=list(inserted) and not witness.get('initializer_uses_record_envelope'):
            return None
        if len(additions)!=len(inserted) or any(row[4]!=entry_hits for row in additions) or any(counts.get(line,0)<=0 for line in inserted):
            return None
        if scanner and witness.get('initializer_uses_record_envelope'):
            preceding = source[added-2]
            value = ('Some(ecosystem.to_string())' if cache_record
                     else 'Some("Debian:12".to_string())')
            if preceding.strip()==f'osv_ecosystem_override: {value},':
                start = preceding.index(value)+1
                field = (added-1,start,added-1,start+len(value))
                redundant = [row for row in witness['regions'] if tuple(row[:4])==field and row[4]==entry_hits]
                if len(redundant)==1:
                    region_states.remove((relative(field[0]),field[1],relative(field[2]),field[3],True))
                    witness['retained_field_region'] = redundant[0]
    observed = _owner_line_counts({'regions':witness['regions']},_ObserverWork(work))
    if observed!={line:counts[line] for line in range(first,closing+1) if line in counts}:
        return None
    witness.update(record_span=[first,closing],security_initializer=additions,
                   shifts=[first+offset-index-1 for index,(offset,_,_) in enumerate(fields)])
    return (identity,tuple(source_rows),tuple(sorted(region_states))),witness


def async_osv_report_call(name, source, counts, group, owners, names, inventory, first, last, work):
    if (name!='src/core/security/vulnerability.rs' or first!=last or first+3>len(source)
            or source[first-1]!='        let reports = scanner'):
        return None
    call = re.fullmatch(r'            \.(scan_package|scan_osv_package)\((|&package, &version\))',source[first])
    if call is None:
        return None
    short = bool(call[2])
    if short:
        tail = ['            .await','            .expect("actual report");']
        test = 'test_vulnerability_report_creation'
        setup_line = '            osv_ecosystem_override: Some("Debian:12".to_string()),'
    else:
        tail = ['                &format!("vector-test-{}", uuid::Uuid::new_v4()),',
                '                &crate::package_managers::parse_version_or_zero("1.0"),',
                '            )','            .await?;']
        test = 'osv_ingestion_retains_the_highest_numeric_or_vector_score'
        setup_line = '        let scanner = VulnerabilityScanner::with_osv_endpoint(endpoint, "Debian:12".into());'
    end = first+len(tail)+1
    if source[first+1:end]!=tail:
        return None
    scope = async_test_fragment_owners(name,group,owners,names,inventory,first,end,work,result_alias=short)
    if scope is None:
        return None
    function, identity, witness, hits = scope
    if test not in function['header']:
        return None
    setup = source[group[0]-1:first-1]
    _construct_charge(work,sum(len(line)+1 for line in setup))
    if setup.count(setup_line)!=1:
        return None
    expanded = len(call[1])-len('scan_package')
    slots = [(0,13,0,20),(0,23,0,30),(0,23,2 if short else 5,19),(1,14,1,26+expanded)]
    if short:
        slots.extend([(1,27+expanded,1,35+expanded),(3,14,3,20),(3,21,3,36)])
    else:
        slots.append((2,17,2,65))
    expected = [[first+a,b,first+c,d,hits,0,0,0] for a,b,c,d in slots]
    if not short:
        expected.append([end,19,end,20,0,0,0,0])
    if witness['regions']!=expected or any(counts.get(line)!=hits for line in range(first,end+1)):
        return None
    return identity,dict(witness,method=call[1],record_span=[first,end])


_OSV_PAGINATION_FIXTURE = 'incomplete_osv_pages_fail_without_caching_partial_findings'


def retained_osv_fixture_migration(sides, work):
    """Compare complete fixtures whose explicit OSV scanner calls were renamed."""
    observations = []
    copies = []
    for source, counts, group, owners, names, inventory in sides:
        first,last,roots = group
        if len(roots)!=1:
            return None
        root, = roots
        symbol = root['name']
        shape = plain_rust_function_symbol(symbol)
        if (shape is None or shape.identifiers[:-1]!=('omg_lib','core','security','vulnerability','tests')
                or shape.identifiers[-1]!=_OSV_PAGINATION_FIXTURE or names[symbol]!=1 or not root['count']):
            return None
        code, constructs = inventory[:2]
        _construct_charge(work,len(constructs)+last-first+1)
        functions = [fn for fn in constructs if fn['kind']=='fn' and 'async' in fn['header']
                     and fn['header'][fn['header'].index('async')+2]==shape.identifiers[-1]
                     and code.position(code.starts[fn['first']+fn['header'].index('async')])[0]==first
                     and code.position(code.ends[fn['end']])[0]==last]
        if len(functions)!=1:
            return None
        fn, = functions
        scope = range(fn['opening']+1,fn['end'])
        _construct_charge(work,len(scope)+sum(len(line)+1 for line in source[first-1:last]))
        methods = ('scan_package','scan_osv_package')
        replacements = {}
        projection = source[first-1:last]
        bound = Counter(code.words[i+1] for i in scope if code.words[i]=='let' and
                        code.words[i+2:i+7]==['=','VulnerabilityScanner','::','with_osv_endpoint','('])
        for index in scope:
            method = code.words[index]
            if method not in methods:
                continue
            line,start = code.position(code.starts[index])
            receiver = code.words[index-2]
            if (bound[receiver]!=1 or code.words[index-1]!='.' or code.words[index+1]!='('
                    or line in replacements or not source[line-1].isascii()):
                return None
            replacements[line] = start,len(method)
            text = source[line-1]
            projection[line-first] = text[:start-1]+methods[0]+text[start+len(method)-1:]
        if not replacements or {width for _,width in replacements.values()} not in ({len(methods[0])},{len(methods[1])}):
            return None
        widths = {width for _,width in replacements.values()}
        def column(line, position):
            if line not in replacements:
                return position
            start,width = replacements[line]
            if start<position<start+width:
                return None
            return position-(width-len(methods[0]))*int(position>=start+width)
        records = {}; all_rows = []; body_owners = []
        for owner in owners:
            child = owner['name']
            _construct_charge(work,4*len(owner['regions'])+len(child)+1)
            touching = [r for r in owner['regions'] if r[0]<=last and r[2]>=first]
            if not touching:
                continue
            depth = re.match(r'_R((?:NC){1,8})',child) if child!=symbol else None
            if owner is root:
                role = ''
            elif depth and direct_rust_callback_symbol(child,symbol,shape.modules,len(depth[1])//2):
                role = depth[1]+child[len('_R'+depth[1]+symbol[2:]):]
                if depth[1] == 'NC':
                    body_owners.append(owner)
            else:
                return None
            if (role in records or names[child]!=1 or owner['filenames']!=root['filenames']
                    or len(root['filenames'])!=1 or owner.get('branches') or owner.get('mcdc_records')
                    or type(owner.get('count')) is not int or not 0<=owner['count']<COUNTER_LIMIT):
                return None
            rows = []
            for a,b,c,d,hit,*channels in touching:
                begin,end = column(a,b),column(c,d)
                if (channels!=[0,0,0] or begin is None or end is None or not first<=a<=c<=last
                        or not 0<=hit<COUNTER_LIMIT):
                    return None
                rows.append((a-first,begin,c-first,end,hit))
            records[role] = (owner['count'],tuple(rows))
            all_rows.extend(touching)
        compared = {i:counts[i] for i in range(first,last+1) if i in counts}
        if ('' not in records or len(body_owners)!=1 or not body_owners[0]['count'] or
                _owner_line_counts({'regions':all_rows},_ObserverWork(work))!=compared):
            return None
        body, = body_owners
        copies.append(dict(constructor=symbol,body=body['name'],
                           constructor_state=int(root['count']>0),body_state=int(body['count']>0)))
        observations.append((shape.identity,tuple(projection),records,list(compared),first,widths))
    before, after = observations
    if before[:3]!=after[:3] or before[5]!={len('scan_package')} or after[5]!={len('scan_osv_package')}:
        return None
    pairs = [[line,line+after[4]-before[4]] for line in before[3]]
    if [target for _,target in pairs]!=after[3]:
        return None
    bounds = [[side[4],side[4]+len(side[1])-1] for side in observations]
    fragment = dict(base_range=bounds[0],head_range=bounds[1],
                    geometry={role:[list(row[:4]) for row in data[1]] for role,data in before[2].items()})
    return dict(kind='retained-osv-fixture-migration',pairs=pairs,counter_roles=list(before[2]),
                async_copies=dict(base=[copies[0]],head=[copies[1]]),async_fragment_regions=[fragment])


def async_runtime_inventory_assertion(name, source, counts, group, owners, names, inventory, first, last, work):
    """Keep one closed published-artifact assertion while separately observing its new security terms."""
    if name!='src/runtimes/rust.rs' or inventory is None or first!=last or first<1 or first+2>len(source):
        return None
    _construct_charge(work,sum(len(line)+1 for line in source[first-1:first+2])+1)
    if [line.strip() for line in source[first-1:first+2]]!=['assert_eq!(','names,','BTreeSet::from([']:
        return None
    code,rows=inventory[:2]
    start=bisect.bisect_left(code.starts,code.offsets[first-1])
    if code.words[start:start+3]!=['assert_eq','!','(']:
        return None
    end=code.pairs.get(start+2)
    if end is None or code.words[end+1:end+2]!=[';']:
        return None
    closing=code.position(code.ends[end+1])[0]
    insertion=closing-first==9
    if closing-first not in (7,9):
        return None
    text=source[first-1:closing]
    _construct_charge(work,sum(len(line)+1 for line in text)+1)
    if insertion:
        if [line.strip() for line in text[4:6]]!=[
            'format!(".admission-{}.lock", toolchain.name()).into(),','".security".into(),']:
            return None
        text=text[:4]+text[6:]
    if [line.strip() for line in text]!=['assert_eq!(','names,','BTreeSet::from([',
            '".mutation.lock".into(),','"current".into(),','toolchain.name().into()','])',');']:
        return None
    bound=async_test_fragment_owners(name,group,owners,names,inventory,first,closing,work,
                                     result_alias=True,runtime_helper=True)
    if bound is None or bound[1][1][:2]!=('async','fn'):
        return None
    function,identity,witness,body_hits=bound
    if code.parents[start]!=function['opening']:
        return None
    _construct_charge(work,3*len(rows)+end-start+1)
    statements=[row for row in rows if row['kind']=='statement'
                and code.parents[row['first']]==function['opening'] and row['end']<start]
    preceding=[row for row in statements if row['end']==start-1]
    declarations=[row for row in statements if code.words[row['first']:row['first']+2]==['let','versions']]
    pipeline=('let','names',':','BTreeSet','<','_','>','=','fs','::','read_dir','(','versions','.',
        'path','(',')',')','?','.','map','(','|','entry','|','entry','.','map','(','|','item','|','item','.',
        'file_name','(',')',')',')','.','collect','::','<','std','::','io','::','Result','<','_','>','>',
        '(',')','?',';')
    version_source=('let','versions','=','TempDir','::','new','(',')','?',';')
    if (len(preceding)!=1 or len(declarations)!=1
            or tuple(code.words[preceding[0]['first']:start])!=pipeline
            or tuple(code.words[declarations[0]['first']:declarations[0]['end']+1])!=version_source):
        return None
    raw=witness['regions'];entry=code.region(start,start+1)
    hits=[row[4] for row in raw if tuple(row[:4])==entry]
    if (len(hits)!=1 or not 0<hits[0]<=body_hits
            or any(row[5:]!=[0,0,0] or type(row[4]) is not int or row[4]!=hits[0] for row in raw)):
        return None
    additions=[];slots=[]
    if insertion:
        for added,markers in ((first+4,((0,1),(5,5),(7,7),(12,12))),
                               (first+5,((0,0),(2,2)))):
            token=bisect.bisect_left(code.starts,code.offsets[added-1])
            slots.extend(code.region(token+a,token+b) for a,b in markers)
    def relative(line):
        return line-first-int(insertion and line>first+4)-int(insertion and line>first+5)
    geometry=[]
    for row in raw:
        if tuple(row[:4]) in slots:
            additions.append(row);continue
        if insertion and (row[0] in (first+4,first+5) or row[2] in (first+4,first+5)):
            return None
        geometry.append((relative(row[0]),row[1],relative(row[2]),row[3],row[4]>0))
    if sorted(tuple(row[:4]) for row in additions)!=sorted(slots):
        return None
    observed=_owner_line_counts({'regions':raw},_ObserverWork(work))
    if observed!={line:counts[line] for line in range(first,closing+1) if line in counts}:
        return None
    witness.update(record_span=[first,closing],security_terms=additions,shift_after=first+3)
    return ((identity,pipeline,version_source),tuple(text),tuple(sorted(geometry))),witness


def async_policy_unavailable_assertion(name, source, counts, group, owners, names, inventory, first, last, work):
    """Keep the executed terminal assertion entry when the advisory test driver changes."""
    code, rows=inventory[:2]
    if first!=last or source[first-1].strip()!='assert!(':
        return None
    _construct_charge(work,len(code.starts).bit_length())
    start=bisect.bisect_left(code.starts,code.offsets[first-1])
    if code.words[start:start+3]!=['assert','!','(']:
        return None
    close=code.pairs[start+2]
    if code.words[close+1:close+2]!=[';']:
        return None
    last=code.position(code.ends[close+1])[0]
    old_call=('check_prepared_with_source','(','&','policy',',','package','(','false',')',',',
              '&','FailingVulns',')','.','await','.','is_err','(',')')
    new_check=('matches','!','(','error','.','downcast_ref','::','<','VulnerabilityError','>','(',')',',',
               'Some','(','VulnerabilityError','::','Unavailable','{','reason','}',')',
               'if','reason','=','=','"osv unavailable"',')')
    _construct_charge(work,close-start)
    body=tuple(code.words[start+3:close])
    head=body==new_check
    if not head and body!=old_call:
        return None
    low=first
    argument=start+3
    if head:
        _construct_charge(work,len(rows))
        preceding={row['end']:row for row in rows if row['kind']=='statement'
                  and row['supported'] and code.parents[row['first']]==code.parents[start]}
        call=preceding.get(start-1)
        fixture=preceding.get(call['first']-1) if call is not None else None
        if (fixture is None or code.words[call['first']:start]!=[
                'let','error','=','service','.','update','(',')','.','await','.','expect_err','(',
                '"review must preserve unavailable evidence"',')',';']
                or code.words[fixture['first']:call['first']]!=[
                    'let','service','=','update_service','(','SecurityPolicy','{',
                    'advisory_requirement',':','AdvisoryRequirement','::','Review',',','.','.','policy','}',',',
                    'std','::','sync','::','Arc','::','new','(','FailingVulns',')',',',')','.',
                    'expect','(','"construct the fake package-service fixture"',')',';']):
            return None
        low=code.position(code.starts[fixture['first']])[0]
        supply=fixture['first']+code.words[fixture['first']:call['first']].index('std')
        update=call['first']
        required=[code.region(supply,supply+9),code.region(update+3,update+9),
                  code.region(update+11,update+11),code.region(argument+5,argument+5)]
    else:
        required=[code.region(argument+a,argument+b) for a,b in ((0,0),(10,11),(14,14),(16,16))]
    scope=async_test_fragment_owners(name,group,owners,names,inventory,low,last,work)
    if scope is None:
        return None
    fn,identity,witness,hits=scope
    if (code.parents[start]!=fn['opening'] or code.words[close+2:fn['end']]!=['Ok','(','(',')',')']):
        return None
    _construct_charge(work,fn['end']-fn['opening']+sum(len(owner['regions']) for owner in owners))
    if code.words[fn['opening']+1:fn['end']].count('FailingVulns')!=1:
        return None
    entry=code.region(start,start+1)
    data=witness['regions']
    _construct_charge(work,2*len(data))
    geometries={tuple(r[:4]) for r in data}
    if ([r for r in data if r[0]<=first<=r[2]]!=[[*entry,hits,0,0,0]]
            or not set(required)<=geometries or counts.get(first)!=hits
            or any(r[5:]!=[0,0,0] or r[4]!=hits for r in data)
            or _owner_line_counts({'regions':data},_ObserverWork(work))!={
                line:counts[line] for line in range(low,last+1) if line in counts}):
        return None
    tail=code.region(close+2,fn['end']-1)
    tail_line=tail[0]
    completion=[(owner['name'],r) for owner in owners for r in owner['regions']
                if r[0]<=tail_line and (r[2]>tail_line or r[2]==tail_line and r[3]>1)]
    if (len(completion)!=2 or {symbol for symbol,_ in completion}!={witness['root'],witness['body']}
            or any(r!=[*tail,hits,0,0,0] for _,r in completion) or counts.get(tail_line)!=2*hits):
        return None
    return identity,dict(witness,entry=list(entry),terminal=list(tail),typed=head)


def async_test_expected_variant(name, source, counts, group, owners, names, inventory, first, last, work):
    """Observe the assertion entry after an independently executed test error binding."""
    if first!=last or not 1<first<len(source) or _TEST_EXPECTED_ERROR.fullmatch(source[first-2]) is None:
        return None
    code = inventory[0]
    _construct_charge(work,2*len(code.starts).bit_length()+1)
    start = bisect.bisect_left(code.starts,code.offsets[first-1])
    before = bisect.bisect_left(code.starts,code.offsets[first-2])
    if (code.words[start:start+6]!=['assert','!','(','matches','!','(']
            or code.words[before:before+3]!=['.','expect_err','(']
            or before+6!=start or code.words[before+4:start]!=[')',';']
            or code.parents[start]!=code.parents[before]):
        return None
    close = code.pairs[start+5]
    if code.pairs[start+2]!=close+1 or code.words[close+2]!=';':
        return None
    final = code.position(code.ends[close+2])[0]
    if not 0<final-first<=7:
        return None
    _construct_charge(work,4*(close-start+3))
    args = _boolean_arguments(code,start+5)
    if args is None or len(args)!=2:
        return None
    (value,value_end),(pattern,pattern_end) = args
    named = code.words[pattern:pattern_end]
    wrapped = named[:2]==['Some','('] and code.pairs[pattern+1]==pattern_end-1
    if wrapped:
        named=named[2:-1]
    if (len(named)!=13 or tuple(named[i] for i in (1,3,5,7,9,10,11,12))!=('::','{',':','::',',','.','.','}')
            or any(re.fullmatch(r'[A-Za-z_]\w*',named[i],re.ASCII) is None for i in (0,2,4,6,8))):
        return None
    tail = ['.','downcast_ref','::','<',named[0],'>','(',')'] if wrapped else []
    if code.words[value+1:value_end]!=tail:
        return None
    expected_statements = inventory[3].get(first-1,())
    assertion_statements = inventory[3].get(first,())
    _construct_charge(work,len(expected_statements)+len(assertion_statements))
    bindings = [row for row in expected_statements if row['kind']=='statement'
                and row['supported'] and row['end']==start-1 and code.parents[row['first']]==code.parents[start]
                and code.words[row['first']:row['first']+3]==['let',code.words[value],'=']]
    if len(bindings)!=1 or not any(row['kind']=='statement' and row['supported']
                                   and row['first']==start and row['end']==close+2 for row in assertion_statements):
        return None
    scope = async_test_fragment_owners(name,group,owners,names,inventory,first-1,final,work)
    if scope is None:
        return None
    function, identity, witness, hits = scope
    message = code.words[before+3]
    _construct_charge(work,function['end']-function['opening'])
    if (code.parents[start]!=function['opening']
            or code.words[function['opening']+1:function['end']].count(message)!=1):
        return None
    slots = [(code.region(before+1,before+1),hits),(code.region(before+3,before+3),hits),
             (code.region(start,start+1),hits),(code.region(start+3,start+4),0),(code.region(value,value),hits)]
    if wrapped:
        slots.append((code.region(value+2,value+2),hits))
    if (witness['regions']!=[[*slot,count,0,0,0] for slot,count in slots]
            or _owner_line_counts({'regions':witness['regions']},_ObserverWork(work))!={
                line:counts[line] for line in range(first-1,final+1) if line in counts}):
        return None
    return (*identity,code.words[value],message,tuple(named)), dict(witness,wrapped=wrapped)
