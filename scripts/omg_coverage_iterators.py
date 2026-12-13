"""Check iterator callbacks, their child records and borrowed tuple projections."""

from collections import Counter
import hashlib
import re

from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge, _llvm22_rows, _llvm22_segments,
)
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, plain_rust_function_symbol,
)
from omg_coverage_rust import _boolean_arguments, _boolean_source, _construct_ancestors


def callback_island_import_context(name, contexts, words, blobs, work):
    """Allow one additional imported enum, never a changed method-providing trait."""
    if contexts[0] == contexts[1]:
        return True
    if contexts[0][0] != contexts[1][0] or blobs is None:
        return False
    old, new = (Counter(context[1]) for context in contexts)
    removed, added = list((old-new).elements()), list((new-old).elements())
    if len(removed) != 1 or len(added) != 1:
        return False
    parsed = []
    for clause in (removed[0], added[0]):
        _construct_charge(work,len(clause)+1)
        if (len(clause)<8 or clause[0]!='use' or clause[-2:]!=('}',';')
                or clause.count('{')!=1 or clause.count('}')!=1):
            return False
        opening=clause.index('{'); prefix=clause[1:opening]
        if (not prefix or prefix[-1]!='::' or len(prefix)%2!=0
                or any(word!='::' for word in prefix[1::2])
                or any(re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None for word in prefix[::2])):
            return False
        fields=clause[opening+1:-2]
        fields=fields[:-1] if fields[-1:]==(',',) else fields
        if (not fields or len(fields)%2!=1 or any(word!=',' for word in fields[1::2])
                or any(re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None for word in fields[::2])):
            return False
        parsed.append((prefix,list(fields[::2])))
    if parsed[0][0]!=parsed[1][0]:
        return False
    before,after=(row[1] for row in parsed)
    if len(after)!=len(before)+1 or len(set(after))!=len(after):
        return False
    extra=list((Counter(after)-Counter(before)).elements())
    if len(extra)!=1 or [word for word in after if word!=extra[0]]!=before or extra[0] in words:
        return False
    path=list(parsed[0][0][::2]); modules=name.removeprefix('src/').removesuffix('.rs').split('/')
    if path[0]=='crate':
        modules=[];path=path[1:]
    elif path[0]=='self':
        path=path[1:]
    elif path[0]!='super':
        return False
    while path[:1]==['super']:
        if not modules:return False
        modules.pop();path=path[1:]
    if not path:return False
    target='src/'+'/'.join(modules+path)+'.rs'; blob=blobs[1].get(target)
    if blob is None or len(blob)>2**20:return False
    _construct_charge(work,len(blob)+1)
    try: code=_boolean_source(blob.decode('utf-8').splitlines())
    except UnicodeDecodeError:return False
    if code is None:return False
    found=[]
    for at,word in enumerate(code.words):
        _construct_charge(work,1)
        if word!=extra[0] or code.parents[at] is not None:continue
        if at>0 and code.words[at-1] in ('enum','trait','struct','type','union','mod','fn'):
            found.append((code.words[at-1],at))
    return len(found)==1 and found[0][0]=='enum'


def closed_record_child_fields(code, first, last, work):
    """Read only an explicit named-record callback value, without updates or control flow."""
    _construct_charge(work, last-first+1)
    if last-first>512 or first>=last:
        return None
    identifier=r'[A-Za-z_]\w*'
    at=first
    while at<last and re.fullmatch(identifier,code.words[at],re.ASCII):
        at+=1
        if code.words[at]!='::':break
        at+=1
    if (at>=last or code.words[at]!='{' or code.pairs.get(at)!=last
            or re.fullmatch(r'[A-Z]\w*',code.words[at-1],re.ASCII) is None):
        return None
    opening=at; fields=[];names=set();start=opening+1
    for end in range(start,last+1):
        if end!=last and not (code.parents[end]==opening and code.words[end]==','):
            continue
        if start==end:
            return None
        if (end-start<3 or code.parents[start]!=opening or code.words[start+1]!=':'
                or re.fullmatch(identifier,code.words[start],re.ASCII) is None
                or code.words[start] in names):
            return None
        names.add(code.words[start]);value=start+2
        if any(code.words[i] in ('?','await','return','break','continue','yield','async','move',
                '|','||','unsafe','loop','if','match','for','while','{','}','..','..=','#')
               for i in range(value,end)):
            return None
        trailer=None; expression=code.words[value:end]
        if (len(expression)>=5 and expression[-2:]==['(',')']
                and code.pairs.get(end-2)==end-1):
            path=expression[:-2]
            if (len(path)%2==1 and all(re.fullmatch(identifier,word,re.ASCII) for word in path[::2])
                    and all(word=='.' for word in path[1::2])):
                trailer=code.position(code.ends[end-3])
        fields.append((code.words[start],code.region(value,end-1),trailer))
        start=end+1
        if start==last:break
    return tuple(fields) if 1<=len(fields)<=8 else None


def closed_record_child_geometry(raw, entry, bounds, fields, work):
    """Require every field's exact extent and the closing marker in the owned channel."""
    _construct_charge(work,len(raw)*(len(fields)+1))
    terminal=(*bounds[2:3],bounds[3]-1,*bounds[2:])
    if (any(len(row)!=8 or row[5:]!=[0,0,0] or type(row[4]) is not int or row[4]!=entry for row in raw)
            or [row[4] for row in raw if tuple(row[:4])==terminal]!=[entry]):
        return False
    classified=set()
    for _,field,trailer in fields:
        members=[i for i,row in enumerate(raw)
                 if tuple(field[:2])<=tuple(row[:2])<tuple(row[2:4])<=tuple(field[2:])]
        if (not members or any(i in classified for i in members)
                or min(tuple(raw[i][:2]) for i in members)!=tuple(field[:2])
                or max(tuple(raw[i][2:4]) for i in members) not in (tuple(field[2:]),trailer)):
            return False
        classified.update(members)
    return classified=={i for i,row in enumerate(raw) if tuple(row[:4])!=terminal}


def retained_callback_island_obligations(name, sources, counts, descriptors, inventories,
                                        replacements, work, indexes_factory, expansions, blobs=None):
    """Bind an unchanged iterator callback and every overlapping compiled child."""
    if indexes_factory is None or expansions!=([],[]):
        return {},[]
    candidate_sets=[]
    for side,(inventory,functions) in enumerate(zip(inventories,descriptors)):
        code,rows=inventory[:2]; candidates={}
        _construct_charge(work,len(rows)+len(functions))
        by_opening={r['opening']:r for r in rows if r['opening'] is not None}
        selected=[]
        for descriptor in functions.values():
            group=descriptor['group'];first,last=group[:2]
            _construct_charge(work,len(replacements))
            if any(r.get('retained_statements') and max(first,r['base_range' if side==0 else 'head_range'][0])
                   <=min(last,r['base_range' if side==0 else 'head_range'][1]) for r in replacements.values()):
                selected.append(descriptor)
        if not selected:
            candidate_sets.append(candidates);continue
        for row in rows:
            header=row.get('header',());opening=row['opening']
            identity_check=(name=='src/core/security/sbom_shared.rs' and header==('||',))
            unary=(len(header)>=3 and header[0]=='|' and header[2]=='|'
                   and re.fullmatch(r'[A-Za-z_]\w*',header[1],re.ASCII) is not None)
            if (row['kind']!='expression' or not row['supported'] or opening is None
                    or not (unary or identity_check)):
                continue
            parent=code.parents[row['first']]
            method='ok_or_else' if identity_check else 'map'
            if (parent is None or parent<2 or code.words[parent-2:parent]!=['.',method]
                    or code.words[parent]!='(' or code.pairs[parent]!=row['end']+1):
                continue
            parents=[d for d in selected if d['row']['opening']<row['first']<row['end']<d['row']['end']]
            _construct_charge(work,len(selected)+row['end']-row['first']+1)
            if len(parents)!=1:continue
            descriptor=parents[0];scope=code.parents[parent]
            if scope is None:continue
            # Bind the receiver/record-field slot in its direct lexical scope.
            start=scope+1
            for at in range(scope+1,parent):
                _construct_charge(work,1)
                if code.parents[at]==scope and code.words[at] in (';',','):
                    start=at+1
            prefix=list(code.words[start:parent-2]);filters=[];normalized=[];at=0
            identity_paint=None
            if identity_check:
                continuation=code.pairs[parent]+1
                if (prefix!='let reference = identities . get ( & key )'.split()
                        or code.words[continuation:continuation+2]!=['?',';']):
                    continue
                identity_paint=(code.region(start,parent-1),code.region(continuation,continuation),
                                code.region(parent-1,parent-1))
            while at<len(prefix):
                _construct_charge(work,1)
                if prefix[at:at+3]==['.','filter','(']:
                    actual=start+at;finish=code.pairs.get(actual+2)
                    if finish is None or finish>=parent-2:break
                    callback=next((r for r in rows if r['first']==actual+3 and r.get('header')==('|',header[1],'|')),None)
                    _construct_charge(work,len(rows))
                    if callback is None or callback['end']+1!=finish:break
                    filters.append(callback);at=finish-start+1
                else:
                    normalized.append(prefix[at]);at+=1
            if at!=len(prefix) or len(filters)>1 or not normalized:continue
            ancestors=[];valid=True
            for ancestor in [scope]+_construct_ancestors(code,scope,work):
                if ancestor==descriptor['row']['opening']:break
                if code.words[ancestor]!='{':continue
                holding=by_opening.get(ancestor)
                if holding is None or not holding['supported']:
                    valid=False;break
                ancestors.append(tuple(holding.get('header',())))
            if not valid:continue
            first,last=code.position(code.starts[row['first']])[0],code.position(code.ends[row['end']])[0]
            body=tuple(sources[side][first-1:last]);_construct_charge(work,sum(len(line)+1 for line in body))
            if any(not line.isascii() for line in body):continue
            key=(descriptor['declaration'],descriptor['signature'],tuple(descriptor['attributes']),tuple(ancestors),
                 tuple(normalized),tuple(header),body)
            candidates.setdefault(key,[]).append((descriptor,row,filters,identity_paint))
        candidate_sets.append(candidates)
    common=candidate_sets[0].keys()&candidate_sets[1].keys()
    pairs={};targets={};receipts=[];indexes=None
    for key in common:
        _construct_charge(work,len(key[-1])+1)
        choices=[candidates[key] for candidates in candidate_sets]
        if any(len(rows)!=1 for rows in choices):continue
        selected=[rows[0] for rows in choices]
        if selected[0][2] or len(selected[1][2])>1:continue
        if not callback_island_import_context(name,[r[0]['context'] for r in selected],key[4]+key[5]+tuple(
                word for word in inventories[0][0].words[selected[0][1]['first']:selected[0][1]['end']+1]),blobs,work):continue
        if indexes is None:indexes=indexes_factory()
        sides=[];valid=True
        for side,((descriptor,callback,filters,identity_paint),inventory,index) in enumerate(
                zip(selected,inventories,indexes,strict=True)):
            code=inventory[0];opening,closing=code.region(callback['opening'],callback['end'])[:2],code.region(callback['opening'],callback['end'])[2:]
            available=index.inventories.get(name,());_construct_charge(work,sum(len(o['regions'])+1 for o in available))
            forest=[o for o in available if any(tuple(r[:2])<closing and opening<tuple(r[2:4]) for r in o['regions'])]
            # Expression children must occupy unique complete closure argument slots.
            slots=[];at=callback['opening']+1
            while at<callback['end']:
                _construct_charge(work,1)
                nullary=code.words[at]=='||';unary=(code.words[at]=='|' and at+2<callback['end'] and code.words[at+2]=='|')
                if not (nullary or unary):at+=1;continue
                call=code.parents[at];body=at+(1 if nullary else 3)
                if (call is None or code.words[call]!='(' or body>=code.pairs[call]
                        or code.words[body] in ('{','async','move')):
                    valid=False;break
                end=code.pairs[call]-1
                slots.append((code.region(body,end),
                    (*code.position(code.starts[body]),*code.position(code.ends[body+int(code.words[body+1]=='!')])),
                    closed_record_child_fields(code,body,end,work)))
                at=end+1
            if not valid or len(slots)>8:valid=False;break
            prefix_rows={}
            include_roots=identity_paint is not None or any(fields is not None for _,_,fields in slots)
            if include_roots:
                call=code.parents[callback['first']]
                if call is None:valid=False;break
                prefix=tuple(code.region(call-1,call-1))
                windows=tuple(map(tuple,identity_paint[:2])) if identity_paint else (prefix,)
                required={prefix,tuple(identity_paint[1])} if identity_paint else {prefix}
                roots={o['name'] for o in descriptor['group'][2]}
                _construct_charge(work,sum((len(o['regions'])+1)*len(windows) for o in available))
                for owner in available:
                    touches=[r for r in owner['regions'] if any(tuple(r[:2])<window[2:] and window[:2]<tuple(r[2:4])
                                                                for window in windows)]
                    if not touches:continue
                    spans={tuple(r[:4]) for r in touches}
                    if (owner['name'] not in roots or len(touches)!=len(spans) or not required<=spans
                            or any(r[5:]!=[0,0,0] or type(r[4]) is not int or not 0<=r[4]<COUNTER_LIMIT
                                   or not any(window[:2]<=tuple(r[:2])<tuple(r[2:4])<=window[2:]
                                              for window in windows) for r in touches)):
                        valid=False;break
                    prefix_rows[owner['name']]=sorted(touches,key=lambda r:tuple(r[:4]))
                if not valid or (identity_paint or prefix_rows) and set(prefix_rows)!=roots:
                    valid=False;break
            roles=[];owned=set();filter_owned=set();filter_evidence=[]
            filter_touching=[]
            if filters:
                low,high=code.region(filters[0]['opening'],filters[0]['end'])[:2],code.region(filters[0]['opening'],filters[0]['end'])[2:]
                _construct_charge(work,sum(len(owner['regions'])+1 for owner in available))
                filter_touching=[owner for owner in available if any(
                    tuple(region[:2])<high and low<tuple(region[2:4]) for region in owner['regions'])]
            for root in descriptor['group'][2]:
                shape=plain_rust_function_symbol(root['name'])
                if (shape is None or index.name_counts[root['name']]!=1 or len(root['filenames'])!=1
                        or index.files.get(root['filenames'][0])!=name
                        or type(root.get('count')) is not int or not 0<=root['count']<COUNTER_LIMIT
                        or shape.identifiers[-1]!=descriptor['declaration']
                        or name.startswith('src/') and shape.identifiers[:-1] !=
                            ('omg_lib',*name.removeprefix('src/').removesuffix('.rs').split('/'))):
                    valid=False;break
                related={}
                for owner in forest:
                    symbol=owner['name'];_construct_charge(work,len(symbol)+len(owner['regions'])+1)
                    depths=[depth for depth in (1,2) if direct_rust_callback_symbol(symbol,root['name'],shape.modules,depth)]
                    if len(depths)!=1:continue
                    depth=depths[0];suffix=symbol[len('_R'+'NC'*depth+root['name'][2:]):]
                    ordinals=tuple(re.findall(r'(s[0-9A-Za-z]{0,32}_)?0',suffix)[:depth])
                    if len(ordinals)!=depth or ordinals in related:
                        valid=False;break
                    related[ordinals]=owner
                if not valid:break
                direct=[(path,o) for path,o in related.items() if len(path)==1]
                if len(direct)!=1:valid=False;break
                outer_path,mapper=direct[0];members={():mapper}
                if type(mapper.get('count')) is not int or not 0<=mapper['count']<COUNTER_LIMIT or (
                        mapper['count']>0 and root['count']==0):valid=False;break
                if filters:
                    _construct_charge(work,len(filter_touching)+sum(len(o['name']) for o in filter_touching))
                    owned_filters=[o for o in filter_touching if direct_rust_callback_symbol(o['name'],root['name'],shape.modules)]
                    if len(owned_filters)!=1:
                        valid=False;break
                    filter_owner=owned_filters[0];raw=filter_owner['regions'];entry=filter_owner.get('count')
                    _construct_charge(work,len(raw))
                    if (filter_owner is mapper or index.name_counts[filter_owner['name']]!=1
                            or filter_owner['filenames']!=root['filenames'] or filter_owner.get('branches') or filter_owner.get('mcdc_records')
                            or type(entry) is not int or not 0<=mapper['count']<=entry<COUNTER_LIMIT
                            or any(len(r)!=8 or r[5:]!=[0,0,0] or r[4]!=entry or not low<=tuple(r[:2])<tuple(r[2:4])<=high for r in raw)
                            or [r[4] for r in raw if tuple(r[:4])==(*low,low[0],low[1]+1)]!=[entry]
                            or [r[4] for r in raw if tuple(r[:4])==(*high[:1],high[1]-1,*high)]!=[entry]):
                        valid=False;break
                    same_root=[o for o in filter_touching if any(direct_rust_callback_symbol(o['name'],root['name'],shape.modules,d) for d in (1,2))]
                    if same_root!=owned_filters:
                        valid=False;break
                    filter_owned.add(id(filter_owner));filter_evidence.append(dict(name=filter_owner['name'],count=entry))
                for path,owner in related.items():
                    if len(path)==1:continue
                    if path[:1]!=outer_path:valid=False;break
                    matches=[number for number,(bounds,_,_) in enumerate(slots)
                        if all(tuple(bounds[:2])<=tuple(r[:2])<tuple(r[2:4])<=tuple(bounds[2:]) for r in owner['regions'])]
                    if len(matches)!=1 or matches[0] in members:valid=False;break
                    members[matches[0]]=owner
                if not valid or len(members)!=len(slots)+1:valid=False;break
                geometry=[];states=[int(root['count']>0)];names=[];nested_ordinals=[]
                for role in [()]+list(range(len(slots))):
                    owner=members[role];symbol=owner['name'];raw=owner['regions'];entry=owner['count']
                    if (id(owner) in owned or index.name_counts[symbol]!=1 or len(owner['filenames'])!=1
                            or index.files.get(owner['filenames'][0])!=name or owner.get('branches') or owner.get('mcdc_records')
                            or type(entry) is not int or not 0<=entry<COUNTER_LIMIT
                            or any(len(r)!=8 or r[5:]!=[0,0,0] or not opening<=tuple(r[:2])<tuple(r[2:4])<=closing for r in raw)):
                        valid=False;break
                    if role==():
                        terminal=(*closing[:1],closing[1]-1,*closing)
                        if [r[4] for r in raw if tuple(r[:4])==terminal]!=[entry]:valid=False;break
                        if len(callback['header'])==3:
                            marker=(*opening,opening[0],opening[1]+1)
                            if [r[4] for r in raw if tuple(r[:4])==marker]!=[entry]:valid=False;break
                        elif any(r[4]!=entry for r in raw):valid=False;break
                    else:
                        suffix=symbol[len('_RNCNC'+root['name'][2:]):]
                        nested_ordinals.append(tuple(re.findall(r'(s[0-9A-Za-z]{0,32}_)?0',suffix)[:2])[1])
                        bounds,marker,fields=slots[role]
                        if fields is None:
                            if (min(tuple(r[:2]) for r in raw)!=tuple(bounds[:2])
                                    or [r[4] for r in raw if tuple(r[:4])==marker]!=[entry]):valid=False;break
                        elif not closed_record_child_geometry(raw,entry,bounds,fields,work):
                            valid=False;break
                    owned.add(id(owner));names.append(symbol)
                    ordered=sorted(raw,key=lambda r:tuple(r[:4]+r[5:]));_construct_charge(work,len(raw)*(len(raw).bit_length()+1))
                    geometry.append(tuple((r[0]-opening[0],r[1],r[2]-opening[0],r[3],*r[5:]) for r in ordered))
                    states.extend([int(entry>0),*[int(r[4]>0) for r in ordered]])
                if not valid:break
                outer=prefix_rows.get(root['name'],[])
                method_count=next((r[4] for r in outer if tuple(r[:4])==prefix),None)
                if outer and (method_count is None or mapper['count']>method_count
                              or root['count']==0 and any(r[4]>0 for r in outer)):
                    valid=False;break
                if include_roots:
                    geometry.append(tuple((r[0]-opening[0],r[1],r[2]-opening[0],r[3],*r[5:]) for r in outer))
                    states.extend(int(r[4]>0) for r in outer)
                roles.append(dict(role=shape.identity,identity=root['name'],geometry=tuple(geometry),states=tuple(states),
                    nested_ordinals=tuple(nested_ordinals),names=names))
            if (not valid or owned!={id(o) for o in forest}
                    or filters and filter_owned!={id(o) for o in filter_touching}):valid=False;break
            reconstruction=[r for o in forest for r in o['regions']]
            reconstruction.extend(r for rows in prefix_rows.values() for r in rows)
            observer=_ObserverWork(work);observed=dict(_llvm22_rows(_llvm22_segments(reconstruction,observer),observer))
            if not observed:valid=False;break
            first,last=min(observed),max(observed);_construct_charge(work,last-first+1)
            measured={line:counts[side][line] for line in range(first,last+1) if line in counts[side]}
            if observed!=measured:valid=False;break
            sides.append((roles,observed,opening,filter_evidence))
        if not valid:continue
        roles={r['role'] for r in sides[0][0]}
        if roles!={r['role'] for r in sides[1][0]}:continue
        matches=[]
        for role in roles:
            vectors=[[r for r in side[0] if r['role']==role] for side in sides]
            if len(vectors[0])!=len(vectors[1]) or any(r['geometry']!=vectors[0][0]['geometry']
                    or r['nested_ordinals']!=vectors[0][0]['nested_ordinals'] for rows in vectors for r in rows):
                valid=False;break
            _construct_charge(work,(len(vectors[0])*len(vectors[1])+1)*len(vectors[0][0]['states']))
            matching=compiled_hit_state_matching(*[tuple(r['states'] for r in rows) for rows in vectors],
                [tuple(r['identity'] for r in rows) for rows in vectors])
            if matching is None:raise ValueError('Retained callback island lost complete-copy coverage')
            matches.append(dict(role=repr(role),matching=matching))
        if not valid:continue
        offset=sides[1][2][0]-sides[0][2][0]
        mapped={line:line+offset for line in sides[0][1]}
        if set(mapped.values())!=set(sides[1][1]):continue
        if any(line in pairs and pairs[line]!=target or target in targets and targets[target]!=line for line,target in mapped.items()):
            raise ValueError('Ambiguous callback island correspondence')
        pairs.update(mapped);targets.update((target,line) for line,target in mapped.items())
        receipts.append(dict(kind='closed-retained-callback-island',file=name,
            base_range=list(selected[0][0]['group'][:2]),head_range=list(selected[1][0]['group'][:2]),pairs=[list(row) for row in sorted(mapped.items())],
            forest_names=[[r['names'] for r in side[0]] for side in sides],added_filter=sides[1][3],role_matching=matches,
            source_sha256=hashlib.sha256(('\n'.join(key[-1])+'\n').encode()).hexdigest(),
            claim='Only unchanged callback lines; complete overlapping forest and cold roles; zero deletion credit'))
    return pairs,receipts


def retained_sbom_advisory_properties(name, sources, counts, descriptors, inventories,
                                      grouped, work, expansions, blobs):
    """Bind the same three native advisory records in the optional mapper and borrowed array."""
    if name != 'src/core/security/sbom_shared.rs' or expansions != ([], []):
        return None
    entries = [[row for row in side.values() if row['declaration'] == 'compose'] for side in descriptors]
    _construct_charge(work, sum(map(len, descriptors)))
    if any(len(rows) != 1 for rows in entries):
        return None
    left, right = (rows[0] for rows in entries)
    fields = (
        ('omg:advisory:title', 'finding . summary'),
        ('omg:advisory:nevra', 'native . advisory_nevra'),
        ('omg:advisory:published-severity', 'native . published_severity'),
    )
    prefixes = (
        'properties : finding . native_advisory . as_ref ( ) . map ( | native | { vec !',
        'if let Some ( native ) = & finding . native_advisory { properties . extend (',
    )
    filter_call = '. into_iter ( ) . filter ( | property | ! property . value . is_empty ( ) )'
    suffixes = (filter_call + ' . collect ( ) } ) . unwrap_or_default ( ) ,',
                filter_call + ' , ) ; }')
    bindings = (' '.join(prefixes+suffixes) + ' SbomProperty name audit findings '
                + ' '.join(value for _, value in fields)).split()
    if (left['signature'] != right['signature'] or left['attributes'] != right['attributes']
            or not callback_island_import_context(name, [row['context'] for row in (left,right)],
                bindings, blobs, work)):
        return None
    results = []
    for side, (source, inventory, descriptor, compiled) in enumerate(
            zip(sources, inventories, (left,right), grouped, strict=True)):
        code = inventory[0]
        function = descriptor['row']
        prefix, suffix = prefixes[side].split(), suffixes[side].split()
        _construct_charge(work, function['end'] - function['opening'])
        candidates = []
        for token in range(function['opening']+1, function['end']):
            if code.words[token] == '[':
                _construct_charge(work, len(prefix))
                if code.words[token-len(prefix):token] == prefix:
                    candidates.append(token)
        if len(candidates) != 1:
            return None
        opening, = candidates
        closing = code.pairs[opening]
        if code.words[closing+1:closing+1+len(suffix)] != suffix:
            return None
        containing = _construct_ancestors(code, opening, work)
        controls = [head.split() for head in (
            'for finding in findings', 'for ( name , findings ) in & audit . vulnerabilities')]
        if any(sum(code.words[i-len(control):i] == control for i in containing) != 1 for control in controls):
            return None
        elements = _boolean_arguments(code, opening)
        if elements is None or len(elements) != len(fields):
            return None
        marker = tuple(code.region(opening, closing) if side else code.region(opening-2,opening-1))
        expected = {marker}
        for ordinal, ((start, end), (label, value)) in enumerate(zip(elements, fields, strict=True)):
            expression = ('SbomProperty { name : "' + label
                          + '" . into ( ) , value : ' + value + ' . clone ( ) , }').split()
            _construct_charge(work, end - start + 1)
            if code.words[start:end] != expression:
                return None
            if not side or ordinal < len(fields)-1:
                expected.add(tuple(code.region(start,end-1)))
            expected.update(tuple(code.region(token,token)) for token in (start+4,start+6))
        low, high = code.region(opening, closing)[::2]
        _construct_charge(work, high - low + 1)
        roots = descriptor['group'][2]
        if len(roots) != 2:
            return None
        root_shapes = {item['name']:plain_rust_function_symbol(item['name']) for item in roots}
        nominal = ('omg_lib','core','security','sbom_shared','compose')
        if any(shape is None or shape.identifiers != nominal for shape in root_shapes.values()):
            return None
        copies = {}
        raw = []
        for owner in compiled[0]:
            _construct_charge(work, len(owner['regions']) + 1)
            selected = [row for row in owner['regions'] if row[0] <= high and low <= row[2]]
            if not selected:
                continue
            symbol = owner['name']
            parents = [root for root in roots if (root is owner if side else direct_rust_callback_symbol(
                symbol,root['name'],root_shapes[root['name']].modules))]
            if len(parents) != 1:
                return None
            parent, = parents
            identity = parent['name']
            _construct_charge(work, len(selected) + len(symbol))
            state = selected[0][4]
            if (identity in copies or compiled[2][symbol] != 1 or compiled[2][identity] != 1
                    or owner['filenames'] != parent['filenames'] or owner.get('branches') or owner.get('mcdc_records')
                    or not 0 <= state <= parent['count'] < COUNTER_LIMIT or not side and owner['count'] != state
                    or any(row[4:] != [state,0,0,0] for row in selected)
                    or len(selected) != len(expected) or {tuple(row[:4]) for row in selected} != expected):
                return None
            copies[identity] = (symbol,(int(state > 0),))
            raw.extend(selected)
        if set(copies) != root_shapes.keys():
            return None
        observer = _ObserverWork(work)
        observed = dict(_llvm22_rows(_llvm22_segments(raw, observer), observer))
        if observed != {line: counts[side][line] for line in range(low,high+1) if line in counts[side]}:
            return None
        body = source[low:high-1]
        _construct_charge(work, sum(len(line)+1 for line in body))
        results.append((low,high,[line.strip() for line in body],copies,observed))
    (first,last,old_body,old_copies,old_rows),(start,end,new_body,new_copies,new_rows) = results
    states = [[row[1] for row in copies.values()] for copies in (old_copies,new_copies)]
    if old_body != new_body or sorted(states[0]) != sorted(states[1]):
        return None
    matching = compiled_hit_state_matching(*states, [tuple(old_copies),tuple(new_copies)])
    pairs = {n:n+start-first for n in range(first+1,last) if n in old_rows}
    if matching is None or not pairs or set(pairs.values()) != set(range(start+1,end)) & new_rows.keys():
        return None
    return pairs, dict(kind='retained-sbom-advisory-properties', file=name,
        pairs=[list(pair) for pair in sorted(pairs.items())], base_range=list(left['group'][:2]),
        head_range=list(right['group'][:2]), array_ranges=[[first,last],[start,end]],
        copies=[list(copies.items()) for copies in (old_copies,new_copies)], role_matching=matching,
        claim='Source-identical records in every measured array copy; no deletion credit')


def projected_iterator_source(left, right, inventories, sources, work):
    """Bind one wildcard tuple input to an exact terminal borrowed-item projection."""
    codes=[i[0] for i in inventories];functions=[d['row'] for d in (left,right)]
    if (left['attributes'] or right['attributes'] or left['signature']!=right['signature']
            or left['context'][0] or right['context'][0]):return None
    _construct_charge(work,sum(r['end']-r['first']+1 for r in functions))
    tokens=[c.words[r['first']:r['end']+1] for c,r in zip(codes,functions)]
    if len(tokens[1])!=len(tokens[0])+4:return None
    at=next((n for n,(a,b) in enumerate(zip(*tokens)) if a!=b),None)
    if at is None or at<4:return None
    variable=tokens[0][at]
    if (re.fullmatch(r'[A-Za-z_]\w*',variable,re.ASCII) is None
            or tokens[0][at-4:at]!=['.','filter_map','(','|']
            or tokens[0][at+1:at+3]!=['|','{']
            or tokens[1][at:at+5]!=['(','_',',',variable,')']
            or tokens[0]!=tokens[1][:at]+[variable]+tokens[1][at+5:]):return None
    # The callback is the first chain on a single direct free-function call.
    body_start=functions[0]['opening']+1
    prefix=codes[0].words[body_start:functions[0]['first']+at-4]
    if (len(prefix)!=13 or prefix[:2]!=['let','mut'] or prefix[3:9]!=[':','Vec','<','_','>','=']
            or prefix[10]!='(' or prefix[12]!=')'
            or any(re.fullmatch(r'[A-Za-z_]\w*',prefix[n],re.ASCII) is None for n in (2,9,11))):return None
    producer=prefix[9]
    if tokens[0].count(producer)!=1:return None
    contexts=[d['context'][1] for d in (left,right)]
    _construct_charge(work,sum(len(clause)+1 for context in contexts for clause in context))
    if contexts[0]!=contexts[1]:
        old,new=map(Counter,contexts);added=list((new-old).elements())
        if (old-new or added!=[('use','std','::','collections','::','BTreeMap',';')]
                or 'BTreeMap' in tokens[0]):return None
    producers=[]
    for inventory,function in zip(inventories,functions):
        code,rows=inventory[:2];_construct_charge(work,len(rows))
        found=[r for r in rows if r['kind']=='fn' and r['header'][:2]==('fn',producer)
            and code.parents[r['first']] is None]
        if len(found)!=1:return None
        row=found[0];opening=row['first']+2;closing=code.pairs.get(opening)
        if (closing is None or code.words[opening]!='(' or row['opening'] is None
                or code.parents[function['first']] is not None):return None
        args=code.words[opening+1:closing];args=args[:-1] if args[-1:]==[','] else args
        returned=code.words[closing+1:row['opening']]
        body=code.words[row['opening']+1:row['end']]
        _construct_charge(work,len(args)+len(returned)+len(body)+1)
        producers.append((row,tuple(args),returned,body))
    old,new=producers
    if old[1]!=new[1] or old[2][:5]!=['->','impl','Iterator','<','Item'] or old[2][5:6]!=['='] or old[2][-1:]!=['>']:return None
    item=old[2][6:-1]
    if (not item or item[0]!='&' or len(item)%2!=0
            or any(t!='::' for t in item[2::2])
            or any(re.fullmatch(r'[A-Za-z_]\w*',t,re.ASCII) is None for t in item[1::2])
            or new[2]!=old[2][:6]+['(']+item+[',']+item+[')', '>']):return None
    added=[n for n in range(len(new[3])) if new[3][n:n+7]==['.','map','(','move','|',variable,'|']]
    if len(added)!=1:return None
    offset=added[0];term=new[3][offset:offset+13]
    if (len(term)!=13 or term[:7]!=['.','map','(','move','|',variable,'|']
            or term[7]!='(' or term[9:13]!=[',',variable,')',')']
            or re.fullmatch(r'[A-Za-z_]\w*',term[8],re.ASCII) is None
            or old[3]!=new[3][:offset]+new[3][offset+13:]):return None
    if (item!=['&','serde_json','::','Value'] or len(old[1])!=6
            or old[1][1:]!=(':','&','serde_json','::','Value')):return None
    keys=[old[3][n+3] for n in range(len(old[3])-4) if old[3][n:n+3]==['.','get','('] and old[3][n+4]==')']
    if len(keys)!=3 or any(re.fullmatch(r'"[A-Za-z_]\w*"',key,re.ASCII) is None for key in keys):return None
    argument=old[1][0];capture=term[8]
    template=(f'{argument}.get({keys[0]}).and_then(serde_json::Value::as_array).into_iter().flatten().flat_map(|{capture}| {{ '
        f'{capture}.get({keys[1]}).into_iter().chain({capture}.get({keys[2]}).and_then(serde_json::Value::as_array).into_iter().flatten(),) }})')
    _construct_charge(work,len(template)+1);expected=_boolean_source([template])
    if expected is None or expected.words!=old[3]:return None
    code=codes[1];row=new[0];actual=row['opening']+1+offset;scope=code.parents[actual]
    if (scope is None or code.words[scope]!='{' or code.words[actual+13:code.pairs[scope]]
            or code.words[scope-3:scope]!=['|',term[8],'|']
            or code.words[scope-6:scope-3]!=['.','flat_map','(']):return None
    starts=[c.position(c.starts[r['first']])[0] for c,r in zip(codes,functions)]
    ends=[c.position(c.ends[r['end']])[0] for c,r in zip(codes,functions)]
    bodies=[s[a-1:b] for s,a,b in zip(sources,starts,ends)]
    if len(bodies[0])!=len(bodies[1]) or any(not line.isascii() for body in bodies for line in body):return None
    changes=[n for n,(a,b) in enumerate(zip(*bodies)) if a!=b]
    if len(changes)!=1:return None
    line=changes[0];oldline,newline=bodies[0][line],bodies[1][line]
    needle='|'+variable+'|';positions=[m.start() for m in re.finditer(re.escape(needle),oldline)]
    if len(positions)!=1:return None
    first=positions[0]+1
    if newline!=oldline[:first]+'(_, '+variable+')'+oldline[first+len(variable):]:return None
    return starts,ends,line,first+1,len(variable),producer


def retained_projected_iterator_obligations(name,sources,counts,descriptors,inventories,
                                            replacements,work,indexes_factory,expansions):
    """Preserve every raw copy across a proven borrowed-item tuple projection."""
    if indexes_factory is None or expansions!=([],[]):return {},[],set()
    candidates=[]
    _construct_charge(work,len(descriptors[0]))
    for prefix,left in descriptors[0].items():
        right=descriptors[1].get(prefix)
        if (right is None or left['attributes'] or left['context'][0]
                or left['signature'][-4:-2]!=('Vec','<')
                or right['group'][1]-right['group'][0]!=left['group'][1]-left['group'][0]):continue
        _construct_charge(work,len(replacements))
        related=[r for r in replacements.values() if r.get('retained_statements') and max(r['base_range'][0],left['group'][0])<=min(r['base_range'][1],left['group'][1])]
        if any(not (left['group'][0]<=r['base_range'][0]<=r['base_line']<=r['base_range'][1]<=left['group'][1]
                and right['group'][0]<=r['head_range'][0]<=r['head_line']<=r['head_range'][1]<=right['group'][1]) for r in related):continue
        proof=projected_iterator_source(left,right,inventories,sources,work)
        if proof is not None:candidates.append((left,right,proof))
    if not candidates:return {},[],set()
    indexes=indexes_factory();pairs={};receipts=[];proved=set();targets={}
    for left,right,(starts,ends,edit,binding,width,producer) in candidates:
        sides=[];valid=True
        for side,(descriptor,index,source,da) in enumerate(zip((left,right),indexes,sources,counts)):
            low=(starts[side],1);high=(ends[side],len(source[ends[side]-1])+1)
            available=index.inventories.get(name,());_construct_charge(work,sum(len(o['regions'])+1 for o in available))
            touching=[o for o in available if any(tuple(r[:2])<high and low<tuple(r[2:4]) for r in o['regions'])]
            symbols={o['name']:o for o in touching};owned=set();copies=[]
            if len(symbols)!=len(touching):valid=False;break
            def point(line,column):
                relative=line-starts[side]
                if side and relative==edit:
                    if column>=binding+width+5:column-=5
                    elif binding+4<=column<=binding+4+width:column-=4
                    elif column!=binding and column>binding:return None
                return relative,column
            for root in descriptor['group'][2]:
                shape=plain_rust_function_symbol(root['name'])
                if (shape is None or shape.identifiers[-1]!=descriptor['declaration']
                        or name.startswith('src/') and shape.identifiers[:-1]!=(
                            'omg_lib',*name.removeprefix('src/').removesuffix('.rs').split('/'))):valid=False;break
                members={():root}
                for owner in touching:
                    _construct_charge(work,len(owner['name'])*8+1)
                    depths=[d for d in range(1,9) if direct_rust_callback_symbol(owner['name'],root['name'],shape.modules,d)]
                    if not depths:continue
                    if len(depths)!=1:valid=False;break
                    depth=depths[0];suffix=owner['name'][len('_R'+'NC'*depth+root['name'][2:]):]
                    path=tuple(re.findall(r'(s[0-9A-Za-z]{0,32}_)?0',suffix)[:depth])
                    if len(path)!=depth or path in members:valid=False;break
                    members[path]=owner
                if not valid or any(role[:-1] not in members for role in members if len(role)>1):valid=False;break
                geometry=[];states=[];names=[]
                for role,owner in sorted(members.items()):
                    raw=owner['regions'];quantity=owner.get('count');symbol=owner['name']
                    _construct_charge(work,len(raw)*10+1)
                    if (id(owner) in owned or index.name_counts[symbol]!=1 or len(owner['filenames'])!=1
                            or index.files.get(owner['filenames'][0])!=name or owner.get('branches') or owner.get('mcdc_records')
                            or type(quantity) is not int or not 0<=quantity<COUNTER_LIMIT
                            or any(len(r)!=8 or r[5:]!=[0,0,0] or not low<=tuple(r[:2])<tuple(r[2:4])<=high
                                or not 0<=r[4]<COUNTER_LIMIT for r in raw)):valid=False;break
                    if role==():
                        code=inventories[side][0];fn=descriptor['row'];entry=code.region(fn['first'],fn['opening']-1);closing=code.region(fn['end'],fn['end'])
                        if any([r[4] for r in raw if tuple(r[:4])==slot]!=[quantity] for slot in (entry,closing)):valid=False;break
                    facts=[]
                    for r in raw:
                        begin,end=point(*r[:2]),point(*r[2:4])
                        if begin is None or end is None or begin>=end:valid=False;break
                        facts.append(((*begin,*end,*r[5:]),int(r[4]>0)))
                    if not valid:break
                    _construct_charge(work,len(facts)*(len(facts).bit_length()+1));facts.sort()
                    geometry.append((role,tuple(k for k,v in facts)));states.extend([int(quantity>0),*[v for k,v in facts]])
                    owned.add(id(owner));names.append(symbol)
                if not valid:break
                copies.append((shape.identity,root['name'],tuple(geometry),tuple(states),names))
            if not valid or not copies or owned!={id(o) for o in touching}:valid=False;break
            observer=_ObserverWork(work);observed=dict(_llvm22_rows(_llvm22_segments([r for o in touching for r in o['regions']],observer),observer))
            _construct_charge(work,ends[side]-starts[side]+1)
            if observed!={n:da[n] for n in range(starts[side],ends[side]+1) if n in da}:valid=False;break
            sides.append((copies,observed))
        if not valid:continue
        copies=[s[0] for s in sides];roles={r[0] for group in copies for r in group}
        if len(roles)!=1 or len(copies[0])!=len(copies[1]) or any(r[2]!=copies[0][0][2] for group in copies for r in group):continue
        vectors=[[r[3] for r in group] for group in copies]
        if sorted(vectors[0])!=sorted(vectors[1]):continue
        _construct_charge(work,(len(copies[0])*len(copies[1])+1)*len(vectors[0][0]))
        matching=compiled_hit_state_matching(*vectors,[tuple(r[1] for r in group) for group in copies])
        if matching is None:continue
        offset=starts[1]-starts[0];mapped={n:n+offset for n in sides[0][1]}
        if set(mapped.values())!=set(sides[1][1]):continue
        if any(n in pairs and pairs[n]!=t or t in targets and targets[t]!=n for n,t in mapped.items()):raise ValueError('Ambiguous projected iterator correspondence')
        pairs.update(mapped);targets.update((t,n) for n,t in mapped.items());proved.add(left['group'][:2])
        receipts.append(dict(kind='projected-iterator-input',file=name,base_range=list(left['group'][:2]),head_range=list(right['group'][:2]),
            pairs=[list(v) for v in sorted(mapped.items())],forest_names=[[symbol for r in group for symbol in r[4]] for group in copies],
            compiled_forests=[[r[4] for r in group] for group in copies],role_matching=matching,producer=producer,
            summary_credit=[0,0],mapped_credit=[0,0],claim='Borrowed iterator second input retained; complete raw geometry/copies/cold roles; no producer or first tuple value execution claim'))
    return pairs,receipts,proved
